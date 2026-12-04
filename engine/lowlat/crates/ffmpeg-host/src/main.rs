//! Cross-platform FFmpeg process host adapter.
//!
//! This is intentionally an external-process backend: it gives the OpenStream
//! transport a real H.264 source on Linux, Windows, and macOS without making
//! the Rust workspace link against GPL FFmpeg libraries. Production builds
//! can replace it with native PipeWire/DRM, Desktop Duplication, and
//! ScreenCaptureKit backends behind the same packetizer.

use std::env;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use openstream_client_core::{
    Capabilities, FlushOutcome, PeerSession, Permissions, QueueOutcome, ReliableControl, Role,
    VideoCodec, load_pairing_from_environment, parse_stun_servers,
};
use openstream_media::clipboard::{
    Assembler as ClipboardAssembler, CompletedClipboard, fragment_text,
};
use openstream_media::latency::{
    Host as HostClock, HostObservability, HostRecorder, HostStage, ReportOnDrop, RunContext, Stamp,
};
use openstream_media::{
    AdaptiveBitrate, AudioFrame, BitrateDecision, KEYFRAME_REQUEST, MAX_FRAGMENT_BYTES,
    PeerTelemetryAdapter, fragment_frame,
};
use openstream_platform::clipboard as platform_clipboard;
use openstream_platform::clipboard_policy::ClipboardPolicy;
use openstream_platform::host_heartbeat::{self, HostPhase};
use openstream_platform::policy::{
    HostCapabilityProbes, HostDeviceCapabilities, RuntimeAvailability, UnavailableReason,
};
use openstream_protocol::Kind;
use tokio::io::AsyncReadExt;
use tokio::process::{Child, ChildStdout, Command};

/// Counting the frames a capture source delivered apart from the ones the host
/// re-sent itself. Not platform-gated, for the same reason as `native_send`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod capture_freshness;
mod input;
/// The send-and-service lifecycle shared by the two native pipelines. Not
/// platform-gated, so the deadlock it prevents is tested on every runner rather
/// than only where each pipeline happens to compile.
#[cfg_attr(not(any(windows, target_os = "macos")), allow(dead_code))]
mod native_send;
mod native_video;
mod reconfigure;

const DEFAULT_SIGNAL_ORIGIN: &str = "http://127.0.0.1:8080";
const DEFAULT_UDP_BIND: &str = "0.0.0.0:0";
const DEFAULT_FFMPEG: &str = "ffmpeg";
const DEFAULT_HOST_SECONDS: u64 = 60;
const MAX_HOST_SECONDS: u64 = 24 * 60 * 60;
const MIN_KEYFRAME_SECONDS: f64 = 0.1;
const MAX_KEYFRAME_SECONDS: f64 = 60.0;
const MAX_FFMPEG_ARGS: usize = 64;
const MAX_FFMPEG_ARG_BYTES: usize = 4096;
const MAX_FFMPEG_ARGS_BYTES: usize = 16 * 1024;
/// A missing AUD must not allow an external encoder to grow this buffer
/// without bound. At 200 Mbps this is roughly 0.6 seconds of video, which is
/// enough to absorb normal pipe chunking while still failing closed on a
/// broken encoder or an unexpected elementary stream.
const MAX_PENDING_ACCESS_UNIT_BYTES: usize = 16 * 1024 * 1024;
/// A client may request a different monitor, but the host must not respawn an
/// external capture process for every packet a peer sends. This cooldown is
/// independent of adaptive bitrate restarts because monitor selection is a
/// user-visible control action.
const DISPLAY_SWITCH_MIN_INTERVAL: Duration = Duration::from_secs(1);
const FRAME_HEARTBEAT_INTERVAL: Duration = Duration::from_millis(250);
const INPUT_WATCHDOG_TIMEOUT: Duration = Duration::from_secs(3);
/// After this long with no authenticated packet from the peer, the host ends
/// the session and exits so its supervisor restarts it and it re-registers for
/// a fresh establishment epoch. A client that drops uncleanly (no
/// `openstream/end`) would otherwise leave the host streaming into a dead
/// session for the whole run, and a reconnecting client could never re-pair.
/// This sits well above the 5s keepalive cadence so a healthy but idle peer,
/// which sends authenticated keepalives, is never torn down.
const PEER_LIVENESS_TIMEOUT: Duration = Duration::from_secs(15);

/// Wire pacing must sit above the encoder target, not below it. The scheduler
/// paces the sealed datagram stream, which carries per-packet headers, AEAD
/// tags, audio, control and retransmissions on top of the encoded video, and
/// an encoder that briefly overshoots its target must not be throttled by the
/// transport. Without this the scheduler's own default becomes the ceiling and
/// the frame-level controller then reads the resulting queue growth as network
/// congestion and lowers the encoder for the wrong reason.
const WIRE_PACING_HEADROOM: f64 = 1.5;
const WIRE_PACING_FLOOR_MBPS: f64 = 30.0;

fn wire_pacing_rate_for(bitrate_mbps: f64) -> f64 {
    (bitrate_mbps * WIRE_PACING_HEADROOM).max(WIRE_PACING_FLOOR_MBPS)
}

fn remember_adaptive_decision(
    pending: &mut Option<BitrateDecision>,
    decision: Option<BitrateDecision>,
) {
    if decision.is_some() {
        *pending = decision;
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    match run().await {
        Ok(()) => Ok(()),
        Err(error) if expected_peer_disconnect(&error.to_string()) => {
            eprintln!("OpenStream FFmpeg host ended after peer disconnect: {error}");
            Ok(())
        }
        Err(error) => Err(error),
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    // Started before anything that can block, and in particular before
    // waiting for a peer. The supervisor's only evidence that this process is
    // alive is this file, and establishment is allowed to take as long as it
    // likes -- so a heartbeat that only begins once a peer has arrived leaves
    // the supervisor with nothing to read during precisely the wait it is
    // supposed to tolerate.
    let frame_heartbeat = FrameHeartbeat::from_environment();
    let origin =
        env::var("OPENSTREAM_SIGNAL_ORIGIN").unwrap_or_else(|_| DEFAULT_SIGNAL_ORIGIN.to_string());
    let pairing = load_pairing_from_environment()?;
    let bind = env::var("OPENSTREAM_UDP_BIND")
        .unwrap_or_else(|_| DEFAULT_UDP_BIND.to_string())
        .parse::<SocketAddr>()?;
    let stun_servers = match env::var("OPENSTREAM_STUN_SERVERS") {
        Ok(spec) => parse_stun_servers(&spec)?,
        Err(_) => Vec::new(),
    };
    // No deadline attached here: a host is routinely started long before its
    // client, and that wait is the protocol working. The host agent bounds it
    // only for a child it started for an approved session, whose requester is
    // already on its way (`APPROVED_SESSION_PEER_DEADLINE`).
    frame_heartbeat.set_phase(HostPhase::WaitingForPeer);
    let mut session =
        PeerSession::establish_configured(&origin, &pairing, Role::Host, bind, &stun_servers)
            .await?;
    frame_heartbeat.set_phase(HostPhase::Negotiating);
    eprintln!(
        "OpenStream selected data path: {:?}",
        session.connection_path()
    );
    let (requested_width, requested_height, requested_fps) = configured_limits();
    let host_displays = enumerate_host_displays(requested_width, requested_height);
    let mut display_index = selected_display(&host_displays)?;
    let capture_backend = env::var("OPENSTREAM_CAPTURE_BACKEND").unwrap_or_else(|_| {
        match env::consts::OS {
            "linux" => "x11grab",
            "macos" => "avfoundation",
            "windows" => "gdigrab",
            _ => "unsupported",
        }
        .to_string()
    });
    // Runtime monitor switching is only honest when this adapter controls the
    // X11 origin. A custom input or custom argument list may describe a
    // PipeWire/window/device source that cannot be selected by an xrandr id.
    //
    // Note what this says about the native hosts: **Windows and macOS do not
    // implement multi-monitor discovery or switching at all.** Both always open
    // with `output_index: None` and `display_id: None`, so the condition below
    // is false for them, `host_capabilities.multi_monitor` is advertised as
    // false, and a selection that arrives anyway is logged and ignored rather
    // than silently appearing to work. That is the honest posture for a feature
    // that is missing, but it is missing -- not merely gated.
    //
    // Implementing it is not a matter of relaxing this condition. The requested
    // display has to be carried as a *stable* identifier into `NativeConfig`
    // (`display_id` on macOS, the DXGI output on Windows), and then verified
    // against what the capture source actually opened, because an index into a
    // monitor list is not stable across hotplug and a request that silently
    // lands on the wrong screen is worse than one that is refused.
    let display_selection_enabled = cfg!(target_os = "linux")
        && capture_backend == "x11grab"
        && env::var_os("OPENSTREAM_FFMPEG_INPUT").is_none()
        && env::var_os("OPENSTREAM_FFMPEG_ARGS").is_none()
        && host_displays.len() > 1;
    // The owner's local settings are a ceiling this machine will never exceed
    // regardless of who connects; the pairing's negotiated permissions are a
    // second, independent ceiling for what *this session's guest* was
    // actually granted. Applying the intersection here, before anything reads
    // `host_policy`, means every downstream consumer -- capability
    // advertising, the input adapter, the microphone sink -- is correct for
    // free instead of needing its own copy of this check. See
    // `HostPolicy::scoped_to_session` for why neither ceiling alone is enough.
    let session_permissions = pairing.permissions;
    let host_policy = openstream_platform::policy::HostPolicy::from_env().scoped_to_session(
        Permissions::allows(session_permissions, |p| p.keyboard),
        Permissions::allows(session_permissions, |p| p.mouse),
        Permissions::allows(session_permissions, |p| p.gamepad),
        Permissions::allows(session_permissions, |p| p.clipboard),
        Permissions::allows(session_permissions, |p| p.microphone),
    );
    eprintln!("{}", host_policy.log_line());
    let clipboard_policy = ClipboardPolicy::from_env();
    eprintln!("{}", clipboard_policy.log_line());
    let device_capabilities = HostDeviceCapabilities::discover(
        host_policy,
        HostCapabilityProbes {
            input: if host_policy.input {
                input::HostInput::adapter_probe()
            } else {
                RuntimeAvailability::Unavailable(UnavailableReason::DisabledByPolicy)
            },
            clipboard: if platform_clipboard::available() {
                RuntimeAvailability::Available
            } else {
                RuntimeAvailability::Unavailable(UnavailableReason::DeviceUnavailable)
            },
            microphone: if openstream_media::microphone::GuestMicSink::decoder_available() {
                RuntimeAvailability::Available
            } else {
                RuntimeAvailability::Unavailable(UnavailableReason::OsApiUnavailable)
            },
        },
    );
    eprintln!("{}", device_capabilities.log_line());
    let input_enabled = device_capabilities.input.can_advertise();
    let microphone_enabled = device_capabilities.microphone.can_advertise();
    let audio_requested = env::var("OPENSTREAM_AUDIO").as_deref() == Ok("1");
    let clipboard_enabled = device_capabilities.clipboard.can_advertise();
    let mut host_capabilities =
        Capabilities::host_with_limits(requested_width, requested_height, requested_fps);
    host_capabilities.input = input_enabled;
    host_capabilities.rumble = device_capabilities.gamepad.can_advertise();
    host_capabilities.pen = device_capabilities.tablet.can_advertise();
    host_capabilities.clipboard = clipboard_enabled;
    host_capabilities.microphone = microphone_enabled;
    host_capabilities.multi_monitor = display_selection_enabled;
    // 10-bit and 4:4:4 are opt-in host profiles: the encoder emits them only
    // when both the host allows them here and the client negotiates them.
    host_capabilities.video_10_bit = env::var("OPENSTREAM_ALLOW_10BIT").as_deref() == Ok("1");
    host_capabilities.video_444 = env::var("OPENSTREAM_ALLOW_444").as_deref() == Ok("1");
    if !audio_requested {
        host_capabilities.audio_codecs.clear();
    }
    let negotiated = session
        .negotiate_host_with_capabilities(host_capabilities)
        .await?;
    let mut host_motion = openstream_media::input::MotionGate::default();
    let mut host_input = input::HostInput::from_environment(
        negotiated.width,
        negotiated.height,
        host_policy,
        input_enabled,
    )?;
    eprintln!(
        "OpenStream negotiated {:?} {}x{} at up to {} fps; audio={:?}; input={}",
        negotiated.video,
        negotiated.width,
        negotiated.height,
        negotiated.fps,
        negotiated.audio,
        negotiated.input
    );
    let mut reliable_control = ReliableControl::new(openstream_client_core::MAX_CONTROL_PENDING);
    // Guest-microphone intake: negotiated capability plus explicit policy.
    // Accepted frames decode into the verification sink when configured.
    let mut mic_sink = openstream_media::microphone::GuestMicSink::from_env(
        negotiated.microphone && microphone_enabled,
    );
    if mic_sink.accepting() {
        eprintln!("OpenStream guest microphone intake enabled");
    }

    // Multi-monitor: enumerate outputs, select one for x11grab capture, and
    // advertise the topology when both peers support the live control.
    if let Some(selected) = host_displays.get(display_index) {
        eprintln!(
            "OpenStream capturing display {} ({}x{}+{}+{}{})",
            selected.id,
            selected.width,
            selected.height,
            selected.x,
            selected.y,
            if selected.primary() { ", primary" } else { "" },
        );
    }
    if negotiated.multi_monitor {
        match openstream_media::displays::encode_list(&topology_with_selected(
            &host_displays,
            display_index,
        )) {
            Ok(topology) => {
                if reliable_control
                    .send(&mut session, &topology)
                    .await
                    .is_err()
                {
                    eprintln!("OpenStream display topology announcement backpressured");
                }
            }
            Err(error) => eprintln!("OpenStream display topology omitted: {error}"),
        }
    }

    // The source owns its process or thread under a drop guard. The streaming
    // loop has several fallible async operations (transport, encoder,
    // clipboard), and a plain `?` on any of them must not orphan an FFmpeg
    // process or leave a capture thread running.
    let (mut source, mut profile) = VideoSource::spawn(SpawnRequest {
        codec: negotiated.video,
        width: negotiated.width,
        height: negotiated.height,
        fps: negotiated.fps,
        ten_bit: negotiated.video_10_bit,
        four_four_four: negotiated.video_444,
        bitrate_override_mbps: None,
        capture_input: display_capture_input(&host_displays, display_index),
    })?;
    // Congestion response for the external encoder. The adaptive controller
    // tracks assembly ACKs; because FFmpeg exposes no in-place rate control,
    // decisions are applied as bounded rolling restarts (see reconfigure).
    let min_mbps = env::var("OPENSTREAM_VIDEO_MIN_MBPS")
        .ok()
        .and_then(|value| value.parse::<f64>().ok())
        .filter(|value| value.is_finite() && *value > 0.0)
        .unwrap_or(1.0)
        .min(profile.bitrate_mbps);
    let aggregate_bandwidth_cap = env::var("OPENSTREAM_HOST_BANDWIDTH_MBPS")
        .ok()
        .and_then(|value| value.parse::<f64>().ok())
        .filter(|value| value.is_finite() && *value > 0.0);
    let wire_rate = aggregate_bandwidth_cap.map_or_else(
        || wire_pacing_rate_for(profile.bitrate_mbps),
        |cap| wire_pacing_rate_for(profile.bitrate_mbps).min(cap),
    );
    session
        .set_wire_pacing_rate(wire_rate)
        .map_err(|error| format!("wire pacing rate: {error:?}"))?;
    let mut telemetry = PeerTelemetryAdapter::new(
        AdaptiveBitrate::new(profile.bitrate_mbps, min_mbps, profile.bitrate_mbps),
        session.path_generation(),
        0,
    );
    // Capture and encode are up from here, so a counter that stops advancing
    // now is a real stall and the agent may act on it.
    frame_heartbeat.set_phase(HostPhase::Streaming);
    let restart_policy = reconfigure::RestartPolicy::from_env();
    let mut last_restart: Option<Instant> = None;
    // `AdaptiveBitrate::tick` emits one-shot decisions. Keep one pending when
    // a display switch takes precedence so the bounded restart policy can
    // apply it on a later control tick.
    let mut pending_adaptive_decision: Option<BitrateDecision> = None;
    let mut audio_process = if audio_requested {
        // Audio is a secondary stream. If its source cannot start -- most
        // commonly because audio was enabled in settings but no capture input
        // is wired (the host agent sets OPENSTREAM_AUDIO=1 without an
        // OPENSTREAM_AUDIO_FFMPEG_ARGS source) -- degrade to video only rather
        // than taking the whole session down with it.
        match spawn_audio_ffmpeg() {
            Ok(child) => Some(ChildGuard::new(child)),
            Err(error) => {
                eprintln!(
                    "OpenStream audio disabled: the audio source could not start ({error}); \
continuing with video only"
                );
                None
            }
        }
    } else {
        None
    };
    let mut audio_stdout = audio_process.as_mut().and_then(ChildGuard::take_stdout);
    let mut audio_encoder = if audio_stdout.is_some() {
        Some(
            lowlat_audio::Encoder::new(128)
                .map_err(|error| format!("could not create Opus encoder: {error}"))?,
        )
    } else {
        None
    };
    let seconds = env::var("OPENSTREAM_HOST_SECONDS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|value| *value > 0)
        .unwrap_or(DEFAULT_HOST_SECONDS)
        .min(MAX_HOST_SECONDS);
    let started = Instant::now();
    let deadline = started + Duration::from_secs(seconds);
    let mut buffer = vec![0_u8; MAX_FRAGMENT_BYTES * 8];
    let mut audio_read = vec![0_u8; lowlat_audio::FRAME_BYTES * 2];
    let mut audio_pcm = Vec::with_capacity(lowlat_audio::FRAME_BYTES * 2);
    // This host hands a capture source to FFmpeg and reads an encoded byte
    // stream back. It never sees a frame go in, so there is no identity to
    // correlate between "a frame was captured" and "an access unit came
    // out": the stages before the first encoded byte report
    // `not-observable`, which is the truth, rather than zero.
    let observability = HostObservability::EncodedStreamOnly;
    // Emitted with the stage table, not supplied by hand afterwards: a
    // "P95 <= 4ms" line means nothing six months later without the codec,
    // the resolution and the build it was taken on.
    for line in (RunContext {
        codec: format!("{:?}", negotiated.video),
        width: negotiated.width,
        height: negotiated.height,
        fps: negotiated.fps,
        path: format!("{:?}", session.connection_path()),
        profile: profile.pix_fmt.clone(),
        bitrate_mbps: Some(format!("{:.2}", profile.bitrate_mbps)),
        // `capture_backend` is derived from the platform default unless the
        // operator set it. When custom FFmpeg arguments supply the real
        // capture path, the derived value describes something that is not
        // running, so it is withheld rather than exported as fact.
        capture_backend: if env::var_os("OPENSTREAM_FFMPEG_ARGS").is_some()
            && env::var_os("OPENSTREAM_CAPTURE_BACKEND").is_none()
        {
            None
        } else {
            Some(capture_backend.clone())
        },
        encoder: Some(profile.encoder.clone()),
        host_observability: Some(observability),
        ..RunContext::default()
    })
    .report()
    {
        eprintln!("OpenStream run {line}");
    }
    let mut stages = ReportOnDrop::new(
        HostRecorder::for_backend(observability),
        observability.unobserved_note(),
    );
    // When the first byte of the access unit being assembled arrived. The
    // encoder writes into a pipe, so this is read granularity: the earliest
    // moment OpenStream could have known about those bytes, not the moment
    // the encoder produced them.
    let mut unit_first_byte: Option<Stamp<HostClock>> = None;
    let mut frame_id = 0_u32;
    let mut audio_sequence = 0_u32;
    let mut chunks = 0_u64;
    let mut clipboard_assembler = ClipboardAssembler::default();
    let mut clipboard_transfer_id = 1_u32;
    let mut clipboard_value = if clipboard_policy.may_send(negotiated.clipboard) {
        platform_clipboard::read_text().ok()
    } else {
        None
    };
    let mut keyframe_requested = false;
    let mut pending_display = None;
    let mut last_display_switch = None;
    let mut control_tick = tokio::time::interval(Duration::from_millis(100));
    let mut clipboard_tick = tokio::time::interval(Duration::from_millis(500));

    let mut peer_ended = false;
    let mut input_watchdog_fired = false;
    'stream: while Instant::now() < deadline {
        let outbound_backpressured = matches!(
            session.flush_outbound_recoverably().await?,
            FlushOutcome::Backpressured
        );
        let outbound_wake = if outbound_backpressured {
            None
        } else {
            session.next_outbound_wake()
        };
        let remaining = deadline.saturating_duration_since(Instant::now());
        tokio::select! {
            result = tokio::time::timeout(remaining, session.recv()) => {
                let packet = match result {
                    Ok(result) => result?,
                    Err(_) => break 'stream,
                };
                if packet.kind == Kind::Input {
                    // Older/headless clients put the same authenticated OI
                    // envelope on the dedicated input kind. Keep accepting
                    // it here as well as on ReliableControl so every host
                    // adapter has one input policy regardless of which
                    // client generation produced the packet.
                    if let Err(error) = host_input.apply(&packet.payload, &mut host_motion) {
                        eprintln!("OpenStream host input event rejected: {error}");
                    }
                    continue;
                }
                if packet.kind == Kind::Control {
                    if let Some(deliveries) = reliable_control.receive(&mut session, &packet).await? {
                        for payload in deliveries {
                            if payload == KEYFRAME_REQUEST {
                                // FFmpeg is asked for a short intra refresh.
                                // Not every external encoder exposes this
                                // flag, so the adapter also reports the
                                // request rather than pretending it was
                                // applied when the process cannot honor it.
                                eprintln!("OpenStream client requested a keyframe refresh");
                                keyframe_requested = true;
                            } else if payload == b"openstream/end" {
                                peer_ended = true;
                                break 'stream;
                            } else if telemetry.accept_frame_ack_payload(
                                &payload,
                                started.elapsed().as_millis().try_into().unwrap_or(u64::MAX),
                            ) {
                                // Frame assembly ACKs drive the adaptive
                                // controller; the rolling-restart policy
                                // decides whether the decision is worth an
                                // encoder respawn (see control_tick below).
                            } else if payload == b"openstream/frame-ack" {
                                // Compatibility marker for legacy clients;
                                // it carries no portable encoder evidence.
                            } else if apply_clipboard_chunk(
                                &payload,
                                clipboard_policy.may_apply(negotiated.clipboard)
                                    && Permissions::allows(session_permissions, |p| p.clipboard),
                                &mut clipboard_assembler,
                                &mut clipboard_value,
                            ).map_err(|error| io::Error::other(error.to_string()))? {
                                // Clipboard data is handled only when the
                                // negotiated policy explicitly enables it.
                            } else if mic_sink.accept(&payload) {
                                // Guest microphone audio: validated, decoded,
                                // and counted above. Never input.
                            } else if queue_display_selection(
                                &payload,
                                &host_displays,
                                display_index,
                                &mut pending_display,
                                display_selection_enabled,
                            ) {
                                // A monitor change is applied by the bounded
                                // restart in the control tick below.
                            } else if let Err(error) = host_input.apply(&payload, &mut host_motion) {
                                eprintln!("OpenStream host input event rejected: {error}");
                            }
                        }
                    } else if packet.payload == KEYFRAME_REQUEST {
                        eprintln!("OpenStream client requested a keyframe refresh");
                        keyframe_requested = true;
                    } else if packet.payload == b"openstream/end" {
                        peer_ended = true;
                        break 'stream;
                    } else if telemetry.accept_frame_ack_payload(
                        &packet.payload,
                        started.elapsed().as_millis().try_into().unwrap_or(u64::MAX),
                    ) {
                        // External FFmpeg has no portable live bitrate
                        // actuator, so ACKs feed the adaptive controller and
                        // the rolling-restart policy applies significant
                        // decisions by respawning the encoder. ACKs are never
                        // input events.
                    } else if packet.payload == b"openstream/frame-ack" {
                        // Compatibility marker for legacy clients; no metrics.
                    } else if apply_clipboard_chunk(
                        &packet.payload,
                        clipboard_policy.may_apply(negotiated.clipboard)
                            && Permissions::allows(session_permissions, |p| p.clipboard),
                        &mut clipboard_assembler,
                        &mut clipboard_value,
                    ).map_err(|error| io::Error::other(error.to_string()))? {
                        // Clipboard data is handled only when the negotiated
                        // policy explicitly enables it.
                    } else if mic_sink.accept(&packet.payload) {
                        // Guest microphone audio: validated, decoded, and
                        // counted above. Never input.
                    } else if queue_display_selection(
                        &packet.payload,
                        &host_displays,
                        display_index,
                        &mut pending_display,
                        display_selection_enabled,
                    ) {
                        // A monitor change is applied by the bounded restart
                        // in the control tick below.
                    } else if packet.payload != b"openstream/end"
                        && let Err(error) = host_input.apply(&packet.payload, &mut host_motion)
                    {
                        eprintln!("OpenStream host input event rejected: {error}");
                    }
                }
            }
            result = source.next_units(&mut buffer) => {
                let Some(units) = result? else {
                    break;
                };
                let read_at = Stamp::<HostClock>::now();
                let mut first_byte = *unit_first_byte.get_or_insert(read_at);
                for payload in units {
                    // `begin` stamps the first stage this backend can
                    // observe, which here is `EncoderFirstByte`: everything
                    // before it belongs to FFmpeg and is not measured.
                    stages.begin(frame_id, first_byte);
                    // `AccessUnitBoundaryKnown`, not "the encoder finished":
                    // an Annex-B stream marks a boundary only when the next
                    // delimiter arrives, so this trails completion by up to
                    // a frame interval. That delay is structural and belongs
                    // inside the span rather than beside it.
                    stages.mark(frame_id, HostStage::AccessUnitBoundaryKnown, read_at);
                    // Queued, not sent: `send_access_unit` fragments the
                    // access unit into the outbound queue and returns. It
                    // does not establish that a datagram reached the socket.
                    stages.mark(frame_id, HostStage::FirstFragmentQueued, Stamp::now());
                    send_access_unit(
                        &mut session,
                        frame_id,
                        started.elapsed().as_micros().try_into().unwrap_or(u64::MAX),
                        &payload,
                        negotiated.video,
                    )
                    .await?;
                    stages.mark(frame_id, HostStage::LastFragmentQueued, Stamp::now());
                    stages.finish(frame_id);
                    telemetry.frame_sent(
                        frame_id,
                        payload.len(),
                        started.elapsed().as_millis().try_into().unwrap_or(u64::MAX),
                    );
                    frame_heartbeat.note_frame();
                    frame_id = frame_id.wrapping_add(1);
                    chunks += 1;
                    // Whatever is left in the unitizer is the next access
                    // unit, and its bytes arrived in this read. Two units
                    // emitted from one read therefore share a first-byte
                    // stamp, which is as fine-grained as a pipe allows.
                    first_byte = read_at;
                    unit_first_byte = Some(read_at);
                }
            }
            result = read_optional(&mut audio_stdout, &mut audio_read) => {
                let length = result?;
                if length == 0 {
                    audio_stdout = None;
                    continue;
                }
                audio_pcm.extend_from_slice(&audio_read[..length]);
                while audio_pcm.len() >= lowlat_audio::FRAME_BYTES {
                    let frame: Vec<u8> = audio_pcm.drain(..lowlat_audio::FRAME_BYTES).collect();
                    let encoded = audio_encoder
                        .as_mut()
                        .ok_or("audio encoder disappeared")?
                        .encode(&frame)
                        .map_err(|error| format!("Opus encoding failed: {error}"))?;
                    let payload = AudioFrame {
                        sequence: audio_sequence,
                        presentation_time_us: started.elapsed().as_micros().try_into().unwrap_or(u64::MAX),
                        payload: encoded.to_vec(),
                    }
                    .encode()?;
                    queue_stream_packet(&mut session, Kind::Audio, &payload)?;
                    audio_sequence = audio_sequence.wrapping_add(1);
                }
            }
            _ = control_tick.tick() => {
                if input_enabled {
                    let peer_is_stale = session.last_peer_activity_age() >= INPUT_WATCHDOG_TIMEOUT;
                    if peer_is_stale && !input_watchdog_fired {
                        host_input.release_all();
                        input_watchdog_fired = true;
                        eprintln!("OpenStream released host input after peer liveness timeout");
                    } else if !peer_is_stale {
                        input_watchdog_fired = false;
                    }
                }
                host_input.tick();
                while let Some(rumble) = host_input.rumble() {
                    reliable_control.send(&mut session, &rumble.encode()).await?;
                }
                reliable_control.retry(&mut session).await?;
                session.flush_outbound_recoverably().await?;
                session.maintain_liveness().await?;
                let peer_silence = session.last_peer_activity_age();
                if peer_silence >= PEER_LIVENESS_TIMEOUT {
                    eprintln!(
                        "OpenStream ending session: no authenticated peer traffic for {peer_silence:?}; re-registering"
                    );
                    break 'stream;
                }
                let now = Instant::now();
                let now_ms = started.elapsed().as_millis().try_into().unwrap_or(u64::MAX);
                telemetry.observe_path(&session.transport_snapshot(now), now_ms);
                let adaptive_decision = telemetry.tick(now_ms);
                remember_adaptive_decision(&mut pending_adaptive_decision, adaptive_decision);
                let display_target = pending_display.filter(|_| {
                    last_display_switch
                        .is_none_or(|previous| now.duration_since(previous) >= DISPLAY_SWITCH_MIN_INTERVAL)
                });
                if let Some(target) = display_target {
                    eprintln!(
                        "OpenStream switching {} capture from display {} to {}",
                        source.label(),
                        display_index,
                        target
                    );
                    match source
                        .restart(
                            SpawnRequest {
                                codec: negotiated.video,
                                width: negotiated.width,
                                height: negotiated.height,
                                fps: negotiated.fps,
                                ten_bit: negotiated.video_10_bit,
                                four_four_four: negotiated.video_444,
                                bitrate_override_mbps: Some(profile.bitrate_mbps),
                                capture_input: display_capture_input(&host_displays, target),
                            },
                            true,
                        )
                        .await
                    {
                        Ok(next_profile) => {
                            // The replacement came up before the old capture
                            // went away, so a failed display/device open has
                            // left the existing stream alive.
                            profile = next_profile;
                            display_index = target;
                            pending_display = None;
                            last_display_switch = Some(now);
                            last_restart = Some(now);
                            keyframe_requested = false;
                            if negotiated.multi_monitor {
                                let topology = openstream_media::displays::encode_list(
                                    &topology_with_selected(&host_displays, display_index),
                                )?;
                                reliable_control.send(&mut session, &topology).await?;
                            }
                        }
                        Err(error) => {
                            eprintln!("OpenStream could not switch to display {target}: {error}");
                            // The old capture remains active; require a fresh
                            // client request after the display topology changes.
                            pending_display = None;
                        }
                    }
                } else {
                let force_keyframe_restart = keyframe_requested
                    && last_restart
                        .is_none_or(|previous| now.duration_since(previous) >= restart_policy.min_interval);
                let adaptive_target = pending_adaptive_decision.as_ref().and_then(|decision| {
                    restart_policy.should_restart(
                        profile.bitrate_mbps,
                        decision.bitrate_mbps,
                        now,
                        last_restart,
                    )
                });
                let applied_adaptive_decision = !force_keyframe_restart && adaptive_target.is_some();
                let target = if force_keyframe_restart {
                    Some(profile.bitrate_mbps)
                } else {
                    adaptive_target
                };
                if let Some(target) = target {
                    let reason = if force_keyframe_restart {
                        "client keyframe request"
                    } else {
                        "adaptive bitrate change"
                    };
                    eprintln!(
                        "OpenStream restarting the {} encoder at {target:.2} Mbps ({reason})",
                        source.label()
                    );
                    match source
                        .restart(
                            SpawnRequest {
                                codec: negotiated.video,
                                width: negotiated.width,
                                height: negotiated.height,
                                fps: negotiated.fps,
                                ten_bit: negotiated.video_10_bit,
                                four_four_four: negotiated.video_444,
                                bitrate_override_mbps: Some(target),
                                capture_input: display_capture_input(&host_displays, display_index),
                            },
                            force_keyframe_restart,
                        )
                        .await
                    {
                        Ok(next) => {
                            // The replacement is validated before the current
                            // encoder goes away, so a transient device/driver
                            // failure causes a retry, not an avoidable black
                            // stream.
                            profile = next;
                            last_restart = Some(now);
                            keyframe_requested = false;
                            if applied_adaptive_decision {
                                pending_adaptive_decision = None;
                            }
                        }
                        Err(error) => {
                            eprintln!(
                                "OpenStream could not restart the encoder; keeping the current capture: {error}"
                            );
                            // Rate-limit failed attempts just like successful
                            // ones. Otherwise a missing encoder/device turns
                            // the 100 ms control tick into a process-spawn
                            // loop.
                            last_restart = Some(now);
                        }
                    }
                }
                }
            }
            _ = clipboard_tick.tick(), if clipboard_policy.may_send(negotiated.clipboard) => {
                if let Ok(current) = platform_clipboard::read_text()
                    && clipboard_value.as_deref() != Some(current.as_str())
                {
                    for payload in fragment_text(clipboard_transfer_id, &current)? {
                        reliable_control.send(&mut session, &payload).await?;
                    }
                    clipboard_transfer_id = clipboard_transfer_id.wrapping_add(1);
                    clipboard_value = Some(current);
                }
            }
            _ = wait_for_outbound_wake(outbound_wake) => {
                session.flush_outbound_recoverably().await?;
            }
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => {
                break;
            }
        }
    }
    if !peer_ended && let Some(payload) = source.finish() {
        send_access_unit(
            &mut session,
            frame_id,
            started.elapsed().as_micros().try_into().unwrap_or(u64::MAX),
            &payload,
            negotiated.video,
        )
        .await?;
        chunks += 1;
    }
    if !peer_ended {
        let _ = reliable_control.send(&mut session, b"openstream/end").await;
    }
    source.terminate().await;
    if let Some(mut audio_process) = audio_process {
        audio_process.terminate().await;
    }
    let _ = session.release_upnp().await;
    eprintln!("OpenStream FFmpeg host sent {chunks} encoded chunks");
    eprintln!("OpenStream transport stats: {:?}", session.stats());
    Ok(())
}

async fn read_optional(reader: &mut Option<ChildStdout>, buffer: &mut [u8]) -> io::Result<usize> {
    match reader {
        Some(reader) => reader.read(buffer).await,
        None => std::future::pending::<io::Result<usize>>().await,
    }
}

async fn wait_for_outbound_wake(wake: Option<Duration>) {
    match wake {
        Some(delay) => tokio::time::sleep(delay).await,
        None => std::future::pending::<()>().await,
    }
}

fn queue_stream_packet(
    session: &mut PeerSession,
    kind: Kind,
    payload: &[u8],
) -> Result<(), Box<dyn std::error::Error>> {
    if matches!(
        session.queue(kind, 0, 0, payload)?,
        QueueOutcome::DroppedOldest
    ) {
        eprintln!("OpenStream dropped oldest queued {kind:?} packet");
    }
    Ok(())
}

/// The session's encoded-video source.
///
/// Either FFmpeg's stdout (an Annex-B byte stream split into access units
/// here) or, on Windows with `OPENSTREAM_CAPTURE_BACKEND=native`, the
/// in-process Desktop Duplication -> Media Foundation pipeline, which hands
/// over complete access units and needs no delimiter parsing. The streaming
/// loop sees one interface; keyframe requests, bitrate changes and display
/// switches are applied per source (a fresh FFmpeg process, or an in-place
/// encoder change).
enum VideoSource {
    Ffmpeg {
        process: ChildGuard,
        stdout: ChildStdout,
        units: AccessUnitizer,
    },
    #[cfg(any(windows, target_os = "macos"))]
    Native(native_video::NativePipeline),
}

impl VideoSource {
    fn spawn(request: SpawnRequest) -> Result<(Self, EncodeProfile), Box<dyn std::error::Error>> {
        let backend = env::var("OPENSTREAM_CAPTURE_BACKEND").unwrap_or_default();
        if native_video::selects_native(&backend) && env::var_os("OPENSTREAM_FFMPEG_ARGS").is_none()
        {
            return Self::spawn_native(request);
        }
        let codec = request.codec;
        let (child, profile) = spawn_ffmpeg(request)?;
        let mut process = ChildGuard::new(child);
        let stdout = process.take_stdout().ok_or("FFmpeg stdout was not piped")?;
        Ok((
            Self::Ffmpeg {
                process,
                stdout,
                units: AccessUnitizer::for_codec(codec),
            },
            profile,
        ))
    }

    #[cfg(any(windows, target_os = "macos"))]
    fn spawn_native(
        request: SpawnRequest,
    ) -> Result<(Self, EncodeProfile), Box<dyn std::error::Error>> {
        if !matches!(request.codec, VideoCodec::H264) || request.ten_bit || request.four_four_four {
            return Err("the native encoder produces 8-bit 4:2:0 H.264 only; negotiate h264 or use an FFmpeg backend".into());
        }
        let bitrate_mbps = configured_bitrate_mbps(request.bitrate_override_mbps);
        #[cfg(windows)]
        let pipeline = {
            // Hardware encode (NVENC/AMF/QSV via the MF hardware MFT) is opt-in
            // until physically verified; the software MFT stays the default.
            let prefer_hardware_encoder = env::var("OPENSTREAM_MF_HARDWARE_ENCODE")
                .map(|value| {
                    let value = value.trim();
                    value == "1" || value.eq_ignore_ascii_case("true")
                })
                .unwrap_or(false);
            let pipeline = native_video::NativePipeline::start(native_video::NativeConfig {
                width: u32::from(request.width),
                height: u32::from(request.height),
                fps: u32::from(request.fps),
                bitrate_bps: mbps_to_bps(bitrate_mbps),
                output_index: None,
                prefer_hardware_encoder,
            })?;
            eprintln!(
                "OpenStream native encoder: media-foundation-h264 pix_fmt=nv12 bitrate={bitrate_mbps:.2} Mbps hardware_preferred={prefer_hardware_encoder}"
            );
            pipeline
        };
        #[cfg(target_os = "macos")]
        let pipeline = {
            // VideoToolbox is always the hardware encoder on Apple silicon; the
            // capture is the display's native BGRA scaled to the negotiated size.
            let pipeline = native_video::NativePipeline::start(native_video::NativeConfig {
                width: u32::from(request.width),
                height: u32::from(request.height),
                fps: u32::from(request.fps),
                bitrate_bps: mbps_to_bps(bitrate_mbps),
                display_id: None,
            })?;
            eprintln!(
                "OpenStream native encoder: videotoolbox-h264 pix_fmt=bgra bitrate={bitrate_mbps:.2} Mbps"
            );
            pipeline
        };
        Ok((Self::Native(pipeline), native_profile(bitrate_mbps)))
    }

    #[cfg(not(any(windows, target_os = "macos")))]
    fn spawn_native(
        _request: SpawnRequest,
    ) -> Result<(Self, EncodeProfile), Box<dyn std::error::Error>> {
        Err("OPENSTREAM_CAPTURE_BACKEND=native is the in-process native pipeline; this build has no native capture for this platform".into())
    }

    fn label(&self) -> &'static str {
        match self {
            Self::Ffmpeg { .. } => "FFmpeg",
            #[cfg(any(windows, target_os = "macos"))]
            Self::Native(_) => "native",
        }
    }

    /// The next complete access units; `None` once the source has ended.
    async fn next_units(
        &mut self,
        buffer: &mut [u8],
    ) -> Result<Option<Vec<Vec<u8>>>, Box<dyn std::error::Error>> {
        match self {
            Self::Ffmpeg { stdout, units, .. } => {
                let length = stdout.read(buffer).await?;
                if length == 0 {
                    return Ok(None);
                }
                Ok(Some(units.push(&buffer[..length])?))
            }
            #[cfg(any(windows, target_os = "macos"))]
            Self::Native(pipeline) => Ok(pipeline.next_unit().await.map(|unit| vec![unit])),
        }
    }

    /// Rebuild the encoder from `request`, forcing a keyframe when asked. The
    /// replacement is brought up before the current source is torn down, so a
    /// failed open leaves the existing stream alive and returns the error.
    async fn restart(
        &mut self,
        request: SpawnRequest,
        force_keyframe: bool,
    ) -> Result<EncodeProfile, Box<dyn std::error::Error>> {
        match self {
            Self::Ffmpeg {
                process,
                stdout,
                units,
            } => {
                // FFmpeg has no in-place actuator: a keyframe or a new bitrate
                // is a fresh process either way.
                let _ = force_keyframe;
                let codec = request.codec;
                let (child, profile) = spawn_ffmpeg(request)?;
                let mut replacement = ChildGuard::new(child);
                let Some(replacement_stdout) = replacement.take_stdout() else {
                    replacement.terminate().await;
                    return Err("FFmpeg restart produced no stdout".into());
                };
                process.terminate().await;
                *process = replacement;
                *stdout = replacement_stdout;
                *units = AccessUnitizer::for_codec(codec);
                Ok(profile)
            }
            #[cfg(any(windows, target_os = "macos"))]
            Self::Native(pipeline) => {
                let bitrate_mbps = configured_bitrate_mbps(request.bitrate_override_mbps);
                pipeline
                    .reconfigure(mbps_to_bps(bitrate_mbps), force_keyframe)
                    .await?;
                Ok(native_profile(bitrate_mbps))
            }
        }
    }

    /// Whatever a byte-stream source still holds once it ends: a final access
    /// unit with no delimiter after it.
    fn finish(&mut self) -> Option<Vec<u8>> {
        match self {
            Self::Ffmpeg { units, .. } => units.finish(),
            #[cfg(any(windows, target_os = "macos"))]
            Self::Native(_) => None,
        }
    }

    async fn terminate(&mut self) {
        match self {
            Self::Ffmpeg { process, .. } => process.terminate().await,
            #[cfg(any(windows, target_os = "macos"))]
            Self::Native(pipeline) => pipeline.stop(),
        }
    }
}

#[cfg(any(windows, target_os = "macos"))]
fn native_profile(bitrate_mbps: f64) -> EncodeProfile {
    #[cfg(windows)]
    let (encoder, pix_fmt) = ("media-foundation-h264", "nv12");
    #[cfg(target_os = "macos")]
    let (encoder, pix_fmt) = ("videotoolbox-h264", "bgra");
    EncodeProfile {
        encoder: encoder.into(),
        pix_fmt: pix_fmt.into(),
        bitrate_mbps,
    }
}

/// Megabits per second to the whole bits per second an encoder API takes.
// Clamped to u32's range before the cast, so neither truncation nor sign loss
// can occur.
#[cfg(any(windows, target_os = "macos"))]
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn mbps_to_bps(mbps: f64) -> u32 {
    (mbps * 1_000_000.0).round().clamp(1.0, f64::from(u32::MAX)) as u32
}

/// Own an external encoder process and make early-return cleanup reliable.
/// `Child` only kills the process when explicitly asked, so a transport or
/// parsing error in the host loop would otherwise leave FFmpeg running.
struct ChildGuard {
    child: Child,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self { child }
    }

    fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.stdout.take()
    }

    async fn terminate(&mut self) {
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        // `start_kill` is non-blocking and safe from Drop. The normal path
        // awaits `terminate`, while error paths still request process exit.
        let _ = self.child.start_kill();
    }
}

fn apply_clipboard_chunk(
    payload: &[u8],
    enabled: bool,
    assembler: &mut ClipboardAssembler,
    current: &mut Option<String>,
) -> Result<bool, Box<dyn std::error::Error>> {
    if !payload.starts_with(b"CB") {
        return Ok(false);
    }
    if !enabled {
        return Ok(true);
    }
    let completed = match assembler.push(payload) {
        Ok(completed) => completed,
        Err(error) => {
            eprintln!("OpenStream dropped malformed clipboard chunk: {error}");
            return Ok(true);
        }
    };
    match completed {
        Some(CompletedClipboard::Text(text)) => match platform_clipboard::write_text(&text) {
            Ok(()) => *current = Some(text),
            Err(error) => eprintln!("OpenStream could not apply clipboard text: {error}"),
        },
        Some(CompletedClipboard::Clear) => match platform_clipboard::clear() {
            Ok(()) => *current = Some(String::new()),
            Err(error) => eprintln!("OpenStream could not clear the clipboard: {error}"),
        },
        None => {}
    }
    Ok(true)
}

fn configured_limits() -> (u16, u16, u16) {
    let parse = |name: &str, default: u16| {
        env::var(name)
            .ok()
            .and_then(|value| value.parse::<u16>().ok())
            .filter(|value| *value > 0)
            .unwrap_or(default)
    };
    (
        parse("OPENSTREAM_WIDTH", 1920),
        parse("OPENSTREAM_HEIGHT", 1080),
        parse("OPENSTREAM_FPS", 60),
    )
}

/// Small liveness side channel owned by the host child. It records only a
/// monotonically increasing encoded-frame count; the host agent reads that
/// count and the file's mtime, and never has to parse encoder output or user
/// media.
///
/// # Why the media loop only touches a counter
///
/// Publishing is filesystem work, and this sits beside the encode/packetize
/// path whose whole purpose is to not wait for anything. The media task
/// therefore does one relaxed atomic increment; a separate task publishes it
/// on a timer. Nothing about a liveness file belongs on the latency path.
///
/// # Why publication is atomic, and never fatal
///
/// The previous version truncated the file in place and then wrote. A reader
/// that landed in that window saw an empty file, parsed no frame count, and
/// concluded the pipeline was dead -- so the agent could restart a host that
/// was streaming perfectly. Writing a temporary file and renaming it means a
/// reader sees either the old count or the new one, never nothing.
///
/// A publication error is also no longer allowed to end the session. This is
/// telemetry: if it cannot be written, the honest outcome is that the agent
/// stops seeing fresh counts and acts on its own schedule, not that a working
/// stream is torn down from inside the read loop.
#[derive(Debug)]
struct FrameHeartbeat {
    frames: Arc<AtomicU64>,
    /// The phase the agent is told about, as [`HostPhase::as_u8`].
    ///
    /// Atomic rather than locked because the publisher thread reads it on
    /// every tick and the session loop writes it at a handful of transitions;
    /// a lock here would put the session loop behind a wedged filesystem,
    /// which is the exact coupling this thread exists to avoid.
    phase: Arc<AtomicU8>,
    stopping: Arc<AtomicBool>,
    publisher: Option<std::thread::JoinHandle<()>>,
}

impl FrameHeartbeat {
    fn from_environment() -> Self {
        let frames = Arc::new(AtomicU64::new(0));
        let phase = Arc::new(AtomicU8::new(HostPhase::Starting.as_u8()));
        let Some(path) = env::var_os("OPENSTREAM_FRAME_HEARTBEAT_FILE").map(PathBuf::from) else {
            return Self {
                frames,
                phase,
                stopping: Arc::new(AtomicBool::new(false)),
                publisher: None,
            };
        };
        let published = Arc::clone(&frames);
        let published_phase = Arc::clone(&phase);
        let stopping = Arc::new(AtomicBool::new(false));
        let stop_signal = Arc::clone(&stopping);
        // A plain thread, not a Tokio task. Publishing is blocking file I/O,
        // and the failure that matters is a wedged filesystem -- an NFS mount
        // that has gone away, a full disk, a device that stopped answering.
        // On a runtime worker such a write occupies that worker for as long as
        // the kernel takes, which on this process means stalling the encode
        // and transport tasks it shares a thread with. A dedicated thread can
        // block for as long as it likes and nothing else notices.
        let publisher = std::thread::Builder::new()
            .name("openstream-heartbeat".to_string())
            .spawn(move || {
                let mut reported_failure = false;
                while !stop_signal.load(Ordering::Relaxed) {
                    let frames = published.load(Ordering::Relaxed);
                    let phase = HostPhase::from_u8(published_phase.load(Ordering::Relaxed));
                    match publish_frame_heartbeat(&path, phase, frames) {
                        Ok(()) => reported_failure = false,
                        Err(error) => {
                            // Once per failure run, not once per tick: a
                            // wedged runtime directory must not turn a 250ms
                            // timer into a log flood.
                            if !reported_failure {
                                eprintln!(
                                    "OpenStream frame heartbeat could not be published: {error}; \
                                     liveness reporting is degraded and the stream continues"
                                );
                                reported_failure = true;
                            }
                        }
                    }
                    std::thread::sleep(FRAME_HEARTBEAT_INTERVAL);
                }
            })
            .ok();
        Self {
            frames,
            phase,
            stopping,
            publisher,
        }
    }

    /// Tell the supervisor what this host is doing.
    ///
    /// The transitions matter more than the values: until this reports
    /// [`HostPhase::Streaming`], the agent must not hold the host to a
    /// frame-progress deadline, because a host waiting for a peer has no
    /// frames to produce and is not faulty for having none.
    fn set_phase(&self, phase: HostPhase) {
        self.phase.store(phase.as_u8(), Ordering::Relaxed);
    }

    /// Count one encoded access unit. This is the only thing the media loop
    /// does, and it cannot fail or block.
    fn note_frame(&self) {
        self.frames.fetch_add(1, Ordering::Relaxed);
    }
}

impl Drop for FrameHeartbeat {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Relaxed);
        // Deliberately not joined. The thread wakes at most one heartbeat
        // interval later and exits on its own; waiting for it here would make
        // session teardown inherit exactly the filesystem stall this thread
        // exists to contain.
        drop(self.publisher.take());
    }
}

/// Write the frame count so a concurrent reader can never observe a partial
/// file.
///
/// The temporary file carries the process id so two hosts sharing a runtime
/// directory cannot collide, and the rename replaces the published file in
/// one step.
fn publish_frame_heartbeat(
    path: &std::path::Path,
    phase: HostPhase,
    frames: u64,
) -> io::Result<()> {
    validate_heartbeat_path(path)?;
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "heartbeat has no parent"))?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "heartbeat has no file name"))?;
    let temporary = parent.join(format!(".{file_name}.tmp-{}", std::process::id()));

    let write = (|| -> io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
            options.custom_flags(libc::O_NOFOLLOW);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
            options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        let mut file = options.open(&temporary)?;
        write!(file, "{}", host_heartbeat::render(phase, frames))?;
        // Flushed, but deliberately not `sync_data`. A frame counter is not
        // durable state: after a crash it means nothing, and forcing a device
        // flush four times a second buys nothing for it.
        file.flush()?;
        Ok(())
    })();
    if write.is_err() {
        let _ = std::fs::remove_file(&temporary);
        return write;
    }
    match std::fs::rename(&temporary, path) {
        Ok(()) => Ok(()),
        Err(error) => {
            let _ = std::fs::remove_file(&temporary);
            Err(error)
        }
    }
}

/// Validate the agent-owned heartbeat boundary before every write. The
/// process is intentionally unprivileged, but a replaced runtime directory or
/// symlink must never make it overwrite an arbitrary operator-chosen file.
fn validate_heartbeat_path(path: &std::path::Path) -> io::Result<()> {
    if !path.is_absolute()
        || path.as_os_str().is_empty()
        || path.to_string_lossy().len() > 4096
        || path.to_string_lossy().chars().any(char::is_control)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "heartbeat path is invalid",
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "heartbeat has no parent"))?;
    let parent_metadata = std::fs::symlink_metadata(parent)?;
    if parent_metadata.file_type().is_symlink() || !parent_metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "heartbeat parent is not a directory",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let uid = unsafe { libc::geteuid() };
        if parent_metadata.uid() != uid || parent_metadata.mode() & 0o077 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "heartbeat parent is not private",
            ));
        }
    }
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "heartbeat file is not a regular file",
            ));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "heartbeat file is not private",
                ));
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "heartbeat file is a reparse point",
                ));
            }
        }
    }
    Ok(())
}

/// Everything `spawn_ffmpeg` needs beyond process-global configuration.
struct SpawnRequest {
    codec: VideoCodec,
    width: u16,
    height: u16,
    fps: u16,
    ten_bit: bool,
    four_four_four: bool,
    bitrate_override_mbps: Option<f64>,
    capture_input: Option<String>,
}

const MAX_VIDEO_FILTER_BYTES: usize = 4096;

/// Whether a custom input argument list names a generated source that has
/// no natural frame clock and therefore needs `-re`.
///
/// Only `lavfi` qualifies today: it is the source used by the demo and
/// acceptance scripts. A real capture device paces itself, and an explicit
/// `-re` or `-readrate` already in the caller's arguments is left alone.
fn custom_input_needs_pacing(args: &[String]) -> bool {
    if args
        .iter()
        .any(|arg| arg == "-re" || arg == "-readrate" || arg.starts_with("-readrate"))
    {
        return false;
    }
    args.windows(2)
        .any(|pair| pair[0] == "-f" && pair[1] == "lavfi")
}

fn configured_video_filter(width: &str, height: &str) -> Result<String, String> {
    let filter = env::var("OPENSTREAM_VIDEO_FILTER")
        .unwrap_or_else(|_| format!("scale={width}:{height}:flags=fast_bilinear"));
    if filter.trim().is_empty() {
        return Err("OPENSTREAM_VIDEO_FILTER must not be empty".to_string());
    }
    if filter.len() > MAX_VIDEO_FILTER_BYTES {
        return Err(format!(
            "OPENSTREAM_VIDEO_FILTER exceeds {MAX_VIDEO_FILTER_BYTES} bytes"
        ));
    }
    Ok(filter)
}

fn spawn_ffmpeg(
    request: SpawnRequest,
) -> Result<(Child, EncodeProfile), Box<dyn std::error::Error>> {
    let SpawnRequest {
        codec,
        width: negotiated_width,
        height: negotiated_height,
        fps: negotiated_fps,
        ten_bit: negotiated_10_bit,
        four_four_four: negotiated_444,
        bitrate_override_mbps,
        capture_input,
    } = request;
    let executable = env::var("OPENSTREAM_FFMPEG").unwrap_or_else(|_| DEFAULT_FFMPEG.into());
    let fps = negotiated_fps.to_string();
    let width = negotiated_width.to_string();
    let height = negotiated_height.to_string();
    let keyframe_seconds = keyframe_interval()?;
    // Explicit device input wins; otherwise the multi-monitor selection
    // supplies an x11grab origin for the chosen display.
    let input = env::var("OPENSTREAM_FFMPEG_INPUT").ok().or(capture_input);
    let profile = resolve_encode_profile(
        codec,
        negotiated_width,
        negotiated_height,
        negotiated_fps,
        negotiated_10_bit,
        negotiated_444,
        bitrate_override_mbps,
    )?;
    eprintln!(
        "OpenStream FFmpeg encoder: {} pix_fmt={} bitrate={:.2} Mbps",
        profile.encoder, profile.pix_fmt, profile.bitrate_mbps
    );
    let bitstream_filter = match codec {
        VideoCodec::H264 => "h264_metadata=aud=insert",
        VideoCodec::H265 => "hevc_metadata=aud=insert",
    };
    let video_filter = configured_video_filter(&width, &height)?;
    let output_format = match codec {
        VideoCodec::H264 => "h264",
        VideoCodec::H265 => "hevc",
    };
    let mut command = Command::new(executable);
    command.args(["-hide_banner", "-loglevel", "error"]);
    if let Ok(args) = env::var("OPENSTREAM_FFMPEG_ARGS") {
        let parsed = split_command_line(&args)?;
        let custom = validate_custom_ffmpeg_args(&parsed)?;
        // A generated source runs as fast as the machine allows. Left
        // unpaced, `lavfi` fills the link with several times the configured
        // bitrate -- measured at 29 Mbps for a 10 Mbps profile -- and the
        // client loses whole frames to the flood. `-re` reads the input at
        // its native rate, which is what a real capture device does by
        // construction.
        //
        // It is added for generated sources only. FFmpeg documents `-re` as
        // unsuitable for actual capture devices, where it causes packet
        // loss, so `x11grab`, PipeWire, and friends must never get it.
        if custom_input_needs_pacing(custom) {
            command.arg("-re");
        }
        command.args(custom);
    } else {
        let backend = env::var("OPENSTREAM_CAPTURE_BACKEND").unwrap_or_else(|_| {
            match env::consts::OS {
                "linux" => "x11grab",
                "macos" => "avfoundation",
                "windows" => "gdigrab",
                _ => "unsupported",
            }
            .to_string()
        });
        let arguments = capture_arguments(
            env::consts::OS,
            &backend,
            input.as_deref(),
            &width,
            &height,
            &fps,
        )?;
        command.args(arguments);
    }
    // A hardware-frame encoder needs the software frames uploaded first;
    // `encoder_filter_suffix` says so per encoder rather than leaving each
    // adapter to remember it.
    let video_filter = match openstream_platform::hwaccel::encoder_filter_suffix(&profile.encoder) {
        Some(suffix) => format!("{video_filter},{suffix}"),
        None => video_filter,
    };
    command.args([
        "-an",
        "-vf",
        &video_filter,
        "-force_key_frames",
        &format!("expr:gte(t,n_forced*{keyframe_seconds})"),
        "-bsf:v",
        bitstream_filter,
    ]);
    // Encoder, pixel format, size, and rate come from the negotiated profile
    // so hardware and 10-bit/4:4:4 paths share one argument source. Output
    // options must precede the `pipe:1` output URL.
    let profile_args = openstream_platform::hwaccel::ffmpeg_profile_args(
        &profile.encoder,
        negotiated_width,
        negotiated_height,
        negotiated_fps,
        profile.bitrate_mbps,
        &profile.pix_fmt,
    )
    .map_err(|error| format!("invalid encoder profile: {error}"))?;
    // The profile carries -s/-r/-pix_fmt/-c:v plus rate control; the video
    // filter above already handles scaling and the frame rate flag below
    // already pins -r, so drop the profile's own copies.
    let mut skip_next = false;
    for arg in &profile_args {
        if skip_next {
            skip_next = false;
            continue;
        }
        if arg == "-s" || arg == "-r" || arg == "-pix_fmt" {
            skip_next = true;
            continue;
        }
        command.arg(arg);
    }
    command.arg("-pix_fmt").arg(&profile.pix_fmt);
    command.args(["-r", &fps, "-f", output_format, "pipe:1"]);
    let child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .map_err(Into::into);
    child.map(|child| (child, profile))
}

/// Encoder profile resolved from the environment and the negotiated caps.
#[derive(Debug, Clone, PartialEq)]
struct EncodeProfile {
    encoder: String,
    pix_fmt: String,
    bitrate_mbps: f64,
}

/// Resolve the encoder, pixel format, and bitrate for this session.
///
/// `OPENSTREAM_VIDEO_ENCODER` selects `libx264`/`libx265` (defaults per
/// codec), any `ffmpeg_profile_args` hardware profile, or `auto` for
/// NVENC-first hardware detection with a software fallback.
/// `OPENSTREAM_PIX_FMT` defaults to the richest negotiated format and is
/// rejected when it exceeds negotiation. `OPENSTREAM_VIDEO_MBPS` sets the
/// target bitrate.
fn resolve_encode_profile(
    codec: VideoCodec,
    width: u16,
    height: u16,
    fps: u16,
    negotiated_10_bit: bool,
    negotiated_444: bool,
    bitrate_override_mbps: Option<f64>,
) -> Result<EncodeProfile, String> {
    use openstream_platform::hwaccel::{EncoderCodec, HwReport, validate_pix_fmt};
    let requested = env::var("OPENSTREAM_VIDEO_ENCODER").unwrap_or_default();
    let encoder = if requested.trim().is_empty() || requested.trim() == "auto" {
        let wanted = match codec {
            VideoCodec::H264 => EncoderCodec::H264,
            VideoCodec::H265 => EncoderCodec::H265,
        };
        HwReport::probe()
            .preferred_encoder(wanted)
            .map(str::to_string)
            .unwrap_or_else(|| match codec {
                VideoCodec::H264 => "libx264".into(),
                VideoCodec::H265 => "libx265".into(),
            })
    } else if requested.trim() == "default" {
        match codec {
            VideoCodec::H264 => "libx264".into(),
            VideoCodec::H265 => "libx265".into(),
        }
    } else {
        requested.trim().to_string()
    };
    // Software defaults keep their historic ultrafast/zerolatency flags via
    // ffmpeg_profile_args; validate the name early for a clear error.
    openstream_platform::hwaccel::ffmpeg_profile_args(
        &encoder,
        width.max(1),
        height.max(1),
        fps.max(1),
        1.0,
        "yuv420p",
    )?;
    let pix_fmt = env::var("OPENSTREAM_PIX_FMT").unwrap_or_else(|_| {
        if negotiated_444 {
            "yuv444p".into()
        } else if negotiated_10_bit {
            "yuv420p10le".into()
        } else {
            "yuv420p".into()
        }
    });
    validate_pix_fmt(pix_fmt.trim(), negotiated_10_bit, negotiated_444)?;
    Ok(EncodeProfile {
        encoder,
        pix_fmt: pix_fmt.trim().to_string(),
        bitrate_mbps: configured_bitrate_mbps(bitrate_override_mbps),
    })
}

/// The session bitrate in Mbps: a valid override wins, then
/// `OPENSTREAM_VIDEO_MBPS`, then 10. Shared by every encoder backend so a
/// restart at a new rate means the same thing for all of them.
fn configured_bitrate_mbps(bitrate_override_mbps: Option<f64>) -> f64 {
    let valid = |value: &f64| {
        value.is_finite()
            && *value > 0.0
            && *value <= openstream_platform::hwaccel::MAX_VIDEO_BITRATE_MBPS
    };
    bitrate_override_mbps
        .filter(valid)
        .or_else(|| {
            env::var("OPENSTREAM_VIDEO_MBPS")
                .ok()
                .and_then(|value| value.parse::<f64>().ok())
                .filter(valid)
        })
        .unwrap_or(10.0)
}

/// Enumerate host displays for the multi-monitor topology message.
///
/// On Linux the RandR monitor list is preferred; everywhere else (or when
/// `xrandr` is absent) a single synthetic display covers the configured
/// capture dimensions so selection logic stays uniform.
fn enumerate_host_displays(
    fallback_width: u16,
    fallback_height: u16,
) -> Vec<openstream_media::displays::Display> {
    use openstream_media::displays::{Display, parse_xrandr_listmonitors};
    if cfg!(target_os = "linux") {
        if let Ok(output) = std::process::Command::new("xrandr")
            .arg("--listmonitors")
            .stdin(std::process::Stdio::null())
            .output()
        {
            if output.status.success() {
                let text = String::from_utf8_lossy(&output.stdout);
                let displays = parse_xrandr_listmonitors(&text);
                if !displays.is_empty() {
                    return displays;
                }
            }
        }
    }
    vec![Display {
        id: 0,
        x: 0,
        y: 0,
        width: fallback_width.max(1),
        height: fallback_height.max(1),
        flags: 1,
    }]
}

/// Resolve the selected display index from `OPENSTREAM_DISPLAY` (default 0).
/// A configured but malformed/out-of-range value is an error: silently
/// clamping it to another monitor is an especially confusing hosting failure.
fn selected_display(displays: &[openstream_media::displays::Display]) -> Result<usize, String> {
    let requested = std::env::var("OPENSTREAM_DISPLAY").ok();
    resolve_display_index(requested.as_deref(), displays.len())
}

fn resolve_display_index(requested: Option<&str>, count: usize) -> Result<usize, String> {
    let index = match requested {
        None => 0,
        Some(value) => value
            .parse::<usize>()
            .map_err(|_| "OPENSTREAM_DISPLAY must be a non-negative display index".to_string())?,
    };
    if index >= count {
        return Err(format!(
            "OPENSTREAM_DISPLAY={index} is unavailable; the host reported {count} display(s)"
        ));
    }
    Ok(index)
}

/// Copy a topology while marking exactly one display as the active capture.
/// The primary bit belongs to the desktop layout; the selected bit belongs to
/// the current stream and lets a client preserve an explicitly configured
/// non-primary monitor instead of immediately forcing the primary one.
fn topology_with_selected(
    displays: &[openstream_media::displays::Display],
    selected: usize,
) -> Vec<openstream_media::displays::Display> {
    use openstream_media::displays::{PRIMARY_FLAG, SELECTED_FLAG};
    displays
        .iter()
        .enumerate()
        .map(|(index, display)| {
            let mut display = *display;
            display.flags &= PRIMARY_FLAG;
            if index == selected {
                display.flags |= SELECTED_FLAG;
            }
            display
        })
        .collect()
}

/// Consume an authenticated monitor-selection request and queue a validated
/// index for the control tick. `MS`-prefixed malformed messages are consumed
/// too, so they cannot fall through into the input parser.
fn queue_display_selection(
    payload: &[u8],
    displays: &[openstream_media::displays::Display],
    current: usize,
    pending: &mut Option<usize>,
    enabled: bool,
) -> bool {
    if !payload.starts_with(b"MS") {
        return false;
    }
    let selected = match openstream_media::displays::decode_select(payload) {
        Ok(selected) => selected,
        Err(error) => {
            eprintln!("OpenStream dropped malformed display selection: {error}");
            return true;
        }
    };
    if !enabled {
        eprintln!(
            "OpenStream ignored display selection because the capture backend is not switchable"
        );
        return true;
    }
    let Some(index) = displays.iter().position(|display| display.id == selected) else {
        eprintln!("OpenStream rejected unavailable display id {selected}");
        return true;
    };
    if index != current {
        *pending = Some(index);
    }
    true
}

/// x11grab input for the selected display (`:0.0+X+Y`), or `None` to keep
/// the default capture origin. Explicit `OPENSTREAM_FFMPEG_INPUT` always
/// wins and is handled by the caller passing it through `capture_input`.
fn display_capture_input(
    displays: &[openstream_media::displays::Display],
    index: usize,
) -> Option<String> {
    let display = displays.get(index)?;
    if display.x == 0 && display.y == 0 {
        return None;
    }
    Some(format!(":0.0+{}+{}", display.x, display.y))
}
///
/// This remains a pure function so the platform profile can be tested on any
/// host. `OPENSTREAM_FFMPEG_ARGS` is the escape hatch for a custom FFmpeg
/// input, while this function handles the safe, documented profiles:
/// `x11grab`, `pipewire`, `avfoundation`, and `gdigrab`.
fn capture_arguments(
    platform: &str,
    backend: &str,
    input: Option<&str>,
    width: &str,
    height: &str,
    fps: &str,
) -> Result<Vec<String>, String> {
    let mut arguments = Vec::new();
    match (platform, backend) {
        ("linux", "x11grab") => {
            let display = input.unwrap_or(":0.0");
            arguments.extend([
                "-f".to_string(),
                "x11grab".to_string(),
                "-framerate".to_string(),
                fps.to_string(),
                "-video_size".to_string(),
                format!("{width}x{height}"),
                "-i".to_string(),
                display.to_string(),
            ]);
        }
        ("linux", "pipewire") => {
            let node = input.ok_or(
                "OPENSTREAM_CAPTURE_BACKEND=pipewire requires OPENSTREAM_FFMPEG_INPUT to name a PipeWire node",
            )?;
            arguments.extend([
                "-f".to_string(),
                "pipewire".to_string(),
                "-framerate".to_string(),
                fps.to_string(),
                "-video_size".to_string(),
                format!("{width}x{height}"),
                "-i".to_string(),
                node.to_string(),
            ]);
        }
        ("macos", "avfoundation") => {
            let device = input.unwrap_or("1:none");
            arguments.extend([
                "-f".to_string(),
                "avfoundation".to_string(),
                "-framerate".to_string(),
                fps.to_string(),
                "-i".to_string(),
                device.to_string(),
            ]);
        }
        ("windows", "gdigrab") => {
            let device = input.unwrap_or("desktop");
            arguments.extend([
                "-f".to_string(),
                "gdigrab".to_string(),
                "-framerate".to_string(),
                fps.to_string(),
                "-i".to_string(),
                device.to_string(),
            ]);
        }
        ("linux" | "macos" | "windows", "custom") => {
            return Err(
                "OPENSTREAM_CAPTURE_BACKEND=custom requires OPENSTREAM_FFMPEG_ARGS".to_string(),
            );
        }
        ("linux" | "macos" | "windows", other) => {
            return Err(format!(
                "capture backend {other:?} is not supported on {platform}; use x11grab/pipewire, avfoundation, gdigrab, or custom"
            ));
        }
        _ => return Err("FFmpeg host is supported on Linux, Windows, and macOS".to_string()),
    }
    Ok(arguments)
}

/// Resolve the FFmpeg input arguments for the audio source.
///
/// Returns an error only when audio was requested but no source is configured.
/// The caller treats that as "run video only", never as a session failure, so
/// enabling audio without wiring a capture input can never take the video
/// stream down with it.
fn resolve_audio_source_args(
    explicit_args: Option<String>,
    test_tone: bool,
) -> Result<String, Box<dyn std::error::Error>> {
    match explicit_args {
        Some(args) => Ok(args),
        None if test_tone => Ok("-f lavfi -i sine=frequency=440:sample_rate=48000".to_string()),
        None => Err("audio was requested but no audio source is configured: set OPENSTREAM_AUDIO_FFMPEG_ARGS to an FFmpeg input, or OPENSTREAM_AUDIO_TEST=1 for a test tone"
            .into()),
    }
}

fn spawn_audio_ffmpeg() -> Result<Child, Box<dyn std::error::Error>> {
    let executable = env::var("OPENSTREAM_FFMPEG").unwrap_or_else(|_| DEFAULT_FFMPEG.into());
    // Audio is negotiated with the client before this runs, so a bare
    // VarError here ended the whole session with the single word
    // "NotPresent" -- no mention of audio, and no mention of what was
    // missing. Name the setting instead; the operator has to know which
    // one to provide.
    let args = resolve_audio_source_args(
        env::var("OPENSTREAM_AUDIO_FFMPEG_ARGS").ok(),
        env::var("OPENSTREAM_AUDIO_TEST").as_deref() == Ok("1"),
    )?;
    let mut command = Command::new(executable);
    command.args(["-hide_banner", "-loglevel", "error"]);
    // Audio must share the live wall clock with video. Without `-re`, lavfi
    // and many file/device inputs can drain faster than real time and fill a
    // network queue with minutes of samples during a one-second session.
    command.arg("-re");
    command.args(validate_custom_ffmpeg_args(&split_command_line(&args)?)?);
    command.args(["-vn", "-ar", "48000", "-ac", "2", "-f", "s16le", "pipe:1"]);
    command
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .map_err(Into::into)
}

async fn send_access_unit(
    session: &mut PeerSession,
    frame_id: u32,
    presentation_time_us: u64,
    payload: &[u8],
    codec: VideoCodec,
) -> Result<(), Box<dyn std::error::Error>> {
    let keyframe = contains_idr(payload, codec);
    for fragment in fragment_frame(frame_id, presentation_time_us, keyframe, payload)? {
        queue_stream_packet(session, Kind::Video, &fragment)?;
    }
    Ok(())
}

#[derive(Debug)]
struct AccessUnitizer {
    bytes: Vec<u8>,
    codec: VideoCodec,
}

impl AccessUnitizer {
    fn for_codec(codec: VideoCodec) -> Self {
        Self {
            bytes: Vec::new(),
            codec,
        }
    }

    /// Split buffered encoder output into complete access units.
    ///
    /// **This costs one frame of latency, structurally.** An access unit is
    /// only known to be complete once the *next* delimiter arrives, so frame
    /// N is held until the encoder has begun emitting frame N+1: roughly
    /// 33 ms at 30 fps, 17 ms at 60. It is not a bug in this function --
    /// with an Annex-B byte stream and no length framing there is nothing
    /// else to key on -- but it is a real stage in the latency budget and
    /// one of the few known from source rather than suspected.
    ///
    /// Removing it needs a boundary the encoder states rather than one this
    /// has to infer: a native encoder API that reports each frame or slice
    /// as it completes. Guessing at boundaries from a hand-written H.264
    /// parser would trade a known frame of delay for an unknown class of
    /// corruption.
    fn push(&mut self, bytes: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        if bytes.len() > MAX_PENDING_ACCESS_UNIT_BYTES
            || self.bytes.len().saturating_add(bytes.len()) > MAX_PENDING_ACCESS_UNIT_BYTES
        {
            self.bytes.clear();
            return Err(format!(
                "FFmpeg access-unit buffer exceeded {} bytes",
                MAX_PENDING_ACCESS_UNIT_BYTES
            ));
        }
        self.bytes.extend_from_slice(bytes);
        let boundaries = aud_boundaries(&self.bytes, self.codec);
        if boundaries.len() < 2 {
            return Ok(Vec::new());
        }
        let mut output = Vec::with_capacity(boundaries.len() - 1);
        let mut start = 0;
        for &boundary in boundaries.iter().skip(1) {
            if boundary > start {
                output.push(self.bytes[start..boundary].to_vec());
            }
            start = boundary;
        }
        self.bytes.drain(..start);
        Ok(output)
    }

    fn finish(&mut self) -> Option<Vec<u8>> {
        (!self.bytes.is_empty()).then(|| std::mem::take(&mut self.bytes))
    }
}

fn aud_boundaries(bytes: &[u8], codec: VideoCodec) -> Vec<usize> {
    let mut boundaries = Vec::new();
    let mut index = 0;
    while index + 3 < bytes.len() {
        let start_code = if bytes[index..].starts_with(&[0, 0, 1]) {
            3
        } else if bytes[index..].starts_with(&[0, 0, 0, 1]) {
            4
        } else {
            index += 1;
            continue;
        };
        let is_aud = bytes
            .get(index + start_code)
            .is_some_and(|byte| match codec {
                VideoCodec::H264 => byte & 0x1f == 9,
                VideoCodec::H265 => (byte >> 1) & 0x3f == 35,
            });
        if is_aud {
            boundaries.push(index);
        }
        index += start_code;
    }
    boundaries
}

fn keyframe_interval() -> Result<String, String> {
    let seconds = env::var("OPENSTREAM_KEYFRAME_SECONDS")
        .ok()
        .and_then(|value| value.parse::<f64>().ok())
        .unwrap_or(2.0);
    if !seconds.is_finite() || !(MIN_KEYFRAME_SECONDS..=MAX_KEYFRAME_SECONDS).contains(&seconds) {
        return Err(format!(
            "OPENSTREAM_KEYFRAME_SECONDS must be finite and between {MIN_KEYFRAME_SECONDS} and {MAX_KEYFRAME_SECONDS}"
        ));
    }
    Ok(format!("{seconds:.3}"))
}

fn contains_idr(bytes: &[u8], codec: VideoCodec) -> bool {
    let mut index = 0;
    while index + 4 < bytes.len() {
        let start_code = if bytes[index..].starts_with(&[0, 0, 1]) {
            3
        } else if bytes[index..].starts_with(&[0, 0, 0, 1]) {
            4
        } else {
            index += 1;
            continue;
        };
        let is_idr = bytes
            .get(index + start_code)
            .is_some_and(|byte| match codec {
                VideoCodec::H264 => byte & 0x1f == 5,
                VideoCodec::H265 => (byte >> 1) & 0x3f >= 19 && (byte >> 1) & 0x3f <= 21,
            });
        if is_idr {
            return true;
        }
        index += start_code;
    }
    false
}

fn expected_peer_disconnect(message: &str) -> bool {
    [
        "Connection refused",
        "connection refused",
        "Connection reset",
        "connection reset",
        "Broken pipe",
        "broken pipe",
        "connection closed",
    ]
    .iter()
    .any(|marker| message.contains(marker))
}

/// Split user-supplied FFmpeg arguments without invoking a shell.
///
/// Capture device names frequently contain spaces on Windows and macOS. A
/// plain `split_whitespace` silently changes such a name into multiple FFmpeg
/// arguments, while passing the complete string to a shell would introduce a
/// command-injection boundary. This small parser supports the quoting and
/// escaping needed by device arguments and rejects malformed input before the
/// process starts.
fn split_command_line(spec: &str) -> Result<Vec<String>, String> {
    let mut arguments = Vec::new();
    let mut current = String::new();
    let mut quote = None;
    let mut escaped = false;
    let mut token_started = false;

    for character in spec.chars() {
        if escaped {
            current.push(character);
            escaped = false;
            token_started = true;
            continue;
        }
        match (quote, character) {
            (_, '\\') => {
                escaped = true;
                token_started = true;
            }
            (Some(delimiter), value) if value == delimiter => quote = None,
            (Some(_), value) => {
                current.push(value);
                token_started = true;
            }
            (None, '\'' | '"') => {
                quote = Some(character);
                token_started = true;
            }
            (None, value) if value.is_whitespace() => {
                if token_started {
                    arguments.push(std::mem::take(&mut current));
                    token_started = false;
                }
            }
            (None, value) => {
                current.push(value);
                token_started = true;
            }
        }
    }
    if escaped {
        return Err("FFmpeg argument string ends with an escape".to_string());
    }
    if quote.is_some() {
        return Err("FFmpeg argument string has an unterminated quote".to_string());
    }
    if token_started {
        arguments.push(current);
    }
    Ok(arguments)
}

/// Validate the operator-supplied input portion before appending OpenStream's
/// output pipeline.  The command is launched without a shell, but an argument
/// that replaces `pipe:1` could still redirect encoded media to an arbitrary
/// file/device or make the process block forever.
fn validate_custom_ffmpeg_args(args: &[String]) -> Result<&[String], String> {
    if args.is_empty() {
        return Err("FFmpeg argument string must not be empty".to_string());
    }
    if args.len() > MAX_FFMPEG_ARGS {
        return Err(format!(
            "FFmpeg argument string contains more than {MAX_FFMPEG_ARGS} arguments"
        ));
    }
    let total_bytes: usize = args.iter().map(String::len).sum();
    if total_bytes > MAX_FFMPEG_ARGS_BYTES {
        return Err(format!(
            "FFmpeg argument string exceeds {MAX_FFMPEG_ARGS_BYTES} bytes"
        ));
    }
    if args
        .iter()
        .any(|argument| argument.len() > MAX_FFMPEG_ARG_BYTES)
    {
        return Err(format!(
            "an FFmpeg argument exceeds {MAX_FFMPEG_ARG_BYTES} bytes"
        ));
    }
    // `pipe:1` is the host's own output: FFmpeg writes the encoded stream
    // there and the host reads it, so letting an operator name it would
    // redirect the stream out from under the session. `file:`/`tcp:`/`udp:`
    // are likewise destinations.
    //
    // `pipe:0` is not. It is stdin -- an input, which is what these
    // arguments are required to describe, and it cannot redirect anything.
    // Refusing it blocked the only way to feed the host a source FFmpeg
    // cannot open itself, which is how a KDE/GNOME Wayland desktop has to
    // be captured: the xdg-desktop-portal grant yields a PipeWire node, and
    // FFmpeg has no PipeWire demuxer, so the frames arrive on stdin from a
    // bridge. Blocking that made Wayland capture impossible.
    if args.iter().any(|argument| {
        argument == "pipe:1"
            || argument.starts_with("file:")
            || argument.starts_with("tcp:")
            || argument.starts_with("udp:")
    }) {
        return Err(
            "custom FFmpeg arguments must describe input only; output URLs are not allowed"
                .to_string(),
        );
    }
    Ok(args)
}

#[cfg(test)]
mod tests {
    use openstream_client_core::VideoCodec;
    use openstream_media::{BitrateDecision, BitrateReason};

    use super::{
        AccessUnitizer, MAX_FFMPEG_ARGS, MAX_VIDEO_FILTER_BYTES, capture_arguments,
        configured_video_filter, contains_idr, display_capture_input, enumerate_host_displays,
        queue_display_selection, remember_adaptive_decision, resolve_audio_source_args,
        resolve_display_index, resolve_encode_profile, split_command_line, topology_with_selected,
        validate_custom_ffmpeg_args,
    };

    #[test]
    fn audio_without_a_source_is_a_recoverable_error_not_a_session_failure() {
        // No explicit source and no test tone: the resolver reports an error
        // the caller degrades on (video only), naming the settings to provide.
        let missing = resolve_audio_source_args(None, false);
        assert!(missing.is_err());
        assert!(
            missing
                .unwrap_err()
                .to_string()
                .contains("no audio source is configured"),
            "the error must name the missing configuration"
        );
        // A test tone is a valid source.
        assert!(resolve_audio_source_args(None, true).is_ok());
        // An explicit source is used verbatim, even alongside the test-tone flag.
        assert_eq!(
            resolve_audio_source_args(Some("-f pulse -i default".to_string()), true).unwrap(),
            "-f pulse -i default"
        );
    }

    #[test]
    fn display_switch_does_not_drop_pending_adaptive_decision() {
        let decision = BitrateDecision {
            bitrate_mbps: 7.0,
            reason: BitrateReason::Loss,
            pending_frames: 8,
            oldest_frame_age_ms: 300,
            smoothed_ack_ms: Some(120.0),
        };
        let mut pending = None;

        remember_adaptive_decision(&mut pending, Some(decision));
        // A display-switch branch does not produce a new telemetry decision.
        remember_adaptive_decision(&mut pending, None);

        assert_eq!(pending, Some(decision));
    }

    #[test]
    fn detects_three_and_four_byte_idr_start_codes() {
        assert!(contains_idr(&[0, 0, 1, 0x65, 0xaa], VideoCodec::H264));
        assert!(contains_idr(&[0, 0, 0, 1, 0x65, 0xbb], VideoCodec::H264));
        assert!(!contains_idr(&[0, 0, 1, 0x41, 0xaa], VideoCodec::H264));
        assert!(contains_idr(&[0, 0, 1, 0x26, 0xaa], VideoCodec::H265));
    }

    #[test]
    fn groups_annex_b_bytes_at_aud_boundaries() {
        let mut unitizer = AccessUnitizer::for_codec(VideoCodec::H264);
        assert!(unitizer.push(&[0, 0, 1, 9, 0x10, 0, 0]).unwrap().is_empty());
        let units = unitizer
            .push(&[1, 9, 0x30, 0, 0, 1, 9, 0x40, 0, 0, 1, 0x41, 0xaa])
            .unwrap();
        assert_eq!(units, vec![vec![0, 0, 1, 9, 0x10], vec![0, 0, 1, 9, 0x30]]);
        assert_eq!(
            unitizer.finish(),
            Some(vec![0, 0, 1, 9, 0x40, 0, 0, 1, 0x41, 0xaa])
        );
    }

    #[test]
    fn preserves_quoted_capture_device_names_without_a_shell() {
        assert_eq!(
            split_command_line("-f avfoundation -i \"1:Built-in Audio\"").unwrap(),
            vec!["-f", "avfoundation", "-i", "1:Built-in Audio",]
        );
        assert_eq!(
            split_command_line(r#"-i 'Desktop Capture' -vf scale=1920:1080"#).unwrap(),
            vec!["-i", "Desktop Capture", "-vf", "scale=1920:1080"]
        );
    }

    #[test]
    fn rejects_malformed_argument_quoting() {
        assert!(split_command_line("-i \\").is_err());
        assert!(split_command_line("-i \"desktop").is_err());
    }

    #[test]
    fn rejects_custom_output_and_unbounded_argument_lists() {
        assert!(validate_custom_ffmpeg_args(&["-i".into(), "pipe:1".into()]).is_err());
        assert!(validate_custom_ffmpeg_args(&[]).is_err());
        let too_many = (0..=MAX_FFMPEG_ARGS)
            .map(|index| format!("arg{index}"))
            .collect::<Vec<_>>();
        assert!(validate_custom_ffmpeg_args(&too_many).is_err());
    }

    #[test]
    fn bounds_custom_video_filter() {
        with_env_many(&[("OPENSTREAM_VIDEO_FILTER", None)], || {
            assert!(
                configured_video_filter("1920", "1080")
                    .expect("default filter")
                    .starts_with("scale=1920:1080")
            );
        });
        let oversized = "x".repeat(MAX_VIDEO_FILTER_BYTES + 1);
        with_env_many(
            &[("OPENSTREAM_VIDEO_FILTER", Some(oversized.as_str()))],
            || assert!(configured_video_filter("1920", "1080").is_err()),
        );
    }

    #[test]
    fn builds_each_documented_desktop_capture_profile() {
        assert_eq!(
            capture_arguments("linux", "x11grab", None, "1920", "1080", "60").unwrap(),
            vec![
                "-f",
                "x11grab",
                "-framerate",
                "60",
                "-video_size",
                "1920x1080",
                "-i",
                ":0.0"
            ]
        );
        assert_eq!(
            capture_arguments(
                "linux",
                "pipewire",
                Some("screen-node"),
                "1280",
                "720",
                "30"
            )
            .unwrap(),
            vec![
                "-f",
                "pipewire",
                "-framerate",
                "30",
                "-video_size",
                "1280x720",
                "-i",
                "screen-node"
            ]
        );
        assert_eq!(
            capture_arguments(
                "macos",
                "avfoundation",
                Some("2:none"),
                "1920",
                "1080",
                "60"
            )
            .unwrap(),
            vec!["-f", "avfoundation", "-framerate", "60", "-i", "2:none"]
        );
        assert_eq!(
            capture_arguments(
                "windows",
                "gdigrab",
                Some("title=Game"),
                "1920",
                "1080",
                "60"
            )
            .unwrap(),
            vec!["-f", "gdigrab", "-framerate", "60", "-i", "title=Game"]
        );
    }

    #[test]
    fn rejects_invalid_or_incomplete_capture_profiles() {
        assert!(capture_arguments("linux", "pipewire", None, "1", "1", "1").is_err());
        assert!(capture_arguments("windows", "pipewire", None, "1", "1", "1").is_err());
        assert!(capture_arguments("linux", "custom", None, "1", "1", "1").is_err());
        assert!(capture_arguments("freebsd", "x11grab", None, "1", "1", "1").is_err());
    }

    fn with_env_many(vars: &[(&str, Option<&str>)], run: impl FnOnce()) {
        // Process environment is global: serialize every env-touching test
        // so parallel runners cannot observe each other's variables.
        static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = ENV_LOCK.lock().unwrap_or_else(|poison| poison.into_inner());
        let saved: Vec<(&str, Option<String>)> = vars
            .iter()
            .map(|(key, _)| (*key, std::env::var(key).ok()))
            .collect();
        unsafe {
            for (key, value) in vars {
                match value {
                    Some(text) => std::env::set_var(key, text),
                    None => std::env::remove_var(key),
                }
            }
        }
        run();
        unsafe {
            for (key, value) in saved {
                match value {
                    Some(previous) => std::env::set_var(key, previous),
                    None => std::env::remove_var(key),
                }
            }
        }
    }

    #[test]
    fn encode_profile_defaults_to_software_420() {
        with_env_many(
            &[
                ("OPENSTREAM_VIDEO_ENCODER", None),
                ("OPENSTREAM_PIX_FMT", None),
                ("OPENSTREAM_VIDEO_MBPS", None),
            ],
            || {
                let profile =
                    resolve_encode_profile(VideoCodec::H264, 1920, 1080, 60, false, false, None)
                        .expect("default profile");
                assert_eq!(profile.pix_fmt, "yuv420p");
                assert!((profile.bitrate_mbps - 10.0).abs() < f64::EPSILON);
                assert!(
                    profile.encoder == "libx264"
                        || profile.encoder.ends_with("nvenc")
                        || profile.encoder.ends_with("vaapi")
                );
            },
        );
    }

    #[test]
    fn encode_profile_rejects_444_without_negotiation() {
        with_env_many(
            &[
                ("OPENSTREAM_VIDEO_ENCODER", Some("libx264")),
                ("OPENSTREAM_PIX_FMT", Some("yuv444p")),
            ],
            || {
                assert!(
                    resolve_encode_profile(VideoCodec::H264, 1920, 1080, 60, false, false, None)
                        .is_err()
                );
                assert!(
                    resolve_encode_profile(VideoCodec::H264, 1920, 1080, 60, false, true, None)
                        .is_ok()
                );
            },
        );
    }

    #[test]
    fn encode_profile_honors_bitrate_override() {
        with_env_many(
            &[
                ("OPENSTREAM_VIDEO_ENCODER", Some("libx264")),
                ("OPENSTREAM_PIX_FMT", Some("yuv420p")),
                ("OPENSTREAM_VIDEO_MBPS", Some("8.0")),
            ],
            || {
                let live =
                    resolve_encode_profile(VideoCodec::H264, 1920, 1080, 60, false, false, None)
                        .expect("env profile");
                assert!((live.bitrate_mbps - 8.0).abs() < f64::EPSILON);
                let restarted = resolve_encode_profile(
                    VideoCodec::H264,
                    1920,
                    1080,
                    60,
                    false,
                    false,
                    Some(3.5),
                )
                .expect("restart profile");
                assert!((restarted.bitrate_mbps - 3.5).abs() < f64::EPSILON);
            },
        );
    }

    #[test]
    fn display_selection_names_x11grab_offsets() {
        use openstream_media::displays::Display;
        let displays = vec![
            Display {
                id: 0,
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
                flags: 1,
            },
            Display {
                id: 1,
                x: 1920,
                y: 0,
                width: 1280,
                height: 1024,
                flags: 0,
            },
        ];
        assert_eq!(display_capture_input(&displays, 0), None);
        assert_eq!(
            display_capture_input(&displays, 1),
            Some(":0.0+1920+0".to_string())
        );
        assert_eq!(display_capture_input(&displays, 9), None);
        assert_eq!(display_capture_input(&[], 0), None);
    }

    #[test]
    fn display_enumeration_always_yields_one_fallback() {
        let displays = enumerate_host_displays(1920, 1080);
        assert!(!displays.is_empty());
        assert!(displays.iter().any(|display| display.primary()));
    }

    #[test]
    fn display_selection_is_fail_closed_instead_of_clamped() {
        assert_eq!(resolve_display_index(None, 2), Ok(0));
        assert_eq!(resolve_display_index(Some("1"), 2), Ok(1));
        assert!(resolve_display_index(Some("bogus"), 2).is_err());
        assert!(resolve_display_index(Some("2"), 2).is_err());
        assert!(resolve_display_index(Some("0"), 0).is_err());
    }

    #[test]
    fn display_selection_queues_only_a_known_id() {
        use openstream_media::displays::{Display, SELECTED_FLAG};
        let displays = vec![
            Display {
                id: 10,
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
                flags: 1,
            },
            Display {
                id: 20,
                x: 1920,
                y: 0,
                width: 1280,
                height: 1024,
                flags: 0,
            },
        ];
        let mut pending = None;
        assert!(queue_display_selection(
            &openstream_media::displays::encode_select(20),
            &displays,
            0,
            &mut pending,
            true,
        ));
        assert_eq!(pending, Some(1));
        assert!(queue_display_selection(
            &openstream_media::displays::encode_select(99),
            &displays,
            0,
            &mut pending,
            true,
        ));
        assert_eq!(pending, Some(1));
        assert!(!queue_display_selection(
            b"input",
            &displays,
            0,
            &mut pending,
            true
        ));
        let topology = topology_with_selected(&displays, 1);
        assert!(!topology[0].selected());
        assert_eq!(topology[1].flags, SELECTED_FLAG);
    }
}

#[cfg(test)]
mod pacing_tests {
    use super::{
        WIRE_PACING_FLOOR_MBPS, custom_input_needs_pacing, validate_custom_ffmpeg_args,
        wire_pacing_rate_for,
    };

    #[test]
    fn pacing_tracks_the_encoder_target_and_never_drops_below_the_floor() {
        // A high-bitrate profile must not be throttled by the old fixed
        // 30 Mbps scheduler default.
        assert!(wire_pacing_rate_for(100.0) > 100.0);
        assert!(wire_pacing_rate_for(40.0) > 40.0);
        // A low-bitrate profile keeps enough headroom for control and audio.
        assert!((wire_pacing_rate_for(1.0) - WIRE_PACING_FLOOR_MBPS).abs() < f64::EPSILON);
        assert!((wire_pacing_rate_for(0.0) - WIRE_PACING_FLOOR_MBPS).abs() < f64::EPSILON);
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|arg| (*arg).to_string()).collect()
    }

    /// A generated source has no frame clock and floods the link: measured
    /// at 29 Mbps out of a 10 Mbps profile, which costs the client whole
    /// frames. It gets `-re`.
    #[test]
    fn stdin_is_an_input_and_stdout_is_not() {
        // The host owns `pipe:1`; naming it would redirect the encoded
        // stream away from the session.
        assert!(validate_custom_ffmpeg_args(&args(&["-f", "rawvideo", "-i", "pipe:1"])).is_err());
        assert!(validate_custom_ffmpeg_args(&args(&["-i", "file:/etc/passwd"])).is_err());
        assert!(validate_custom_ffmpeg_args(&args(&["-i", "udp://10.0.0.1:9"])).is_err());
        assert!(validate_custom_ffmpeg_args(&args(&["-i", "tcp://10.0.0.1:9"])).is_err());

        // `pipe:0` is stdin. It is an input, and it is the only way to feed
        // the host a source FFmpeg cannot open itself -- a PipeWire node
        // from an xdg-desktop-portal grant, which is how a Wayland desktop
        // is captured.
        validate_custom_ffmpeg_args(&args(&[
            "-f",
            "rawvideo",
            "-pix_fmt",
            "bgra",
            "-s",
            "1920x1080",
            "-r",
            "60",
            "-i",
            "pipe:0",
        ]))
        .expect("stdin is a legitimate capture input");
    }

    #[test]
    fn a_generated_source_is_paced() {
        assert!(custom_input_needs_pacing(&args(&[
            "-f",
            "lavfi",
            "-i",
            "testsrc2=size=1920x1080:rate=60",
        ])));
    }

    /// A real capture device paces itself. FFmpeg documents `-re` as
    /// unsuitable there -- it causes packet loss -- so it must never be
    /// added to one.
    #[test]
    fn a_real_capture_device_is_never_paced() {
        assert!(!custom_input_needs_pacing(&args(&[
            "-f",
            "x11grab",
            "-framerate",
            "60",
            "-i",
            ":0.0",
        ])));
        assert!(!custom_input_needs_pacing(&args(&[
            "-f",
            "avfoundation",
            "-i",
            "1:none",
        ])));
        assert!(!custom_input_needs_pacing(&args(&[
            "-f", "gdigrab", "-i", "desktop",
        ])));
    }

    /// An operator who already chose a read rate keeps it; pacing is not
    /// applied twice.
    #[test]
    fn an_explicit_read_rate_is_left_alone() {
        assert!(!custom_input_needs_pacing(&args(&[
            "-re", "-f", "lavfi", "-i", "testsrc2",
        ])));
        assert!(!custom_input_needs_pacing(&args(&[
            "-readrate",
            "2",
            "-f",
            "lavfi",
            "-i",
            "testsrc2",
        ])));
    }
}
