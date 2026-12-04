//! Runtime smoke test for the broker, no peer required.
//!
//! It connects to a running broker exactly as the machine service would and
//! asks it to open a capture on the current seat. What it presents with that
//! request depends on the mode, which the operator chooses on the command line.
//! A run never falls back from one mode to the other: a run that was meant to
//! show frames must not pass because it quietly became a probe.
//!
//! **Approval mode** (no argument) presents a real session approval: the
//! encoded `SessionGrant` the control plane issued when a Secure Connect request
//! to this machine was approved. It is read from where the machine service
//! reads it -- the `session_grant` in the pairing file named by
//! `OPENSTREAM_PAIRING_FILE`, or, when the pairing carries none,
//! `OPENSTREAM_SESSION_APPROVAL` -- and relayed unread. Like the service, this
//! can neither produce an approval nor check one; only the broker can. If the
//! broker accepts it, the run counts the encoded frames that come back over a
//! few seconds: frames, bytes and at least one keyframe are proof that approval
//! -> DRM capture -> hardware encode -> the IPC all work, without signaling or a
//! remote client.
//!
//! **Probe mode** (`--probe`) presents no approval, and passes when the broker
//! refuses it as unauthorised. That shows the socket, the peer-credential
//! check, the handshake and the approval check are all live. A broker that
//! opened a capture here would have no boundary at all, which is a failure of
//! its own.
//!
//! The exit status says which mode ran and what happened:
//!
//! - `0`: the check passed. Approval mode: capture started, and frames and a
//!   keyframe arrived. Probe mode: the broker refused the missing approval as
//!   unauthorised (`CaptureError` 12).
//! - `2`, either mode: no verdict. The broker could not be reached, dropped this
//!   account at its peer check, failed the handshake, or stopped answering.
//! - `10`, probe mode: the broker opened a capture with no approval. The
//!   boundary is absent.
//! - `11`, probe mode: the broker refused, but not as unauthorised. Something
//!   after the approval check turned the request away, so the check did not.
//! - `20`, approval mode: the approval was refused (`CaptureError` 12). The
//!   broker's log says why.
//! - `21`, approval mode: the approval verified, but capture is not granted
//!   (`CaptureError` 13) -- usually because `OPENSTREAM_BROKER_CEILING` leaves
//!   it out. The broker's message names the step.
//! - `22`, approval mode: the approval verified and capture was granted, but
//!   the capture did not open (any other code; 1 is no capturable seat).
//! - `23`, approval mode: capture started, but no frames or no keyframe
//!   arrived.
//! - `64`, either mode: usage. A bad argument, or approval mode with no usable
//!   approval. The broker was not contacted.
//!
//! The last line on stdout says the same as one JSON object, with the broker's
//! refusal code or the frame counts behind it.
//!
//! Run it as the account the broker admits (root during bring-up, `openstream`
//! on a packaged install), with the broker listening on
//! `/run/openstream/broker.sock` or at `OPENSTREAM_BROKER_SOCKET`:
//!
//! ```text
//! cargo build --release -p openstream-machine-service --example broker_smoke
//! target/release/examples/broker_smoke --probe
//! OPENSTREAM_PAIRING_FILE=/path/to/pairing.json target/release/examples/broker_smoke
//! ```

// The verdict logic below is plain, and the tests run it on every platform;
// only `main` on Linux drives it against a broker.
#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

use std::process::ExitCode;

use openstream_host_ipc::protocol::BrokerEvent;

/// The broker's `CaptureError` code for an approval it could not verify.
///
/// Mirrors `openstream_host_broker::session::code::UNAUTHORISED`, which this
/// crate does not depend on. The broker's codes are stable; if one ever
/// changes, so must this.
const UNAUTHORISED: u16 = 12;

/// The broker's `CaptureError` code for a verified approval whose grant leaves
/// out capture: the operator's ceiling, the approval or the request did not
/// include it. Mirrors `openstream_host_broker::session::code::NOT_GRANTED`.
const NOT_GRANTED: u16 = 13;

const USAGE: &str = "\
usage: broker_smoke [--probe]

With no argument, presents the session approval the machine service would relay
(the pairing file's session_grant, from OPENSTREAM_PAIRING_FILE, else
OPENSTREAM_SESSION_APPROVAL) and expects encoded frames back. With --probe,
presents none and expects the broker to refuse the session as unauthorised.
";

/// What the operator asked this run to show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// Present the approval the machine service would, and expect frames.
    Approval,
    /// Present no approval, and expect the broker to refuse.
    Probe,
}

impl Mode {
    fn name(self) -> &'static str {
        match self {
            Self::Approval => "approval",
            Self::Probe => "probe",
        }
    }
}

/// Read the mode from the command line.
///
/// Approval mode is the default because it is the one that proves capture; the
/// probe has to be asked for by name, so that a missing approval can never turn
/// a run into one.
fn parse_mode(mut args: impl Iterator<Item = String>) -> Result<Mode, String> {
    let mode = match args.next().as_deref() {
        None => Mode::Approval,
        Some("--probe") => Mode::Probe,
        Some("-h" | "--help") => return Err(USAGE.to_string()),
        Some(other) => return Err(format!("broker_smoke: unknown argument {other}\n\n{USAGE}")),
    };
    match args.next() {
        None => Ok(mode),
        Some(extra) => Err(format!(
            "broker_smoke: unexpected argument {extra}\n\n{USAGE}"
        )),
    }
}

/// How a run ended.
///
/// Each outcome has its own exit status, so the status alone says which mode
/// ran and what happened; only the two passes share 0. Probe-mode failures are
/// in the tens and approval-mode failures in the twenties.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Outcome {
    /// Approval mode passed: capture started, and frames and a keyframe came.
    Streaming,
    /// Probe mode passed: the missing approval was refused as unauthorised.
    BoundaryLive,
    /// Either mode: the exchange ended before the broker gave a verdict.
    NoVerdict,
    /// Probe mode: a capture opened with no approval at all.
    BoundaryAbsent,
    /// Probe mode: refused, but not by the approval check.
    RefusedOtherwise,
    /// Approval mode: the approval was refused.
    ApprovalRefused,
    /// Approval mode: the approval verified, but capture is not granted.
    CaptureNotGranted,
    /// Approval mode: capture was granted, but the source did not open.
    CaptureFailed,
    /// Approval mode: capture started, but no frames or no keyframe came.
    NotStreaming,
    /// Either mode: a usage error. Nothing was sent to the broker.
    Usage,
}

impl Outcome {
    /// Every outcome, so the tests can hold their statuses apart.
    #[cfg(test)]
    const ALL: [Self; 10] = [
        Self::Streaming,
        Self::BoundaryLive,
        Self::NoVerdict,
        Self::BoundaryAbsent,
        Self::RefusedOtherwise,
        Self::ApprovalRefused,
        Self::CaptureNotGranted,
        Self::CaptureFailed,
        Self::NotStreaming,
        Self::Usage,
    ];

    /// The process exit status.
    fn status(self) -> u8 {
        match self {
            Self::Streaming | Self::BoundaryLive => 0,
            Self::NoVerdict => 2,
            Self::BoundaryAbsent => 10,
            Self::RefusedOtherwise => 11,
            Self::ApprovalRefused => 20,
            Self::CaptureNotGranted => 21,
            Self::CaptureFailed => 22,
            Self::NotStreaming => 23,
            Self::Usage => 64,
        }
    }

    /// The name on the summary line.
    fn name(self) -> &'static str {
        match self {
            Self::Streaming => "streaming",
            Self::BoundaryLive => "boundary_live",
            Self::NoVerdict => "no_verdict",
            Self::BoundaryAbsent => "boundary_absent",
            Self::RefusedOtherwise => "refused_otherwise",
            Self::ApprovalRefused => "approval_refused",
            Self::CaptureNotGranted => "capture_not_granted",
            Self::CaptureFailed => "capture_failed",
            Self::NotStreaming => "not_streaming",
            Self::Usage => "usage",
        }
    }
}

/// What the broker's first reply to `OpenCapture` means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FirstReply {
    /// Capture started under an approval: count the frames that follow.
    CountFrames,
    /// The run is decided.
    Decided(Outcome),
}

/// Judge the broker's first reply to `OpenCapture`, in `mode`.
///
/// The broker checks the approval before it acts on anything else in the
/// request, so with no approval the only correct answer is `UNAUTHORISED`. Any
/// other refusal comes from a step it should not have reached, and a capture
/// that starts means nothing stopped it.
fn judge_first_reply(mode: Mode, reply: &BrokerEvent) -> FirstReply {
    let code = match reply {
        BrokerEvent::CaptureStarted { .. } => {
            return match mode {
                Mode::Approval => FirstReply::CountFrames,
                Mode::Probe => FirstReply::Decided(Outcome::BoundaryAbsent),
            };
        }
        BrokerEvent::CaptureError { code, .. } => *code,
        // Nothing else answers an `OpenCapture`.
        _ => return FirstReply::Decided(Outcome::NoVerdict),
    };
    FirstReply::Decided(match (mode, code) {
        (Mode::Probe, UNAUTHORISED) => Outcome::BoundaryLive,
        (Mode::Probe, _) => Outcome::RefusedOtherwise,
        (Mode::Approval, UNAUTHORISED) => Outcome::ApprovalRefused,
        (Mode::Approval, NOT_GRANTED) => Outcome::CaptureNotGranted,
        // The broker opens the capture source only once the approval has
        // verified and capture is granted, so any other code is the source's.
        (Mode::Approval, _) => Outcome::CaptureFailed,
    })
}

/// What came back once a capture had started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Stream {
    frames: u64,
    bytes: u64,
    keyframes: u64,
}

/// Judge the frames counted after a capture started. At least one has to be a
/// keyframe: a stream no decoder can start is not a working pipeline.
fn judge_frames(stream: &Stream) -> Outcome {
    if stream.frames > 0 && stream.keyframes > 0 {
        Outcome::Streaming
    } else {
        Outcome::NotStreaming
    }
}

/// How a run ended, and what backs it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Report {
    mode: Mode,
    outcome: Outcome,
    /// The broker's refusal code, when it refused.
    refusal: Option<u16>,
    /// The frame counts, when a capture started.
    stream: Option<Stream>,
}

impl Report {
    fn new(mode: Mode, outcome: Outcome) -> Self {
        Self {
            mode,
            outcome,
            refusal: None,
            stream: None,
        }
    }

    /// The summary as one JSON object. Every value is a number, a boolean or
    /// one of the fixed names above, so nothing needs escaping.
    fn summary(&self) -> String {
        let mut line = format!(
            "{{\"mode\": \"{}\", \"outcome\": \"{}\"",
            self.mode.name(),
            self.outcome.name()
        );
        if let Some(code) = self.refusal {
            line.push_str(&format!(", \"code\": {code}"));
        }
        if let Some(stream) = self.stream {
            line.push_str(&format!(
                ", \"frames\": {}, \"bytes\": {}, \"keyframes\": {}, \"streaming\": {}",
                stream.frames,
                stream.bytes,
                stream.keyframes,
                self.outcome == Outcome::Streaming
            ));
        }
        line.push('}');
        line
    }
}

#[cfg(target_os = "linux")]
#[tokio::main]
async fn main() -> ExitCode {
    let mode = match parse_mode(std::env::args().skip(1)) {
        Ok(mode) => mode,
        Err(message) => {
            eprint!("{message}");
            return ExitCode::from(Outcome::Usage.status());
        }
    };
    let report = linux::run(mode).await;
    println!("{}", report.summary());
    ExitCode::from(report.outcome.status())
}

#[cfg(target_os = "linux")]
mod linux {
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    use openstream_host_ipc::lifecycle::CaptureKind;
    use openstream_host_ipc::protocol::{BrokerEvent, CaptureParams, ServiceRequest};
    use openstream_host_ipc::token::{Capabilities, NO_GRANT};
    use openstream_host_ipc::transport::{recv_event, send_request};
    use openstream_machine_service::approval::{self, ApprovalSource};
    use openstream_machine_service::broker_client::{self, ConnectedBroker};
    use openstream_machine_service::session::current_seat;
    use tokio::net::unix::OwnedReadHalf;

    use super::{FirstReply, Mode, Outcome, Report, Stream, judge_first_reply, judge_frames};

    /// How long the broker has to answer `OpenCapture`.
    ///
    /// It answers once the capture source has opened or failed to, which takes
    /// a second or two for DRM and a hardware encoder. It sets no deadline of
    /// its own, so without one here a source that never reports would hang the
    /// run instead of ending it without a verdict.
    const REPLY_TIMEOUT: Duration = Duration::from_secs(30);

    /// How long frames are counted for once capture has started.
    const STREAM_WINDOW: Duration = Duration::from_secs(4);

    /// Run the check `mode` asks for against the broker.
    pub(super) async fn run(mode: Mode) -> Report {
        let approval = match mode {
            Mode::Approval => match load_approval() {
                Ok((source, approval)) => {
                    eprintln!(
                        "broker_smoke: approval mode, presenting {} ({} bytes)",
                        describe(source),
                        approval.len()
                    );
                    approval
                }
                Err(why) => {
                    eprintln!("broker_smoke: approval mode needs an approval, and {why}");
                    eprintln!(
                        "broker_smoke: run with --probe to check only that the broker refuses a \
                         session without one"
                    );
                    return Report::new(mode, Outcome::Usage);
                }
            },
            Mode::Probe => {
                eprintln!("broker_smoke: probe mode, presenting no approval");
                if approval_configured() {
                    eprintln!(
                        "broker_smoke: an approval is configured; a probe does not present it"
                    );
                }
                Vec::new()
            }
        };

        let socket = PathBuf::from(
            std::env::var("OPENSTREAM_BROKER_SOCKET")
                .unwrap_or_else(|_| "/run/openstream/broker.sock".to_string()),
        );
        let mut broker = match broker_client::connect(&socket).await {
            Ok(broker) => broker,
            Err(error) => {
                eprintln!(
                    "broker_smoke: could not connect to the broker at {}: {error}",
                    socket.display()
                );
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::ConnectionReset
                ) {
                    eprintln!(
                        "broker_smoke: it hung up before the handshake. It serves one account \
                         (OPENSTREAM_BROKER_SERVICE_UID, root by default), and this run is \
                         probably not that account"
                    );
                }
                return Report::new(mode, Outcome::NoVerdict);
            }
        };
        eprintln!(
            "broker_smoke: connected, broker capabilities {:?}",
            broker.capabilities
        );

        let report = open_capture(mode, approval, &mut broker).await;
        // Whatever happened -- including a capture the probe should never have
        // been given -- stop it now. The broker also tears down a capture whose
        // connection closes, so this is courtesy rather than cleanup.
        let _ = send_request(&mut broker.writer, &ServiceRequest::Shutdown).await;
        report
    }

    /// Ask for a capture on the current seat under `approval`, and judge the
    /// answer.
    async fn open_capture(mode: Mode, approval: Vec<u8>, broker: &mut ConnectedBroker) -> Report {
        let seat = current_seat();
        eprintln!("broker_smoke: current seat is {seat:?}");
        let request = ServiceRequest::OpenCapture {
            // Zero asks the broker to issue a capability, as the service's
            // first `OpenCapture` does. The approval is what it judges first.
            token_id: NO_GRANT,
            grant: approval,
            requested: Capabilities::CAPTURE,
            params: CaptureParams {
                seat,
                kind: CaptureKind::Scanout,
                width: 1920,
                height: 1080,
                fps: 60,
                bitrate_kbps: 10_000,
            },
        };
        if let Err(error) = send_request(&mut broker.writer, &request).await {
            eprintln!("broker_smoke: OpenCapture send failed: {error}");
            return Report::new(mode, Outcome::NoVerdict);
        }

        let reply = match tokio::time::timeout(REPLY_TIMEOUT, recv_event(&mut broker.reader)).await
        {
            Ok(Ok(reply)) => reply,
            Ok(Err(error)) => {
                eprintln!("broker_smoke: read failed: {error}");
                return Report::new(mode, Outcome::NoVerdict);
            }
            Err(_elapsed) => {
                eprintln!(
                    "broker_smoke: the broker did not answer OpenCapture within {} s",
                    REPLY_TIMEOUT.as_secs()
                );
                return Report::new(mode, Outcome::NoVerdict);
            }
        };

        match judge_first_reply(mode, &reply) {
            FirstReply::CountFrames => {
                if let BrokerEvent::CaptureStarted {
                    width,
                    height,
                    granted,
                    ..
                } = &reply
                {
                    eprintln!(
                        "broker_smoke: capture started {width}x{height}, granted {granted:?}"
                    );
                }
                let stream = count_frames(&mut broker.reader).await;
                let outcome = judge_frames(&stream);
                if outcome != Outcome::Streaming {
                    eprintln!(
                        "broker_smoke: no frames, or no keyframe, in {} s (expected a live \
                         scanout)",
                        STREAM_WINDOW.as_secs()
                    );
                }
                Report {
                    stream: Some(stream),
                    ..Report::new(mode, outcome)
                }
            }
            FirstReply::Decided(outcome) => {
                explain(outcome, &reply);
                let refusal = match &reply {
                    BrokerEvent::CaptureError { code, .. } => Some(*code),
                    _ => None,
                };
                Report {
                    refusal,
                    ..Report::new(mode, outcome)
                }
            }
        }
    }

    /// Count the frames that arrive in the window after capture started.
    async fn count_frames(reader: &mut OwnedReadHalf) -> Stream {
        let deadline = Instant::now() + STREAM_WINDOW;
        let mut stream = Stream::default();
        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(remaining, recv_event(reader)).await {
                Ok(Ok(BrokerEvent::Frame { keyframe, data, .. })) => {
                    stream.frames += 1;
                    stream.bytes = stream
                        .bytes
                        .saturating_add(u64::try_from(data.len()).unwrap_or(u64::MAX));
                    if keyframe {
                        stream.keyframes += 1;
                    }
                }
                Ok(Ok(BrokerEvent::CaptureError { code, message })) => {
                    eprintln!("broker_smoke: capture error mid-stream ({code}): {message}");
                    break;
                }
                Ok(Ok(_)) => {}
                Ok(Err(error)) => {
                    eprintln!("broker_smoke: stream read failed: {error}");
                    break;
                }
                Err(_elapsed) => break,
            }
        }
        stream
    }

    /// Say what a decided outcome means, in terms an operator can act on.
    fn explain(outcome: Outcome, reply: &BrokerEvent) {
        if let BrokerEvent::CaptureError { code, message } = reply {
            eprintln!("broker_smoke: capture refused ({code}): {message}");
        }
        let meaning = match outcome {
            Outcome::BoundaryLive => {
                "pass: the broker refused a session with no approval, so its socket, peer check, \
                 handshake and approval check are all live"
            }
            Outcome::BoundaryAbsent => {
                "FAIL: the broker started a capture with no approval at all; the boundary this \
                 probe checks is absent"
            }
            Outcome::RefusedOtherwise => {
                "FAIL: the broker refused, but not as unauthorised (12), so its approval check \
                 did not stop a session that had no approval"
            }
            Outcome::ApprovalRefused => {
                "FAIL: the approval was refused. The broker's log names the reason: a grant key \
                 or device id that does not match the approval, an approval outside its validity \
                 window, no grant key configured, or the approval in use on another connection \
                 (stop openstream-machine-service first)"
            }
            Outcome::CaptureNotGranted => {
                "FAIL: the approval verified, but capture is not granted; the broker's message \
                 names the step that left it out, usually OPENSTREAM_BROKER_CEILING"
            }
            Outcome::CaptureFailed => {
                "FAIL: the approval verified and capture was granted, but the capture source did \
                 not open"
            }
            Outcome::NoVerdict => {
                eprintln!(
                    "broker_smoke: the broker answered OpenCapture with {}, which is not an \
                     answer to it",
                    event_name(reply)
                );
                return;
            }
            Outcome::Streaming | Outcome::NotStreaming | Outcome::Usage => return,
        };
        eprintln!("broker_smoke: {meaning}");
    }

    fn event_name(event: &BrokerEvent) -> &'static str {
        match event {
            BrokerEvent::Hello { .. } => "Hello",
            BrokerEvent::CaptureStarted { .. } => "CaptureStarted",
            BrokerEvent::Frame { .. } => "Frame",
            BrokerEvent::Rumble { .. } => "Rumble",
            BrokerEvent::CaptureError { .. } => "CaptureError",
            BrokerEvent::Closed { .. } => "Closed",
        }
    }

    /// The approval to present, read the way the machine service reads its own.
    ///
    /// The pairing file's grant first, and `OPENSTREAM_SESSION_APPROVAL` only
    /// when the pairing carries none: chosen by the same [`approval::select`]
    /// and decoded by the same [`approval::decode`], so this presents exactly
    /// what the service would, and nothing it would not.
    ///
    /// The service relays an empty approval when it has no usable one, and lets
    /// the broker refuse it. This stops instead: presenting nothing would turn
    /// the run into a probe, and the operator asked for the real thing.
    fn load_approval() -> Result<(ApprovalSource, Vec<u8>), String> {
        let pairing_grant = if pairing_configured() {
            openstream_client_core::load_pairing_from_environment()
                .map_err(|error| format!("the pairing could not be read: {error}"))?
                .session_grant
        } else {
            None
        };
        let from_environment = std::env::var("OPENSTREAM_SESSION_APPROVAL").ok();
        let source = approval::select(pairing_grant.as_deref(), from_environment.as_deref());
        let encoded = match source {
            ApprovalSource::Pairing => {
                if from_environment
                    .as_deref()
                    .is_some_and(|value| !value.trim().is_empty())
                {
                    eprintln!(
                        "broker_smoke: OPENSTREAM_SESSION_APPROVAL is not used: the pairing \
                         carries a grant, and that wins, as it does in the service"
                    );
                }
                pairing_grant.unwrap_or_default()
            }
            ApprovalSource::Environment => from_environment.unwrap_or_default(),
            ApprovalSource::None => {
                return Err(if pairing_configured() {
                    "the pairing carries no session_grant, and OPENSTREAM_SESSION_APPROVAL is \
                     unset or empty"
                        .to_string()
                } else {
                    "neither OPENSTREAM_PAIRING_FILE nor OPENSTREAM_SESSION_APPROVAL is set"
                        .to_string()
                });
            }
        };
        approval::decode(&encoded)
            .map(|bytes| (source, bytes))
            .ok_or_else(|| format!("{} is not valid hex", describe(source)))
    }

    /// Whether a pairing is configured, by the variables the service reads one
    /// from.
    fn pairing_configured() -> bool {
        std::env::var_os("OPENSTREAM_PAIRING_FILE").is_some()
            || std::env::var_os("OPENSTREAM_PAIRING_JSON").is_some()
    }

    /// Whether the environment names an approval that a probe will not present.
    fn approval_configured() -> bool {
        pairing_configured() || std::env::var_os("OPENSTREAM_SESSION_APPROVAL").is_some()
    }

    fn describe(source: ApprovalSource) -> &'static str {
        match source {
            ApprovalSource::Pairing => "the pairing file's session_grant",
            ApprovalSource::Environment => "OPENSTREAM_SESSION_APPROVAL",
            ApprovalSource::None => "no approval",
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!("broker_smoke: the broker is Linux-only, and so is this; nothing was checked");
    ExitCode::from(Outcome::NoVerdict.status())
}

#[cfg(test)]
mod tests {
    use openstream_host_ipc::lifecycle::{CaptureKind, Seat};
    use openstream_host_ipc::token::Capabilities;

    use super::*;

    fn started() -> BrokerEvent {
        BrokerEvent::CaptureStarted {
            token_id: 7,
            seat: Seat::Greeter,
            kind: CaptureKind::Scanout,
            width: 1920,
            height: 1080,
            granted: Capabilities::CAPTURE,
        }
    }

    fn refused(code: u16) -> BrokerEvent {
        BrokerEvent::CaptureError {
            code,
            message: "refused".into(),
        }
    }

    fn decided(mode: Mode, reply: &BrokerEvent) -> Outcome {
        match judge_first_reply(mode, reply) {
            FirstReply::Decided(outcome) => outcome,
            FirstReply::CountFrames => panic!("{reply:?} should decide a {mode:?} run"),
        }
    }

    fn args(list: &[&str]) -> impl Iterator<Item = String> {
        list.iter()
            .map(|arg| (*arg).to_string())
            .collect::<Vec<_>>()
            .into_iter()
    }

    #[test]
    fn approval_mode_is_the_default_and_the_probe_is_asked_for_by_name() {
        assert_eq!(parse_mode(args(&[])), Ok(Mode::Approval));
        assert_eq!(parse_mode(args(&["--probe"])), Ok(Mode::Probe));
        for wrong in [&["--approval"][..], &["--probe", "--probe"], &["--help"]] {
            assert!(parse_mode(args(wrong)).is_err(), "{wrong:?} was accepted");
        }
    }

    /// The point of the probe: with no approval, only an unauthorised refusal
    /// passes, and a capture that starts is a failure of its own.
    #[test]
    fn a_probe_passes_only_on_an_unauthorised_refusal() {
        assert_eq!(
            decided(Mode::Probe, &refused(UNAUTHORISED)),
            Outcome::BoundaryLive
        );
        assert_eq!(decided(Mode::Probe, &started()), Outcome::BoundaryAbsent);
        for code in [NOT_GRANTED, 1, 2] {
            assert_eq!(
                decided(Mode::Probe, &refused(code)),
                Outcome::RefusedOtherwise,
                "code {code}"
            );
        }
    }

    #[test]
    fn approval_mode_names_the_step_that_refused() {
        assert_eq!(
            judge_first_reply(Mode::Approval, &started()),
            FirstReply::CountFrames
        );
        assert_eq!(
            decided(Mode::Approval, &refused(UNAUTHORISED)),
            Outcome::ApprovalRefused
        );
        assert_eq!(
            decided(Mode::Approval, &refused(NOT_GRANTED)),
            Outcome::CaptureNotGranted
        );
        // The capture source's own codes; 1 is no capturable seat.
        for code in [1, 2] {
            assert_eq!(
                decided(Mode::Approval, &refused(code)),
                Outcome::CaptureFailed,
                "code {code}"
            );
        }
    }

    #[test]
    fn a_reply_that_does_not_answer_open_capture_is_no_verdict() {
        let replies = [
            BrokerEvent::Closed { reason: 0 },
            BrokerEvent::Hello {
                protocol: 3,
                capabilities: Capabilities::all(),
            },
        ];
        for mode in [Mode::Approval, Mode::Probe] {
            for reply in &replies {
                assert_eq!(decided(mode, reply), Outcome::NoVerdict, "{reply:?}");
            }
        }
    }

    #[test]
    fn streaming_needs_frames_and_a_keyframe() {
        let stream = |frames, keyframes| Stream {
            frames,
            bytes: frames * 1_000,
            keyframes,
        };
        assert_eq!(judge_frames(&stream(4, 1)), Outcome::Streaming);
        assert_eq!(
            judge_frames(&stream(4, 0)),
            Outcome::NotStreaming,
            "a stream no decoder can start"
        );
        assert_eq!(judge_frames(&stream(0, 0)), Outcome::NotStreaming);
    }

    /// The status alone has to say which mode ran and what happened, so no two
    /// outcomes share one -- except the two passes, which are both 0.
    #[test]
    fn every_outcome_has_its_own_status_except_the_two_passes() {
        let passes = [Outcome::Streaming, Outcome::BoundaryLive];
        for outcome in Outcome::ALL {
            assert_eq!(
                outcome.status() == 0,
                passes.contains(&outcome),
                "{outcome:?}"
            );
            for other in Outcome::ALL {
                let both_pass = passes.contains(&outcome) && passes.contains(&other);
                if outcome != other && !both_pass {
                    assert_ne!(outcome.status(), other.status(), "{outcome:?}, {other:?}");
                }
            }
        }
    }

    #[test]
    fn the_summary_names_the_mode_and_what_backs_the_outcome() {
        let refusal = Report {
            refusal: Some(UNAUTHORISED),
            ..Report::new(Mode::Probe, Outcome::BoundaryLive)
        };
        assert_eq!(
            refusal.summary(),
            r#"{"mode": "probe", "outcome": "boundary_live", "code": 12}"#
        );
        let streamed = Report {
            stream: Some(Stream {
                frames: 4,
                bytes: 70_108,
                keyframes: 1,
            }),
            ..Report::new(Mode::Approval, Outcome::Streaming)
        };
        assert_eq!(
            streamed.summary(),
            r#"{"mode": "approval", "outcome": "streaming", "frames": 4, "bytes": 70108, "keyframes": 1, "streaming": true}"#
        );
        assert_eq!(
            Report::new(Mode::Approval, Outcome::Usage).summary(),
            r#"{"mode": "approval", "outcome": "usage"}"#
        );
    }
}
