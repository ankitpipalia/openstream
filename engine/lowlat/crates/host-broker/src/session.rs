//! The broker's protocol logic: turn a stream of [`ServiceRequest`]s into device
//! calls and [`BrokerEvent`]s.
//!
//! The core is [`BrokerSession`], which is entirely synchronous -- every request
//! is handled by [`BrokerSession::handle_request`] and every ready frame is
//! drained by [`BrokerSession::pump`], both returning the events to send. That
//! keeps the interesting logic (the handshake, the per-seat capability clamp,
//! the capture lifecycle) testable without timers or a socket. [`serve_connection`]
//! is the thin async wrapper that reads requests, calls the session, and writes
//! the events over the [`transport`](openstream_host_ipc::transport).
//!
//! The privileged boundary enforces the login-screen policy itself, not just the
//! service: at the greeter the broker grants keyboard and mouse (so the remote
//! user can type the OS password into the native login screen) but never
//! clipboard or gamepad, whatever the service asks for. A logout back to the
//! greeter contracts the grant the same way.

use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use openstream_host_ipc::grant::SessionGrant;
use openstream_host_ipc::lifecycle::Seat;
use openstream_host_ipc::peercred::PeerIdentity;
use openstream_host_ipc::protocol::{BrokerEvent, CaptureParams, PROTOCOL_VERSION, ServiceRequest};
use openstream_host_ipc::token::{Capabilities, NO_GRANT, SessionToken};
use openstream_host_ipc::transport::{recv_request, send_event};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::device::{FrameSource, InputSink};

/// Stable reason codes carried in [`BrokerEvent::CaptureError`] and
/// [`BrokerEvent::Closed`].
pub mod code {
    /// `CaptureError`: the service spoke an unsupported protocol version.
    pub const PROTOCOL_VERSION: u16 = 10;
    /// `CaptureError`: the service sent a request before the handshake.
    pub const PROTOCOL_VIOLATION: u16 = 11;
    /// `CaptureError`: the request named a session grant the broker did not
    /// issue, or none at all. Distinct from a protocol violation: the message
    /// was well formed, the authority behind it was not.
    pub const UNAUTHORISED: u16 = 12;
    /// `CaptureError`: the approval verified, but the session's grant does not
    /// include capture -- the operator's ceiling, the approval or the request
    /// left it out -- so the screen was not opened. Distinct from
    /// [`UNAUTHORISED`]: the authority is genuine and does not allow this.
    pub const NOT_GRANTED: u16 = 13;
    /// `Closed`: the service asked to close the capture.
    pub const CLOSED_ON_REQUEST: u16 = 0;
    /// `Closed`: the service is shutting the broker connection down.
    pub const CLOSED_ON_SHUTDOWN: u16 = 1;
    /// `Closed`: the approval the capture ran under has expired, so the
    /// broker closed it on its own and stopped honouring the session's
    /// capability. Carrying on takes a fresh approval and a fresh capability.
    pub const CLOSED_ON_EXPIRY: u16 = 2;
    /// `Closed`: a re-open was refused, and the capture it would have
    /// replaced was closed with it. Sent just before the `CaptureError` that
    /// says why the re-open was refused.
    pub const CLOSED_ON_REFUSAL: u16 = 3;
}

/// The broker's standing policy: the absolute capability ceiling it will ever
/// grant, and how often the async wrapper drains ready frames.
#[derive(Debug, Clone, Copy)]
pub struct BrokerPolicy {
    /// The most any session may ever be granted, before the per-seat clamp
    /// narrows it further. Defaults to nothing, under which every capture is
    /// refused.
    pub ceiling: Capabilities,
    /// How often [`serve_connection`] polls the source for frames. Small, for
    /// low latency; the source itself paces real frame production.
    pub frame_poll: Duration,
}

/// What the broker needs in order to believe an approval happened.
///
/// Separate from [`BrokerPolicy`] because it is a different kind of fact: the
/// policy is what this machine's operator allows, and this is who is allowed
/// to say a particular session was approved. Both are read from the root
/// broker's own configuration, which the unprivileged service cannot write.
#[derive(Clone)]
pub struct GrantAuthority {
    /// The secret this machine shares with the control plane, pinned at
    /// enrolment. Empty means no authority is configured, and then nothing is
    /// authorised -- a broker that cannot check an approval has not been given
    /// one to trust.
    key: Vec<u8>,
    /// This machine's device id. A grant addressed to another device is
    /// refused, so an approval for one host in a fleet is not an approval for
    /// all of them.
    device_id: String,
}

impl GrantAuthority {
    /// An authority with a key and this machine's identity.
    #[must_use]
    pub fn new(key: Vec<u8>, device_id: String) -> Self {
        Self { key, device_id }
    }

    /// No authority: every grant is refused.
    #[must_use]
    pub fn unconfigured() -> Self {
        Self {
            key: Vec::new(),
            device_id: String::new(),
        }
    }

    /// Whether a key and identity are present at all.
    #[must_use]
    pub fn is_configured(&self) -> bool {
        !self.key.is_empty() && !self.device_id.is_empty()
    }
}

impl std::fmt::Debug for GrantAuthority {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The key never reaches a log line.
        formatter
            .debug_struct("GrantAuthority")
            .field("device_id", &self.device_id)
            .field("configured", &self.is_configured())
            .finish_non_exhaustive()
    }
}

impl Default for BrokerPolicy {
    fn default() -> Self {
        Self {
            // Nothing, on purpose. This is the root broker's standing answer to
            // a process that has not been configured to be trusted with
            // anything, and the machine service is network-facing: if its
            // configuration is missing or unreadable, the safe reading is that
            // the operator has not granted it capture or input, not that they
            // granted it everything.
            ceiling: Capabilities::none(),
            frame_poll: Duration::from_millis(1),
        }
    }
}

/// Where the broker's unguessable grant ids come from.
///
/// A trait rather than a direct call to the CSPRNG so the state machine stays
/// deterministic under test: production draws from the OS, tests hand it a
/// known value and can then check that a *different* value is refused.
pub trait TokenSource {
    /// A fresh, unguessable grant id.
    fn next_id(&mut self) -> u128;
}

/// The production source: platform entropy.
#[derive(Debug, Default)]
pub struct SystemEntropy;

impl TokenSource for SystemEntropy {
    fn next_id(&mut self) -> u128 {
        let mut bytes = [0u8; 16];
        // A grant id that is not random is not a capability. If the platform
        // cannot produce entropy the broker must not fall back to a counter or
        // a clock -- both are what the machine service used to construct
        // itself -- so this returns the one id that is never valid and the
        // grant is refused.
        match lowlat_crypto::fill(&mut bytes) {
            Ok(()) => u128::from_be_bytes(bytes),
            Err(_) => NO_GRANT,
        }
    }
}

/// The approvals this broker is honouring, and who holds each one.
///
/// A [`SessionGrant`] authorises one session for its validity window. What the
/// broker has to decide is not "have I seen this nonce" but "is this the
/// session it was issued for, and is anyone else already running it".
///
/// The distinction matters because a legitimate host reuses its approval. The
/// lifecycle emits `StopCapture` when the peer is lost and `StartCapture` when
/// it returns, and the machine service can restart and reconnect entirely --
/// all with the same grant, because the control plane issued one per approval
/// and not one per attempt. A registry that refused the second use would break
/// reconnection, and one scoped to a single connection would refuse a restart
/// while permitting a genuine replay from a fresh connection. That combination
/// was the first thing built here and it is the worst of both.
///
/// So this lives on the server, across connections, and grants a *lease*:
///
/// * a grant nobody holds is granted, and bound to its session;
/// * the holder may present it again as often as it likes;
/// * a second, concurrent connection presenting it is refused;
/// * a grant naming a different session than the one its nonce is bound to is
///   refused, which is what stops a captured nonce being re-tagged;
/// * a lease past its expiry is forgotten, and the grant carrying it fails its
///   own expiry check anyway.
#[derive(Debug, Default)]
pub struct SessionLeases {
    entries: Vec<Lease>,
}

#[derive(Debug)]
struct Lease {
    nonce: u128,
    session_id: String,
    expires_at_ms: u64,
    /// The connection currently running this session, or `None` once it has
    /// gone. The lease outlives the connection so the nonce stays bound to its
    /// session for the rest of the window.
    holder: Option<u64>,
}

/// What [`SessionLeases::acquire`] decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseOutcome {
    /// Nobody held this approval; it is now this connection's.
    Granted,
    /// This connection already holds it, or it was free and has been taken
    /// back. A restart or a reconnect.
    Reattached,
    /// Another live connection is running this session.
    HeldElsewhere,
    /// The nonce is bound to a different session than the grant claims.
    SessionMismatch,
}

impl SessionLeases {
    /// Take or reattach to the lease for `nonce`.
    pub fn acquire(
        &mut self,
        nonce: u128,
        session_id: &str,
        expires_at_ms: u64,
        now_ms: u64,
        connection: u64,
    ) -> LeaseOutcome {
        self.entries.retain(|lease| lease.expires_at_ms >= now_ms);
        if let Some(lease) = self.entries.iter_mut().find(|lease| lease.nonce == nonce) {
            if lease.session_id != session_id {
                return LeaseOutcome::SessionMismatch;
            }
            return match lease.holder {
                Some(holder) if holder == connection => LeaseOutcome::Reattached,
                Some(_) => LeaseOutcome::HeldElsewhere,
                None => {
                    lease.holder = Some(connection);
                    LeaseOutcome::Reattached
                }
            };
        }
        self.entries.push(Lease {
            nonce,
            session_id: session_id.to_string(),
            expires_at_ms,
            holder: Some(connection),
        });
        LeaseOutcome::Granted
    }

    /// Give up whatever `connection` was holding.
    ///
    /// The entries stay: the nonce remains bound to its session until the
    /// window closes, so a later connection can reattach but a different
    /// session cannot claim the same nonce.
    pub fn release(&mut self, connection: u64) {
        for lease in &mut self.entries {
            if lease.holder == Some(connection) {
                lease.holder = None;
            }
        }
    }

    /// How many leases are being tracked. For tests and diagnostics.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether nothing is tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Wall-clock milliseconds since the epoch, for grant expiry.
///
/// A grant's window is written by the control plane in absolute time, so this
/// has to be the wall clock and not a monotonic one. A machine whose clock is
/// badly wrong will refuse valid grants -- reported as expired or not-yet-valid
/// rather than silently accepted, which is the safe direction.
fn system_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

/// Parse an operator-configured capability ceiling.
///
/// Comma-separated names: `capture,keyboard,mouse,gamepad,clipboard`, or
/// `all`, or `none`. An unrecognised name is refused rather than ignored --
/// silently dropping a misspelled capability would hand the operator a ceiling
/// they did not write, and the failure they would notice is the one where it is
/// *narrower* than intended, not wider.
///
/// A ceiling without `capture` refuses every session, because opening a
/// capture is using it: `keyboard,mouse` alone allows nothing.
///
/// This is read from the root broker's own environment, which is set by its
/// systemd unit. The machine service runs as a different, unprivileged user and
/// cannot write it -- which is the whole point: the ceiling has to come from
/// somewhere the network-facing process cannot reach.
pub fn parse_ceiling(spec: &str) -> Result<Capabilities, String> {
    let spec = spec.trim();
    if spec.is_empty() || spec.eq_ignore_ascii_case("none") {
        return Ok(Capabilities::none());
    }
    if spec.eq_ignore_ascii_case("all") {
        return Ok(Capabilities::all());
    }
    let mut ceiling = Capabilities::none();
    for name in spec.split(',') {
        let name = name.trim();
        if name.is_empty() {
            continue;
        }
        let capability = match name.to_ascii_lowercase().as_str() {
            "capture" => Capabilities::CAPTURE,
            "keyboard" => Capabilities::KEYBOARD,
            "mouse" => Capabilities::MOUSE,
            "gamepad" => Capabilities::GAMEPAD,
            "clipboard" => Capabilities::CLIPBOARD,
            other => return Err(format!("unknown capability {other:?}")),
        };
        ceiling = ceiling.with(capability);
    }
    Ok(ceiling)
}

/// The capabilities a seat can ever expose, regardless of what was requested.
/// This is the privileged half of the login-screen policy: the greeter allows
/// exactly enough to log in and nothing that would leak across the trust
/// boundary of an unauthenticated screen.
fn seat_ceiling(seat: Seat) -> Capabilities {
    match seat {
        // Keyboard and mouse so the remote user can type the OS password into
        // the native greeter; never clipboard or gamepad on the login screen.
        Seat::Greeter => Capabilities::CAPTURE
            .with(Capabilities::KEYBOARD)
            .with(Capabilities::MOUSE),
        // Nothing to interact with between sessions.
        Seat::Empty => Capabilities::CAPTURE,
        // A logged-in user's own session: whatever policy and the request allow.
        Seat::User => Capabilities::all(),
    }
}

/// The capabilities actually granted: the request, narrowed to the broker's
/// ceiling and then to what the current seat may expose.
fn effective_grant(requested: Capabilities, ceiling: Capabilities, seat: Seat) -> Capabilities {
    requested.clamped_to(ceiling).clamped_to(seat_ceiling(seat))
}

/// Which narrowing step left capture out of a session's grant, worded for the
/// operator reading the refusal: the usual cause is a setting they can change.
fn why_no_capture(
    ceiling: Capabilities,
    approved: Capabilities,
    requested: Capabilities,
) -> &'static str {
    if !ceiling.contains(Capabilities::CAPTURE) {
        "the operator's ceiling (OPENSTREAM_BROKER_CEILING) does not include capture"
    } else if !approved.contains(Capabilities::CAPTURE) {
        "the session's approval does not include capture"
    } else if !requested.contains(Capabilities::CAPTURE) {
        "the service did not ask for capture"
    } else {
        "the seat does not allow capture"
    }
}

/// Why an `OpenCapture` was refused: the code and message the service is
/// sent.
///
/// A type of its own so a refusal cannot be confused with a device failure.
/// Both reach the service as a `CaptureError`, but only a refusal says the
/// connection is not entitled to what it asked for, and only a refusal tears
/// down what the connection was already running.
#[derive(Debug)]
struct Refusal {
    code: u16,
    message: String,
}

impl Refusal {
    fn new(code: u16, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

/// The synchronous broker state machine for one service connection.
pub struct BrokerSession {
    policy: BrokerPolicy,
    handshaken: bool,
    done: bool,
    capturing: bool,
    /// The capabilities the service last requested, kept so a seat change can
    /// re-derive the grant without another request.
    requested: Capabilities,
    /// The capabilities currently granted (after the ceiling and seat clamp).
    granted: Capabilities,
    /// The seat currently being captured.
    seat: Seat,
    /// The grant this connection is operating under, once one has been issued.
    ///
    /// The broker mints it; the service presents it back. An id the broker did
    /// not mint is refused, which is what stops a compromised service from
    /// naming a session it was never approved for.
    grant: Option<SessionToken>,
    /// Where grant ids come from.
    tokens: Box<dyn TokenSource + Send>,
    /// Who may say a session was approved, and which machine this is.
    authority: GrantAuthority,
    /// The server's lease registry, shared across connections so a reconnect
    /// can reattach and a concurrent connection cannot.
    leases: Arc<Mutex<SessionLeases>>,
    /// This connection's identity within that registry.
    connection: u64,
    /// What the verified approval allowed. A ceiling that survives a seat
    /// switch, so logging in cannot widen a session past its approval.
    approved_capabilities: Capabilities,
    /// The approved session this connection is serving, once a grant has been
    /// verified. A token is bound to it, so a capability cannot outlive the
    /// approval that produced it.
    session_id: Option<String>,
    /// When the approval the capability was last issued or re-affirmed under
    /// stops being valid, in wall-clock milliseconds. `None` while no
    /// capability is held.
    ///
    /// An approval is verified when a capture is opened, but the connection
    /// can stay up long after that. This bounds everything the capability
    /// does in the meantime -- streaming, input, seat switches -- by the same
    /// window, and the first frame poll or request after it closes the
    /// capture and revokes the capability.
    approval_expires_at_ms: Option<u64>,
    /// Supplies "now" for expiry checks. A field so a test can move the clock
    /// without sleeping, and so the production value is named in one place.
    now_ms: Box<dyn FnMut() -> u64 + Send>,
}

impl Drop for BrokerSession {
    fn drop(&mut self) {
        // Give the lease back so a reconnect can take it. The entry itself
        // stays until its window closes, which is what keeps the nonce bound
        // to this session in the meantime.
        self.leases
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .release(self.connection);
    }
}

impl std::fmt::Debug for BrokerSession {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The grant id is deliberately not printed: it is a bearer capability,
        // and a debug line is a log line. Whether one exists is enough.
        formatter
            .debug_struct("BrokerSession")
            .field("policy", &self.policy)
            .field("handshaken", &self.handshaken)
            .field("done", &self.done)
            .field("capturing", &self.capturing)
            .field("requested", &self.requested)
            .field("granted", &self.granted)
            .field("seat", &self.seat)
            .field("granted_session", &self.grant.is_some())
            .field("authority", &self.authority)
            .field("approved_session", &self.session_id)
            .field("approval_expires_at_ms", &self.approval_expires_at_ms)
            .finish_non_exhaustive()
    }
}

impl BrokerSession {
    /// A fresh session that has not yet completed the handshake.
    #[must_use]
    pub fn new(policy: BrokerPolicy) -> Self {
        Self::with_authority(policy, GrantAuthority::unconfigured())
    }

    /// A fresh session that will verify approvals against `authority`.
    #[must_use]
    pub fn with_authority(policy: BrokerPolicy, authority: GrantAuthority) -> Self {
        Self::with_parts(
            policy,
            authority,
            Arc::new(Mutex::new(SessionLeases::default())),
            0,
            Box::new(SystemEntropy),
            Box::new(system_now_ms),
        )
    }

    /// A session sharing `leases` with the rest of the server.
    ///
    /// `connection` identifies this one within the registry, so a lease can be
    /// reattached by the holder and refused to anybody else.
    #[must_use]
    pub fn with_leases(
        policy: BrokerPolicy,
        authority: GrantAuthority,
        leases: Arc<Mutex<SessionLeases>>,
        connection: u64,
    ) -> Self {
        Self::with_parts(
            policy,
            authority,
            leases,
            connection,
            Box::new(SystemEntropy),
            Box::new(system_now_ms),
        )
    }

    /// A fresh session with every collaborator supplied.
    ///
    /// Production uses [`SystemEntropy`] and the system clock; a test supplies
    /// a known id, so it can check both that the issued capability is accepted
    /// and that any other id is not, and a movable clock, so expiry can be
    /// tested without sleeping.
    #[must_use]
    pub fn with_parts(
        policy: BrokerPolicy,
        authority: GrantAuthority,
        leases: Arc<Mutex<SessionLeases>>,
        connection: u64,
        tokens: Box<dyn TokenSource + Send>,
        now_ms: Box<dyn FnMut() -> u64 + Send>,
    ) -> Self {
        Self {
            policy,
            handshaken: false,
            done: false,
            capturing: false,
            requested: Capabilities::none(),
            granted: Capabilities::none(),
            seat: Seat::Empty,
            grant: None,
            tokens,
            authority,
            leases,
            connection,
            approved_capabilities: Capabilities::none(),
            session_id: None,
            approval_expires_at_ms: None,
            now_ms,
        }
    }

    /// The approved session this connection is serving, if a grant has been
    /// verified.
    #[must_use]
    pub fn approved_session(&self) -> Option<&str> {
        self.session_id.as_deref()
    }

    /// Verify an encoded approval, or say why it is refused.
    ///
    /// Everything fails closed. An unconfigured authority refuses every grant
    /// rather than waving them through, because a broker that cannot check an
    /// approval has not been given one to trust.
    ///
    /// The message returned is deliberately the same shape for every cause:
    /// the reason is logged here, where an operator can see it, and not handed
    /// back to a caller that might be the thing being refused.
    fn verify_approval(&mut self, encoded: &[u8]) -> Result<SessionGrant, String> {
        if !self.authority.is_configured() {
            eprintln!(
                "openstream-host-broker: refusing a session; no grant authority is configured"
            );
            return Err("no session approval could be verified".into());
        }
        let now = (self.now_ms)();
        let approved = SessionGrant::decode_and_verify(
            encoded,
            &self.authority.key,
            now,
            &self.authority.device_id,
        )
        .map_err(|error| {
            eprintln!("openstream-host-broker: refusing a session; {error}");
            "no session approval could be verified".to_string()
        })?;
        // A grant authorises a session, not a single request. The holder may
        // present it again -- a capture restart after the peer was lost, or a
        // reconnect after the service died -- but a second live connection may
        // not, and a nonce may not be re-tagged onto a different session.
        let outcome = self
            .leases
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .acquire(
                approved.nonce,
                &approved.session_id,
                approved.expires_at_ms,
                now,
                self.connection,
            );
        match outcome {
            LeaseOutcome::Granted | LeaseOutcome::Reattached => Ok(approved),
            LeaseOutcome::HeldElsewhere => {
                eprintln!(
                    "openstream-host-broker: refusing a session; this approval is already \
                     running on another connection"
                );
                Err("no session approval could be verified".into())
            }
            LeaseOutcome::SessionMismatch => {
                eprintln!(
                    "openstream-host-broker: refusing a session; this approval's nonce belongs \
                     to a different session"
                );
                Err("no session approval could be verified".into())
            }
        }
    }

    /// Whether `token_id` is the grant this broker issued to this connection.
    ///
    /// Fails closed in both directions: before a grant exists nothing is
    /// authorised, and [`NO_GRANT`] never matches even if a caller managed to
    /// store it.
    fn authorised(&self, token_id: u128) -> bool {
        token_id != NO_GRANT && self.grant.is_some_and(|grant| grant.id() == token_id)
    }

    /// Decide whether an `OpenCapture` may go ahead. When it may, the
    /// connection is bound to the approval and the capability it will run
    /// under is returned. When it may not, the [`Refusal`] says why, and
    /// [`Self::refuse_open`] deals with whatever was already running.
    fn authorise_open(
        &mut self,
        token_id: u128,
        approval: &[u8],
        requested: Capabilities,
        params: CaptureParams,
    ) -> Result<SessionToken, Refusal> {
        // Either "issue me a capability" or "here is the one you
        // issued". Anything else is a service naming a capability it
        // was not given.
        if token_id != NO_GRANT && !self.authorised(token_id) {
            return Err(Refusal::new(code::UNAUTHORISED, "unknown session grant"));
        }
        // The approval is checked on every OpenCapture, including one
        // that presents an already-issued capability: a re-open is a
        // fresh claim about what the peer may do, and a capability
        // whose approval has since expired must not keep working.
        let approved = self
            .verify_approval(approval)
            .map_err(|message| Refusal::new(code::UNAUTHORISED, message))?;
        // One connection serves one approved session. A second
        // approval naming a different session on the same connection
        // would let a service collect capabilities across approvals.
        if let Some(existing) = &self.session_id
            && existing != &approved.session_id
        {
            return Err(Refusal::new(
                code::UNAUTHORISED,
                "this connection is serving a different session",
            ));
        }

        // Four ceilings, narrowest wins: what the operator allows on
        // this machine, what the seat can ever expose, what the
        // approval actually granted, and what the service asked for.
        let ceiling = effective_grant(approved.capabilities, self.policy.ceiling, params.seat);
        let granted = requested.clamped_to(ceiling);
        // Opening a capture is using the capture capability: what
        // leaves here is the screen. So a grant without it is refused
        // before the source is opened, the session bound or a
        // capability issued. This used to compute the grant and then
        // open the source regardless, so a broker whose operator had
        // granted nothing -- the default, with no ceiling set --
        // streamed the screen to any approved session.
        if !granted.contains(Capabilities::CAPTURE) {
            let reason = why_no_capture(self.policy.ceiling, approved.capabilities, requested);
            eprintln!("openstream-host-broker: refusing capture; {reason}");
            return Err(Refusal::new(
                code::NOT_GRANTED,
                format!("capture is not granted: {reason}"),
            ));
        }
        self.session_id = Some(approved.session_id.clone());
        let grant = match self.grant {
            Some(existing) => existing,
            None => {
                let id = self.tokens.next_id();
                if id == NO_GRANT {
                    return Err(Refusal::new(
                        code::UNAUTHORISED,
                        "could not issue a session grant",
                    ));
                }
                let issued = SessionToken::grant(id, requested, ceiling);
                self.grant = Some(issued);
                issued
            }
        };
        self.requested = requested;
        self.approved_capabilities = approved.capabilities;
        // The capability runs under the approval it was last opened with, so
        // that approval's window is the one enforced from here on. A re-open
        // under a later approval for the same session moves the end out; one
        // under a shorter approval brings it in.
        self.approval_expires_at_ms = Some(approved.expires_at_ms);
        self.seat = params.seat;
        self.granted = granted;
        Ok(grant)
    }

    /// Answer a refused `OpenCapture`: close whatever this connection was
    /// running, revoke its capability, and report the refusal.
    ///
    /// Tearing down is deliberate. A re-open replaces the running capture and
    /// re-asserts the authority behind it, and every refusal here is a failure
    /// of that authority: an approval that has expired, a forged or
    /// misaddressed one, one for a different session, a capability the broker
    /// never issued, or a grant without capture. Leaving the earlier capture
    /// up would keep the screen streaming, and the capability injecting, on
    /// the strength of an earlier claim the connection has just failed to
    /// repeat -- and, where the approval has expired, past the end of the
    /// approval itself.
    ///
    /// It costs a legitimate service nothing it would have kept. Only this
    /// connection's own peer can send a request on it, so a refusal cannot be
    /// used to stop anybody else's capture, and the machine service ends its
    /// session on any `CaptureError` anyway. The connection stays bound to its
    /// session and its lease is untouched, so the holder may still open again
    /// with `NO_GRANT` and a valid approval, and is issued a new capability.
    ///
    /// A device failure is not a refusal and does not come here: the approval
    /// still stands, so its capability is kept.
    fn refuse_open<F: FrameSource>(
        &mut self,
        refusal: Refusal,
        frames: &mut F,
    ) -> Vec<BrokerEvent> {
        if self.capturing {
            eprintln!(
                "openstream-host-broker: closing the running capture; its re-open was refused"
            );
        }
        let mut events: Vec<BrokerEvent> = self
            .revoke(frames, code::CLOSED_ON_REFUSAL)
            .into_iter()
            .collect();
        events.push(BrokerEvent::CaptureError {
            code: refusal.code,
            message: refusal.message,
        });
        events
    }

    /// Once the approval the capability runs under has expired, close the
    /// capture and revoke the capability. Returns the `Closed` to send when a
    /// capture was running.
    ///
    /// The boundary is the one [`SessionGrant::decode_and_verify`] uses: an
    /// approval is good up to and including its `expires_at_ms`, so the
    /// capability is honoured for exactly as long as its approval would still
    /// verify. Only the end of the window is checked here. The start was
    /// checked when the approval was verified, and a wall clock stepped back
    /// since then does not make that approval any less genuine.
    fn expire_lapsed_approval<F: FrameSource>(&mut self, frames: &mut F) -> Option<BrokerEvent> {
        let expires_at_ms = self.approval_expires_at_ms?;
        if (self.now_ms)() <= expires_at_ms {
            return None;
        }
        eprintln!(
            "openstream-host-broker: the session's approval has expired; closing its capture and \
             revoking its capability"
        );
        self.revoke(frames, code::CLOSED_ON_EXPIRY)
    }

    /// Close the capture if one is running, and stop honouring the
    /// capability. Returns `Closed { reason }` when there was a capture to
    /// close, and nothing otherwise.
    ///
    /// The session binding and the server's lease stay. The connection still
    /// serves only the session it was approved for, and the holder may still
    /// present a valid approval for that session, which is how it is issued a
    /// new capability; the lease keeps any other connection from doing the
    /// same in the meantime.
    fn revoke<F: FrameSource>(&mut self, frames: &mut F, reason: u16) -> Option<BrokerEvent> {
        let was_capturing = self.capturing;
        if was_capturing {
            frames.close();
        }
        self.capturing = false;
        self.grant = None;
        self.granted = Capabilities::none();
        self.approved_capabilities = Capabilities::none();
        self.approval_expires_at_ms = None;
        was_capturing.then_some(BrokerEvent::Closed { reason })
    }

    /// Whether the connection should be closed (shutdown, or a fatal protocol
    /// error). The async wrapper checks this after each request.
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// The capabilities currently granted to the session.
    #[must_use]
    pub fn granted(&self) -> Capabilities {
        self.granted
    }

    /// Handle one request, returning the events to send in response.
    pub fn handle_request<F, I>(
        &mut self,
        request: ServiceRequest,
        frames: &mut F,
        input: &mut I,
    ) -> Vec<BrokerEvent>
    where
        F: FrameSource,
        I: InputSink,
    {
        if !self.handshaken {
            return self.handle_handshake(request);
        }
        // The approval's window is enforced before the request is looked at,
        // so nothing is done under an approval that has run out. By the time a
        // request is dispatched, an expired capture has been closed and its
        // capability revoked, and the request is judged on what is left: input
        // under the old capability is dropped, a switch is refused, and a
        // re-open has to ask afresh, with `NO_GRANT` and a valid approval.
        let mut events: Vec<BrokerEvent> =
            self.expire_lapsed_approval(frames).into_iter().collect();
        events.extend(self.dispatch(request, frames, input));
        events
    }

    /// Act on one request from a connection that has completed its handshake.
    fn dispatch<F, I>(
        &mut self,
        request: ServiceRequest,
        frames: &mut F,
        input: &mut I,
    ) -> Vec<BrokerEvent>
    where
        F: FrameSource,
        I: InputSink,
    {
        match request {
            // A second Hello after the handshake is a no-op, not a restart.
            ServiceRequest::Hello { .. } => Vec::new(),
            ServiceRequest::OpenCapture {
                token_id,
                grant: approval,
                requested,
                params,
            } => {
                let grant = match self.authorise_open(token_id, &approval, requested, params) {
                    Ok(grant) => grant,
                    Err(refusal) => return self.refuse_open(refusal, frames),
                };
                match frames.open(params) {
                    Ok(opened) => {
                        self.capturing = true;
                        vec![BrokerEvent::CaptureStarted {
                            token_id: grant.id(),
                            seat: params.seat,
                            kind: params.kind,
                            width: opened.width,
                            height: opened.height,
                            granted: self.granted,
                        }]
                    }
                    // A device failure, not a refusal: the approval stands, so
                    // the capability is kept and only the capture is down.
                    Err(failure) => {
                        self.capturing = false;
                        vec![BrokerEvent::CaptureError {
                            code: failure.code,
                            message: failure.message,
                        }]
                    }
                }
            }
            ServiceRequest::SwitchCapture {
                token_id,
                seat,
                kind,
            } => {
                if !self.authorised(token_id) {
                    return vec![BrokerEvent::CaptureError {
                        code: code::UNAUTHORISED,
                        message: "unknown session grant".into(),
                    }];
                }
                self.seat = seat;
                // Re-derive for the new seat: logging in can widen the grant,
                // logging out narrows it (dropping clipboard, say) at once.
                // The approval stays a ceiling across the switch -- a login
                // must not hand a session more than it was approved for.
                let ceiling =
                    effective_grant(self.approved_capabilities, self.policy.ceiling, seat);
                self.granted = self.requested.clamped_to(ceiling);
                match frames.switch(seat, kind) {
                    Ok(opened) => vec![BrokerEvent::CaptureStarted {
                        token_id,
                        seat,
                        kind,
                        width: opened.width,
                        height: opened.height,
                        granted: self.granted,
                    }],
                    Err(failure) => vec![BrokerEvent::CaptureError {
                        code: failure.code,
                        message: failure.message,
                    }],
                }
            }
            ServiceRequest::SetBitrate { kbps } => {
                frames.set_bitrate(kbps);
                Vec::new()
            }
            ServiceRequest::RequestKeyframe => {
                frames.request_keyframe();
                Vec::new()
            }
            ServiceRequest::CloseCapture => {
                frames.close();
                self.capturing = false;
                vec![BrokerEvent::Closed {
                    reason: code::CLOSED_ON_REQUEST,
                }]
            }
            ServiceRequest::Input { token_id, payload } => {
                // Injection is the request that actually moves the operator's
                // devices, so it is checked first and silently drops rather
                // than reporting: a caller probing ids should learn nothing
                // from the difference between a wrong id and an empty grant.
                if !self.authorised(token_id) {
                    return Vec::new();
                }
                // The sink re-checks each event against the grant; an empty
                // grant injects nothing.
                input.inject(&payload, self.granted);
                Vec::new()
            }
            ServiceRequest::Shutdown => {
                frames.close();
                self.capturing = false;
                self.done = true;
                Vec::new()
            }
        }
    }

    fn handle_handshake(&mut self, request: ServiceRequest) -> Vec<BrokerEvent> {
        match request {
            ServiceRequest::Hello { protocol } if protocol == PROTOCOL_VERSION => {
                self.handshaken = true;
                vec![BrokerEvent::Hello {
                    protocol: PROTOCOL_VERSION,
                    capabilities: self.policy.ceiling,
                }]
            }
            ServiceRequest::Hello { .. } => {
                self.done = true;
                vec![BrokerEvent::CaptureError {
                    code: code::PROTOCOL_VERSION,
                    message: "unsupported protocol version".to_string(),
                }]
            }
            _ => {
                self.done = true;
                vec![BrokerEvent::CaptureError {
                    code: code::PROTOCOL_VIOLATION,
                    message: "expected Hello before any other request".to_string(),
                }]
            }
        }
    }

    /// Drain every ready frame and rumble event from the devices while a capture
    /// is open, oldest first.
    ///
    /// Once the approval has expired this closes the capture instead, and
    /// returns only the `Closed` that says so.
    pub fn pump<F, I>(&mut self, frames: &mut F, input: &mut I) -> Vec<BrokerEvent>
    where
        F: FrameSource,
        I: InputSink,
    {
        // Checked here as well as before each request, because a capture
        // streams without any: a service that opened one and then went quiet
        // would otherwise keep the screen on the wire for as long as the
        // connection stayed up.
        if let Some(closed) = self.expire_lapsed_approval(frames) {
            return vec![closed];
        }
        let mut events = Vec::new();
        // An open sets `capturing` only under a grant that includes capture.
        // Checked again here, where frames leave, so that no later path that
        // sets it can put the screen on the wire without that capability.
        if !self.capturing || !self.granted.contains(Capabilities::CAPTURE) {
            return events;
        }
        while let Some(frame) = frames.next_frame() {
            events.push(BrokerEvent::Frame {
                sequence: frame.sequence,
                timestamp_us: frame.timestamp_us,
                keyframe: frame.keyframe,
                data: frame.data,
            });
        }
        while let Some(rumble) = input.take_rumble() {
            events.push(BrokerEvent::Rumble {
                device_id: rumble.device_id,
                strong: rumble.strong,
                weak: rumble.weak,
            });
        }
        events
    }
}

/// Serve one authenticated service connection to completion.
///
/// `peer` is the already-verified identity of the connected service (the caller
/// authorises it with [`peercred`](openstream_host_ipc::peercred) before calling
/// this); it is accepted here so the audit line and any per-peer policy have it.
/// The loop reads requests, runs them through a [`BrokerSession`], and writes the
/// resulting events, draining frames on the policy's poll tick in between.
///
/// # Errors
/// Returns an I/O error if the transport fails. A clean EOF (the service closed
/// the socket) returns `Ok(())`.
/// Everything a connection needs beyond its own socket.
///
/// A struct rather than four more parameters: `serve_connection` already takes
/// a reader, a writer, a peer and two device sinks, and a positional list that
/// long is one transposition away from serving a connection under another
/// one's lease.
#[derive(Debug)]
pub struct ConnectionContext {
    /// The operator's standing capability ceiling for this machine.
    pub policy: BrokerPolicy,
    /// Who may say a session was approved.
    pub authority: GrantAuthority,
    /// The server's lease registry, shared by every connection.
    pub leases: Arc<Mutex<SessionLeases>>,
    /// This connection's identity within that registry.
    pub connection: u64,
}

pub async fn serve_connection<R, W, F, I>(
    reader: &mut R,
    writer: &mut W,
    peer: PeerIdentity,
    context: ConnectionContext,
    frames: &mut F,
    input: &mut I,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    F: FrameSource,
    I: InputSink,
{
    let _ = peer;
    let ConnectionContext {
        policy,
        authority,
        leases,
        connection,
    } = context;
    let mut session = BrokerSession::with_leases(policy, authority, leases, connection);
    let mut tick = tokio::time::interval(policy.frame_poll);
    loop {
        tokio::select! {
            request = recv_request(reader) => {
                let request = match request {
                    Ok(request) => request,
                    // A clean EOF is the service disconnecting, not an error.
                    Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => break,
                    Err(error) => return Err(error),
                };
                for event in session.handle_request(request, frames, input) {
                    send_event(writer, &event).await?;
                }
                if session.is_done() {
                    break;
                }
            }
            _ = tick.tick() => {
                for event in session.pump(frames, input) {
                    send_event(writer, &event).await?;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::EncodedFrame;
    use crate::device::fakes::{FakeFrameSource, FakeInputSink};
    use openstream_host_ipc::lifecycle::CaptureKind;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn params(seat: Seat) -> CaptureParams {
        CaptureParams {
            seat,
            kind: CaptureKind::Scanout,
            width: 1920,
            height: 1080,
            fps: 60,
            bitrate_kbps: 8_000,
        }
    }

    /// The id the test token source hands out, so a test can tell the grant
    /// the broker issued apart from one a caller invented.
    const TEST_GRANT: u128 = 0x5ec0_0de5_ec00_de5e_c00d_e5ec_00de;

    /// The enrolment secret the tests share with their pretend control plane.
    const TEST_KEY: &[u8] = b"the secret this machine shares with the control plane";
    const TEST_DEVICE: &str = "this-machine";
    /// A fixed "now" inside every test approval's window.
    const TEST_NOW_MS: u64 = 10_000;
    /// When every test approval built from [`approval`] expires.
    const TEST_EXPIRES_MS: u64 = 60_000;

    /// A token source with a known id.
    struct FixedToken(u128);

    impl TokenSource for FixedToken {
        fn next_id(&mut self) -> u128 {
            self.0
        }
    }

    /// A token source that hands out a new id every time, so a test can tell
    /// a re-issued capability from the one it replaced.
    struct CountingTokens(u128);

    impl TokenSource for CountingTokens {
        fn next_id(&mut self) -> u128 {
            self.0 += 1;
            self.0
        }
    }

    /// A wall clock the test moves, so expiry is tested without sleeping.
    /// The session reads it through the `now_ms` it was built with; the test
    /// keeps this handle and sets it.
    struct TestClock(Arc<AtomicU64>);

    impl TestClock {
        fn at(now_ms: u64) -> Self {
            Self(Arc::new(AtomicU64::new(now_ms)))
        }

        fn set(&self, now_ms: u64) {
            self.0.store(now_ms, Ordering::SeqCst);
        }

        /// The `now_ms` to build a session with.
        fn source(&self) -> Box<dyn FnMut() -> u64 + Send> {
            let shared = Arc::clone(&self.0);
            Box::new(move || shared.load(Ordering::SeqCst))
        }
    }

    fn authority() -> GrantAuthority {
        GrantAuthority::new(TEST_KEY.to_vec(), TEST_DEVICE.to_string())
    }

    /// An approval from the pretend control plane, for `capabilities`.
    fn approval(capabilities: Capabilities) -> SessionGrant {
        SessionGrant {
            session_id: "session-1".into(),
            requester_device_id: "the-peer".into(),
            target_device_id: TEST_DEVICE.into(),
            capabilities,
            issued_at_ms: 0,
            expires_at_ms: TEST_EXPIRES_MS,
            nonce: 1,
        }
    }

    /// Encode an approval as the machine service would relay it.
    fn relayed(grant: &SessionGrant) -> Vec<u8> {
        grant.encode(TEST_KEY)
    }

    /// An approval valid around the real clock.
    ///
    /// `serve_connection` builds its own session and therefore uses the system
    /// clock, not the fixed one the unit tests inject, so an approval written
    /// in small absolute numbers is already decades expired there.
    fn approval_now(capabilities: Capabilities) -> SessionGrant {
        let now = system_now_ms();
        SessionGrant {
            issued_at_ms: now.saturating_sub(60_000),
            expires_at_ms: now.saturating_add(60_000),
            ..approval(capabilities)
        }
    }

    /// A policy that allows everything, so the seat and the approval are what
    /// the tests observe. The *default* policy allows nothing; that is covered
    /// on its own in `a_default_policy_grants_nothing`.
    fn permissive() -> BrokerPolicy {
        BrokerPolicy {
            ceiling: Capabilities::all(),
            ..BrokerPolicy::default()
        }
    }

    fn session_with(policy: BrokerPolicy, authority: GrantAuthority) -> BrokerSession {
        session_on(
            policy,
            authority,
            Arc::new(Mutex::new(SessionLeases::default())),
            0,
        )
    }

    /// A session sharing a lease registry, so a test can model two
    /// connections to the same broker.
    fn session_on(
        policy: BrokerPolicy,
        authority: GrantAuthority,
        leases: Arc<Mutex<SessionLeases>>,
        connection: u64,
    ) -> BrokerSession {
        handshake(BrokerSession::with_parts(
            policy,
            authority,
            leases,
            connection,
            Box::new(FixedToken(TEST_GRANT)),
            Box::new(|| TEST_NOW_MS),
        ))
    }

    /// Complete the handshake, as every service does before anything else.
    fn handshake(mut session: BrokerSession) -> BrokerSession {
        let mut frames = FakeFrameSource::default();
        let mut input = FakeInputSink::default();
        session.handle_request(
            ServiceRequest::Hello {
                protocol: PROTOCOL_VERSION,
            },
            &mut frames,
            &mut input,
        );
        session
    }

    /// Open a capture under `grant` and return the capability the broker
    /// issued, or the events if it refused.
    fn open(
        session: &mut BrokerSession,
        frames: &mut FakeFrameSource,
        input: &mut FakeInputSink,
        grant: &SessionGrant,
        requested: Capabilities,
        seat: Seat,
    ) -> Vec<BrokerEvent> {
        session.handle_request(
            ServiceRequest::OpenCapture {
                token_id: NO_GRANT,
                grant: relayed(grant),
                requested,
                params: params(seat),
            },
            frames,
            input,
        )
    }

    /// Open a capture and return the issued capability id, failing the test if
    /// the broker refused.
    fn open_and_take_grant(
        session: &mut BrokerSession,
        frames: &mut FakeFrameSource,
        input: &mut FakeInputSink,
        requested: Capabilities,
        seat: Seat,
    ) -> u128 {
        let events = open(
            session,
            frames,
            input,
            &approval(Capabilities::all()),
            requested,
            seat,
        );
        match events.as_slice() {
            [BrokerEvent::CaptureStarted { token_id, .. }] => *token_id,
            other => panic!("expected CaptureStarted, got {other:?}"),
        }
    }

    /// A session that has completed its handshake, plus fresh fakes.
    ///
    /// `session_on` performs the handshake, so this does not repeat it: a
    /// second `Hello` is a documented no-op and asserting on its (empty)
    /// response fails.
    fn handshaken() -> (BrokerSession, FakeFrameSource, FakeInputSink) {
        (
            session_with(permissive(), authority()),
            FakeFrameSource::default(),
            FakeInputSink::default(),
        )
    }

    /// `handshaken`, but reading the time from `clock` and drawing its
    /// capability ids from `tokens`.
    fn handshaken_at(
        clock: &TestClock,
        tokens: Box<dyn TokenSource + Send>,
    ) -> (BrokerSession, FakeFrameSource, FakeInputSink) {
        let session = handshake(BrokerSession::with_parts(
            permissive(),
            authority(),
            Arc::new(Mutex::new(SessionLeases::default())),
            0,
            tokens,
            clock.source(),
        ));
        (
            session,
            FakeFrameSource::default(),
            FakeInputSink::default(),
        )
    }

    /// A one-byte frame for the fake source to hand out.
    fn frame(sequence: u32) -> EncodedFrame {
        EncodedFrame {
            sequence,
            timestamp_us: 0,
            keyframe: sequence == 0,
            data: vec![1],
        }
    }

    /// Send one input payload under `token_id`, returning what the broker
    /// answered.
    fn inject(
        session: &mut BrokerSession,
        frames: &mut FakeFrameSource,
        input: &mut FakeInputSink,
        token_id: u128,
    ) -> Vec<BrokerEvent> {
        session.handle_request(
            ServiceRequest::Input {
                token_id,
                payload: vec![1, 2, 3],
            },
            frames,
            input,
        )
    }

    #[test]
    fn a_request_before_the_handshake_is_a_fatal_violation() {
        let mut session = BrokerSession::new(BrokerPolicy::default());
        let mut frames = FakeFrameSource::default();
        let mut input = FakeInputSink::default();
        let events =
            session.handle_request(ServiceRequest::RequestKeyframe, &mut frames, &mut input);
        assert!(matches!(
            events.as_slice(),
            [BrokerEvent::CaptureError {
                code: code::PROTOCOL_VIOLATION,
                ..
            }]
        ));
        assert!(session.is_done());
    }

    #[test]
    fn a_version_mismatch_is_refused() {
        let mut session = BrokerSession::new(BrokerPolicy::default());
        let mut frames = FakeFrameSource::default();
        let mut input = FakeInputSink::default();
        let events = session.handle_request(
            ServiceRequest::Hello { protocol: 999 },
            &mut frames,
            &mut input,
        );
        assert!(matches!(
            events.as_slice(),
            [BrokerEvent::CaptureError {
                code: code::PROTOCOL_VERSION,
                ..
            }]
        ));
        assert!(session.is_done());
    }

    #[test]
    fn the_greeter_never_grants_clipboard_even_when_requested() {
        let (mut session, mut frames, mut input) = handshaken();
        let events = session.handle_request(
            ServiceRequest::OpenCapture {
                token_id: NO_GRANT,
                grant: relayed(&approval(Capabilities::all())),
                // Ask for everything.
                requested: Capabilities::all(),
                params: params(Seat::Greeter),
            },
            &mut frames,
            &mut input,
        );
        let granted = match events.as_slice() {
            [BrokerEvent::CaptureStarted { granted, .. }] => *granted,
            other => panic!("expected CaptureStarted, got {other:?}"),
        };
        // Keyboard and mouse for password entry; capture to see the screen.
        assert!(granted.contains(Capabilities::CAPTURE));
        assert!(granted.contains(Capabilities::KEYBOARD));
        assert!(granted.contains(Capabilities::MOUSE));
        // But nothing sensitive on the login screen.
        assert!(!granted.contains(Capabilities::CLIPBOARD));
        assert!(!granted.contains(Capabilities::GAMEPAD));
    }

    /// The gap the broker-issued capability left: asking for a fresh one.
    ///
    /// `token_id: NO_GRANT` used to be answered with a valid capability
    /// bounded only by the machine's static ceiling, with nothing in the
    /// exchange saying anyone had approved the session. Now an approval is
    /// required, and one nobody can vouch for is refused.
    #[test]
    fn a_session_with_no_approval_is_refused() {
        let (mut session, mut frames, mut input) = handshaken();
        let events = session.handle_request(
            ServiceRequest::OpenCapture {
                token_id: NO_GRANT,
                grant: Vec::new(),
                requested: Capabilities::CAPTURE
                    .with(Capabilities::KEYBOARD)
                    .with(Capabilities::MOUSE),
                params: params(Seat::User),
            },
            &mut frames,
            &mut input,
        );
        assert!(
            matches!(
                events.as_slice(),
                [BrokerEvent::CaptureError {
                    code: code::UNAUTHORISED,
                    ..
                }]
            ),
            "got {events:?}"
        );
        assert!(frames.opened.is_empty(), "capture must not have opened");
    }

    /// An approval the machine service tagged itself. This is the case the
    /// whole mechanism exists for: the service holds no key, so it cannot
    /// produce a tag this broker accepts.
    #[test]
    fn an_approval_signed_with_another_key_is_refused() {
        let (mut session, mut frames, mut input) = handshaken();
        let forged = approval(Capabilities::all()).encode(b"the service's own guess");
        let events = session.handle_request(
            ServiceRequest::OpenCapture {
                token_id: NO_GRANT,
                grant: forged,
                requested: Capabilities::all(),
                params: params(Seat::User),
            },
            &mut frames,
            &mut input,
        );
        assert!(
            matches!(
                events.as_slice(),
                [BrokerEvent::CaptureError {
                    code: code::UNAUTHORISED,
                    ..
                }]
            ),
            "got {events:?}"
        );
        assert!(frames.opened.is_empty());
    }

    /// A broker with no key configured refuses everything, rather than
    /// treating "I cannot check" as "it must be fine".
    #[test]
    fn an_unconfigured_authority_refuses_every_approval() {
        let mut session = session_with(permissive(), GrantAuthority::unconfigured());
        let mut frames = FakeFrameSource::default();
        let mut input = FakeInputSink::default();
        session.handle_request(
            ServiceRequest::Hello {
                protocol: PROTOCOL_VERSION,
            },
            &mut frames,
            &mut input,
        );
        let events = open(
            &mut session,
            &mut frames,
            &mut input,
            &approval(Capabilities::all()),
            Capabilities::all(),
            Seat::User,
        );
        assert!(
            matches!(
                events.as_slice(),
                [BrokerEvent::CaptureError {
                    code: code::UNAUTHORISED,
                    ..
                }]
            ),
            "got {events:?}"
        );
    }

    /// The approval is a ceiling. A service that asks for more than was
    /// approved gets what was approved, even where the machine's own policy
    /// and the seat would allow more.
    #[test]
    fn a_session_cannot_exceed_what_was_approved() {
        let (mut session, mut frames, mut input) = handshaken();
        let approved = approval(Capabilities::CAPTURE.with(Capabilities::MOUSE));
        let events = open(
            &mut session,
            &mut frames,
            &mut input,
            &approved,
            Capabilities::all(),
            Seat::User,
        );
        assert!(matches!(
            events.as_slice(),
            [BrokerEvent::CaptureStarted { .. }]
        ));
        assert_eq!(
            session.granted(),
            Capabilities::CAPTURE.with(Capabilities::MOUSE),
            "the approval must bound the session, not the machine policy alone"
        );
        assert!(!session.granted().contains(Capabilities::KEYBOARD));
    }

    /// Logging in widens the seat ceiling. It must not widen the approval:
    /// a session approved for capture only must not gain the keyboard because
    /// somebody logged in.
    #[test]
    fn logging_in_does_not_widen_a_session_past_its_approval() {
        let (mut session, mut frames, mut input) = handshaken();
        let approved = approval(Capabilities::CAPTURE);
        let events = open(
            &mut session,
            &mut frames,
            &mut input,
            &approved,
            Capabilities::all(),
            Seat::Greeter,
        );
        let token = match events.as_slice() {
            [BrokerEvent::CaptureStarted { token_id, .. }] => *token_id,
            other => panic!("expected CaptureStarted, got {other:?}"),
        };
        session.handle_request(
            ServiceRequest::SwitchCapture {
                token_id: token,
                seat: Seat::User,
                kind: CaptureKind::Scanout,
            },
            &mut frames,
            &mut input,
        );
        assert_eq!(
            session.granted(),
            Capabilities::CAPTURE,
            "a login must not hand a session more than it was approved for"
        );
    }

    /// A capture restart reuses the same approval, and must work.
    ///
    /// The lifecycle emits `StopCapture` when the peer is lost and
    /// `StartCapture` when it returns, with the approval the control plane
    /// issued once for the session. The first version of this check refused
    /// the second use as a replay, which would have broken every reconnect.
    #[test]
    fn the_holder_may_present_its_approval_again() {
        let (mut session, mut frames, mut input) = handshaken();
        let approved = approval(Capabilities::all());
        for attempt in 1..=3 {
            let events = open(
                &mut session,
                &mut frames,
                &mut input,
                &approved,
                Capabilities::all(),
                Seat::User,
            );
            assert!(
                matches!(events.as_slice(), [BrokerEvent::CaptureStarted { .. }]),
                "attempt {attempt} was refused: {events:?}"
            );
        }
    }

    /// A second, live connection presenting the same approval is refused.
    ///
    /// This is the case a per-connection registry could never see, and it is
    /// the one that matters: two services running one approval at once.
    #[test]
    fn a_concurrent_connection_cannot_run_the_same_approval() {
        let leases = Arc::new(Mutex::new(SessionLeases::default()));
        let approved = approval(Capabilities::all());
        let mut frames = FakeFrameSource::default();
        let mut input = FakeInputSink::default();

        let mut first = session_on(permissive(), authority(), Arc::clone(&leases), 1);
        let started = open(
            &mut first,
            &mut frames,
            &mut input,
            &approved,
            Capabilities::all(),
            Seat::User,
        );
        assert!(matches!(
            started.as_slice(),
            [BrokerEvent::CaptureStarted { .. }]
        ));

        let mut second = session_on(permissive(), authority(), Arc::clone(&leases), 2);
        let refused = open(
            &mut second,
            &mut frames,
            &mut input,
            &approved,
            Capabilities::all(),
            Seat::User,
        );
        assert!(
            matches!(
                refused.as_slice(),
                [BrokerEvent::CaptureError {
                    code: code::UNAUTHORISED,
                    ..
                }]
            ),
            "got {refused:?}"
        );
    }

    /// After the holder goes, a reconnect may take the lease back.
    ///
    /// A service that restarts reads the same pairing file and presents the
    /// same approval. Refusing it would mean a crash costs a fresh approval
    /// from a person.
    #[test]
    fn a_reconnect_may_reattach_once_the_holder_is_gone() {
        let leases = Arc::new(Mutex::new(SessionLeases::default()));
        let approved = approval(Capabilities::all());
        let mut frames = FakeFrameSource::default();
        let mut input = FakeInputSink::default();

        {
            let mut first = session_on(permissive(), authority(), Arc::clone(&leases), 1);
            open(
                &mut first,
                &mut frames,
                &mut input,
                &approved,
                Capabilities::all(),
                Seat::User,
            );
        } // the connection ends here, releasing the lease

        let mut reconnected = session_on(permissive(), authority(), Arc::clone(&leases), 2);
        let events = open(
            &mut reconnected,
            &mut frames,
            &mut input,
            &approved,
            Capabilities::all(),
            Seat::User,
        );
        assert!(
            matches!(events.as_slice(), [BrokerEvent::CaptureStarted { .. }]),
            "a reconnect must be able to reattach: {events:?}"
        );
    }

    /// A nonce stays bound to the session it was issued for. Re-tagging one
    /// onto a different session is refused even by the connection that holds
    /// it -- otherwise a captured nonce is a free session id.
    #[test]
    fn a_nonce_cannot_be_moved_to_another_session() {
        let mut leases = SessionLeases::default();
        assert_eq!(
            leases.acquire(7, "session-a", 60_000, 0, 1),
            LeaseOutcome::Granted
        );
        assert_eq!(
            leases.acquire(7, "session-b", 60_000, 0, 1),
            LeaseOutcome::SessionMismatch
        );
        assert_eq!(
            leases.acquire(7, "session-a", 60_000, 0, 1),
            LeaseOutcome::Reattached
        );
    }

    /// Leases are forgotten once their window closes, so the registry is
    /// bounded by how many approvals fit in one window rather than by uptime.
    #[test]
    fn expired_leases_are_forgotten() {
        let mut leases = SessionLeases::default();
        leases.acquire(7, "session-a", 1_000, 0, 1);
        assert_eq!(leases.len(), 1);
        // Past the expiry the entry goes, and a grant carrying that nonce
        // would fail its own expiry check before ever reaching here.
        assert_eq!(
            leases.acquire(8, "session-b", 5_000, 2_000, 1),
            LeaseOutcome::Granted
        );
        assert_eq!(leases.len(), 1);
    }

    /// An approval whose window has passed is refused, so a capability cannot
    /// outlive the approval that produced it.
    #[test]
    fn an_expired_approval_is_refused() {
        let mut session = BrokerSession::with_parts(
            permissive(),
            authority(),
            Arc::new(Mutex::new(SessionLeases::default())),
            0,
            Box::new(FixedToken(TEST_GRANT)),
            // Past the 60_000 ms every test approval expires at.
            Box::new(|| 120_000),
        );
        let mut frames = FakeFrameSource::default();
        let mut input = FakeInputSink::default();
        session.handle_request(
            ServiceRequest::Hello {
                protocol: PROTOCOL_VERSION,
            },
            &mut frames,
            &mut input,
        );
        let events = open(
            &mut session,
            &mut frames,
            &mut input,
            &approval(Capabilities::all()),
            Capabilities::all(),
            Seat::User,
        );
        assert!(
            matches!(
                events.as_slice(),
                [BrokerEvent::CaptureError {
                    code: code::UNAUTHORISED,
                    ..
                }]
            ),
            "got {events:?}"
        );
    }

    /// The gap the expiry check above left: it ran only when a capture was
    /// opened. A connection that stayed up kept streaming the screen after
    /// its approval ran out, because nothing on the frame path looked at the
    /// clock again.
    ///
    /// The boundary is the grant's own: the approval verifies up to and
    /// including `expires_at_ms`, so the capture streams at that instant and
    /// stops one millisecond later.
    #[test]
    fn a_capture_closes_when_its_approval_expires() {
        let clock = TestClock::at(TEST_NOW_MS);
        let (mut session, mut frames, mut input) =
            handshaken_at(&clock, Box::new(FixedToken(TEST_GRANT)));
        open_and_take_grant(
            &mut session,
            &mut frames,
            &mut input,
            Capabilities::all(),
            Seat::User,
        );

        clock.set(TEST_EXPIRES_MS);
        frames.queued.push_back(frame(0));
        let events = session.pump(&mut frames, &mut input);
        assert!(
            matches!(events.as_slice(), [BrokerEvent::Frame { sequence: 0, .. }]),
            "the approval's last valid instant still streams: {events:?}"
        );

        clock.set(TEST_EXPIRES_MS + 1);
        frames.queued.push_back(frame(1));
        input.rumble.push_back(crate::device::RumbleOut {
            device_id: 0,
            strong: 1,
            weak: 1,
        });
        let events = session.pump(&mut frames, &mut input);
        assert!(
            matches!(
                events.as_slice(),
                [BrokerEvent::Closed {
                    reason: code::CLOSED_ON_EXPIRY
                }]
            ),
            "got {events:?}"
        );
        assert_eq!(frames.closes, 1, "the source must be closed");
        assert_eq!(session.granted(), Capabilities::none());
        // Reported once, not on every tick, and nothing leaves afterwards.
        assert!(session.pump(&mut frames, &mut input).is_empty());
        assert_eq!(frames.closes, 1);
    }

    /// Input is the request that moves the operator's devices, and it has to
    /// stop at the approval's end even if no frame poll has noticed yet.
    #[test]
    fn input_stops_when_the_approval_expires() {
        let clock = TestClock::at(TEST_NOW_MS);
        let (mut session, mut frames, mut input) =
            handshaken_at(&clock, Box::new(FixedToken(TEST_GRANT)));
        let grant = open_and_take_grant(
            &mut session,
            &mut frames,
            &mut input,
            Capabilities::all(),
            Seat::User,
        );
        inject(&mut session, &mut frames, &mut input, grant);
        assert_eq!(input.injected.len(), 1);

        clock.set(TEST_EXPIRES_MS + 1);
        let events = inject(&mut session, &mut frames, &mut input, grant);
        assert!(
            matches!(
                events.as_slice(),
                [BrokerEvent::Closed {
                    reason: code::CLOSED_ON_EXPIRY
                }]
            ),
            "the request that finds the approval expired closes the capture: {events:?}"
        );
        assert_eq!(
            input.injected.len(),
            1,
            "nothing may be injected once the approval has expired"
        );
        assert_eq!(frames.closes, 1);

        // It stays revoked: the next one is dropped as any unknown id is.
        assert!(inject(&mut session, &mut frames, &mut input, grant).is_empty());
        assert_eq!(input.injected.len(), 1);
    }

    /// Re-pointing the capture is the other capability-bearing request, and
    /// an expired approval must not move a session onto a new seat.
    #[test]
    fn a_seat_switch_is_refused_once_the_approval_expires() {
        let clock = TestClock::at(TEST_NOW_MS);
        let (mut session, mut frames, mut input) =
            handshaken_at(&clock, Box::new(FixedToken(TEST_GRANT)));
        let grant = open_and_take_grant(
            &mut session,
            &mut frames,
            &mut input,
            Capabilities::all(),
            Seat::Greeter,
        );

        clock.set(TEST_EXPIRES_MS + 1);
        let events = session.handle_request(
            ServiceRequest::SwitchCapture {
                token_id: grant,
                seat: Seat::User,
                kind: CaptureKind::Scanout,
            },
            &mut frames,
            &mut input,
        );
        assert!(
            matches!(
                events.as_slice(),
                [
                    BrokerEvent::Closed {
                        reason: code::CLOSED_ON_EXPIRY
                    },
                    BrokerEvent::CaptureError {
                        code: code::UNAUTHORISED,
                        ..
                    }
                ]
            ),
            "got {events:?}"
        );
        assert!(frames.switched.is_empty());
        assert_eq!(session.granted(), Capabilities::none());
    }

    /// With no capture running there is nothing to close and so nothing to
    /// report, but the capability still lapses with its approval.
    #[test]
    fn a_capability_lapses_with_its_approval_when_nothing_is_capturing() {
        let clock = TestClock::at(TEST_NOW_MS);
        let (mut session, mut frames, mut input) =
            handshaken_at(&clock, Box::new(FixedToken(TEST_GRANT)));
        let grant = open_and_take_grant(
            &mut session,
            &mut frames,
            &mut input,
            Capabilities::all(),
            Seat::User,
        );
        session.handle_request(ServiceRequest::CloseCapture, &mut frames, &mut input);
        assert_eq!(frames.closes, 1);

        clock.set(TEST_EXPIRES_MS + 1);
        assert!(session.pump(&mut frames, &mut input).is_empty());
        assert!(inject(&mut session, &mut frames, &mut input, grant).is_empty());
        assert!(input.injected.is_empty(), "the capability must have lapsed");
        assert_eq!(frames.closes, 1, "a closed source is not closed again");
    }

    /// A capability does not outlive the approval that produced it, even
    /// when the same session is approved again. The renewal is a fresh open
    /// that is issued a fresh capability, and its own window is enforced in
    /// turn.
    #[test]
    fn a_renewed_approval_is_issued_a_new_capability() {
        let clock = TestClock::at(TEST_NOW_MS);
        let (mut session, mut frames, mut input) =
            handshaken_at(&clock, Box::new(CountingTokens(0)));
        let old = open_and_take_grant(
            &mut session,
            &mut frames,
            &mut input,
            Capabilities::all(),
            Seat::User,
        );
        clock.set(TEST_EXPIRES_MS + 1);
        assert!(matches!(
            session.pump(&mut frames, &mut input).as_slice(),
            [BrokerEvent::Closed {
                reason: code::CLOSED_ON_EXPIRY
            }]
        ));

        let renewed = SessionGrant {
            issued_at_ms: TEST_EXPIRES_MS,
            expires_at_ms: TEST_EXPIRES_MS + 60_000,
            nonce: 2,
            ..approval(Capabilities::all())
        };
        // The old capability presented with the renewal is refused: it ended
        // with the approval it was issued under. Nothing was running, so
        // there is no capture to report closed.
        let events = session.handle_request(
            ServiceRequest::OpenCapture {
                token_id: old,
                grant: relayed(&renewed),
                requested: Capabilities::all(),
                params: params(Seat::User),
            },
            &mut frames,
            &mut input,
        );
        assert!(
            matches!(
                events.as_slice(),
                [BrokerEvent::CaptureError {
                    code: code::UNAUTHORISED,
                    ..
                }]
            ),
            "got {events:?}"
        );

        let events = open(
            &mut session,
            &mut frames,
            &mut input,
            &renewed,
            Capabilities::all(),
            Seat::User,
        );
        let new = match events.as_slice() {
            [BrokerEvent::CaptureStarted { token_id, .. }] => *token_id,
            other => panic!("expected CaptureStarted, got {other:?}"),
        };
        assert_ne!(new, old, "a renewal is a new capability");
        assert!(inject(&mut session, &mut frames, &mut input, old).is_empty());
        assert!(input.injected.is_empty(), "the old capability stays dead");
        inject(&mut session, &mut frames, &mut input, new);
        assert_eq!(input.injected.len(), 1);

        clock.set(renewed.expires_at_ms + 1);
        assert!(matches!(
            session.pump(&mut frames, &mut input).as_slice(),
            [BrokerEvent::Closed {
                reason: code::CLOSED_ON_EXPIRY
            }]
        ));
    }

    /// A re-open re-affirms the capability under the approval it presents,
    /// so that approval's window is the one enforced afterwards: a later one
    /// moves the end out, and a shorter one brings it back in. Keeping the
    /// furthest end seen would let a capability outlive the approval it
    /// last ran under.
    #[test]
    fn the_approval_a_capture_was_last_opened_under_sets_its_end() {
        let clock = TestClock::at(TEST_NOW_MS);
        let (mut session, mut frames, mut input) =
            handshaken_at(&clock, Box::new(FixedToken(TEST_GRANT)));
        let grant = open_and_take_grant(
            &mut session,
            &mut frames,
            &mut input,
            Capabilities::all(),
            Seat::User,
        );
        let reopen = |session: &mut BrokerSession,
                      frames: &mut FakeFrameSource,
                      input: &mut FakeInputSink,
                      under: &SessionGrant| {
            session.handle_request(
                ServiceRequest::OpenCapture {
                    token_id: grant,
                    grant: relayed(under),
                    requested: Capabilities::all(),
                    params: params(Seat::User),
                },
                frames,
                input,
            )
        };

        let later = SessionGrant {
            expires_at_ms: TEST_EXPIRES_MS * 2,
            nonce: 2,
            ..approval(Capabilities::all())
        };
        assert!(matches!(
            reopen(&mut session, &mut frames, &mut input, &later).as_slice(),
            [BrokerEvent::CaptureStarted { .. }]
        ));
        clock.set(TEST_EXPIRES_MS + 1);
        frames.queued.push_back(frame(0));
        assert!(
            matches!(
                session.pump(&mut frames, &mut input).as_slice(),
                [BrokerEvent::Frame { .. }]
            ),
            "past the first approval but inside the later one, it still streams"
        );

        let shorter = SessionGrant {
            expires_at_ms: TEST_EXPIRES_MS + 10_000,
            nonce: 3,
            ..approval(Capabilities::all())
        };
        assert!(matches!(
            reopen(&mut session, &mut frames, &mut input, &shorter).as_slice(),
            [BrokerEvent::CaptureStarted { .. }]
        ));
        clock.set(shorter.expires_at_ms + 1);
        assert!(matches!(
            session.pump(&mut frames, &mut input).as_slice(),
            [BrokerEvent::Closed {
                reason: code::CLOSED_ON_EXPIRY
            }]
        ));
    }

    /// An approval for a different machine is refused, so an approval for one
    /// host in a fleet is not an approval for all of them.
    #[test]
    fn an_approval_for_another_device_is_refused() {
        let (mut session, mut frames, mut input) = handshaken();
        let elsewhere = SessionGrant {
            target_device_id: "some-other-machine".into(),
            ..approval(Capabilities::all())
        };
        let events = open(
            &mut session,
            &mut frames,
            &mut input,
            &elsewhere,
            Capabilities::all(),
            Seat::User,
        );
        assert!(
            matches!(
                events.as_slice(),
                [BrokerEvent::CaptureError {
                    code: code::UNAUTHORISED,
                    ..
                }]
            ),
            "got {events:?}"
        );
    }

    /// One connection serves one approved session. A second approval naming a
    /// different session would let a service accumulate capabilities across
    /// approvals on a connection it already holds.
    ///
    /// The attempt also ends the capture the connection was running. This
    /// used to assert that the first session's grant survived the refusal,
    /// which is the refused re-open leaving the earlier capture up.
    #[test]
    fn a_second_session_cannot_be_opened_on_the_same_connection() {
        let (mut session, mut frames, mut input) = handshaken();
        open(
            &mut session,
            &mut frames,
            &mut input,
            &approval(Capabilities::CAPTURE),
            Capabilities::all(),
            Seat::User,
        );
        assert_eq!(session.approved_session(), Some("session-1"));

        let other = SessionGrant {
            session_id: "session-2".into(),
            nonce: 2,
            capabilities: Capabilities::all(),
            ..approval(Capabilities::all())
        };
        let events = open(
            &mut session,
            &mut frames,
            &mut input,
            &other,
            Capabilities::all(),
            Seat::User,
        );
        assert!(
            matches!(
                events.as_slice(),
                [
                    BrokerEvent::Closed {
                        reason: code::CLOSED_ON_REFUSAL
                    },
                    BrokerEvent::CaptureError {
                        code: code::UNAUTHORISED,
                        ..
                    }
                ]
            ),
            "got {events:?}"
        );
        // Nothing from either approval is left: not the second session's
        // wider grant, and not the first session's capture.
        assert_eq!(session.granted(), Capabilities::none());
        assert_eq!(frames.closes, 1);
        // The connection still serves only the session it was approved for.
        assert_eq!(session.approved_session(), Some("session-1"));
    }

    /// The finding this whole change exists for: a service that names a grant
    /// the broker never issued gets nothing.
    ///
    /// Before this, `token_id` was discarded and the capability set came
    /// straight from the request, so a compromised network-facing service
    /// could ask the root broker for capture and input and be given them.
    #[test]
    fn a_grant_the_broker_did_not_issue_is_refused() {
        let (mut session, mut frames, mut input) = handshaken();
        let events = session.handle_request(
            ServiceRequest::OpenCapture {
                // Any value the service picked for itself. The old
                // machine-service built one from the clock and its pid.
                token_id: 0x0123_4567_89ab_cdef,
                grant: relayed(&approval(Capabilities::all())),
                requested: Capabilities::all(),
                params: params(Seat::User),
            },
            &mut frames,
            &mut input,
        );
        assert!(
            matches!(
                events.as_slice(),
                [BrokerEvent::CaptureError {
                    code: code::UNAUTHORISED,
                    ..
                }]
            ),
            "got {events:?}"
        );
        assert!(frames.opened.is_empty(), "capture must not have opened");
    }

    /// Injection is the request that moves real devices, so it is checked
    /// against the grant and not merely against the capability set.
    #[test]
    fn input_under_a_forged_grant_injects_nothing() {
        let (mut session, mut frames, mut input) = handshaken();
        let grant = open_and_take_grant(
            &mut session,
            &mut frames,
            &mut input,
            Capabilities::all(),
            Seat::User,
        );

        session.handle_request(
            ServiceRequest::Input {
                token_id: grant ^ 1,
                payload: vec![1, 2, 3],
            },
            &mut frames,
            &mut input,
        );
        assert!(
            input.injected.is_empty(),
            "a forged grant must inject nothing"
        );

        // The real grant still works, so the check is discriminating and not
        // simply breaking injection.
        session.handle_request(
            ServiceRequest::Input {
                token_id: grant,
                payload: vec![1, 2, 3],
            },
            &mut frames,
            &mut input,
        );
        assert_eq!(input.injected.len(), 1);
    }

    /// Re-pointing the capture is a capability-bearing request too: without
    /// this a forged switch could move a session onto a seat it was never
    /// granted.
    #[test]
    fn switching_seats_under_a_forged_grant_is_refused() {
        let (mut session, mut frames, mut input) = handshaken();
        open_and_take_grant(
            &mut session,
            &mut frames,
            &mut input,
            Capabilities::all(),
            Seat::Greeter,
        );
        let events = session.handle_request(
            ServiceRequest::SwitchCapture {
                token_id: NO_GRANT,
                seat: Seat::User,
                kind: CaptureKind::Scanout,
            },
            &mut frames,
            &mut input,
        );
        assert!(
            matches!(
                events.as_slice(),
                [BrokerEvent::CaptureError {
                    code: code::UNAUTHORISED,
                    ..
                }]
            ),
            "got {events:?}"
        );
        assert!(frames.switched.is_empty());
    }

    /// A broker that has not been told what the operator allows has not been
    /// told it may show anyone the screen, let alone hand out the keyboard.
    ///
    /// This used to expect `CaptureStarted` with an empty grant: the source
    /// was opened and its frames streamed anyway, because capture was
    /// computed into the grant and then never checked.
    #[test]
    fn a_default_policy_grants_nothing() {
        assert_eq!(BrokerPolicy::default().ceiling, Capabilities::none());

        let mut session = session_with(BrokerPolicy::default(), authority());
        let mut frames = FakeFrameSource::default();
        let mut input = FakeInputSink::default();
        let events = open(
            &mut session,
            &mut frames,
            &mut input,
            &approval(Capabilities::all()),
            Capabilities::all(),
            Seat::User,
        );
        assert!(
            matches!(
                events.as_slice(),
                [BrokerEvent::CaptureError {
                    code: code::NOT_GRANTED,
                    ..
                }]
            ),
            "got {events:?}"
        );
        assert!(frames.opened.is_empty(), "the screen must not be opened");
        assert!(session.pump(&mut frames, &mut input).is_empty());
        assert_eq!(
            session.granted(),
            Capabilities::none(),
            "an unconfigured broker must grant nothing, even to a User seat"
        );
        // Nor was a capability issued to inject under.
        session.handle_request(
            ServiceRequest::Input {
                token_id: TEST_GRANT,
                payload: vec![1, 2, 3],
            },
            &mut frames,
            &mut input,
        );
        assert!(input.injected.is_empty());
    }

    /// Capture left out at any step of the narrowing keeps the screen closed.
    /// An operator who writes `keyboard,mouse` has not allowed it to be seen,
    /// and neither has an approval or a request that leaves capture out.
    #[test]
    fn a_grant_without_capture_never_opens_the_screen() {
        let all = Capabilities::all();
        let input_only = Capabilities::KEYBOARD.with(Capabilities::MOUSE);
        // Where capture is left out: the ceiling, the approval, the request.
        let cases = [
            ("the operator's ceiling", input_only, all, all),
            ("the approval", all, input_only, all),
            ("the request", all, all, input_only),
        ];
        for (step, ceiling, approved, requested) in cases {
            let policy = BrokerPolicy {
                ceiling,
                ..BrokerPolicy::default()
            };
            let mut session = session_with(policy, authority());
            let mut frames = FakeFrameSource::default();
            let mut input = FakeInputSink::default();
            let events = open(
                &mut session,
                &mut frames,
                &mut input,
                &approval(approved),
                requested,
                Seat::User,
            );
            assert!(
                matches!(
                    events.as_slice(),
                    [BrokerEvent::CaptureError {
                        code: code::NOT_GRANTED,
                        ..
                    }]
                ),
                "capture left out by {step} must be refused, got {events:?}"
            );
            assert!(
                frames.opened.is_empty(),
                "capture left out by {step} must not open the source"
            );
            assert_eq!(session.granted(), Capabilities::none(), "{step}");
        }
    }

    /// A refusal binds nothing, so the same connection can still open a
    /// capture once it asks for one.
    #[test]
    fn a_refused_open_leaves_the_connection_usable() {
        let (mut session, mut frames, mut input) = handshaken();
        let approved = approval(Capabilities::all());
        let keys_only = open(
            &mut session,
            &mut frames,
            &mut input,
            &approved,
            Capabilities::KEYBOARD,
            Seat::User,
        );
        assert!(
            matches!(
                keys_only.as_slice(),
                [BrokerEvent::CaptureError {
                    code: code::NOT_GRANTED,
                    ..
                }]
            ),
            "got {keys_only:?}"
        );
        assert_eq!(session.approved_session(), None);

        let events = open(
            &mut session,
            &mut frames,
            &mut input,
            &approved,
            Capabilities::CAPTURE.with(Capabilities::KEYBOARD),
            Seat::User,
        );
        assert!(
            matches!(
                events.as_slice(),
                [BrokerEvent::CaptureStarted {
                    token_id: TEST_GRANT,
                    ..
                }]
            ),
            "got {events:?}"
        );
        assert_eq!(frames.opened.len(), 1);
    }

    /// A refused re-open ends the capture it would have replaced, whichever
    /// check refused it. This used to answer `CaptureError` and leave the
    /// earlier capture streaming, and its capability injecting, under the
    /// claim the broker had just refused to repeat.
    #[test]
    fn a_refused_reopen_closes_the_running_capture() {
        struct Case {
            cause: &'static str,
            token_id: u128,
            approval: Vec<u8>,
            requested: Capabilities,
            code: u16,
        }
        let all = Capabilities::all();
        let valid = relayed(&approval(all));
        let expired = SessionGrant {
            expires_at_ms: TEST_NOW_MS - 1,
            nonce: 3,
            ..approval(all)
        };
        let elsewhere = SessionGrant {
            target_device_id: "some-other-machine".into(),
            ..approval(all)
        };
        let other_session = SessionGrant {
            session_id: "session-2".into(),
            nonce: 2,
            ..approval(all)
        };
        let cases = [
            Case {
                cause: "an expired approval",
                token_id: TEST_GRANT,
                approval: relayed(&expired),
                requested: all,
                code: code::UNAUTHORISED,
            },
            Case {
                cause: "a forged approval",
                token_id: TEST_GRANT,
                approval: approval(all).encode(b"the service's own guess"),
                requested: all,
                code: code::UNAUTHORISED,
            },
            Case {
                cause: "an approval for another device",
                token_id: TEST_GRANT,
                approval: relayed(&elsewhere),
                requested: all,
                code: code::UNAUTHORISED,
            },
            Case {
                cause: "another session's approval",
                token_id: TEST_GRANT,
                approval: relayed(&other_session),
                requested: all,
                code: code::UNAUTHORISED,
            },
            Case {
                cause: "a capability the broker never issued",
                token_id: TEST_GRANT ^ 1,
                approval: valid.clone(),
                requested: all,
                code: code::UNAUTHORISED,
            },
            Case {
                cause: "a grant without capture",
                token_id: TEST_GRANT,
                approval: valid,
                requested: Capabilities::KEYBOARD.with(Capabilities::MOUSE),
                code: code::NOT_GRANTED,
            },
        ];
        for case in cases {
            let cause = case.cause;
            let (mut session, mut frames, mut input) = handshaken();
            let grant = open_and_take_grant(&mut session, &mut frames, &mut input, all, Seat::User);

            let events = session.handle_request(
                ServiceRequest::OpenCapture {
                    token_id: case.token_id,
                    grant: case.approval,
                    requested: case.requested,
                    params: params(Seat::User),
                },
                &mut frames,
                &mut input,
            );
            assert!(
                matches!(
                    events.as_slice(),
                    [
                        BrokerEvent::Closed {
                            reason: code::CLOSED_ON_REFUSAL
                        },
                        BrokerEvent::CaptureError { code: refused, .. }
                    ] if *refused == case.code
                ),
                "{cause}: got {events:?}"
            );
            assert_eq!(frames.closes, 1, "{cause}: the capture must be closed");
            frames.queued.push_back(frame(0));
            assert!(
                session.pump(&mut frames, &mut input).is_empty(),
                "{cause}: no frame may leave after the refusal"
            );
            inject(&mut session, &mut frames, &mut input, grant);
            assert!(
                input.injected.is_empty(),
                "{cause}: the capability must be revoked"
            );

            // The refusal does not poison the connection or its lease: the
            // holder may open again through the front door.
            let events = open(
                &mut session,
                &mut frames,
                &mut input,
                &approval(all),
                all,
                Seat::User,
            );
            assert!(
                matches!(events.as_slice(), [BrokerEvent::CaptureStarted { .. }]),
                "{cause}: the holder must be able to open again: {events:?}"
            );
        }
    }

    /// A refusal ends the capture on the connection that was refused and on
    /// no other. Here a second connection presents an approval the first one
    /// holds: the lease refuses it, the second connection's own capture is
    /// closed, and the holder streams and injects as before.
    #[test]
    fn a_refusal_on_one_connection_leaves_the_holder_running() {
        let leases = Arc::new(Mutex::new(SessionLeases::default()));
        let held = approval(Capabilities::all());

        let mut holder = session_on(permissive(), authority(), Arc::clone(&leases), 1);
        let mut holder_frames = FakeFrameSource::default();
        let mut holder_input = FakeInputSink::default();
        let holder_grant = open_and_take_grant(
            &mut holder,
            &mut holder_frames,
            &mut holder_input,
            Capabilities::all(),
            Seat::User,
        );

        let mut other = session_on(permissive(), authority(), Arc::clone(&leases), 2);
        let mut other_frames = FakeFrameSource::default();
        let mut other_input = FakeInputSink::default();
        let its_own = SessionGrant {
            session_id: "session-2".into(),
            nonce: 2,
            ..approval(Capabilities::all())
        };
        assert!(matches!(
            open(
                &mut other,
                &mut other_frames,
                &mut other_input,
                &its_own,
                Capabilities::all(),
                Seat::User,
            )
            .as_slice(),
            [BrokerEvent::CaptureStarted { .. }]
        ));
        let events = open(
            &mut other,
            &mut other_frames,
            &mut other_input,
            &held,
            Capabilities::all(),
            Seat::User,
        );
        assert!(
            matches!(
                events.as_slice(),
                [
                    BrokerEvent::Closed {
                        reason: code::CLOSED_ON_REFUSAL
                    },
                    BrokerEvent::CaptureError {
                        code: code::UNAUTHORISED,
                        ..
                    }
                ]
            ),
            "got {events:?}"
        );
        assert_eq!(other_frames.closes, 1);

        assert_eq!(
            holder_frames.closes, 0,
            "the holder's capture is not touched"
        );
        holder_frames.queued.push_back(frame(0));
        assert!(matches!(
            holder
                .pump(&mut holder_frames, &mut holder_input)
                .as_slice(),
            [BrokerEvent::Frame { .. }]
        ));
        inject(
            &mut holder,
            &mut holder_frames,
            &mut holder_input,
            holder_grant,
        );
        assert_eq!(holder_input.injected.len(), 1);
        // And it may still present its approval again.
        assert!(matches!(
            open(
                &mut holder,
                &mut holder_frames,
                &mut holder_input,
                &held,
                Capabilities::all(),
                Seat::User,
            )
            .as_slice(),
            [BrokerEvent::CaptureStarted { .. }]
        ));
    }

    /// A teardown takes the capture and the capability, not the lease. The
    /// holder is still connected and may open again, so another connection
    /// presenting the same approval in the meantime is still refused.
    #[test]
    fn a_torn_down_holder_keeps_its_lease() {
        let leases = Arc::new(Mutex::new(SessionLeases::default()));
        let held = approval(Capabilities::all());
        let mut frames = FakeFrameSource::default();
        let mut input = FakeInputSink::default();

        let mut holder = session_on(permissive(), authority(), Arc::clone(&leases), 1);
        open_and_take_grant(
            &mut holder,
            &mut frames,
            &mut input,
            Capabilities::all(),
            Seat::User,
        );
        let refused = open(
            &mut holder,
            &mut frames,
            &mut input,
            &held,
            Capabilities::KEYBOARD,
            Seat::User,
        );
        assert!(
            matches!(
                refused.as_slice(),
                [
                    BrokerEvent::Closed {
                        reason: code::CLOSED_ON_REFUSAL
                    },
                    BrokerEvent::CaptureError {
                        code: code::NOT_GRANTED,
                        ..
                    }
                ]
            ),
            "got {refused:?}"
        );

        let mut other = session_on(permissive(), authority(), Arc::clone(&leases), 2);
        let events = open(
            &mut other,
            &mut frames,
            &mut input,
            &held,
            Capabilities::all(),
            Seat::User,
        );
        assert!(
            matches!(
                events.as_slice(),
                [BrokerEvent::CaptureError {
                    code: code::UNAUTHORISED,
                    ..
                }]
            ),
            "the approval is still the holder's: {events:?}"
        );

        let events = open(
            &mut holder,
            &mut frames,
            &mut input,
            &held,
            Capabilities::all(),
            Seat::User,
        );
        assert!(
            matches!(events.as_slice(), [BrokerEvent::CaptureStarted { .. }]),
            "the holder reattaches: {events:?}"
        );
    }

    /// Frames leave only under a grant that includes capture, so a later path
    /// that set `capturing` without checking still could not stream the
    /// screen.
    #[test]
    fn pump_forwards_nothing_without_capture_in_the_grant() {
        let (mut session, mut frames, mut input) = handshaken();
        open_and_take_grant(
            &mut session,
            &mut frames,
            &mut input,
            Capabilities::all(),
            Seat::User,
        );
        frames.queued.push_back(EncodedFrame {
            sequence: 0,
            timestamp_us: 0,
            keyframe: true,
            data: vec![1],
        });
        // No request can reach this state any more, so set it directly.
        session.granted = Capabilities::KEYBOARD;
        assert!(session.pump(&mut frames, &mut input).is_empty());
        assert_eq!(frames.queued.len(), 1, "the frame must stay queued");
    }

    /// The operator's ceiling is read from the root broker's environment, so a
    /// mistyped capability must be refused rather than silently dropped: a
    /// ceiling the operator did not write is the bug, in either direction.
    #[test]
    fn the_configured_ceiling_parses_names_and_refuses_unknown_ones() {
        assert_eq!(parse_ceiling(""), Ok(Capabilities::none()));
        assert_eq!(parse_ceiling("  none "), Ok(Capabilities::none()));
        assert_eq!(parse_ceiling("all"), Ok(Capabilities::all()));
        assert_eq!(
            parse_ceiling("capture, keyboard ,mouse"),
            Ok(Capabilities::CAPTURE
                .with(Capabilities::KEYBOARD)
                .with(Capabilities::MOUSE))
        );
        assert!(parse_ceiling("capture,keybaord").is_err());
        assert!(parse_ceiling("everything").is_err());
    }

    /// The service may ask for less than the ceiling, never more.
    #[test]
    fn a_request_can_only_narrow_the_operators_ceiling() {
        let policy = BrokerPolicy {
            ceiling: Capabilities::CAPTURE.with(Capabilities::KEYBOARD),
            ..BrokerPolicy::default()
        };
        let mut session = session_with(policy, authority());
        let mut frames = FakeFrameSource::default();
        let mut input = FakeInputSink::default();
        session.handle_request(
            ServiceRequest::Hello {
                protocol: PROTOCOL_VERSION,
            },
            &mut frames,
            &mut input,
        );
        open_and_take_grant(
            &mut session,
            &mut frames,
            &mut input,
            Capabilities::all(),
            Seat::User,
        );
        assert_eq!(
            session.granted(),
            Capabilities::CAPTURE.with(Capabilities::KEYBOARD),
            "asking for everything must not exceed the operator's ceiling"
        );
    }

    #[test]
    fn a_user_session_grants_what_was_requested() {
        let (mut session, mut frames, mut input) = handshaken();
        let requested = Capabilities::CAPTURE
            .with(Capabilities::KEYBOARD)
            .with(Capabilities::CLIPBOARD);
        let events = session.handle_request(
            ServiceRequest::OpenCapture {
                token_id: NO_GRANT,
                grant: relayed(&approval(Capabilities::all())),
                requested,
                params: params(Seat::User),
            },
            &mut frames,
            &mut input,
        );
        let granted = match events.as_slice() {
            [BrokerEvent::CaptureStarted { granted, .. }] => *granted,
            other => panic!("expected CaptureStarted, got {other:?}"),
        };
        assert!(granted.contains(Capabilities::CLIPBOARD));
        assert_eq!(granted, requested);
        assert_eq!(frames.opened.len(), 1);
    }

    #[test]
    fn logging_out_to_the_greeter_contracts_the_grant() {
        let (mut session, mut frames, mut input) = handshaken();
        let grant = open_and_take_grant(
            &mut session,
            &mut frames,
            &mut input,
            Capabilities::all(),
            Seat::User,
        );
        assert!(session.granted().contains(Capabilities::CLIPBOARD));

        // The user logs out: the seat switches back to the greeter.
        let events = session.handle_request(
            ServiceRequest::SwitchCapture {
                token_id: grant,
                seat: Seat::Greeter,
                kind: CaptureKind::Scanout,
            },
            &mut frames,
            &mut input,
        );
        assert!(matches!(
            events.as_slice(),
            [BrokerEvent::CaptureStarted { .. }]
        ));
        assert!(
            !session.granted().contains(Capabilities::CLIPBOARD),
            "clipboard must be dropped when falling back to the greeter"
        );
        assert_eq!(frames.switched, vec![(Seat::Greeter, CaptureKind::Scanout)]);
    }

    #[test]
    fn input_is_injected_with_the_current_grant() {
        let (mut session, mut frames, mut input) = handshaken();
        let grant = open_and_take_grant(
            &mut session,
            &mut frames,
            &mut input,
            Capabilities::all(),
            Seat::Greeter,
        );
        session.handle_request(
            ServiceRequest::Input {
                token_id: grant,
                payload: vec![9, 9, 9],
            },
            &mut frames,
            &mut input,
        );
        assert_eq!(input.injected.len(), 1);
        let (payload, granted) = &input.injected[0];
        assert_eq!(payload, &vec![9, 9, 9]);
        // The grant handed to the sink is the greeter-clamped one.
        assert!(!granted.contains(Capabilities::CLIPBOARD));
        assert!(granted.contains(Capabilities::KEYBOARD));
    }

    #[test]
    fn pump_drains_frames_then_rumble_in_order() {
        let (mut session, mut frames, mut input) = handshaken();
        session.handle_request(
            ServiceRequest::OpenCapture {
                token_id: NO_GRANT,
                grant: relayed(&approval(Capabilities::all())),
                requested: Capabilities::all(),
                params: params(Seat::User),
            },
            &mut frames,
            &mut input,
        );
        frames.queued.push_back(EncodedFrame {
            sequence: 0,
            timestamp_us: 0,
            keyframe: true,
            data: vec![1],
        });
        frames.queued.push_back(EncodedFrame {
            sequence: 1,
            timestamp_us: 16_000,
            keyframe: false,
            data: vec![2],
        });
        input.rumble.push_back(crate::device::RumbleOut {
            device_id: 0,
            strong: 100,
            weak: 5,
        });

        let events = session.pump(&mut frames, &mut input);
        assert!(matches!(
            events.as_slice(),
            [
                BrokerEvent::Frame {
                    sequence: 0,
                    keyframe: true,
                    ..
                },
                BrokerEvent::Frame {
                    sequence: 1,
                    keyframe: false,
                    ..
                },
                BrokerEvent::Rumble { device_id: 0, .. },
            ]
        ));
    }

    #[test]
    fn a_failed_open_reports_the_error_and_does_not_capture() {
        let (mut session, mut frames, mut input) = handshaken();
        frames.fail_open = Some(crate::device::CaptureFailure::new(2, "encoder unavailable"));
        let events = session.handle_request(
            ServiceRequest::OpenCapture {
                token_id: NO_GRANT,
                grant: relayed(&approval(Capabilities::all())),
                requested: Capabilities::all(),
                params: params(Seat::User),
            },
            &mut frames,
            &mut input,
        );
        assert!(matches!(
            events.as_slice(),
            [BrokerEvent::CaptureError { code: 2, .. }]
        ));
        // With nothing capturing, a pump yields nothing.
        assert!(session.pump(&mut frames, &mut input).is_empty());
    }

    #[test]
    fn close_and_shutdown_stop_capture() {
        let (mut session, mut frames, mut input) = handshaken();
        session.handle_request(
            ServiceRequest::OpenCapture {
                token_id: NO_GRANT,
                grant: relayed(&approval(Capabilities::all())),
                requested: Capabilities::all(),
                params: params(Seat::User),
            },
            &mut frames,
            &mut input,
        );

        let events = session.handle_request(ServiceRequest::CloseCapture, &mut frames, &mut input);
        assert!(matches!(events.as_slice(), [BrokerEvent::Closed { .. }]));
        assert_eq!(frames.closes, 1);
        assert!(session.pump(&mut frames, &mut input).is_empty());

        // Re-open, then shut the whole connection down.
        session.handle_request(
            ServiceRequest::OpenCapture {
                token_id: NO_GRANT,
                grant: relayed(&approval(Capabilities::all())),
                requested: Capabilities::all(),
                params: params(Seat::User),
            },
            &mut frames,
            &mut input,
        );
        session.handle_request(ServiceRequest::Shutdown, &mut frames, &mut input);
        assert!(session.is_done());
        assert_eq!(frames.closes, 2);
    }

    #[test]
    fn set_bitrate_and_keyframe_reach_the_source() {
        let (mut session, mut frames, mut input) = handshaken();
        session.handle_request(
            ServiceRequest::SetBitrate { kbps: 3_500 },
            &mut frames,
            &mut input,
        );
        session.handle_request(ServiceRequest::RequestKeyframe, &mut frames, &mut input);
        assert_eq!(frames.bitrates, vec![3_500]);
        assert_eq!(frames.keyframes, 1);
    }

    #[tokio::test]
    async fn serve_connection_runs_a_handshake_and_streams_a_frame() {
        use openstream_host_ipc::transport::{recv_event, send_request};

        let (mut service, broker_stream) = tokio::io::duplex(64 * 1024);
        let mut frames = FakeFrameSource::default();
        frames.queued.push_back(EncodedFrame {
            sequence: 7,
            timestamp_us: 1_000,
            keyframe: true,
            data: vec![0, 0, 0, 1, 0x65],
        });
        let mut input = FakeInputSink::default();
        let peer = PeerIdentity {
            uid: 1000,
            gid: 1000,
            pid: 4242,
        };

        // Run the broker over its half of the pipe.
        let broker = tokio::spawn(async move {
            let (mut reader, mut writer) = tokio::io::split(broker_stream);
            let policy = BrokerPolicy {
                ceiling: Capabilities::all(),
                frame_poll: Duration::from_millis(1),
            };
            serve_connection(
                &mut reader,
                &mut writer,
                peer,
                ConnectionContext {
                    policy,
                    authority: authority(),
                    leases: Arc::new(Mutex::new(SessionLeases::default())),
                    connection: 0,
                },
                &mut frames,
                &mut input,
            )
            .await
            .unwrap();
        });

        // Drive it from the service side.
        send_request(
            &mut service,
            &ServiceRequest::Hello {
                protocol: PROTOCOL_VERSION,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            recv_event(&mut service).await.unwrap(),
            BrokerEvent::Hello { .. }
        ));

        send_request(
            &mut service,
            &ServiceRequest::OpenCapture {
                token_id: NO_GRANT,
                grant: relayed(&approval_now(Capabilities::all())),
                requested: Capabilities::all(),
                params: params(Seat::User),
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            recv_event(&mut service).await.unwrap(),
            BrokerEvent::CaptureStarted { .. }
        ));

        // The queued frame arrives on the next poll tick.
        assert!(matches!(
            recv_event(&mut service).await.unwrap(),
            BrokerEvent::Frame {
                sequence: 7,
                keyframe: true,
                ..
            }
        ));

        // Shutting down ends the broker task cleanly.
        send_request(&mut service, &ServiceRequest::Shutdown)
            .await
            .unwrap();
        broker.await.unwrap();
    }
}
