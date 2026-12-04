# Pre-login host (Linux): the privilege-split machine service and broker

A machine-level OpenStream host that is reachable at the login screen before any
user logs in, without running the network-facing process as root.

## Architecture

Two boot-time system services. Their unit files are the packaged ones, in
`packaging/linux/`, and there is deliberately no second copy here: two
copies of a unit drift, and the one an operator reads is then not the one
the package installs.

- **`openstream-host-broker`** -- the only privileged process. It holds the two
  privileges that need elevation: reading the DRM/KMS scanout to capture and
  hardware-encode the screen (needs `CAP_SYS_ADMIN`), and injecting input through
  `/dev/uinput`. It is **not** network-facing, so its unit confines it to Unix
  sockets. It listens on `/run/openstream/broker.sock`, authorises the connecting
  machine service by `SO_PEERCRED`, and enforces the login-screen policy itself
  (at the greeter it grants keyboard and mouse -- so the remote user can type the
  OS password into the *native* login screen -- but never clipboard).

- **`openstream-machine-service`** -- the network-facing peer session
  (signaling, ICE, transport, negotiation, approval), run **unprivileged**. It
  drives the broker over the socket for capture and input, so the process an
  attacker can reach over the network never runs as root. It watches the logind
  seat and, on a login (greeter -> user) or logout, tells the broker to re-point
  capture through a state machine that never drops the approved peer -- the
  connection survives the login transition.

The OS password is entered into the native greeter, never an OpenStream form,
and is never sent, saved, or logged through the backend.

## Crates

- `openstream-host-ipc` -- the shared contract: wire protocol, the capture/login
  lifecycle state machine, per-session capability tokens, `SO_PEERCRED` auth, and
  the async socket transport. Pure and unit-tested (39 tests).
- `openstream-host-broker` -- the broker: a protocol core over device traits (11
  unit tests) plus the native DRM capture (`lowlat-host`), `uinput` injection
  (`lowlat-inject`), and the socket server.
- `openstream-machine-service` -- the service: the broker client, the logind seat
  reader, and the peer loop.

## Bring-up (both privileged, to prove the pipeline)

The broker must run as root for `CAP_SYS_ADMIN` and `/dev/uinput`. During
bring-up run the machine service as root too, so the socket (root-owned `0660`)
is reachable and `SO_PEERCRED` admits uid 0; the broker's `OPENSTREAM_BROKER_SERVICE_UID`
defaults to `0`. On the NVIDIA test box the broker also needs the driver
userspace on its library path (it comes from a flatpak runtime there):

```
LD_LIBRARY_PATH=$(cat ~/nvlib.path)   # NVENC/Vulkan libs
HOME=/root                            # driver caches for a root service
```

For the fully unprivileged deployment the broker gives the socket to the
machine-service account's group with `OPENSTREAM_BROKER_SOCKET_GID` (owner stays
root, mode stays `0660`) and admits that account's uid with
`OPENSTREAM_BROKER_SERVICE_UID`; the machine service then runs as
`User=openstream` with no elevation. **Verified 2026-09-16 on the GTX 970:** with
those set, a non-root (uid 1000) consumer connected to the root broker (socket
came up `root:<gid> 0660`) and captured the live session end to end
(`{"frames":4,"bytes":70125,"keyframes":1,"streaming":true}`).

## Runtime evidence (2026-09-16, GTX 970 / KDE Wayland)

The `broker_smoke` example (an unprivileged consumer that talks to the broker
exactly as the machine service does) drove the root broker end to end and got
encoded H.264 back from the live session:

```
broker_smoke: connected, broker capabilities Capabilities(31)
broker_smoke: current seat is User
broker_smoke: capture started 1920x1080, granted Capabilities(1)
{"frames": 4, "bytes": 70108, "keyframes": 1, "streaming": true}
```

i.e. `SO_PEERCRED` admit(root) -> handshake -> `OpenCapture` -> DRM scanout
(HDMI-A-1 on card0, nvidia) -> Vulkan NV12 + NVENC (Vendor) -> encoded H.264 over
the IPC. (The frame count is low because the desktop was static; the encoder
skips unchanged content. Throughput/latency profiling is a separate step.)

That run predates the broker's approval check. The broker now opens a capture
only under a verified session approval, so the same run needs one today, and
the summary line also names the mode and the outcome. See the acceptance
procedure below.

## Acceptance procedure

### The smoke test: `broker_smoke`

`broker_smoke` is an example in the `openstream-machine-service` crate. It
talks to the broker exactly as the machine service does, asks it to open a
capture on the current seat, and runs in one of two modes:

- **Probe** (`--probe`) presents no approval, and passes when the broker
  refuses it as unauthorised (`CaptureError` code 12). That proves the socket,
  the peer-credential check, the handshake and the approval check are live, and
  needs nothing but a running broker.
- **Approval** (no argument) presents a real session approval, and passes when
  encoded frames, including a keyframe, come back. It never falls back to a
  probe: with no usable approval it stops before contacting the broker.

**Where the approval comes from.** The control plane issues one when a Secure
Connect request to this machine is approved: the `session_grant` in the host's
credential, a hex-encoded `SessionGrant` tagged with this machine's grant key.
The host carries it into the pairing file it hands the machine service, and
`broker_smoke` reads it from the same places the service does: the
`session_grant` in the pairing file named by `OPENSTREAM_PAIRING_FILE`, or, when
that carries none, the hex in `OPENSTREAM_SESSION_APPROVAL`. Like the service,
it cannot mint an approval. The broker accepts one only:

- tagged with the key in `OPENSTREAM_BROKER_GRANT_KEY_FILE` and addressed to
  the device in `OPENSTREAM_BROKER_DEVICE_ID`, so the machine has to be
  enrolled first (see "Enrolling a machine for pre-login hosting" in
  `docs/BUILD.md`);
- inside its validity window, an hour from when the control plane issued it;
- while no other connection is using it. Stop the machine service while the
  smoke test runs. The test does not use the approval up: once it exits, the
  service can present the same one.

**The ceiling must include `capture`.** `OPENSTREAM_BROKER_CEILING` (in
`/etc/openstream/broker.env` on a packaged install) caps what the broker grants,
and the broker will not open a capture whose grant leaves `capture` out: it
refuses with `CaptureError` code 13, which `broker_smoke` reports as exit 21.
Unset, the ceiling grants nothing. Use `capture,keyboard,mouse` for the
login-screen flow.

The exit status says which mode ran and what happened, and the last line on
stdout says the same as one JSON object:

| Status | Mode | What happened |
|---|---|---|
| 0 | probe | the broker refused the missing approval as unauthorised (code 12) |
| 0 | approval | capture started, and frames and a keyframe arrived |
| 2 | either | no verdict: the broker was unreachable, dropped this account at its peer check, failed the handshake or did not answer |
| 10 | probe | the broker opened a capture with no approval: the boundary is absent |
| 11 | probe | the broker refused, but not as unauthorised |
| 20 | approval | the approval was refused (code 12); the broker's journal names the reason |
| 21 | approval | the approval verified, but capture is not granted (code 13) |
| 22 | approval | the approval verified and capture was granted, but the capture did not open (another code; 1 is no capturable seat) |
| 23 | approval | capture started, but no frames or no keyframe arrived |
| 64 | either | usage: a bad argument, or approval mode with no usable approval; nothing was sent |

Build it once, and install it where the account the broker admits can run it.
That is the account in `OPENSTREAM_BROKER_SERVICE_UID`: root during bring-up,
`openstream` on a packaged install. The broker drops any other account at its
peer check, which `broker_smoke` reports as exit 2.

```
cd engine/lowlat
cargo build --release --locked -p openstream-machine-service --example broker_smoke
sudo install -m 0755 target/release/examples/broker_smoke /usr/local/bin/openstream-broker-smoke
```

It uses `/run/openstream/broker.sock` unless `OPENSTREAM_BROKER_SOCKET` says
otherwise.

### 1. Pre-login capture (greeter)

With the broker installed and the box at the display-manager greeter (no user
logged in), run both modes as the account the broker admits (`openstream`
here):

```
# The broker runs at boot as a system service; confirm the seat is the greeter.
cat /run/systemd/sessions/$(sed -n 's/^ACTIVE=//p' /run/systemd/seats/seat0)  # CLASS=greeter

# 1a. The boundary is live: no approval, so the broker must refuse.
sudo -u openstream openstream-broker-smoke --probe
  # expects exit 0 and {"mode": "probe", "outcome": "boundary_live", "code": 12}

# 1b. Capture under a real approval. The pairing file is the one named by
# OPENSTREAM_PAIRING_FILE in /etc/openstream/machine-service.env; it must be
# owned by the account running the test, with no group or other permissions.
sudo systemctl stop openstream-machine-service
sudo -u openstream env OPENSTREAM_PAIRING_FILE=/path/to/pairing.json \
  openstream-broker-smoke
  # expects "current seat is Greeter", exit 0 and "streaming": true
sudo systemctl start openstream-machine-service
```

On a machine with no capturable scanout, such as a VM, 1b ends with exit 22 or
23: the approval verified and capture was granted, but nothing was captured.
That shows the approval reaches the broker and is accepted. It does not show
capture.

A reboot brings the box here automatically; SSH is available pre-login, so the
capture can be checked before anyone logs in.

### 2. Full reboot -> pre-login -> login continuity (interactive)

1. Cold reboot the host. No user logs in.
2. From the client, connect and approve: the remote screen shows the **native**
   login screen.
3. Type the OS password into that login screen (keyboard is granted at the
   greeter; clipboard is not).
4. The session continues into the desktop **without disconnecting** -- the
   machine service sees the seat change greeter -> user and re-points the broker's
   capture through the lifecycle, keeping the peer.
5. Lock, unlock, and log out should each re-point capture the same way, never
   dropping the connection.

The pieces for steps 1 and 4 are implemented and unit-tested; the live reboot
run is the remaining physical acceptance.
