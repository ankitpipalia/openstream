# M5: keep a hosting desktop present

## The defect

`POST /v1/presence` is a heartbeat, not a registration. The server expires an
entry after `PRESENCE_TTL`, which is 90 seconds
(`engine/lowlat/crates/signal-server/src/connect.rs:75`), and only
`connect_presence` refreshes it (`main.rs:2615`).

The desktop announces presence exactly once, when hosting is enabled, and once
more to withdraw it when hosting is disabled
(`desktop/src-tauri/src/lib.rs`, `dispatch_command_with_session`). Nothing
re-announces. So a desktop host disappears from its owner's device list 90
seconds after it starts hosting, and every later Secure Connect request against
it is refused with `TargetOffline` even though the machine is sitting there
hosting.

This is not cosmetic. Presence is what makes a host connectable, so the product
feature "leave this machine hosting and connect to it later" does not work at
all today. That is why it is a 1.0 blocker rather than a nice-to-have.

## The change

A small pure scheduler, `desktop/src-tauri/src/presence.rs`, decides when the
next beat is due. The runtime spawns one task that polls it beside the two
watchers that already exist.

- Renew every 30 seconds against the 90-second server TTL, so two consecutive
  failures still leave a third attempt before the entry lapses.
- Add up to 5 seconds of jitter, so a fleet restarted together does not beat in
  lockstep. Because it is added it *narrows* the margin against the TTL rather
  than widening it: the worst case is a 35-second gap against a 90-second
  lifetime. That is why it is a small fixed bound and not a fraction of the
  interval. It is drawn from a seeded generator, so a test can pin it.
- Announce only while the host is `Ready`. The tempting rule is "anything but
  `Disabled`", which is what the hosting lifecycle asks elsewhere, and it is
  wrong here: `HostStatus` also has `Failed`, so a host whose agent crashed
  would keep announcing itself for as long as the shell stayed open, sitting in
  its owner's list looking connectable while every request to it timed out.
- Withdraw on sign-out *before* clearing the token, since withdrawal needs it.
  Clearing first leaves the device advertised for up to a full TTL by an
  account that has signed out.
- **The loop owns every presence transition.** Enabling hosting used to
  announce unconditionally as soon as the agent had been asked to start, so a
  host that came back `Starting`, or `Failed`, was advertised anyway and
  nothing could take that back. The command path no longer announces at all.
  The schedule announces on entering `Ready`, tracks that the device is
  advertised, and withdraws once on leaving `Ready` -- which is also the only
  thing that covers an agent dying later, since no command path sees that.
  A withdrawal that does not land stays owed and retries on the same backoff.
- On failure, back off 2, 4, 8, capped at 15 seconds, and keep trying. A
  failed beat must never disable hosting: hosting is a local fact and the
  control plane's opinion of it is advisory.
- Stop beating when hosting stops or the account signs out, and beat
  immediately when hosting next starts.

Withdrawal stays where it is, on the explicit disable path. The renewal task
only announces. Racing the command path to withdraw would buy nothing: a host
that dies without withdrawing is exactly what the TTL is for.

## Follow-up: an enabled host was never `Ready`

Announcing only on `Ready` exposed a loop that had been there since the
approval flow was wired. A desktop host's child, `openstream-ffmpeg-host`,
needs a session's pairing and exits at once without one. Enabling hosting
still spawned that child with no pairing, so it failed through its restart
budget and the host never became `Ready`. With no `Ready` host, nothing was
announced, `POST /v1/connect` refused the host as `TargetOffline`, and the
approval prompt (which also waits for a ready host) never polled. The pairing
that would have let the child run comes only from an approval, so no session
could ever start.

Enabling hosting now arms the host agent instead of spawning a child:

- The agent accepts sessions and `HostHealth` reports `accepting_sessions`,
  carried by host agent IPC protocol version 2. Disabling hosting withdraws
  acceptance.
- `StartSession` spawns the child for an approved session. When the session
  ends, the host goes back to accepting, and the ended session's pairing is
  dropped so nothing runs it again.
- The shell reads an enabled agent with no child as `Ready`. While a session's
  child exists, its own state decides, as before: `Ready` while it serves, and
  `Starting` while it starts, restarts or is stopped. A session that exhausts
  its restarts still fails the host.
- An agent started with a pairing in its own environment still starts that
  session as soon as hosting is enabled.

Approval now asks the agent before the broker is told anything, under the
lifecycle lock it then keeps until the session's child is started. A host
that is disabled, or already running a session, is refused before the broker
issues the requester a credential the host could never serve.

A requester that never connects after an approval no longer blocks the host.
A child started for an approved session gets a peer-arrival deadline,
`APPROVED_SESSION_PEER_DEADLINE`. It is 180 seconds: the requester has 60 to
collect its credential, and establishment then runs in phases of at most 15
each. The agent reads the wait from the child's heartbeat phase. If the child
is still waiting for its peer when the deadline passes, the agent ends the
session as `Unclaimed`. It records no error and does not restart the child,
and the host goes back to accepting. Waiting for a peer is otherwise still
unbounded, because a host started long before its client is the protocol
working. A backend that publishes no heartbeat, like the experimental native
DRM child, is not bounded.

Tests: `an_enabled_host_with_no_session_is_ready_and_advertised`,
`a_host_stays_available_when_its_session_ends` and
`only_an_enabled_idle_host_can_take_a_session` in the shell. Against the real
agent binary, `enabling_accepts_sessions_without_spawning_a_child` covers both
`Start` and the `StartWithSettings` the shell sends.
`an_approved_session_nobody_claims_is_ended_and_hosting_continues` covers the
deadline.

Teeth:
- With the shell's idle-enabled arm disabled, five shell tests fail, among
  them the enable, adopt and session-end tests.
- With `StartWithSettings` mapped back to spawning, the agent IPC test fails.
- The unclaimed-session test fails if the deadline branch is disabled, and
  also if an unclaimed child is restarted.

## How it is tested

The scheduler takes `now` as an argument, so the tests advance a fake clock and
never sleep. Asserting on elapsed wall-clock time would be asserting on the OS
scheduler.

- `presence_is_renewed_before_the_server_ttl_expires` steps through three full
  TTL intervals and asserts no gap between beats ever reaches 90 seconds.
- `a_run_of_failures_still_beats_inside_the_server_ttl` fails every attempt and
  asserts the backoff never pushes an attempt past the TTL.
- `renewal_is_spread_without_drifting_past_the_ttl` asserts jitter varies and
  stays inside its bound.
- `hosting_that_stops_and_restarts_beats_immediately` covers the reset.

Teeth: revert `record_success` to schedule one beat and never another, which is
today's behaviour, and the first test fails on the second interval.
