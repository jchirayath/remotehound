# ADR-0016 — Device connection history

Status: accepted (2026-12-13)

## Context
Operators want to see when a machine was connected and when it was not. Until now only the latest
`last_seen_at` was kept. `tunnel.open` / `tunnel.close` are in the container log (30 MB, then gone);
`device.connect_tunnel` is audited, but closes are not, so no duration or gap can be worked out; the
online/offline alerts (`internal/presence`) are opt-in and debounced.

## Decision
- **Own records, not the audit log.** `internal/connections` stores one record per connection: start, end,
  reason, address, client version. A flapping device would otherwise bury the audit trail, and the two
  need different retention.
- **Beside the state file.** One value per device in the shared blob store (`store.Blobs`, namespace
  `connections`), because `state.json` is rewritten on every change (ADR-0003). At most 5,000 records a
  device, kept `connection_retention_days` (default 90). Deleting a device deletes its file at once; the
  hourly `retention` job also removes files whose device no longer exists.
- **Fed by the tunnel hooks** that already feed the alerts. `Hooks.Disconnected` now carries the close
  reason. It is mapped to a fixed list; nothing a device sends becomes a reason.
- **RemoteHound's own downtime is unknown, not offline.** The server's running times are stored too
  (namespace `server-runs`), with a heartbeat every minute (job `connection-history`). After a crash, open
  connections are closed at the last heartbeat. A device that was connected when the server stopped and
  returns within 5 minutes of the start has no gap held against it.
- **States are computed when read**, from the exact records. Segments too short to draw are merged into
  `unstable` ones after the figures are worked out, so an answer has at most 601 segments per device.
- **Bounded writes.** A device's file is written at most about once a minute. In between, a device that
  reconnects in a loop is kept in memory and written by the heartbeat or a clean stop, so a crash loses at
  most that minute. Otherwise each login would rewrite up to 700 kB while every other login waits.
- **Best effort.** A failed write is logged (`connection.history_failed`) and counted, retried by the
  heartbeat, and never affects the tunnel. The heartbeat also repairs records that missed an event. A failed read never leads to a write, so a
  passing disk error cannot replace a history with an empty one.
- **Access** is `device.read` in the device's group, like `last_ip` and `seen_addrs`, which already show the
  same kind of data: 404 for another group's device, left out of the fleet view. The fleet view has its
  own limit of 60 requests a minute per user, because each one reads up to 50 files.

## Consequences
- Timelines start at the upgrade. Connects in the audit log are not imported: without their ends they would
  be guesses.
- A device that vanishes is noticed after missed keepalives, so its end time can be late by that much.
- An older binary ignores the files; going back and forth loses only the time it ran. That time reads as
  unknown, because no heartbeat was written.
