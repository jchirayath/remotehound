# ADR-0010 — Device health: a read-only inventory task and server-side health rules

Status: accepted, implemented (2026-11-29) for macOS and Linux. Builds on ADR-0007 (device tasks) and
ADR-0008 (notifications). Roadmap item 10.
Contract: docs/specs/CLIENT_PROTOCOL.md §12.6–12.7 (`system.inventory`), the `health` endpoints and the
`health` fields of `Device` and `Settings` in api/openapi.yaml.

## Context
Admins want to see at a glance which machines need attention: an OS that no longer gets security updates,
updates waiting, low disk, a battery that needs service, sleep settings that drop the tunnel, machines
offline for long, old clients. The server already knows some of this (presence, OS and version, Mac model,
client version, transport, install scope, task level, and the macOS support badge). The rest is only
known on the device, and since ADR-0007 a consenting device can run catalog tasks.

## Decision
### Data sources
1. **What the server knows** — evaluated for every device, tasks or not.
2. **`system.inventory`**, a new catalog task (level `catalog`, no parameters, idempotent, 600 s) that
   **only reads**: OS name/version/build; pending and security update counts (`softwareupdate -l`;
   `apt-get -s` with no locking, or `dnf --cacheonly`: the package lists already on the machine, never a
   deliberate refresh or an install — the tools may still touch their own caches, locks and logs, and
   `softwareupdate -l` contacts Apple's catalog); disk total/free on `/`; uptime and last boot; battery presence, charge, cycle
   count and condition (`pmset`/`system_profiler`; `/sys/class/power_supply`); sleep minutes on AC and on
   battery (`pmset -g custom`; logind's `IdleAction`); FileVault / LUKS, firewall, and on macOS Remote Login
   and Screen Sharing on or off. Every probe has its own timeout, stdin from `/dev/null`, at most 64 KiB
   read; failures are named and tolerated. The output is one line `RH-INVENTORY-V1 {json}` of allow-listed
   values, at most 8 KiB. It ships in client v2 (`RH_CLIENT_VERSION=2`).
3. **Storage**: the server parses only that line, validates every fact on its own (allow-lists, ranges;
   a bad fact is dropped and listed, unknown keys ignored, the whole line refused only when too large, not
   JSON, or not version 1) and stores it as the device's latest inventory with a timestamp, plus a history
   of the 10 newest (`state.json device_health`, deleted with the device).
4. **Scheduling**: Settings → *Collect device health daily* (admin-only, off by default) keeps **one**
   server-maintained schedule (`system: "health"`): `system.inventory`, daily 04:00 UTC, 20-hour window,
   first occurrence immediately, target *every device* (`target.all`, which the API refuses). It reuses the
   ADR-0007 scheduler, dispatch and broker. Ineligible devices get no run (not a daily `not_eligible`
   flood); their Health view says *No inventory (tasks off)* and how to turn tasks on.

### Health rules (internal/health, evaluated on read)
Each gives ok / info / warning / critical with a reason and a fix, and a prefilled catalog task where one
fixes it (with whether this device can run it now):

| Rule | Level | Fix task |
|---|---|---|
| offline > 7 d / > 30 d | warning / critical | — |
| macOS older than the oldest patched (15) | critical | — |
| security updates pending / for > 14 d (tracked as `security_since`) | warning / critical | `os.patch` |
| more than 20 updates pending | warning | `os.patch` |
| free disk < 10 % / < 5 % | warning / critical | — |
| battery condition not Normal | warning | — |
| sleep on AC > 0 ("the device will drop its tunnel when idle") | warning | `power.set` `on=ac, sleep_minutes=0` |
| client older than this server's (from the embedded scripts) | info; warning while collecting if it cannot run the inventory | `client.update` |
| inventory older than 3 d (or none 3 d into collection) while collection is on | warning | `system.inventory` |
| *Security posture (ADR-0015, `internal/health/posture_rules.go`):* at risk (quarantined) | critical | — |
| antivirus off / passive / absent, real-time or tamper protection off, signatures > 7 d / > 30 d | warning / critical | — |
| firewall, Gatekeeper, SIP or disk encryption off, `/etc/ld.so.preload` in use | warning | — |
| threats removed that never ran, ignored detections; rkhunter warnings or chkrootkit infected lines | info; warning | — |
| Linux with no ClamAV signatures, rkhunter or chkrootkit | info | — |
| no posture report for 2 days from a device that was reporting | warning | `security.posture` |

The thresholds are Settings (`health_*`, validated: critical beyond warning). A disabled device is not
checked. A device's status is its worst issue's level.

### UI
A **Health** column (icon + words + count; colour never alone) and filter in the device list, sortable;
a **Health** tab on the device page (rules with reason, fix and *Run task…*, *Collect now*, the latest
facts, the history); a fleet **Health** card on Overview (counts by level, top issues). All four states,
light and dark, 44 px targets, help registry entries, docs/user/health.md.

### API
`GET /api/v1/devices/{id}/health`, `GET /api/v1/health/summary`, and `health {status, issues, top}` on every
device in `GET /api/v1/devices` (filter `?health=ok|info|warning|critical|attention`, order `health`).
Authz is `device.read`, group-scoped, 404 across groups. Collection is a Setting: admin-only, audited
(`settings.update`, and `task.create` / `task.delete` with `system=health`).

### Notifications
The `health-evaluate` job (15 min) audits `device.health_critical` when a device newly enters critical on a
rule — at most once per device per rule per day (bookkeeping in `device_health`). The notifier collects
those into a **Device health** digest e-mail (new category `health`), sent with the 15-minute digest and
counted against the same hourly cap (held for the next window when over it).

## Implementation notes
- The system schedule's authorization is not its creator's: `creatorScope` allows it only for
  `system.inventory` and only while `health_collect` is on; it cannot be paused or stopped from Tasks
  (409), and only admins see it. The job re-creates or ends it if it drifts from the Setting.
- macOS updates count as security updates (Apple ships its security fixes in OS updates and labels nothing
  else); on Linux, `-security` suites (apt) and `updateinfo --security` (dnf). Package lists are not
  refreshed, so counts are as of the machine's last refresh.
- The macOS support threshold (15) lives in `health.MacOSOldestSupported` and in web/ui/lib/format.js; a
  test keeps them equal.

## Consequences
+ One place to see what needs fixing, with one click to the task that fixes it; works partly (presence,
  OS support, client) for every device and fully for consenting ones.
+ No new transport, permission or exec command: the inventory is one more catalog task over ADR-0007.
− Device configuration facts (encryption/firewall/sharing on or off) are stored and visible to everyone who
  can read the device (THREAT_MODEL S6, DATA_INVENTORY).
− A device reports its own facts: a compromised device can lie about itself (only about itself).
− Devices need client v2 for the inventory; older ones show "Client update available".
