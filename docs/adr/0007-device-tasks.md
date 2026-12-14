# ADR-0007 — Device tasks: scheduled maintenance and one-off jobs

Status: accepted, implemented (2026-11-29) for macOS and Linux; Windows later. Builds after ADR-0006.
Contract: docs/specs/CLIENT_PROTOCOL.md §12 and the `tasks` endpoints in api/openapi.yaml.

Implementation notes (where it differs from or sharpens the text below):
- The runner's login is a separate SSH connection `<device ID>+task` (like `+install`), so it never
  replaces the live tunnel; `task-fetch` needs a live `agent v2` tunnel with a level other than off.
- `client.update` is server-supplied code (the install script in update mode), so it needs level
  `custom`, like custom scripts, and is hash-checked the same way.
- `user.add` is Linux only: macOS cannot set a password unattended without exposing it on a command
  line (THREAT_MODEL S6). On Linux the password reaches `chpasswd` on stdin.
- Stop-on-failure-rate is judged once two runs of the occurrence finished (or the only one did);
  canceled, missed and not-eligible runs do not count.
- Schedules use a fixed IANA time zone (default UTC); the device's own time zone is not used yet.
- Authorization is re-checked at every occurrence, dispatch and fetch (the creator's role, state and
  current groups, and the operators setting), not only when a schedule is made; operators never run
  `user.add`, and only admins lift a console limit.
- Failures notify admins in a new e-mail category `tasks` (ADR-0008): the first failure of a task in an
  hour is an e-mail, the rest are counted in the digest.

## Context
Operators want routine maintenance (OS patches, software updates) and targeted one-off changes (add a
user, set power settings, restart) to run on devices without opening a desktop session and typing a
password — for one machine, a hand-picked set, a group, or a tag, now or on a schedule.

Today the server can **never** run anything on a device: the tunnel's stdout carries only `ok`, `ping`,
`reconnect` and `revoked` (CLIENT_PROTOCOL §4), and enrollment consent covers remote *access*, not
unattended execution. Running tasks reverses that, so a RemoteHound compromise could become root on
every device that accepts tasks. The design therefore puts the device in charge of what it will run.

## Decision
### Consent lives on the device
- Each device has a **task level**: `off` (default — including every device enrolled before this
  feature), `catalog`, or `custom`. It is chosen **on the device**: an enrollment flag
  (`--tasks=catalog|custom`) or `remotehound-tasks enable <level>` run as root, written to the
  root-only install folder. The device sends it in its hello (`tasks=<level>`); the server stores it
  for display but **the device enforces it** — a server that asks for more is refused locally.
- The console can only **lower** a device's level (or pause tasks); raising it needs someone at the
  device. Typed (`ssh-manual`) and attended devices have no runner and are always `off`.
- A system-scope install is required (the runner needs root); user-scope installs stay `off`.

### What can run
- **Catalog tasks are code shipped inside the client**, not text sent by the server. The server sends a
  task name and typed parameters; the client checks every parameter against its own schema
  (enum, integer range, regex) before running anything. Initial catalog (macOS / Linux):

  | Task | macOS | Linux | Parameters |
  |---|---|---|---|
  | `os.patch` | `softwareupdate -ia` (+ `--restart` if asked) | `apt-get`/`dnf` security + all upgrades, non-interactive | `restart`: never / if-required |
  | `software.update` | `brew upgrade` as the console user (if brew present), App Store CLI if present | `apt`/`dnf`/`snap`/`flatpak` refresh | — |
  | `user.add` | `sysadminctl -addUser` | `useradd -m` + `chpasswd` | `username` (regex), `full_name`, `admin` bool, `password` (sealed, one-time) |
  | `power.set` | `pmset -c`/`-b` | `systemd-logind`/`gsettings` where present | `on`: ac/battery, `sleep_minutes` 0–180, `disk_sleep_minutes`, `display_sleep_minutes` |
  | `system.restart` | `shutdown -r +1` | `shutdown -r +1` | `delay_minutes` 1–60 |
  | `client.update` | re-runs the installer with the pinned client | same | — |
- **Custom scripts** (`custom` level only): an admin-written sh script stored in RemoteHound, versioned,
  with a SHA-256 shown in the UI. Sent over the tunnel with its hash; the runner checks the hash before
  running. Max 64 KiB.
- Passwords for `user.add` are sealed in `state.json` (AES-GCM, AAD = run ID), delivered once in the
  task payload, wiped server-side after delivery, never logged or shown again.

### Transport: over the existing tunnel (protocol `agent v2`)
- A device that supports tasks logs in with `agent v2 … tasks=<level>` (v1 keeps working, level `off`).
- New stdout control line: `task <run-id>` — "you have work". The runner fetches it with a separate
  exec on its own key: `task-fetch v1 <run-id>` → JSON payload (task, params, script+hash, deadline).
  Results go back with `task-result v1 <run-id> <status> <exit-code>` with the output on stdin
  (capped 256 KiB, tail kept). Both are new exec commands on the device's transport only: a security
  change to `internal/tunnel/server.go` with denied-path tests (no other command, no pty, per-device
  run IDs only — fetching another device's run returns not-found).
- Integrity comes from the pinned SSH host key (as enrollment), so old Macs need no modern TLS.

### The runner (device side) — error handling and recovery
- `remotehound-tasks` (sh, shipped with the client, root). One task at a time (lock file with PID and
  stale-lock detection). Each run gets a work folder under the install folder:
  `runs/<run-id>/{payload,state,output.log,exit}`.
- **States:** `received → running → done|failed|timed_out|refused`, persisted before each step, so a
  crash, reboot or power loss is detected on restart: a run found `running` after a reboot is reported
  `interrupted` and **not re-run** unless the task is declared idempotent (`os.patch`,
  `software.update`, `power.set` are; `user.add` checks whether the user exists first; custom scripts
  declare it in their header).
- Timeouts per task (default 30 min, `os.patch` 3 h), enforced with a watchdog that kills the process
  group. Output is captured with a size cap; exit code and duration recorded.
- **Delivery is at-least-once, execution is at-most-once:** results are queued on disk and re-sent on
  every reconnect until the server acknowledges; the server deduplicates by run ID. A run whose
  deadline passed before the device fetched it is reported `expired` without running.
- Pre-checks per task (disk space for patches, on AC power for `os.patch` on laptops unless overridden,
  no logged-in user for restarts unless `force`), reported as `skipped: <reason>` rather than failures.
- Tasks that reboot write `reboot_pending` first; after boot the runner reports the final result.
- `remotehound-tasks status|history|pause|resume|disable` for someone at the device.

### Server side
- **Task definitions** (catalog task + parameters, or a custom script version) and **schedules**:
  run once (now / at a time) or recurring (daily / weekly at a time in a maintenance window, the
  device's timezone or a fixed one).
- **Targets:** devices, a saved set, a group, or a tag — resolved at each run (a device added to the
  group later is included). Devices whose level is too low are listed as `not_eligible`, not silently
  skipped.
- **Runs:** one per (schedule occurrence × device). Offline devices get the task when they reconnect
  within the window; otherwise `missed`. Concurrency cap per schedule (e.g. 5 devices at a time) and
  stop-on-failure-rate option (pause the rollout if > N% fail). Cancel (pending runs), retry failed.
- Scheduler runs inside the jobs registry (CORE-10): a 30 s tick, single-flight, backoff.
- **Authz:** new permissions `tasks.read` (operators, own groups), `tasks.run` (admins; operators may run
  catalog tasks on their groups if an admin allows it in Settings), `tasks.manage_scripts` (admins).
  Group-scoped, 404 across groups. Every create/run/cancel audited (`task.*`); each run's result
  audited `task.run_result`.
- **Retention:** run output kept 90 days (Setting), redacted by the logger's patterns before storage.

### UI
- **Tasks** screen: *Catalog* (common tasks — patch, update software, add user, restart — each a card
  with "Run…"), *Targeted* (power settings and other per-machine changes), *Scripts* (custom, admins),
  *Scheduled* (upcoming and recurring), *History* (runs, filterable by device/status, output viewer).
- Device page: a **Tasks** menu ("Run task…", last results, task level and how to raise it).
- Device list multi-select → "Run task…". Run dialog: task, parameters, targets preview (eligible /
  not eligible with reasons), when (now / at / recurring), concurrency.

## Consequences
+ Common maintenance without passwords or desktop sessions; per-device consent that the server cannot
  widen; full output and audit trail; recovers from reboots and dropped tunnels without double-running.
− A RemoteHound compromise can run catalog tasks (and custom scripts on `custom` devices) as root on
  opted-in devices. Bounded by the device's level and the client-side parameter checks; recorded in
  THREAT_MODEL (S6). Admins should keep most devices at `catalog`.
− Every device must update its client (`agent v2`) and opt in on the device before tasks reach it.
− Catalog additions need a client release (by design).
