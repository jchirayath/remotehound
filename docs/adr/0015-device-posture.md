# ADR-0015 — Device posture: read the machine's own malware protection, and quarantine on a finding

Status: **accepted** (2026-12-07; proposed 2026-12-05). The maintainer's answers to the open questions are under "Decisions" at the end and override the text above them where they differ. Client version: **10** for macOS and Linux (9 is the product/serial change), Windows `bootstrap.ps1` v6. Builds on ADR-0007 (tasks and consent on the
device), ADR-0008 (notifications), ADR-0009 (step-up), ADR-0010 (inventory and health rules) and ADR-0013 (signed
client updates). Contract to change when built: docs/specs/CLIENT_PROTOCOL.md (new §12.13), api/openapi.yaml
(`posture` on `Device` and `Settings`, the posture endpoints), docs/THREAT_MODEL.md, docs/DATA_INVENTORY.md.

## Context
The user asked: "Allow a module to check the device posture for existing risks like spyware, malware and other
botnet tools. If any of these are detected we take appropriate action."

An operator who opens a desktop on an infected machine puts their own browser, clipboard and credentials next to
that malware. Admins also want to know which machines have weak protection before something happens.

Already decided by the user:
- **Use what the OS already has.** Microsoft Defender on Windows, XProtect and the OS protections on macOS,
  ClamAV / rkhunter / chkrootkit on Linux where installed. RemoteHound ships no scanner and no signatures.
- **Action on a finding is "quarantine and alert".** The device is marked *at risk*, admins get an e-mail, and new
  sessions are refused until an admin clears it. The tunnel stays up so admins can still fix it with tasks.
  Clearing is admin-only, step-up confirmed and audited.

**Goal:** a cheap, read-only check that turns what the machine's own protection already knows into a clear state,
and stops new sessions to a machine that reports malware. **Not goals:** finding malware the OS protection missed;
proving a machine is clean; scanning, cleaning or changing anything by default.

## Decision
### 1. A new read-only catalog task: `security.posture`
- Level `catalog`, no parameters (any parameter is refused), idempotent, `ReadOnly: true` (so no step-up to run
  it, like `system.inventory`), server time limit 300 s. macOS, Linux and Windows. Tab **Targeted**.
- It is the first read-only probe task on **Windows** (`system.inventory` is macOS and Linux only).
- Every probe: stdin from `/dev/null`, its own timeout (15 s; 90 s for `log show`; 30 s for each Defender
  cmdlet), at most 64 KiB read, named in `errors` on failure or timeout. Nothing is installed, started, updated or
  reconfigured. It never runs a scan and never calls `freshclam`, `Update-MpSignature`, `xprotect update` or
  `rkhunter --update`.
- **Schedule:** Settings → *Check device security posture* (admin-only, off by default) keeps one
  server-maintained schedule (`system: "posture"`), every 6 hours (choice: 1, 6 or 24 h), first run immediately,
  target every eligible device. Same mechanism as the ADR-0010 health schedule. The device page has *Check now*.
- **Not in the first version:** `security.scan`, an optional quick scan (below, §9).

### 2. What it reads, and what each source can and cannot see

| OS | Source | Facts | Can see | Cannot see |
|---|---|---|---|---|
| Windows | `Get-MpComputerStatus` | AV on, real-time on, running mode (normal / passive / EDR block), tamper protection, signature age, last quick and full scan age | Whether Defender is working and current | Anything when Defender is passive or removed |
| Windows | `Get-MpThreat`, `Get-MpThreatDetection` | Per threat: name, state (active, remediation failed, allowed, remediated), whether it ran, count, last detection | Commodity malware Defender knows | Novel or targeted malware; history an admin-level attacker wiped |
| Windows | `root/SecurityCenter2 AntiVirusProduct` (client editions only) | Third-party AV name, on, up to date | That another AV is in charge | Its detections (no standard API) |
| Windows | `Get-NetFirewallProfile` | Firewall on for all, some or no profiles | Configuration | — |
| macOS | XProtect bundle version (`xprotect version` on 15+, else the bundle's `Info.plist`), and the bundle's modification time | Signature version and age | Whether Apple's list is current | — |
| macOS | `log show` for XProtect Remediator reports | Per family: name, state (detected, remediated, failed), last time | Known Mac malware families Apple targets | Anything older than the unified log keeps (often days); anything outside Apple's list |
| macOS | `spctl --status`, `csrutil status`, `fdesetup status`, `socketfilterfw` | Gatekeeper, SIP, FileVault, firewall | Hardening switched off | Detection: these are switches, not scanners |
| Linux | ClamAV: age of `daily.cvd/cld`, `clamd` active, `FOUND` lines in clamd's own log | Signature age, daemon on, detections (name, count, last) | Files its scheduled scans covered | Most Linux malware (ClamAV is weak there); anything when no scan is scheduled |
| Linux | rkhunter log, chkrootkit daily log (only if present) | Last run age, warning / infected counts | Known rootkit traces | Modern rootkits; both give false positives |
| Linux | `/etc/ld.so.preload` non-empty; SELinux / AppArmor mode; firewall | Basic signals | A classic userland rootkit trick; hardening off | Legitimate preloads look the same |

Honest summary for the docs: this reports **what the machine's own protection has noticed**. A clean report means
"nothing known was seen", not "safe". Nothing here detects a new botnet tool. A machine where an attacker has
admin or root can switch any of it off or make it lie.

**Log spoofing on the device.** Any local user can write to the journal (`logger`) or the unified log with any
subsystem name. So the runner reads only trusted fields: clamd's own log file (owned by root or clamav), or journal
entries matched on `_SYSTEMD_UNIT` **and** `_UID` (set by journald, not the sender); on macOS, entries matched on
the sender's image path inside `/Library/Apple/System/Library/CoreServices/XProtect.app/`, never on message text
or subsystem alone. Exact predicates are to be checked on macOS 13–26 before the client is written.

### 3. The result line and strict validation
The output ends with exactly one line `RH-POSTURE-V1 <json>`, at most 8000 bytes (else `{"v":1,"errors":"too_large"}`).
One flat object plus one list, `threats`, of flat objects:

```json
{"v":1,"window_days":14,"av_product":"Microsoft Defender","av_state":"on","av_realtime":"on","av_tamper":"on",
 "av_sig_age_hours":5,"quick_scan_age_hours":30,"firewall":"on","threats_total":1,
 "threats":[{"source":"defender","name":"Virus:DOS/EICAR_Test_File","state":"remediated","executed":false,
             "count":1,"last_unix":1765000000}],"errors":""}
```

| Key | Server check (a failing value is dropped and listed in the stored `dropped`) |
|---|---|
| `v` | must be `1`, else the whole line is refused |
| `window_days` | 1–90 (how far back detections were read) |
| `av_product` | `^[A-Za-z0-9 ._()+-]{1,64}$` |
| `av_state` | `on` \| `off` \| `passive` \| `absent` |
| `av_realtime`, `av_tamper`, `gatekeeper`, `sip`, `encryption`, `clamd`, `ld_preload` | `on` \| `off` |
| `firewall` | `on` \| `partial` \| `off` |
| `mac_enforce` | `enforcing` \| `permissive` \| `off` |
| `av_sig_version`, `xprotect_version` | `^[A-Za-z0-9._-]{1,32}$` |
| `av_sig_age_hours`, `quick_scan_age_hours`, `full_scan_age_hours`, `xpr_last_run_hours`, `rkhunter_age_hours`, `chkrootkit_age_hours` | 0–87600 |
| `rkhunter_warnings`, `chkrootkit_infected`, `threats_total` | 0–100000 |
| `threats` | array, at most 20 entries; an invalid entry is dropped alone |
| `threats[].source` | `defender` \| `xprotect` \| `clamav` |
| `threats[].name` | `^[A-Za-z0-9 ._:/!()+-]{1,96}$` (Defender, ClamAV and XProtect family names), at most one `/`, not first: a value that looks like a path is dropped |
| `threats[].state` | `active` \| `failed` \| `allowed` \| `remediated` \| `unknown` |
| `threats[].executed` | boolean |
| `threats[].count`, `threats[].last_unix` | 1–100000; 2000-01-01 to now + 1 day |
| `errors` | comma-separated probe names `^[a-z_]{1,24}$`, at most 16 |

Every key but `v` is optional (absent = unknown). Unknown keys are ignored. The whole line is refused (nothing
stored, audited `device.posture` failure) when it is missing, over 8192 bytes, not a JSON object, has more than 64
keys, nests anywhere but `threats`, or is not version 1. **The line counts only in the output of a
`security.posture` run**, and only the last one: a `logs.errors` summary or a custom script that prints
`RH-POSTURE-V1` is ignored, because a local user can put text in the logs. The server keeps the latest report and
the 10 newest per device (`state.json device_posture`, deleted with the device).

### 4. Findings and weaknesses: server-side policy
The device reports facts. The **server** decides what they mean, from Settings (`posture_*`, admin-only, changes
step-up confirmed under `settings.security`). Each rule has an action `ignore`, `warn` or `quarantine`:

| Rule | Default |
|---|---|
| A threat `active`, `failed` (remediation failed) or `allowed` | **quarantine** |
| A threat `remediated` that ran (`executed`) in the last 14 days | **quarantine** |
| A threat `remediated` that never ran | warn (info) |
| ClamAV detection (`FOUND`) in the window | **quarantine** |
| rkhunter warnings, chkrootkit infected lines | warn (both are noisy) |
| AV off, absent (Windows, macOS) or real-time off; tamper protection off | warn |
| Signatures older than 7 d / 30 d | warn / warn (critical) |
| Firewall off; Gatekeeper off; SIP off; FileVault / disk encryption off | warn |
| `ld_preload` on | warn |
| No AV on Linux | ignore (most Linux machines run none) |
| No report for 3 scheduled checks while the device is online and eligible | warn (§6) |

Warnings are **weaknesses**: they show as health rules under a *Security* heading (ADR-0010 engine, Health
column, digest) and never block anything. A rule set to `quarantine` is a **finding**.

### 5. Trust: posture can only make things stricter
A device reports on itself, and a compromised one can lie. So:
- Posture **never grants** anything. A clean report does not lift a quarantine, skip a check, or raise a level.
  Only an admin's *Clear* does.
- A device can only quarantine **itself**. Results are bound to the run the server issued to that device's key.
- A low-privileged local user can cause a finding on purpose (download the EICAR test file). That is accepted: it
  blocks new sessions to that one machine until an admin clears it, and it ends nobody's open session (§7).
- No change to the tunnel policy: no new channel, exec command or forward. `task-fetch` / `task-result` are unchanged.

### 6. Missing or stopped reports
- *Posture unknown* is shown, never *OK*, when there is no report: tasks off, client too old, or not checked yet.
- A device that **was** reporting and then stops (3 missed checks while online, or its task level drops to `off`)
  gets the *stopped reporting* weakness and one e-mail. Malware with root could do this; so could root. Default is
  warn, not quarantine, because devices also lose consent for ordinary reasons.
- Stopping never clears a quarantine. A device that goes offline stays at risk.

### 7. The quarantine state machine and where it is enforced

```
            finding in a stored report                 admin "Mark at risk" (audited)
   clear ──────────────────────────────▶ at_risk ◀────────────────────────────────
     ▲                                     │
     └──── admin "Clear" (step-up, note) ──┘
```

- **`at_risk`** stores: since, the findings that caused it, the run ID (or the admin for a manual mark).
- **Clear** needs a new permission `device.posture_clear` (admin only, group-scoped, 404 across groups), a note
  (1–500 characters) and a step-up that is **always** confirmed, whatever the policy (like `session.passkey_login`).
  Audited `device.posture_clear` once, with the note and the findings acknowledged.
- Clearing **acknowledges** the listed findings (source + name + state + last detection). The same finding in a
  later report does not quarantine again; a new threat, or a later detection of the same one, does. This stops a
  long Defender history from re-quarantining every 6 hours. *Clear and check now* runs `security.posture` at once.
- **Enforced** (new error `409 DEVICE_AT_RISK`, with help naming the threats and who can clear):
  - `device.connectTarget`, the one check every new session passes: RDP, VNC, SSH and passkey SSH sign-in.
  - The Guacamole gate: a connect blob minted before the quarantine (valid up to 60 s) is refused.
  - `joinSession` (an owner's rejoin and a grantee's join) and `shareSession` (no new shares).
- **Not enforced:** the tunnel stays up; tasks of every kind keep running (that is how admins fix it); presence,
  health and inventory continue. Disabling the device is still available and still kicks the tunnel.
- **Existing sessions are not ended.** Reasons: the person in a session is often the one fixing the machine; a
  finding can be caused on purpose by any local user (§5), and ending sessions would hand them a way to kick admins
  out; and the device already had the session's screen and clipboard before the finding. Instead the e-mail and the
  posture card list the open sessions with one-click *End* (the existing admin action). A Setting *End open
  sessions on quarantine* (off by default) is for orgs that want it.

### 8. Notifications, API and UI
- **Notifications:** new category `posture`. Entering `at_risk` sends an **instant** e-mail to admins (device,
  group, threats, open sessions, link), under the hourly cap; many devices within one 15-minute window become one
  e-mail listing them. Clears and *stopped reporting* go in the digest. Push/chat channels may subscribe (ADR-0008).
- **Audit:** `device.posture` (stored / refused, attrs run_id, dropped, findings), `device.posture_at_risk`
  (by system or admin), `device.posture_clear`, `session.open` denied with reason `at_risk`. OBSERVABILITY.md gets a row.
- **API:** `posture {state, since, checked_at, findings, weaknesses}` on every device; `GET
  /api/v1/devices/{id}/posture` (`device.read`); `POST …/posture/clear` and `POST …/posture/quarantine` (admin);
  device list filter `?posture=at_risk|weak|ok|unknown`.
- **UI (outline):** an *At risk* badge (icon + words, never color alone) on the device row and page header;
  Connect buttons disabled with the reason; a **Posture** card on the device page (state, last check, protection,
  OS switches, a threats table of name / state / ran / when, weaknesses, *Check now*, *Clear…*, *Mark at risk*,
  open sessions); a device-list filter; an at-risk count on Overview; a *Security posture* section in Settings.
  All four states, light and dark, 44 px targets, help registry, docs/user/posture.md.

### 9. Optional quick scan (later, separate task)
`security.scan`, level `catalog`, **not** read-only (so `task.run` step-up applies), parameter `minutes` 1–30
(default 10), run on request only, never scheduled. Windows: `Start-MpScan -ScanType QuickScan`; Defender may
quarantine what it finds, by its own policy, and the scan can outlive our time limit inside the Defender service.
Linux: `clamscan` (no `--remove`), `nice`/`ionice`, of `/tmp`, `/var/tmp`, `/dev/shm` only, with a size cap. macOS:
`skipped` (no supported on-demand scanner). A posture check follows it.

### 10. Clients and protocol
- **macOS and Linux:** the next client version (v9 at the time of writing) adds `security.posture` to the runner
  and its schema. It reaches `catalog` devices through `client.signed` (ADR-0013); the server does not send the task
  to older clients (`min_client`, CLIENT_PROTOCOL §12.5a), and their Health view shows *Client update available*.
- **Windows:** `bootstrap.ps1` `$ClientVersion = '6'` adds it to `remotehound-tasks.ps1`. Windows has no remote
  update, so an Administrator re-runs the one-liner (the level is kept).
- **CLIENT_PROTOCOL.md:** new §12.13 (probes per OS, trusted-field rules, the line, the key table, test hooks),
  rows in §12.6, §12.9 and §12.10. **client/test/run.sh** gains `posture.sh` and posture cases in `tasks_ps1.ps1`.
  Changes to `client/` go past the `tunnel-security-reviewer` agent.

### 11. Privacy: what leaves the device
Product names and on/off states, versions, ages, counts, threat **signature names**, their state and time.
**Never:** file paths or file names (Defender's `Resources`, the path before ClamAV's `FOUND`), user names, process
command lines, hashes, raw log lines. The runner extracts the fields; the server also refuses a threat name that
looks like a path (§3). Visible to everyone with `device.read`, like health facts.

## Threat model rows (to add)
| # | Threat | Control |
|---|---|---|
| S10 | A compromised device reports itself clean | Posture is advisory and only tightens; clean never clears; stated in docs |
| D5 | A local non-admin user triggers a quarantine (EICAR) | Affects one device's new sessions only; open sessions kept; admin clears; threat named in audit |
| T3 | Fake detections written into logs, or `RH-POSTURE-V1` printed by another task | Trusted log fields only; the line counts only from `security.posture` runs |
| R2 | Malware stops reporting or lowers the task level | *Stopped reporting* weakness and e-mail; never clears a quarantine |
| E6 | Quarantine lifted by a stolen admin session | `device.posture_clear` admin-only, step-up always confirmed, note required, audited |
| E7 | An at-risk machine re-enrolls (provisioning *replace*) to get a clean record | Audited; open question 9 |
| I8 | Posture data leaks user information | Names and counts only; no paths; DATA_INVENTORY row |

## Test plan
- **Unit:** the parser (each key valid and invalid, size, nesting, 21 threats, unknown keys, version, last line
  only, ignored outside `security.posture`); the policy table; the state machine (acknowledged findings, a new
  detection re-quarantines, stopped reporting, manual mark).
- **Integration (`internal/integration`, real SSH + HTTP):** a report with a finding → `at_risk`; then connect is
  refused for every service and for passkey SSH, a pre-minted blob is refused, join and share are refused, an open
  session survives, tasks still run. Denied paths: operator clear (403), other group (404), admin without step-up,
  operator *Mark at risk*, settings without step-up. One audit record per change; one e-mail per transition.
- **Client:** stubbed `log`, `spctl`, `csrutil`, `clamd` logs, journal and Defender cmdlets; timeouts; missing
  tools; spoofed journal / unified-log lines ignored; fixtures with file paths produce no path in the output;
  size cap. **UI:** `node --test` for the card, badge and filter states.
- **Azure release gate (`e2e/azure/run.sh`):** on Windows 11 and Server 2019, write the EICAR test string to a temp
  file; Defender removes it; run `security.posture`; expect `Virus:DOS/EICAR_Test_File`. The gate sets the
  "remediated, never ran" rule to `quarantine`, then checks `at_risk`, connect refused (API and browser), the
  e-mail, clear with step-up, connect works. On Ubuntu 22.04 with ClamAV, EICAR in `/tmp` scanned by `clamdscan`
  gives a `FOUND` line and the same flow. The Mac leg checks a clean report only: EICAR is not an XProtect target and
  real Mac malware is not used.

## Alternatives
- **Ship our own scanner or signatures.** Ruled out by the user; also a large, risky maintenance job.
- **osquery or another agent.** A second install, against "no client install".
- **EDR vendor APIs (Defender for Endpoint, CrowdStrike).** Stronger, because the vendor's cloud is not the device's
  word. A later, server-side addition for orgs that have one.
- **Drop the tunnel on a finding.** Removes the way to fix the machine. Rejected.
- **End open sessions by default.** Gives anyone who can trigger a finding a way to kick admins out. Kept as a Setting.

## Decisions (maintainer, 2026-12-07)
1. **A removed threat quarantines only if it ran in the last 14 days**; otherwise it is a warning on the Health view.
2. **Admins may Connect anyway** while a device is at risk: admins only, a passkey every time (whatever the step-up
   setting), audited (`device.connect` with attr `posture_override`). Operators and viewers are refused. *(Changed
   from the proposal.)*
3. **Open sessions stay open.** The e-mail and the posture card list them with **End**; there is no setting that ends
   them automatically.
4. **A device that stops reporting is a warning only** ("posture unknown" after 2 days); never quarantined for it.
5. **An ignore list of threat names** in Settings: exact names, admin-only, passkey, audited (`settings.update` field
   `posture_ignore`). An ignored detection is a warning, never a quarantine. *(Changed from the proposal.)*
6. **E-mail admins only** (a new notification category, opt-out on the Profile).
7. **Scheduled checks are off** until an admin turns them on (every 6 h); **Check now** works on any eligible device.
8. **Linux without a scanner shows as info** ("no scanner", with a hint to install ClamAV); never a warning or a
   quarantine. *(Changed from the proposal.)*
9. **A re-enrolled machine starts at risk** when the new entry matches the quarantined one (same serial number, or
   same hostname and OS), so re-enrolling cannot clear a quarantine.
10. **`security.scan` comes later**, with its own design and review. *(Carried out by
    [ADR-0025](0025-security-scan.md), 2027-01-01, which also lets that task install approved tools.)*

## As built (server side)
Differences from the decision above, found while building the server part (the client part, v10 and
`bootstrap.ps1` v6, comes separately):
- **One permission, `device.posture`** (admins, group-scoped: 404 for another group before 403), covers Clear, Mark at
  risk and Connect anyway, instead of a separate `device.posture_clear`. Step-up actions: `device.posture_clear` and
  `device.posture_override` (a passkey whatever the policy), `device.posture_mark` (per the policy).
- **The policy is fixed** (the rules in "Decision" with decision 1), plus the ignore list (decision 5); per-rule actions
  are not configurable. The step-up-gated Settings fields are `posture_collect`, `posture_interval_hours` (1, 6 or 24)
  and `posture_ignore`.
- **The passkey confirmation for Clear and the override** is the step-up grant, which covers dangerous actions for 5
  minutes (ADR-0009), so "a passkey every time" means a confirmation at most 5 minutes old. Both need a passkey added
  at least 24 hours ago (as passkey sign-in, ADR-0012), so one a stolen session just added cannot do it
  (`PASSKEY_TOO_NEW`). The override is audited on `session.open` (attr `posture_override`), not on a separate
  `device.connect` record; a non-admin's request is audited as denied.
- **Enforced at the tunnel too:** the tunnel asks a new optional hook, `SessionGate.AdmitSession`, before it opens a
  channel for a listener connection, and RemoteHound refuses connections to a device at risk unless an admin's override
  link for it was signed in to Guacamole at the gate in the last 30 seconds (armed by the gate after it redeemed the
  link for that admin; a link merely pending admits nothing, so an old token that reconnects while the admin has not
  opened the link yet cannot take its one admission). Without it, a Guacamole token minted before the quarantine could
  open new connections (a reconnect), since the gate sees each link only once. It narrows what reaches a device and
  widens nothing.
- **Links minted before a quarantine:** the Guacamole gate also checks every connect link against the server's own
  record of the links it minted (kept apart from the session-attribution list, which the tunnel consumes) and refuses
  one for a device at risk unless it was an admin's override. A link this server run did not mint, or a join into an
  unknown session, is refused (fail closed).
- **Parsing:** the line is `RH-POSTURE-V1 <run_id> <json>`, with the run's ID from `task-fetch`. Marker lines without
  this run's ID are ignored, so a probe that echoes text an attacker wrote earlier cannot pass for the report; two
  with it are refused. CLIENT_PROTOCOL §12.13 must say so (client PR).
- **Override admits one connection:** the tunnel's check uses up the override when it admits a connection, and that
  connection is attributed to the admin.
- **Open sessions (decision 3):** the posture card lists them with **End** while the device is at risk; the e-mail
  says they were not ended and points to the device page, but does not list them.
- **A clear goes to the security digest**, not an instant e-mail; entering at risk is instant (category `posture`).
- **"Posture unknown" (decision 4)** is a health warning after 48 h without a report; no e-mail.
- **Re-enrollment (decision 9):** only a device in the **same group**, created after the quarantine began, inherits it,
  and never one an admin has cleared. Serial and hostname are the device's own word, so matching across groups would
  let a device in one group quarantine another group's machines (or collide on a default hostname). Replace and
  keep-newest-N trimming never delete a device at risk (that would erase its quarantine); an admin's manual delete
  does, and is audited.
- **macOS:** XProtect Remediator's reports are redacted in the unified log (`<private>`) and its database is not
  readable, so a Mac reports protection status only (XProtect version, Remediator's last run, Gatekeeper, SIP,
  FileVault, the firewall) and is never quarantined by a detection. (`XProtectRemediatorEicar` exists, so "EICAR is not
  an XProtect target" above is wrong; it just cannot be read.)
- **Schedule:** a server schedule of a new kind, `every` (`every_hours`), kept by Settings like the health schedule
  (`system: "posture"`); users cannot create one.
- **Not built yet:** the Azure gate stages.

## As built (client)
Client version 10 (macOS, Linux) and Windows `bootstrap.ps1` v6; CLIENT_PROTOCOL §12.13 is the contract. Differences
from the decision above:
- **macOS** reports protection status only (XProtect version and install time, Remediator's last run from entries
  whose process image is inside `XProtect.app`, Gatekeeper, SIP, FileVault, the firewall), as the server's "as built"
  says; `csrutil`'s *Custom Configuration* counts as SIP off.
- **Linux detections** come from clamd's own log files (regular files owned by root, `clamav` or `clamscan`, not
  writable by others; others are skipped and named in `errors`) and its journal (matched on `_SYSTEMD_UNIT` and
  `_UID`), deduplicated by time and name. All ClamAV detections have state `unknown`. A clamd log line without a time
  counts only while its file changed within the 14-day window. Linux also reports encryption (`lsblk`) and the firewall.
- **Windows** runs each cmdlet in a runspace of its own with a 30 s limit. A Defender threat is listed when it is
  active, failed or allowed, or was detected within 14 days. Another antivirus product is reported only when Defender
  is not on. BitLocker on the system drive is reported as `encryption`.
- Threat names are checked on the device by the same rule as on the server, so a path never leaves the device; a
  name that fails is counted as `unrecognised-name` rather than dropped.
- Security review (tunnel-security-reviewer) findings fixed before merge: journal read with `-a` and filtered before
  any cap, continuation lines keep their time (only an unindented line starts an entry); log-file times read in awk and never going backwards, so a file name cannot date its own detection out of the window; byte-bounded log tails with NUL bytes removed and caps named in
  `errors`; future detections limited to 5 minutes; group-writable logs and writable parent folders refused; no
  `date -d` on macOS (and `lg_date` made the same, as a precaution); Remediator's last run matched on its own programs; ClamAV accounts from
  local files only.
