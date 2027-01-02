# ADR-0025 — Security scan: look for malware, unauthorized access and weak settings on a device

Status: **accepted** (2027-01-01). Carries out ADR-0015 §9 and its decision 10 ("`security.scan` comes later, with its
own design and review"). Builds on ADR-0007 (tasks, consent on the device), ADR-0009 (step-up), ADR-0010 (health rules),
ADR-0013 and ADR-0024 (signed clients). Client versions: **18** for macOS and Linux, **13** for Windows. The wire
contract is docs/specs/CLIENT_PROTOCOL.md §12.15.

## Context
`security.posture` reads what a machine's own protection already knows. It never scans, reads no sign-in logs and checks
few settings. The maintainer asked for a full scan: malware, spyware, signs of unauthorized access in the logs, and weak
settings, using open source tools where possible.

Decided by the maintainer (2027-01-01):
- **A scan may install tools on the device, but only tools approved in RemoteHound for security scans.** This changes
  ADR-0015's "RemoteHound ships no scanner" for this task only. `security.posture` stays read-only.
- **An admin chooses the level: 1, 2 or 3.**
- Sign-in and persistence checks, settings checks, the malware scan and the deep tools are built together.

## Decision

### 1. One task, three levels
`security.scan`, task level `catalog`, on request or on an ordinary task schedule. Each level includes the ones below it.

| Level | Adds | Installs | Time limit |
|---|---|---|---|
| **1 Basic** | Sign-ins, accounts, persistence and settings, with the tools the OS has | Nothing | 15 minutes |
| **2 Standard** | A malware scan of the usual places (Defender quick scan; ClamAV on macOS and Linux) and Lynis | ClamAV, Lynis | 1 hour |
| **3 Deep** | A full malware scan, YARA rules, known CVEs (Linux), Windows event log rules | YARA-X with the YARA Forge core rules, Trivy, Hayabusa | 3 hours |

Settings holds the default level; whoever starts or schedules a scan may choose another. Different levels for different
groups are schedules with different targets.

### 2. Approved tools
The list is code, in the client and mirrored in the server: for each tool its ID, version, and per OS and architecture the
URL, size and SHA-256. **The server never sends a URL, a hash or a command.** It sends tool IDs, and the device refuses an
ID it does not know. Adding or updating a tool therefore takes a new signed client, so a compromised server can
neither point a device at another file nor add a tool.

Settings lists which approved tools may be used (default: all). The server cuts a run's tools to that list when the run is
created and again when the device fetches it. A tool that is not allowed, or cannot be downloaded or verified, is reported as
not covered; the rest of the scan goes on.

| ID | Tool | Source | License | Where |
|---|---|---|---|---|
| `clamav` | ClamAV | Linux: the distribution's signed packages. macOS: the official package, pinned | GPL-2.0 | macOS, Linux |
| `lynis` | Lynis | the official release, pinned | GPL-3.0 | macOS, Linux |
| `yara` | YARA-X and the YARA Forge core rules | GitHub releases, pinned | BSD-3-Clause; rules by their authors | all |
| `trivy` | Trivy | GitHub release, pinned | Apache-2.0 | Linux |
| `hayabusa` | Hayabusa and its rules | GitHub release, pinned | AGPL-3.0 | Windows |

Hayabusa stays at 4.5.1 until the maintainer decides on the new license: from 4.5.2 on it is under the Reciprocal Public
License 1.5, and this ADR approved AGPL-3.0.

Devices download from the publisher; RemoteHound redistributes nothing. A pinned version is at least 14 days old when it
is chosen. Tools live in `tools/` in the client's root-only folder, are checked again (SHA-256 of what is executed)
before every run, and go with the uninstaller. ClamAV from a Linux distribution stays, like any package.

### 3. The server decides what a fact means
The device sends check IDs with a subject, a count and a time. Titles, explanations, fixes and severities are the server's
(`internal/secscan`). Only the tool-driven checks (`vuln.package`, `harden.lynis`, `evt.rule`) carry a severity, from a fixed
set. An unknown ID is dropped and named.

### 4. What changed since the last scan
The device keeps a root-only list of what it has seen: startup items, tasks, services, keys, administrators, browser
extensions, sign-in sources. The first scan records it without judging ("baseline"). Later, an item first seen in the last
14 days is a finding ("new"), so it shows in every scan for 14 days and not only in the first one that noticed it.
The list stays on the device; only new items are sent.

### 5. Only confirmed malware quarantines
A detection by ClamAV or Defender goes to the posture policy of ADR-0015 (the ignore list, acknowledgments and **Clear**
work as they do there) and can put the device at risk. Nothing else can: not a YARA match, an odd sign-in, a CVE or a weak
setting. Those raise false alarms, and a false alarm must not lock people out. A scan without findings never clears a
quarantine.

RemoteHound removes nothing. ClamAV runs without `--remove` and `--move`. Defender may quarantine what it finds, by its own
policy; the console says so before a level 2 scan.

### 6. Who sees what
Findings hold user names, addresses and file paths, which posture reports never do. So the report and the run's output are
for admins (new permission `device.scan`), within the group rules (404 for another group, then 403). The Health view shows
everyone who can see the device only the number of findings. The server keeps the last 5 reports of a device and deletes
them with it. It removes the report lines from the run's output before storing it, whatever the run's status, so no finding
stays behind under task output retention. File contents, command lines, hashes of user files and raw log lines never leave the device.

### 7. Coverage is part of the result
Every area reports `ok`, `partial`, `unavailable` or `skipped` with a reason. A report without its end line, or with an area
that is not `ok`, is shown as incomplete, never as "no findings".

## Threat model rows
| # | Threat | Control |
|---|---|---|
| S11 | A compromised device reports a clean scan | Advisory; never clears a quarantine; stated on the card and in the docs |
| T7 | A tampered or replaced tool download runs as root | Pinned size and SHA-256 in the signed client; HTTPS only; root-only folder; checked again before each run |
| T8 | A scanned file or log line forges a finding | Tool output is parsed, never echoed; report lines carry the run ID; fields are allow-listed on the device and on the server |
| E14 | A compromised server uses the scan to run code | It can send only a level and known tool IDs |
| D7 | A scan exhausts the machine | Low CPU and disk priority, a time budget per part, size caps, free-space check |
| I10 | Findings leak personal data | `device.scan` is admin-only, 5 reports kept and none in the stored output, no contents or command lines |
| E15 | A malicious file attacks a parser running as root | Maintained, pinned tools; time and memory limits; level 1 runs none. Accepted for levels 2 and 3 and stated in the docs |

## Alternatives
- **Wazuh or osquery.** Continuous monitoring, but a second agent (and a server for Wazuh) on every device.
- **secscan over SSH from RemoteHound.** Needs root SSH from the server, has no Windows support and no sign-in or malware checks.
  Its settings checks are the model for the `config.*` checks.
- **Server-supplied tool URLs.** Faster updates, but a compromised server would run anything as root. Rejected.
- **Sending the full list of startup items to the server.** More personal data leaves the device for the same result.

## Consequences
- Rules and versions age between client releases. ClamAV, Defender and Trivy update their own databases; the YARA and
  Hayabusa rules are as old as the client.
- A device runs one task at a time, so a level 3 scan can hold up other tasks for up to 3 hours.
- Accepting a single finding (secscan's suppressions) is not part of this; it can follow if reports turn out noisy.
