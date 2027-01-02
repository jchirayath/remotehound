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
| **3 Deep** | A full malware scan, YARA rules (macOS, Linux), known CVEs (Linux), Windows event log rules | YARA-X with the YARA Forge core rules, Trivy, Hayabusa | 3 hours |

Settings holds the default level; whoever starts or schedules a scan may choose another. Different levels for different
groups are schedules with different targets.

### 2. Approved tools
The list is code, in the client and mirrored in the server: for each tool its ID, version, and per OS and architecture the
URL, size and SHA-256. **The server never sends a URL, a hash or a command.** It sends tool IDs, and the device refuses an
ID it does not know. Adding or updating a tool therefore takes a new signed client, so a compromised server can
neither point a device at another file nor add a tool.

Settings lists which approved tools may be used (default: all). The server cuts a run's tools to that list when the run is
created and again when the device fetches it, then also to the tools that exist for the device's OS. A tool that is not allowed, or cannot be downloaded or verified, is reported as
not covered; the rest of the scan goes on.

| ID | Tool | Source | License | Where |
|---|---|---|---|---|
| `clamav` | ClamAV | Linux: the distribution's signed packages. macOS: the official package, pinned | GPL-2.0 | macOS, Linux |
| `lynis` | Lynis | the official release, pinned | GPL-3.0 | macOS, Linux |
| `yara` | YARA-X and the YARA Forge core rules | GitHub releases, pinned | BSD-3-Clause; rules by their authors | macOS, Linux |
| `trivy` | Trivy | GitHub release, pinned | Apache-2.0 | Linux |
| `hayabusa` | Hayabusa and its rules | GitHub release, pinned | AGPL-3.0 | Windows |

**No YARA on Windows** (decided by the maintainer, 2027-01-01). Microsoft Defender takes the YARA Forge rules file for a trojan and
deletes it, and RemoteHound never adds an antivirus exclusion. So the tool, its area and `malware.yara` exist on macOS and Linux only.
A Windows device is not sent the tool, and its report is complete without it. Defender's own full scan stays at level 3.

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

**Accounts that come later.** An account made after the first scan must not bring its own way in as "baseline". On Windows its SSH keys
and Startup folder files are new, for local, domain and Entra accounts alike; the same goes for an old account whose files could not be
read until now (§12.15). On macOS and Linux the same goes for everything that belongs to a person: what the first scan could not read is new when
it is first read, and the area stays `partial` until then. A first scan that ran out of time can so bring some false "new" findings
in the second; the other way round, a person could make the first scan slow and have a key accepted as known.
**Known limit** (Windows): the Run entries, root certificates and browser extensions such an account has when they are first
read are taken as its baseline, since a fresh account has some of its own and each new colleague would raise an alarm.
Programs started from a temporary folder, and unsigned ones, are still reported.

### 5. Only confirmed malware quarantines
A detection by ClamAV or Defender goes to the posture policy of ADR-0015 (the ignore list, acknowledgments and **Clear**
work as they do there) and can put the device at risk. Beyond 50, the detections are one entry ("+N more") and one Clear
acknowledges them all; audit records and e-mail name at most 20. A new detection on a device already at risk is audited. Nothing else can: not a YARA match, an odd sign-in, a CVE or a weak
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

The stored findings of a report, and those carried over, are each limited to 64 KiB.

### 7. Coverage is part of the result
Every area reports `ok`, `partial`, `unavailable` or `skipped` with a reason. A report without its end line, or with an area
that is not `ok` (notes aside, below), or one that left findings out (capped), is shown as incomplete, never as "no findings". So is the report of a run that failed, timed out or was
interrupted; its findings count all the same, and its confirmed malware goes to the posture policy.

A finding stands until a later scan looked for it again and did not find it. What a later scan did not fully check (a lower
level, an area that is not `ok`, a report that is cut, capped or from a run that did not finish) is shown as "not checked
again since" its date, on the card and in the counts of Health. A level 2 malware scan looks only at the usual places, so it
does not settle what level 3 found. These findings are kept beside the 5 reports, so dropping an old report loses none.

Some devices never report an area as `ok`. So two rules keep old findings from standing for good:
- A reason limits only the checks it can hide (the table in `internal/secscan` and §12.15). `user_signed_out` leaves a person's Run
  keys, extensions and own root certificates open; tasks, services and WMI are settled as usual. A reason not in the table limits
  the whole area.
- Cloud files, files over the size limit, network drives, people who are signed out, (for the Windows event rules) an event log
  that holds less than 7 days, and more than 40 vulnerable packages or Lynis items (`top_only`) are normal and lasting. The server calls them
  notes (its own fixed list of area and reason; the same reason in another area is a gap): the card shows them, but they do not make a scan incomplete, or nearly every healthy device would
  always be. They still settle nothing they could hide. Clear on the Posture card lets go of malware findings seen before it.
  A cleared log is a sign-in finding of its own, and a short log stays a real gap there, so the note does not hide a
  clearing. Accepted: a log that was flooded or made smaller is not reported as cleared, and only the note shows that it is short.
- macOS folders with files that are only in the cloud are not left out as a whole: their owner could keep a local malicious file there
  and the scan would still be complete. Files that are on the disk are scanned. Those the system itself marks as `dataless` are never read
  or listed, at any level and in any folder (iCloud also keeps Desktop and Documents), since that would download them, which can be
  hundreds of thousands. The note `cloud_files` is only for these. For a startup item it is a real gap instead: a person can send a file
  of their own to the cloud, and must not hide one that way. Accepted: a malicious file that is only in the cloud is not seen until it is
  downloaded, and a macOS too old to know the mark always has a gap for its cloud folders.
  Also accepted: a file that goes to the cloud between the look and the scan is downloaded again.
  And: an app so large that the look through it takes over 20 s is not checked by `codesign` (a gap); a bundle without `Contents` is not looked
  through before `codesign` reads it; a file on the list that is swapped for a link or a pipe before its turn; a file that is only in the
  cloud at the look and is downloaded before the scan is not scanned; and a folder that its owner moves from where `find` has not been to
  where it has been is missed, without a word from `find`. Each of these needs somebody who acts at that moment, and only the last three hide something.
  The moved folder is no mere accident: a person can do it on purpose, with a program that moves a folder to and fro in a loop, and so keep
  it out of a scan that still says `ok`.
  And: a computer with millions of files may not finish level 3. The time limits stay, a scan that was cut says `timeout`, and ClamAV takes
  the likely places (downloads, temporary and startup folders) first. The look for such files takes minutes, but longer than its 900 s when
  the disk is very busy.
  Not used: the process policy that makes such reads fail (`setiopolicy_np`). No shell command sets it, and from `perl` it takes a raw
  system call, which Apple does not support.
- The tools run as root, so none may start, load or obey something at a place that others can make (`/tmp`; `/usr/local` and `/opt`, which
  are a person's on many Macs). To be checked again for each new version: the programs with `strings`, Lynis by reading all its sources.
  - ClamAV for macOS had OpenSSL's folders in `/tmp`: `clamscan` and `freshclam` loaded an ordinary user's library (tried with one that only
    wrote a file). The client changes these paths, and does not use a package that still holds one afterwards. Its library for RAR archives is
    looked for in its own folder only; when it is not there, nothing else is tried.
  - Lynis looked for its own scripts in `/usr/local` first (tried too); now it takes them from its own folder only. Besides, eight of its tests are
    left out. Five start a program by a fixed path: PKGS-7332 and PKGS-7334 (`/opt/local/bin/port`), PKGS-7348, PKGS-7378 and PKGS-7382
    (`portsclean`, `portmaster` and `portaudit` in `/usr/local/sbin`). DBS-1828 puts the names of files in `/usr/local/pgsql/data` into a shell
    command, so a name can be a command. FINT-4315 and NAME-4206 give `aide` and `named-checkconf` a configuration from `/usr/local/etc`, which can
    name programs or libraries. In a container, root ran the planted `portmaster`, `portaudit` and file name and used both configurations; with the
    tests left out, none. Accepted: Lynis says nothing about these points.
  - YARA-X and Trivy are static or use only the system's libraries and name no such folder.
- `vuln.package` and `harden.lynis` list only their 40 most serious items. That is not "capped", which is for the limits of the
  report itself: many healthy Linux computers have more than 40 vulnerable packages, so level 3 would always be incomplete there and
  settle nothing. Only the findings of that one check stay open. Accepted: a package that was updated can then be shown as
  "not checked again" for up to 30 days, because it may only have been pushed out of the list by worse ones.
- Trivy does not support every Linux system (Fedora, for example). `vuln` is then `skipped` / `unsupported_os`, a note in that area
  only, or level 3 could never be complete there. The card says that known vulnerabilities were not checked on this system. The client decides
  by the system's own ID, not by an empty or failed Trivy run, which stays a real gap. Accepted: Health says nothing about it.
  A release of a supported system that Trivy has no current data for (Ubuntu 20.04, past its end date) is `partial` / `unsupported_os`, a real
  gap: its level 3 scan stays incomplete until the system is upgraded, because an empty list there would read as clean.
- A finding not checked again for 30 days stops counting for Health and leaves the list; the card says how many did. Confirmed
  malware and YARA matches never do.

Known limit: Clear works only on a device at risk, and a YARA match never puts one at risk. So on a device whose `yara` area always has a
note, an old match, also a false alarm, stays until a level 3 scan covers the area fully. The maintainer approved an "Accept this finding"
action for this (2027-01-01), as a separate change after this one.

A report refused as a whole changes no finding, but its time and reason are shown and Health says the scan is incomplete.

### 8. Windows: an open risk, and our own events
**Open: a link swapped in during the scan.** On Windows the runner reads people's Startup folders, `authorized_keys`, browser
extension folders and the programs their startup items name, as SYSTEM. It looks for links first and opens the path a moment
later. A person signed in to that computer could swap in a link between the two steps.
- *What could happen.* The runner reads another file or folder than it checked. The report for admins could then name files from
  a folder that person cannot list, or the scan could see harmless content and miss theirs. If Windows lets that person make a link
  to another computer, the device's own account could try to sign in there.
- *What limits it.* The runner only reads, and never starts or writes anything there. Contents never leave the device. The
  time between the two steps is short. Checking a path, opening a file and listing a folder each have their own time
  limit. After three that hang, the rest of that person's steps are given up; the area is then `partial` / `timeout`, and the scan
  goes on. If the whole run is stopped all the same, the report kept so far is sent (§12.15). No scan tool opens these files, since there is no YARA on Windows.
- *How sure we are.* It follows from the code. Nobody has shown it working, and we have not tried. It is open, not fixed.
- *Why there is no redirection trust yet.* Windows can refuse links that were made by ordinary users (`ProcessRedirectionTrustPolicy`). On
  one Windows 11 computer we could set it from PowerShell 5.1, and a child process took it over. But PowerShell needs code compiled on the
  device for it (`Add-Type` with `DllImport`), which we expect Windows to log as suspicious script on every scan. We have tested
  neither that, nor whether the policy stops this swap, nor older Windows versions. It can come with a later signed client once that is known.

**Our own events.** Windows logs the text of the client's scripts, and an event rule can take it for an attack. A match is left
out only with proof that a RemoteHound runner caused the event: the process ID and time that Windows recorded, compared with a list
of the runner's own processes that only SYSTEM and Administrators can write (§12.15). Text, path and title are no proof, since others can
copy them. Without proof the match is reported. **Defender alerts are never left out of the event rules**, whatever process they name.
This is separate from §12.13, which leaves out Defender detections that name only the pinned files of our own scan tool.

*The installer stays as it is.* A newly enrolled PC may show one high finding, `PowerShell Set-Acl On Windows Folder - PsScript`, for up to
7 days. The installer runs in an Administrator's own PowerShell, so nothing proves that the event is ours. Other words in the script
would avoid the rule, but we do not write code to get past a detection rule: that is what an attacker does, and the rule is right to
point at a script that sets permissions.

*Leave room in the log.* Windows keeps PowerShell's script text in a circular log of 15 MB by default. One level 1 scan filled 6.9 MB of it on the
test PC, nearly all of it text of modules that Windows generates as script, so two scans pushed out all other evidence. The client now
reads the same facts from the classes behind those cmdlets, and uses the cmdlet only where that fails (§12.15). We load less;
we do not turn logging off, resize the log or reword anything to keep it out. The client's own text, about 0.4 MB, is still logged
each time the runner starts.

## Threat model rows
| # | Threat | Control |
|---|---|---|
| S11 | A compromised device reports a clean scan | Advisory; never clears a quarantine; a report that did not look again, or is refused, settles no earlier finding; stated on the card and in the docs |
| T7 | A tampered or replaced tool download runs as root | Pinned size and SHA-256 in the signed client; HTTPS only; root-only folder; checked again before each run |
| T8 | A scanned file or log line forges a finding | Tool output is parsed, never echoed; report lines carry the run ID; fields are allow-listed on the device and on the server |
| T9 | A link swapped in while a Windows scan reads a person's folders as SYSTEM | **Open** (§8): links are checked just before, reads only, no contents sent; redirection trust not set yet |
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
- Accepting a single finding (secscan's suppressions) is not part of this; it follows as a separate change (§7).
