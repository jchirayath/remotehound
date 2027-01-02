# Security scan

A security scan looks at one machine for three things: **malware**, **signs that someone got in who should
not have**, and **settings that leave the machine weak**. You choose how deep it looks. The result is on the
device's **Health** tab, with what each finding means and what to do about it.

It goes further than the [security posture check](posture.md), which only reads what the machine's own
protection already knows. The scan is for **admins only**, because its findings hold user names, addresses
and file paths.

## Before you can scan

- **The new client must be on the device**: version **18** on macOS and Linux, version **13** on Windows.
  These versions must first be **signed**, and then installed on the device, either as a
  [signed client update](/docs/settings) or by running the enroll command on the machine again. Until then
  the Security scan card says that the client is too old, and no scan is sent to the device.
- The device's **task level** must be *catalog* or *custom*. Only someone at the machine can turn it on
  (see [Device tasks](tasks.md)).

## Starting a scan

1. Open the device and choose **Health**.
2. Under **Security scan**, select **Scan now…**.
3. Choose the **level**, and leave out tools you do not want. The level starts at the default from
   [Settings](settings.md#security-scan).
4. Select **Run task**. Follow it on the device's **Tasks** tab; the result shows on **Health** when it is done.

To scan several machines, or to scan regularly, open **Tasks → Targeted**, run **Security scan**, choose a
group, a tag or a saved set as the target, and choose **Weekly** under **When**. For different levels on
different groups, make one schedule per group.

A device runs one task at a time. A long scan makes its other tasks wait.

## The levels

Each level includes the ones below it.

| Level | What it does | What it installs on the device | Time limit |
|---|---|---|---|
| **1 Basic** | Checks sign-ins, accounts, programs that start by themselves, and security settings | Nothing | 15 minutes |
| **2 Standard** | Also scans the usual places for malware, and gives hardening advice on macOS and Linux | ClamAV and Lynis on macOS and Linux; nothing on Windows, which uses Microsoft Defender | 1 hour |
| **3 Deep** | Also scans the whole machine for malware, looks for known malware patterns (macOS and Linux), finds software with known vulnerabilities (Linux) and reads the Windows event logs for signs of an attack | Also YARA-X with its rules on macOS and Linux; Trivy on Linux; Hayabusa on Windows | 3 hours |

Start with level 1. Use level 2 for a regular check, and level 3 when you suspect something.

> **Microsoft Defender may act on what it finds.** On Windows, level 2 and 3 ask Defender to scan, and
> Defender may quarantine or remove a file by its own settings. RemoteHound itself never removes anything.

## What each part looks for

| Part | What it looks for | Level |
|---|---|---|
| **Sign-ins** | Many failed sign-ins, a success right after many failures, sign-ins from an address not seen before, remote sign-ins as root or Administrator, and erased logs | 1 |
| **Accounts** | New users and new administrators, accounts without a password (Linux), extra accounts with root's rights, an enabled guest account | 1 |
| **Programs that start by themselves** | New startup programs, scheduled tasks, services, SSH keys, browser extensions, root certificates and Mac profiles; programs that start from a temporary folder or have no valid signature; tricks that malware uses to start | 1 |
| **Security settings** | Firewall, disk encryption, automatic updates or antivirus off; risky SSH, sudo and remote desktop settings; programs open to the network; old, unsafe services | 1 |
| **Malware** | Malware that ClamAV (macOS, Linux) or Microsoft Defender (Windows) knows. Level 2 looks in the usual places, level 3 everywhere | 2 |
| **Hardening advice (Lynis)** | Ways to make a Mac or Linux machine harder to attack | 2 |
| **Malware patterns (YARA)** | Files that look like known malware families (macOS and Linux) | 3 |
| **Known vulnerabilities** | Linux packages with a published security hole and an update that fixes it | 3 |
| **Windows event logs** | Patterns in the Windows logs that point to an attack; only those rated high or critical | 3 |

## The tools, and where they come from

A scan uses only **approved tools**. The list is part of the signed client on the device, so the RemoteHound
server cannot add a tool or point the device to another download.

| Tool | Used on | Comes from | License |
|---|---|---|---|
| **ClamAV** | macOS, Linux | Linux: the distribution's own signed packages. macOS: the official package | GPL-2.0 |
| **Lynis** | macOS, Linux | The official release | GPL-3.0 |
| **YARA-X** with the YARA Forge core rules | macOS, Linux | The projects' GitHub releases | BSD-3-Clause; the rules by their authors |
| **Trivy** | Linux | The project's GitHub release | Apache-2.0 |
| **Hayabusa** | Windows | The project's GitHub release | AGPL-3.0 |

The device downloads a tool straight from its publisher the first time a scan needs it. Apart from the
Linux packages of ClamAV, which the package manager checks, each download must match a fingerprint built
into the client, and the tool is checked again before every scan. The tools stay in RemoteHound's own
folder on the device and go away when you uninstall the client. ClamAV installed from a Linux distribution
stays, like any other package.

An admin chooses which tools may be used in **Settings → Security scan**. You can leave out more for a
single scan. A part whose tool is left out is reported as not checked.

## Reading the result

- **Result** says how many findings there are and whether the scan was complete.
- **Findings** are grouped by part. Each has a severity, what it is about, why it matters and what to do.
- **What was checked** lists every part of the scan. A part that was skipped or only partly checked says why,
  for example that a tool could not be downloaded.
- **Checked, with limits** means that only things that are normal to leave out were left out (see [Limits](#limits)).
  It does not make the scan incomplete.
- **Not checked again since** a date means that an earlier scan found this, and the last scan did not fully
  check that part. For example, a level 1 scan does not look for malware, so what a level 3 scan found stays on
  the list. It goes away when a scan checks it again and finds it gone.
  Malware also stays when the last scan had to leave files out, because it could be in one of them.
- **Older findings are no longer shown** when no scan checked them again for 30 days. The card says how many there
  are. They may still be there, so scan again at the same level or higher. They are deleted after 90 days. Malware
  findings never leave the list this way.
- **Gone since the earlier scan** lists findings that are no longer there. A part that was only partly checked can have
  some too, for the checks that did run in full.
- **Scan history** shows the last 5 scans. Older ones are deleted.

**An incomplete scan is not a clean scan.** If any part has a real gap, the card says *Incomplete scan*,
even when nothing was found. Fix the reason and scan again. A scan that failed, ran out of time or was interrupted is
incomplete too: it shows what it had found by then. So is a scan with more findings than one report can hold: fix the
most serious ones and scan again.

**The last scan gave no usable result** means that RemoteHound could not accept the device's report, for example
because it was missing or damaged. The card says when that was and why, and keeps showing the older result. Do
not rely on that older result: scan again. If it happens again, open the run on the device's **Tasks** tab.

| Severity | What to do |
|---|---|
| **Critical** | Act now |
| **High** | Look at it today |
| **Medium** | A weak spot: plan to fix it |
| **Low**, **Info** | Good to know; often normal |

## The first scan, and what "new" means

RemoteHound cannot know which programs, accounts and keys belong on your machine. So the first scan writes
down what is there, the **baseline**, and reports none of it as new. **Anything bad that was already there
may not show as new**, so look through the machine yourself once if you have doubts.

After that, something that appears is reported as new for **14 days**, in every scan in that time. Then it
counts as known. The 14 days start when a scan first sees it, so nothing is missed if you scan less often.

The **New** mark next to a finding means something else: no scan before the last one had found this.

The list of what was seen stays on the device. Only new things are sent to RemoteHound.

## What to do with a finding

1. **Ask whether it is yours.** A new service after you installed a program is normal. So is a sign-in from
   your own new address.
2. **If you know it**, there is nothing to do. New things stop showing after 14 days.
3. **If you do not know it**, read *What to do* under the finding. Look up the name or address, and ask the
   people who use the machine.
4. **If it looks like someone got in**: open the **Security posture** card and select **Mark at risk…** to
   stop new sessions. End open sessions you do not trust. Take the machine off the network if you can,
   and change the passwords used on it from another machine.
5. **Scan again** after you fixed it. The finding moves to *Gone since the earlier scan*.

### A finding that RemoteHound itself can cause

On a Windows PC, a level 3 scan may list a **high** finding under *Windows event logs*, named
**PowerShell Set-Acl On Windows Folder - PsScript**. RemoteHound can cause it when it sets the permissions of its own
folder, and the scan cannot always prove that it was RemoteHound. There are two harmless cases:

- **You enrolled the PC in the last 7 days.** The installer runs in the administrator's own PowerShell window. The time
  of the finding matches the enrollment.
- **The PC was updated to client 13 in the last 7 days.** Older clients kept no record of their own processes. The time
  of the finding is before the update, often when the PC connected to RemoteHound.

If the time fits one of these, it is most likely RemoteHound, and there is nothing to fix. Anything else is not explained
by this, above all a time after the update that is not a new enrollment. Look into it.

**Malware found by ClamAV or Microsoft Defender can put the device at risk**, which refuses new sessions
until an admin clears it (see [Device security posture](posture.md)). Nothing else a scan finds does that:
the other checks raise false alarms, and a false alarm must not lock you out. A scan that finds nothing
never clears a device that is at risk.

When an admin clears the device, malware findings marked *Not checked again since* leave this list too. What the
last scan itself found stays until the next scan. Clear works only on a device that is at risk. A YARA match does not
put a device at risk; its finding goes away when a scan checks again and finds it gone.

## Health checks

[Device health](health.md) shows everyone who can see the device that a scan has findings that need
attention, or was incomplete. It shows only how many, never what they are.

## Privacy

- Only admins see findings and the output of the scan. Others see that a scan ran.
- Findings can hold user names, network addresses, file paths and the names of programs.
- File contents, command lines and raw log lines never leave the device.
- RemoteHound keeps the last 5 results of each device, and deletes them with the device. The output of the
  task run is kept as long as Settings keeps task output.

## Limits

- **A machine that is fully compromised can lie.** A scan without findings is a good sign, not proof.
- Scanners miss new malware, and sometimes flag harmless files.
- The scan reads only the logs the machine still has, and looks back 7 days at most.
- On Windows, startup programs of people who are signed out cannot be checked. This is
  normal too; to include them, scan while they are signed in.
- Some things are left out on healthy machines too: files that are only in the cloud (such as in iCloud Drive
  or OneDrive, because checking them would download them), very large files, and network drives and other attached file systems. This is normal, and the scan still counts as
  complete. To check files on a network drive, scan the machine that holds them.
- **Computers with millions of files may not finish level 3.** This is common on developers' machines. The scan stops at
  its time limit, reports what it found so far, and marks that part as incomplete.
- Windows may no longer have the full 7 days of its event logs. This is normal on a busy or new computer, and the scan
  still counts as complete. What the event rules found earlier stays listed until a scan can read the full 7 days, or
  for 30 days. If this appears on a computer where you do not expect it, find out why. If the
  *sign-in* log is too short, that is a real gap: sign-ins may have been missed.
- A scan lists at most the 40 most serious packages with known vulnerabilities, and the 40 most serious Lynis items.
  This is normal, and the scan still counts as complete. Fix those first; a later scan then lists the next ones.
  While a list is full, a package you have updated can stay for up to 30 days, marked *Not checked again since*: the
  scan cannot tell whether it is fixed or only pushed off the list by worse ones.
- Trivy does not support every Linux system: not Fedora or CentOS Stream, for example, and not systems based on
  Debian or Ubuntu that go by their own name, such as Linux Mint, Raspbian and Kali. There, known
  vulnerabilities are **not checked at all**. The scan still counts as complete, and the card says *Not checked on this system: Known vulnerabilities*.
  Use the system's own updates to stay current.
- On a release that is past its end date (Ubuntu 20.04, for example), Trivy runs but has no current data, so newer
  vulnerabilities are missing. That is a real gap, and the scan is incomplete. Upgrade to a supported release.
- The scan does not follow links. If a place it checks is a link, that part is reported as not fully checked.
- On Windows, the malware scan needs Microsoft Defender. If another antivirus protects the machine, that part is
  reported as not checked.
- YARA does not run on Windows: Microsoft Defender takes its rules file for malware and deletes it. Defender does the
  malware scan there.
- The malware patterns and the Windows event rules are as old as the client on the device. ClamAV, Microsoft
  Defender and Trivy update their own lists.
- From level 2 on, tools read untrusted files with full rights on the machine. They are pinned, well-known
  versions, but that is a risk you take. Level 1 runs none of them.
- The scan runs at low priority, but a level 3 scan can still slow an old machine down.

## Troubleshooting

- **The client is too old**: see [Before you can scan](#before-you-can-scan).
- **Could not be downloaded**: the device needs to reach the publisher's site (GitHub for most tools) over
  HTTPS. Check its firewall or web filter.
- **Did not match its expected fingerprint**: the download was changed or damaged, and was not used. Scan again.
  If it stays, something between the device and the internet may be changing downloads.
- **Ran out of time**: scan again when the machine is less busy, or choose a lower level.
- **Not enough free disk space**: free some space, then scan again.
- **No log that could be read**: the machine keeps no sign-in log, or has just erased it. Turn logging on.
