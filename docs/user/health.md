# Device health

Device health shows at a glance which machines need attention: an operating system that no longer gets
security updates, updates waiting, low disk space, a battery that needs service, sleep settings that drop
the tunnel, machines offline for a long time, and old clients.

You find it in three places:

- **Devices**: the **Health** column shows each device's worst result as an icon and words (for example
  *Critical · 2 issues*). Filter **Health** to *Needs attention* and sort the column to see the machines
  to fix first. Select the cell to open that device's Health tab.
- **Device → Health**: every check that needs attention, with the reason and the fix, the latest inventory
  facts, and the last 10 inventories.
- **Overview → Health**: how many devices are healthy, info, warning and critical, and the top issues.

Everyone who can see a device can see its health (viewers too). Devices in groups you cannot see are not
counted.

## Where the facts come from

1. **What RemoteHound already knows**: when the device was last seen, its OS and version, the Mac model,
   the client version, how it was installed, and its task level. These checks work for every device.
2. **The inventory**: a read-only task, **Collect health facts** (`system.inventory`), that the device
   runs itself. It reads the facts below and **changes nothing**. It needs the device's task level to be
   *catalog* or *custom* (see [Device tasks](/docs/tasks)); a device at level *off* shows
   **No inventory (tasks off)** and the command to turn tasks on.

| Fact | macOS | Linux |
|---|---|---|
| OS name, version, build | `sw_vers` | `/etc/os-release`, kernel version |
| Pending updates, security updates | `softwareupdate -l` (macOS updates count as security updates: they carry Apple's security fixes) | `apt-get -s dist-upgrade` (a dry run) or `dnf --cacheonly check-update`, from the package lists already on the machine |
| Disk total and free on `/` | `df` | `df` |
| Uptime, last boot | `kern.boottime` | `/proc/uptime` |
| Battery: present, charge, cycle count, condition | `pmset -g batt`, `system_profiler SPPowerDataType` | `/sys/class/power_supply` (condition: *Service Recommended* below 80 % of design capacity) |
| Computer sleep on AC and on battery | `pmset -g custom` | logind's `IdleAction` / `IdleActionSec` (one value for both) |
| Disk encryption | FileVault (`fdesetup status`) | LUKS (`lsblk`) |
| Firewall | Application Firewall | `ufw` or `firewalld` |
| Remote Login, Screen Sharing | whether their services are loaded | — |

Every probe has its own time limit; a probe that fails or times out is left out and listed under
**Could not read**. Nothing is installed or reconfigured (the tools may update their own caches and logs;
`softwareupdate -l` checks Apple's update catalog).

### Collecting the inventory

- **Daily**: an admin turns on **Settings → Device health → Collect device health daily**. RemoteHound then
  keeps one schedule that runs the inventory every day at 04:00 UTC on every device that can run it (a
  device that is off then gets it when it reconnects within 20 hours), and once right away. It is off by
  default. It appears under **Tasks → Scheduled** but is changed only from Settings.
- **Now**: on a device's Health tab, **Collect now** (needs permission to run tasks).

## The checks

| Check | Result |
|---|---|
| Offline for long | warning after 7 days, critical after 30 days (Settings) |
| No security updates | critical: a macOS version Apple no longer patches |
| Security updates pending | warning; critical when pending for over 14 days (Settings) |
| Many updates pending | warning above 20 (Settings) |
| New major macOS available | info: an upgrade such as Sequoia → Tahoe is offered. It is not counted as a security update, and no task installs it: upgrade at the Mac when you are ready (client 17 reports it) |
| Low disk space | warning under 10 % free, critical under 5 % (Settings) |
| Battery needs service | warning when the battery condition is not *Normal* |
| Sleeps on AC power | warning: the device will drop its tunnel when idle |
| Client update available | info; warning while collection is on and the client is too old to collect |
| Health facts out of date | warning when collection is on and the latest inventory is older than 3 days (Settings) |
| At risk (sessions refused) | critical: the device's malware protection reported a threat, or an admin marked it ([security posture](/docs/posture)) |
| Malware protection weak | warning: antivirus off, passive or missing, real-time or tamper protection off, signatures older than 7 days (critical after 30) |
| OS protections off | warning: firewall, Gatekeeper, System Integrity Protection or disk encryption off, or `/etc/ld.so.preload` in use |
| Threats seen | info: threats removed before they ran, or on the ignore list; warning: rkhunter or chkrootkit warnings |
| No malware scanner | info: a Linux machine with no ClamAV signatures, rkhunter or chkrootkit |
| Security posture unknown | warning: a device that was sending posture reports has sent none for 2 days |
| Security scan findings | critical: a [security scan](/docs/security-scan) found something critical that no later scan has seen gone; warning: the same for high findings. Findings other than malware stop counting when no scan checked them again for 30 days. It says how many, never what they are (admins see those) |
| Security scan incomplete | info: the last security scan had a real gap (normal limits, such as cloud files, do not count), did not finish or gave no usable result, so it is not a clean result |

The security posture checks need **Settings → Security posture** on (or **Check now** on the device). A
disabled device is not checked. The security scan checks show only after an admin has scanned the device.

### Fixing an issue

Each check says what to do. Where a built-in task fixes it, **Run task…** opens the Run dialog already
filled in, for this device:

- *Sleeps on AC power* → **Power settings** (`power.set`) with *Applies on* = AC and *Computer sleep* = 0.
- *Security updates pending* and *Many updates pending* → **Install OS updates** (`os.patch`). On a Mac
  this needs client 17 or later, which installs updates by name and never a new major macOS (and, on a
  Mac patched with OpenCore Legacy Patcher, no macOS update at all). On an older Mac client the check
  says to install the updates at the Mac instead.
- *Client update available* → **Update the RemoteHound client** (`client.update`; needs task level custom, or a [signed version](/docs/settings) at level catalog; on Windows a signed version from client 10, else enroll it again).

If the device cannot run the task now (for example its task level is off), the check says why instead.
After the task runs, the health changes with the next inventory: use **Collect now** to see it at once.

### Muting a finding

Some findings are known and accepted, such as a worn battery on a machine that stays plugged in.
**Mute** on the finding (anyone who can edit the device) takes it out of the device's health: it no
longer counts toward the status, the *Needs attention* filter and the health emails, and it is listed
under **Muted** on the Health tab, with who muted it, when, and until when. A mute lasts 90 days; after
that the finding shows again, so a muted problem is looked at again at least that often (mute it again if
it is still accepted). It also shows again on its own if it gets worse (a warning that turns critical),
and **Unmute** shows it at once. Mutes are per device and audited
(`device.health_mute`, `device.health_unmute`). The security posture checks (*At risk*, *Malware protection
weak*, *OS protections off*, *Threats seen* and the others) cannot be muted: an admin clears or
acknowledges them on the [security posture](/docs/posture) card, with a passkey. The [security scan](/docs/security-scan)
checks (*Security scan found problems*, *Security scan incomplete*) cannot be muted either, because that would hide new
findings too: they go away when a later scan no longer finds the problem.

## Notifications

When a device newly turns **critical** on a check, admins get it in a **Device health** email digest
(sent with the 15-minute digest, under the same hourly email limit). Each device and check is mailed at
most once a day. Turn the category off in **Profile → Notifications**.

## Troubleshooting

- **No inventory (tasks off)**: the device's task level is off, or it cannot run tasks at all (typed
  connection, installed for one user only, Windows). Run the command shown on the Health tab on the
  machine, as root.
- **No health facts yet / out of date** while collection is on: open the device's **Tasks** tab and look
  at the last *Collect health facts* run. *refused: unknown task* means the client is older than version 2:
  update it.
- **Could not read: updates_timeout**: `softwareupdate` or the package manager did not answer in time
  (often no network to the update server). The other facts are still shown.
