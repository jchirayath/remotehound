# Tasks

The Tasks screen runs maintenance and one-off changes on devices without opening a desktop session or typing a password: installing and updating software, operating system patches, restarts, client updates, adding a user, power settings, error log summaries and, for admins, custom scripts. You can run a task on one device, a hand-picked set, a group or a tag, now or on a schedule.

Tasks work on **macOS and Linux** devices installed system-wide (with `sudo`) and on **Windows** devices installed from an Administrator PowerShell. Windows devices run the software tasks (install and update, with Chocolatey), restarts, **Analyze error logs** and **Check security posture**, at level catalog at most.

The catalog is split into tabs by purpose, so installing software and keeping the platform current are easy to tell apart:

- **Software**: install software from the packages the platform deploys, and update installed software.
- **Platform updates**: operating system patches, restarts and RemoteHound client updates.
- **Targeted**: changes to individual machines (power settings, adding a user), health facts and error log summaries.
- **Scripts** (admins): custom scripts.

**Scheduled** and **History** follow every task, whatever its tab. Old links to the Catalog tab open **Software**.

## Each device decides what it runs

A task runs as root on the device, so the device, not RemoteHound, decides what it accepts. Every device has a **task level**:

| Level | What the device runs |
|---|---|
| **off** (the default) | Nothing. Every device enrolled before tasks existed, and every per-user install, is off. |
| **catalog** | The built-in tasks below. They are code inside the RemoteHound client: RemoteHound sends only the task's name and its settings, and the device checks every setting itself before running anything. From client v7 (Windows: client 10) also new versions of the client, only if they are signed with a key the device got when it enrolled. On the device, root can turn that off with `remotehound-tasks updates off` (Windows, as Administrator: `remotehound-tasks.ps1 updates off`). |
| **custom** | The catalog, plus custom scripts written by an admin, and client updates without a signature. |

**Only someone at the device can set or raise the level.** The console never can. On the device, in a terminal (it asks for an administrator password):

- macOS: `sudo sh "/Library/Application Support/RemoteHound/remotehound-tasks" enable catalog`
- Linux: `sudo sh /etc/remotehound/remotehound-tasks enable catalog`
- Windows, in an Administrator PowerShell: `powershell -ExecutionPolicy Bypass -File "C:\ProgramData\RemoteHound\remotehound-tasks.ps1" enable catalog`

Use `custom` instead of `catalog` to allow custom scripts too (not on Windows: Windows has no level custom). `disable` turns tasks off again; `pause` and `resume` stop and restart them without changing the level; `status` and `history` show what the device has run. The device reconnects at once and reports its new level.

A device can also be given a level when it is enrolled: add `-s -- --tasks=catalog` (or `--tasks=custom`) to the `sh` that runs the enroll command, run as root, for example `curl -fsSL https://rh.example.com/e/CODE | sudo sh -s -- --tasks=catalog`. On Windows, set it first in the same Administrator PowerShell: `$env:RH_TASKS = 'catalog'`, then run the enroll command.

The console can only **lower** a device's level: on the device's **Tasks** tab, **Pause tasks on this device** stops all tasks from RemoteHound, and **Allow catalog tasks only** stops custom scripts. **Lift the console limit** removes that limit again; the device's own level still applies.

Devices that can never run tasks: typed connections (an `ssh` command typed by hand, until it is made permanent with the install command), one-time sessions, per-user installs (run without `sudo`, or on Windows without Administrator rights), and devices whose client is too old (they need the client from this release; run the enroll command again with `sudo`).

## The catalog

| Task | Tab | What it does | Settings |
|---|---|---|---|
| **Install software** (`software.install`) | Software | Installs packages the platform deploys, chosen as bundles plus individual packages (see [Install software](#install-software)). macOS: Homebrew; Linux: apt or dnf; Windows: Chocolatey, and the Microsoft Store for WhatsApp. Safe to repeat. | Bundles; packages (at least one of the two). |
| **Update software** (`software.update`) | Software | macOS: Homebrew (as the signed-in user) and the App Store tool where present; Linux: apt, dnf, snap and flatpak where present; Windows: every Chocolatey package. Safe to repeat. | — |
| **OS patches** (`os.patch`) | Platform updates | macOS: `softwareupdate`, every update by name except a new major macOS (for example Tahoe on a Sequoia Mac), and no macOS update at all on a Mac that runs OpenCore Legacy Patcher, whose Wi-Fi and graphics patches any macOS update removes. The output says what was skipped and why; install those at the Mac. Client 17 and later; older clients install everything, upgrades included; Linux: `apt-get` or `dnf` upgrades, non-interactive. Safe to repeat. | Restart: never, or if the updates need it. Patch laptops on battery. |
| **Restart** (`system.restart`) | Platform updates | Restarts after a delay (macOS, Linux and Windows). | Delay in minutes; restart even if someone is logged in. |
| **Update the client** (`client.update`) | Platform updates | Installs a newer RemoteHound client on the device, keeping its registration. At level custom: this server's current client. At level catalog: the newest signed version, if [Settings, Client updates](/docs/settings) offers them and the device has client v7 or newer (Windows: client 10 or newer; Windows takes only signed versions). If a signed version does not connect within 10 minutes, the device puts the old one back. | — |
| **Power settings** (`power.set`) | Targeted | macOS: `pmset`; Linux: systemd-logind and GNOME settings where present. Safe to repeat. | Power source (plugged in, battery, both); minutes before sleep, display sleep and disk sleep (0 = never). |
| **Add a user** (`user.add`) | Targeted | Linux: `useradd`, the password on stdin. Not on Macs (macOS cannot set a password unattended without exposing it). Skipped if the user exists. | User name, full name, administrator, password. |
| **Collect health facts** (`system.inventory`) | Targeted | Reads OS, pending updates, disk, uptime, battery, sleep, encryption, firewall and sharing settings for [Device health](health.md). Reads only; changes nothing. Safe to repeat. | — |
| **Analyze error logs** (`logs.errors`) | Targeted | Reads the error entries of the last hours and summarizes them **on the device** (see [Analyze error logs](#analyze-error-logs)): macOS `log show`, Linux the journal (or `/var/log/syslog`), Windows the System and Application event logs. Reads only; changes nothing. Safe to repeat. Admins only. | Hours to look back: 1 to 168 (default 24). |
| **Check security posture** (`security.posture`) | Targeted | Reads what the machine's own malware protection and OS settings report (Microsoft Defender on Windows, XProtect on macOS, ClamAV, rkhunter and chkrootkit on Linux; the firewall and disk encryption) for [Device security posture](posture.md). Needs client version 10 (Windows: 6). Reads only; never scans or changes anything. Safe to repeat. | — |
| **Security scan** (`security.scan`) | Targeted | Looks for malware, signs of unauthorized access and weak settings, at one of three levels (see [Security scan](security-scan.md)). Level 2 and 3 may install approved tools on the device, and Microsoft Defender may quarantine what it finds. Needs client version 18 (Windows: 13). Safe to repeat. Admins only. | Level (1, 2 or 3; the default is in Settings); the tools it may use. |
| **Custom script** | Scripts | An admin's sh script. Needs level custom. | — |

A **user.add** password is sealed on the server, delivered to the device once, and wiped as soon as the device has fetched it. It is never shown again or written to any log.

## Analyze error logs

**Analyze error logs** finds out what has been going wrong on a machine without opening a session. The device reads its own error log for the hours you choose and works out a short summary itself; it sends back only that summary, never the whole log:

- how many error entries there were, and from when to when;
- the **top sources** (processes, services, kernel, event providers) by number of entries;
- the **most frequent messages**: entries that differ only in numbers, IDs, addresses or paths count together, with when each was first and last seen;
- the **latest 20 entries**, each cut at 240 characters.

What it reads: on a Mac the error and fault entries of the unified log (`log show`); on Linux the journal's entries of priority *err* and worse (`journalctl -p err`), or, without a journal, the lines of `/var/log/syslog` (or `/var/log/messages`) that mention an error or failure; on Windows the Critical and Error events of the System and Application logs. At most the newest 10 000 entries are read, and reading stops after 5 minutes; the summary says so when either happens. The task changes nothing, so it is safe to run daily or weekly.

Log entries can name people, computers and addresses, so this task is **for admins only**: operators cannot run it, and they see that a run happened but not what it printed. Like all task output, the summary has passwords and tokens it recognizes masked before it is stored, and is kept for the task output retention set in Settings. A device needs client version 4 (this release): an older client refuses the task as unknown; update it with **Update the client** or by running the enroll command again.

## Install software

**Install software** installs the packages the VM-on-Demand platform deploys. In the Run dialog, tick:

- **Bundles**: the platform's toolsets. Each bundle lists the packages it includes.
  - **Admin tools** (the AVD session host's toolset): Google Chrome, PuTTY, Sysinternals, PowerShell, Visual Studio Code, 7-Zip, Notepad++, WinSCP, Wireshark, Git.
  - **Network tools** (the AXA server's debugging toolkit): mtr, traceroute, tcptraceroute, tracepath, arping, iperf3, Speedtest CLI, iftop, nload, bmon, NetHogs, iptraf-ng, vnStat, termshark, ngrep, tcpflow, socat, net-tools, conntrack, ethtool, ipcalc, drill, lsof, HTTPie, Swaks, Nmap, tcpdump, dig, whois, netcat.
- **Packages**: any of those packages on their own, on top of the bundles.

Choose at least one bundle or package. A package that is in a chosen bundle and also ticked on its own is installed once. RemoteHound sends only the package IDs, never commands; the device decides how to install each one and never adds software sources.

What happens on each kind of device:

| Device | Package manager | Notes |
|---|---|---|
| **Mac** | Homebrew, run as the person signed in at the screen | Uses Homebrew if an administrator installed it; RemoteHound does not install Homebrew (an administrator can install it from brew.sh). Without Homebrew, a run that asks only for Homebrew packages is **skipped**; tools macOS ships (traceroute, lsof, whois) are still checked, and the Homebrew packages are listed as `not available on macos (Homebrew is not installed)`. The person signed in at the screen must be an administrator, and if nobody is signed in, the run is **skipped**. |
| **Linux** | apt (Debian, Ubuntu), else dnf (Fedora, RHEL) | Non-interactive, after refreshing the package lists. A machine with neither **fails**. |
| **Windows** | Chocolatey; WhatsApp from the Microsoft Store | With the Windows client's task runner. **WhatsApp** installs for the person signed in to the computer (at the screen or over Remote Desktop), who briefly sees a command window; the run accepts the Store's terms for them. If nobody is signed in it is listed as `not available on windows (nobody is signed in)`, and a run that asks only for WhatsApp is **skipped**: run it again while they are signed in. It needs client version 5; to update a Windows device, run the enroll command on it again as Administrator. |

Packages already installed are left alone, so the task is safe to repeat and can run daily or weekly to keep a set of machines complete. A package that is **not available on a device's OS** (for example Notepad++ on Linux, or Sysinternals on a Mac) is **skipped, not failed**: the output lists it under `not available on <os>:`. The output also lists what was `installed:`, `already present:` and what `failed:`; the run fails only if an available package could not be installed. The time limit is 1 hour.

## Run a task

1. Open **Tasks** and pick a task on **Software**, **Platform updates** or **Targeted**, or select **Run a task**. From a device's page, use its **Tasks** tab; on **Devices**, tick several devices and select **Run task on …**.
2. Fill in the task's **settings**. The form checks them; the device checks them again.
3. Choose the **target**: devices, a saved set, a group or a tag. A group, tag or set is resolved again at every run, so devices added later are included. You can save the chosen devices as a set. Deleting a saved set takes permission to run tasks on every device in it; someone who sees the set through only some of its devices cannot delete it.
4. The **preview** lists the devices that would get the task and, for every other device, why not.
5. Choose **When**:
   - **Now** or **At a time**: once.
   - **Daily** or **Weekly**: at a time of day in a time zone, every day or on one day of the week. (Adding a user cannot be recurring.)
   - **Window**: devices that are offline get the task when they reconnect within this time after it starts (a day for one-off tasks, 2 hours for recurring ones, unless you change it). After that their run is **missed**.
6. Optionally limit the **rollout**: **Devices at a time** runs it on that many devices at once; **Pause if more than this many fail** pauses the schedule when more than that percentage of finished runs failed.
7. Select **Run task**. If step-up confirmation applies to you, confirm with your passkey (not for read-only tasks such as **Collect health facts** and **Analyze error logs**). Retrying a run and resuming a paused schedule ask too; pausing, stopping and canceling do not. Adding a script or a new version of one asks as well.

Each occurrence creates one **run** per device. Devices that cannot take the task get a run marked **not eligible** with the reason, so nothing is skipped silently.

## Scheduled

Lists one-off and recurring schedules with their state, next run and run counts. **Pause** stops sending new runs; **Resume** continues (also after stop-on-failure paused it); **Stop** ends the schedule and cancels runs that are still waiting. Runs already on a device finish. Select a schedule to see its runs in History.

## History and output

Every run with its status, exit code and how long it took. Filter by device or status; select a run to see its **output** (the last 256 KiB, with secrets such as keys and tokens redacted). **Cancel run** works until the device has fetched it; **Retry** runs a finished, unsuccessful run again on the same device.

The list refreshes every 15 seconds, and an open run's panel every 10 seconds, so a run moves from **Running** to its result without reloading. A device sends a task's output only when the task finishes, so while it runs the status shows how far it is instead:

- **Running for 43 min (limit 3 h)**: the device is connected and working on it.
- **Device offline: waiting for it to come back**: the device dropped while the task ran (asleep, restarted, network). The result arrives when it reconnects; a task cut off by a restart ends **Interrupted**.
- **Probably hung**: the task is past its time limit and no result has arrived. The device stops a task at its limit and sends **Timed out**, so this usually means the result is stuck on the device (it is sent when the device reconnects) or the runner stopped. If it stays like this, open a terminal on the device and run `remotehound-tasks status`. After its limit plus 6 hours with no result the run ends **Interrupted**.

Runs and their output are kept for 90 days by default (**Settings → Device tasks**).

## Scripts (admins)

Admin-written POSIX sh scripts, at most 64 KiB, versioned. Each version has a **SHA-256** fingerprint; the device checks it before running the script, as root, and only if its level is custom. A line `# remotehound: idempotent` in the script means it is safe to run again after an interruption. A script used by an active schedule cannot be deleted.

### Reference scripts

**Add script → Start from a reference script** fills the form with a ready-made script for macOS and Linux. Read it, change it if you like, and save it: it becomes your own script, and runs like any other (as root, on devices at level custom).

| Script | What it does |
|---|---|
| **Power save mode** | Shorter sleep timers and the power-saving profile: on macOS display 5, disk 10 and sleep 15 minutes, Power Nap off and Low Power Mode on battery; on Linux the power-saver profile (power-profiles-daemon or tuned) or the powersave CPU governor. |
| **Balanced power** | Undoes power save mode. On macOS it restores Apple's default energy settings, which also undoes the **Power settings** task. |
| **Battery health** | Read-only: charge, cycle count, condition and maximum capacity. |
| **Disk space report** | Read-only: free space per disk and the largest folders in the home folders and /var. |
| **Flush the DNS cache** | For a site that moved or a name that resolves to an old address. |
| **Network check** | Read-only: addresses, route, DNS servers, ping, a name lookup and an HTTPS request. |
| **Restart check** | Read-only: uptime and whether the machine is waiting for a restart. |
| **Turn on the macOS firewall** | Turns on the application firewall (incoming only; the RemoteHound tunnel keeps working). On Linux it only reports the firewall's state. |

## Notifications

When runs fail, admins get an email in the **tasks** category (**Profile → Email notifications**): the first failure of a schedule is sent at once, further failures are summarized, within the same limit of 20 emails an hour as other notifications.

## Who can do what

- **Admins** run tasks, manage scripts, and see every run and schedule.
- **Operators** see runs and schedules of devices in their own groups. If an admin turns on **Operators may run catalog tasks on their groups** in Settings, they can also run catalog tasks there (never custom scripts).
- **Viewers** have no access.
- Pausing tasks on a device needs permission to edit that device.

## Troubleshooting by status

| Status | What it means | What to do |
|---|---|---|
| **Not eligible** | The device could not take the task when the run was created. The reason says why: tasks off on the device, needs level custom, per-user install, typed or one-time connection, client too old, a task that does not run on the device's OS, disabled, or paused from the console. | Fix the reason (for the level: someone at the device runs the enable command above), then run it again. |
| **Waiting** | The device is offline, or the rollout's devices-at-a-time limit is reached. | It is sent when the device reconnects within the window. |
| **Refused by device** | The device's own rules said no: its level does not allow the task, tasks are paused there, or a setting failed its check. | Read the output; raise the level at the device or fix the setting. |
| **Expired** | The device fetched the run after its deadline, so it did not run. | Run it again or use a longer window. |
| **Missed** | The device did not come online within the window. | Run it again when the device is online. |
| **Interrupted** | The device restarted or lost power while the task ran. Patches, software installs, software updates and power settings run again by themselves; other tasks do not, so nothing runs twice. | Check the machine, then retry if needed. |
| **Timed out** | The task ran longer than its limit (3 hours for OS patches, 1 hour for software installs, 30 minutes otherwise) and was stopped. | Read the output to see how far it got. |
| **Skipped** | A pre-check said no: less than 2 GiB free or on battery (patches), someone logged in (restart, unless forced), the user already exists, or nobody signed in at a Mac's screen (software installs). | The output names the reason. A package not available on the device's OS does not skip the run; it is listed in the output. |
| **Failed** | The task ran and returned an error. | Read the output. |
