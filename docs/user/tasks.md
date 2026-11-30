# Tasks

The Tasks screen runs maintenance and one-off changes on devices without opening a desktop session or typing a password: operating system patches, software updates, adding a user, power settings, restarts and, for admins, custom scripts. You can run a task on one device, a hand-picked set, a group or a tag, now or on a schedule.

Tasks work on **macOS and Linux** devices installed system-wide (with `sudo`) and on **Windows** devices installed from an Administrator PowerShell. Windows devices run the software tasks (install and update, with Chocolatey) and restarts, at level catalog at most.

## Each device decides what it runs

A task runs as root on the device, so the device, not RemoteHound, decides what it accepts. Every device has a **task level**:

| Level | What the device runs |
|---|---|
| **off** (the default) | Nothing. Every device enrolled before tasks existed, and every per-user install, is off. |
| **catalog** | The built-in tasks below. They are code inside the RemoteHound client: RemoteHound sends only the task's name and its settings, and the device checks every setting itself before running anything. |
| **custom** | The catalog, plus custom scripts written by an admin, and client updates. |

**Only someone at the device can set or raise the level.** The console never can. On the device, in a terminal (it asks for an administrator password):

- macOS: `sudo sh "/Library/Application Support/RemoteHound/remotehound-tasks" enable catalog`
- Linux: `sudo sh /etc/remotehound/remotehound-tasks enable catalog`
- Windows, in an Administrator PowerShell: `powershell -ExecutionPolicy Bypass -File "C:\ProgramData\RemoteHound\remotehound-tasks.ps1" enable catalog`

Use `custom` instead of `catalog` to allow custom scripts too (not on Windows: Windows has no level custom). `disable` turns tasks off again; `pause` and `resume` stop and restart them without changing the level; `status` and `history` show what the device has run. The device reconnects at once and reports its new level.

A device can also be given a level when it is enrolled: add `-s -- --tasks=catalog` (or `--tasks=custom`) to the `sh` that runs the enrol command, run as root, for example `curl -fsSL https://rh.example.com/e/CODE | sudo sh -s -- --tasks=catalog`. On Windows, set it first in the same Administrator PowerShell: `$env:RH_TASKS = 'catalog'`, then run the enrol command.

The console can only **lower** a device's level: on the device's **Tasks** tab, **Pause tasks on this device** stops all tasks from RemoteHound, and **Allow catalog tasks only** stops custom scripts. **Lift the console limit** removes that limit again; the device's own level still applies.

Devices that can never run tasks: typed connections (an `ssh` command typed by hand, until it is made permanent with the install command), one-time sessions, per-user installs (run without `sudo`, or on Windows without Administrator rights), and devices whose client is too old (they need the client from this release; run the enrol command again with `sudo`).

## The catalog

| Task | Tab | What it does | Settings |
|---|---|---|---|
| **OS patches** (`os.patch`) | Catalog | macOS: `softwareupdate`; Linux: `apt-get` or `dnf` upgrades, non-interactive. Safe to repeat. | Restart: never, or if the updates need it. Patch laptops on battery. |
| **Software updates** (`software.update`) | Catalog | macOS: Homebrew (as the signed-in user) and the App Store tool where present; Linux: apt, dnf, snap and flatpak where present. Safe to repeat. | — |
| **Add a user** (`user.add`) | Catalog | macOS: `sysadminctl`; Linux: `useradd`. Skipped if the user exists. | User name, full name, administrator, password. |
| **Restart** (`system.restart`) | Catalog | Restarts after a delay. | Delay in minutes; restart even if someone is logged in. |
| **Update the client** (`client.update`) | Catalog | Installs this server's current RemoteHound client on the device, keeping its registration. Needs level custom. | — |
| **Collect health facts** (`system.inventory`) | Targeted | Reads OS, pending updates, disk, uptime, battery, sleep, encryption, firewall and sharing settings for [Device health](health.md). Reads only; changes nothing. Safe to repeat. | — |
| **Power settings** (`power.set`) | Targeted | macOS: `pmset`; Linux: systemd-logind and GNOME settings where present. Safe to repeat. | Power source (plugged in, battery, both); minutes before sleep, display sleep and disk sleep (0 = never). |
| **Custom script** | Scripts | An admin's sh script. Needs level custom. | — |

A **user.add** password is sealed on the server, delivered to the device once, and wiped as soon as the device has fetched it. It is never shown again or written to any log.

## Run a task

1. Open **Tasks** and pick a task on **Catalog** or **Targeted**, or select **Run a task**. From a device's page, use its **Tasks** tab; on **Devices**, tick several devices and select **Run task on …**.
2. Fill in the task's **settings**. The form checks them; the device checks them again.
3. Choose the **target**: devices, a saved set, a group or a tag. A group, tag or set is resolved again at every run, so devices added later are included. You can save the chosen devices as a set.
4. The **preview** lists the devices that would get the task and, for every other device, why not.
5. Choose **When**:
   - **Now** or **At a time**: once.
   - **Daily** or **Weekly**: at a time of day in a time zone, every day or on one day of the week. (Adding a user cannot be recurring.)
   - **Window**: devices that are offline get the task when they reconnect within this time after it starts (a day for one-off tasks, 2 hours for recurring ones, unless you change it). After that their run is **missed**.
6. Optionally limit the **rollout**: **Devices at a time** runs it on that many devices at once; **Pause if more than this many fail** pauses the schedule when more than that percentage of finished runs failed.
7. Select **Run task**.

Each occurrence creates one **run** per device. Devices that cannot take the task get a run marked **not eligible** with the reason, so nothing is skipped silently.

## Scheduled

Lists one-off and recurring schedules with their state, next run and run counts. **Pause** stops sending new runs; **Resume** continues (also after stop-on-failure paused it); **Stop** ends the schedule and cancels runs that are still waiting. Runs already on a device finish. Select a schedule to see its runs in History.

## History and output

Every run with its status, exit code and how long it took. Filter by device or status; select a run to see its **output** (the last 256 KiB, with secrets such as keys and tokens redacted). **Cancel run** works until the device has fetched it; **Retry** runs a finished, unsuccessful run again on the same device.

Runs and their output are kept for 90 days by default (**Settings → Device tasks**).

## Scripts (admins)

Admin-written POSIX sh scripts, at most 64 KiB, versioned. Each version has a **SHA-256** fingerprint; the device checks it before running the script, as root, and only if its level is custom. A line `# remotehound: idempotent` in the script means it is safe to run again after an interruption. A script used by an active schedule cannot be deleted.

## Notifications

When runs fail, admins get an e-mail in the **tasks** category (**Profile → E-mail notifications**): the first failure of a schedule is sent at once, further failures are summarised, within the same limit of 20 e-mails an hour as other notifications.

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
| **Interrupted** | The device restarted or lost power while the task ran. Patches, software updates and power settings run again by themselves; other tasks do not, so nothing runs twice. | Check the machine, then retry if needed. |
| **Timed out** | The task ran longer than its limit (3 hours for OS patches, 30 minutes otherwise) and was stopped. | Read the output to see how far it got. |
| **Skipped** | A pre-check said no: less than 2 GiB free or on battery (patches), someone logged in (restart, unless forced), or the user already exists. | The output names the reason. |
| **Failed** | The task ran and returned an error. | Read the output. |
