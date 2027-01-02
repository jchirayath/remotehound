# Device security posture

RemoteHound can check, on a schedule, what each device's **own** malware protection says: Microsoft
Defender on Windows, XProtect on macOS, ClamAV (and rkhunter or chkrootkit) on Linux, plus OS
protections such as the firewall and disk encryption. When the machine's protection reports a threat,
RemoteHound puts the device **at risk**: new sessions to it are refused until an admin checks it and
clears it.

RemoteHound does not scan anything itself and never changes the machine's protection. It only reads
what the machine already knows. To look for malware, signs of unauthorized access and weak settings, run a
[security scan](security-scan.md): malware it detects follows the same rules below.

## Turning it on

An admin turns on **Settings → Security posture → Check device security posture** and picks how often
(every hour, every 6 hours or once a day). Changing these settings asks for your passkey when step-up
is on.

The check is a read-only task, **Check security posture** (`security.posture`). Like the health
inventory, it needs the device's task level to be *catalog* or *custom* (see [Device tasks](/docs/tasks)).
A device needs a client that knows the task: client version 10 on macOS and Linux (a signed update
reaches devices at level *catalog* once Settings offers it; version 11 names a log it could not read instead of
reporting no threats), version 6 on Windows (version 7 tells Bitdefender from Defender; an Administrator runs
the install command again; the task level is kept). The check is not sent to older clients: the device
stays **Not checked**, and **Device → Health** shows *Client update available* as a warning that says
it cannot check its posture until it is updated.

## Where you see it

- **Devices**: a device at risk shows an **At risk** badge by its name. Filter **Posture** to *At risk*,
  *Threat check incomplete*, *Protection weak or off*, *No threats reported* or *Not checked*.
- **Device**: a red banner while the device is at risk. **Health → Security posture** shows the state,
  why it is at risk, the latest report and the last 10 reports. **Check now** runs the check once.
- **Device → Health** also lists posture checks that need attention: protection off or out of date,
  OS protections off, threats seen and handled, no scanner on a Linux machine, no report for 2 days,
  and a check that could not read the machine's detections.

**Threat check incomplete** means the latest report came back, but the part that reads detections
failed: Defender's status or detection list, or ClamAV's log files and journal (unreadable, timed out,
or none found). Such a report says nothing about threats, so it never shows as *No threats reported*.
**Check now** runs it again; if it keeps failing, the run's output in the device's task history names
what could not be read. A detection whose time the server refuses (a clock running far ahead) is
kept without its time, and counts as recent.
- **Overview → Health**: *At risk (sessions refused)* among the top issues, linking to the filtered list.

Everyone who can see a device can see its posture (viewers too).

## What puts a device at risk

A report puts the device at risk when its protection lists a threat that:

- is **active**, **failed** to be removed, or was **allowed** by someone on the machine;
- was **removed** but ran within the last 14 days;
- was found by ClamAV and its state is unknown.

A threat on the **ignore list** (Settings → Security posture) never puts a device at risk; it shows as
information. Use it for names your protection flags but you accept, such as a potentially unwanted
program you use on purpose. Type the exact name the device reports, one per line.

Two more things put a device at risk:

- An admin selects **Mark at risk…** on the device's Security posture card (for example after seeing
  it beacon on the proxy).
- A machine is **enrolled again into the same group** while the same machine (same serial number, or the
  same hostname and OS) is at risk there. Re-enrolling cannot clear a quarantine, and replacing or
  trimming old entries of a provisioning code never removes a device at risk. (Deleting the entry by
  hand does remove its quarantine; the delete is in the audit log.)

A later clean report does **not** lift it; only an admin's Clear does.

## While a device is at risk

- **New sessions are refused**: Connect, joining a shared session and sharing one all answer
  *The device is at risk*. A connect link made just before the quarantine is refused too, and so is
  reconnecting from a Guacamole tab that was already open.
- **Open sessions are not ended.** End them from the device's Sessions tab if you need to.
- **Tasks still run**, so you can check and fix the machine (run a full scan, update signatures, look
  at the protection's own history).
- Admins get an email (notification category *Device at risk*), at once.

### Connect anyway

In an emergency an admin can select **Connect anyway (passkey)** under the Connect button. It asks for
your passkey whatever the step-up policy (a confirmation covers 5 minutes), and the session is recorded
in the audit log as an override. Operators and viewers cannot.

Clear and Connect anyway only accept a passkey you added **at least 24 hours ago**, so that a passkey
someone else added to your account is noticed first (you and the admins get an email when one is added).

## Clearing a device

When you have checked the machine, an admin selects **Clear…**, writes a note (why it is safe: what you
checked and removed) and confirms with their passkey; the passkey is asked every time. The note goes
to the audit log. The findings are **acknowledged**: the same detection in a later report does not put
the device at risk again, but a new one does. When there are more detections than the card lists, one line says
how many more there are (for example *+151 more detections*); Clear acknowledges those too. Malware findings of an
earlier [security scan](/docs/security-scan) that were not checked again also leave the Security scan card.

A detection that carries no time of its own (ClamAV log lines often do not) looks the same in every
report, so its acknowledgment lasts **30 days**. If the machine still reports it after that, the finding
shows again, the device is put at risk again and the admins get the *Device at risk* email, with the note
"Acknowledged more than 30 days ago and still reported". Clear it again once you have checked; that
acknowledges it for another 30 days. A detection with a time stays acknowledged: a later detection of the
same threat has another time, so it is a new finding anyway.

## Limits

- **macOS**: Apple does not let other programs read what XProtect found, so on a Mac RemoteHound reports
  the protection's state (XProtect version, when XProtect Remediator last ran, Gatekeeper, System
  Integrity Protection, FileVault, the firewall) but cannot see threats. A Mac is put at risk only by an
  admin's Mark at risk or a re-enrollment.
- A machine that is fully compromised can lie. The posture check tells you what the machine's own
  protection reports; it is not proof that a machine is clean.
- Linux machines report threats only if ClamAV is installed (with a scan log RemoteHound can read).
