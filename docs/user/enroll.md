# Enroll a device

Enrollment adds a machine to RemoteHound with one short command typed on that machine. The usual command downloads a script that uses the operating system's own `ssh`, creates a key on the device, and sets up a background service that keeps the tunnel open. Where scripts are blocked, a command that runs no script is offered too (see below).

## Create a code

1. Optionally type a **Device name**. If you leave it empty, the hostname the device reports is used.
2. Pick a **Group**. Only groups that exist can be picked; create one on the [Groups](/docs/groups) screen first if you need it.
3. Optionally pick the **Machine type** (macOS, Linux or Windows). A machine reporting a different OS is refused and the code stays usable, so a command pasted on the wrong machine cannot enroll it.
4. Pick the **Connection type**: **Install: stays connected** (the default) or **One-time: nothing installed** (see [No script: type an ssh command](#no-script-type-an-ssh-command)). Admins also see **Provisioning: reusable, for build scripts** (see [Provisioning codes](#provisioning-codes-for-build-scripts)).
5. Choose how long the **Code valid for** (15 minutes by default, up to 24 hours). **3 days** and **7 days** work only while **Automatic bans** are on in [Settings](/docs/settings) and the server has its firewall helper to apply them: they stop an address after a few wrong codes, which is what makes a short code safe for that long. With bans off, those choices are refused.
6. Select **Add code**.

The six-character code is shown once. It works for one device only and expires at the time shown.

## Type the command on the device

Pick the operating system tab, then the **Install type**. Both are shown; **Permanent** is selected first.

| Install type | macOS / Linux | Windows | What you get |
|---|---|---|---|
| **Permanent** (recommended) | `curl -fsSL https://rh.example.com/e/k7q2mx \| sudo sh` in Terminal; enter your password when `sudo` asks | `irm https://rh.example.com/e/k7q2mx \| iex` in PowerShell opened with **Run as administrator** | The tunnel starts at boot and runs when nobody is logged in. The script can turn on SSH, Screen Sharing or Remote Desktop for you. |
| **Temporary** | the same command without `sudo` | the same command in an ordinary PowerShell window | No admin rights needed. The tunnel runs only while you are logged in, and the script tells you which services to switch on yourself. |

The script tells the server which one it ran, and **Devices** shows it in the **Install** column (and as **Install type** on the device page): **Permanent**, **Temporary · *user***, or **Not reported** for devices enrolled by an older script.

To make a temporary install permanent, open the device and choose **Make it permanent** (or create a new code), then run the permanent command. On macOS and Linux the script removes the per-user install; the old entry shows **Check identity** (enrolled twice). [Move your saved logins](/docs/devices) on the new entry's page, then delete the old one.

### Allowing device tasks at enrollment (macOS and Linux)

A permanent install can also allow [tasks](tasks.md) (patches, updates, power settings, restarts) from the start. Add `-s -- --tasks=catalog` to the `sh`, for example `curl -fsSL https://rh.example.com/e/k7q2mx | sudo sh -s -- --tasks=catalog`. Use `--tasks=custom` to also allow admin-written scripts. Without the flag tasks are **off**; a temporary install (no `sudo`) ignores the flag and stays off. The person at the machine can change it later with `remotehound-tasks enable|disable` (see the device's **Tasks** tab).

## What the person sees, and how to read it

The script prints six numbered steps. After step 1 it prints a short **Diagnostics** block, and if anything goes wrong it prints it again, under a single line that says which step failed, why, and what to do. Ask the person to read the block out, or to send you a photo of the window.

```
  ✗ Step 6 of 6 (connecting the tunnel) failed: could not reach the server's SSH port
    rh.example.com:2222 (timed out or blocked). Fix: a firewall on this network probably
    blocks outgoing TCP port 2222. Try another network (for example a phone hotspot) or
    ask the network's admin to allow it.

  Diagnostics (read these out to the person helping you):
    Computer:    ada-laptop, macOS 14.5
    Public IP:   203.0.113.7 (as the server sees it)
    Server:      https://rh.example.com
    SSH tunnel:  rh.example.com:2222
    Client:      RemoteHound script v2, OpenSSH_9.6p1
    Install:     this user only (not root; '| sudo sh' installs system-wide)
```

(On screen the failure is one long line; it is wrapped here.)

| Line | What it tells you |
|---|---|
| **Computer** | The hostname and operating system version, as the machine reports them. Check you are talking about the right machine. |
| **Public IP** | The address the machine reaches RemoteHound from, **as your server sees it**. A machine cannot reliably learn this itself, so the server puts it into the script. This is the address to add to a device's IP allowlist or firewall rule. If your server sits behind a proxy that is not listed in `RH_TRUSTED_PROXIES`, this shows the proxy's address instead. If the address changes between downloading the script and registering, the script says so. |
| **Server** | The RemoteHound address the script talks to (your **Public URL**). |
| **SSH tunnel** | The host and port the tunnel connects to (2222 by default). The machine must be able to make outgoing connections to it. |
| **Client** | The script's protocol version and the machine's ssh version. Very old versions (for example `OpenSSH_6.2` on OS X 10.9) need the **Older Mac** command. |
| **Install** | **System-wide** (the permanent install, run with `sudo` or as Administrator) or **this user only** (the temporary install). |

The block never shows the enrollment code or any key.

**The failure lines**, and what to do:

| The line says | What happened | What to do |
|---|---|---|
| **checking the code failed: … not valid or has expired / already used / has expired** | The code was mistyped, revoked, used or too old. | Create a new code. |
| **Could not reach the server at …** | The machine got no answer from RemoteHound (offline, proxy, firewall or a TLS problem). | Check the machine can open your RemoteHound address in a browser. |
| **The server refused the enrollment: …** | RemoteHound said no; the reason and its code follow (for example `ENROLL_WRONG_OS`). | Follow the **Fix** on the line. |
| **… SSH port … refused the connection** | RemoteHound's SSH service is not listening there. | Check the service is running and the SSH host and port in **Settings**. |
| **could not reach the server's SSH port … (timed out or blocked)** | A firewall on the machine's network blocks outgoing connections to the SSH port. | Try another network, or ask that network's admin to allow it. |
| **… host key mismatch** | The server answered with a different key than the one the machine pinned. | Do not work around it: something may be intercepting the connection, or the server's key changed. |
| **the server refused to forward port …** | The machine offered a service the device is not allowed to forward. | Add or delete that service on the device page; the tunnel then connects by itself. |
| **the server refused this device's key** | The device was deleted or disabled. | Create a new code and run the command again. |
| **connected, but Screen Sharing and Remote Login are both off** (Mac) | The tunnel works, but nothing on the Mac can be reached. | Turn on **Screen Sharing** in System Settings > General > Sharing (System Preferences > Sharing on older Macs). No need to run the command again. |

For the tunnel failures the device is already registered: its background service keeps retrying, and connects by itself once the problem is fixed. On macOS and Linux the script ends with exit status 2 for those, 3 for the Mac with nothing switched on, and 1 for every other failure (Windows sets `$LASTEXITCODE` the same way), so remote-management tools can tell them apart.

**If your server's firewall uses knocking**, step 3 also says *"The server's firewall uses knocking: the tunnel knocks by itself when it cannot connect"*. The device then gets its own knock credential (stored next to its key in the install folder, as privately: `knock.conf`), and its background service knocks before it reconnects whenever the server could not be reached, so a device whose public address changes lets itself back in without anyone running a knock command. It appears on the [Firewall](/docs/firewall) screen with an **Auto** badge. The install command for a typed ssh device (below) sets this up too. The secret is never printed on screen, in the Diagnostics block or in the log.

**Not an administrator?** Running without `sudo` (or in an ordinary PowerShell window) is not a failure: the script installs for the current user only and says so on the **Install** line. If `sudo` itself refuses (`… is not in the sudoers file`, or the password is wrong three times), the script never starts and prints nothing: the account is not an administrator. Sign in as one, or use the command without `sudo`.

## Setup guide for the person at the machine

For a **macOS** or **Windows** code (or **Any**) with **Install: stays connected**, the code panel has a **Setup guide** button. It opens a printable guide in a new tab, already filled in with this code, the commands for your server, the device name and when the code expires. With a machine type set, it shows only that system's pages. Print it, or choose **Save as PDF** as the printer and send the file.

The guide walks the person through everything they do at the machine: the settings to change first (Screen Sharing and keeping a Mac awake; keeping a PC awake and signing in with a password rather than only a PIN), the command, what the window shows, problems and how to remove RemoteHound. It covers the **Permanent** install only.

The code is handed to the new tab inside the browser, never in its address, so it stays out of the browser history. If your browser blocks the new tab, allow pop-ups for RemoteHound. A blank copy, with a box to write the code in, is at `/ui/guide/device-setup.html` on your server.

## No script: type an ssh command

Security software (Microsoft Defender, EDR/XDR, a managed-detection service) often blocks the install script, or isolates the machine after it runs: downloading and running a script, a hidden scheduled task and registry changes look like malware. For those machines, RemoteHound also offers a command that **runs no script**: it uses the `ssh` client already on the machine, with the code as the user name.

- **Install** codes show a **No script (ssh)** tab. The command makes a key in `~/.remotehound/<server>-<port>` (a folder per RemoteHound server) and connects with it. When it connects, the window prints a **reconnect command** to use later without a new code. Nothing restarts the tunnel after a reboot or a network change: run the reconnect command again.
- **One-time** codes show only the ssh commands. No key and no file other than the server's pinned key (`known_hosts` in that same folder). The session lasts while the window stays open; closing it (or Ctrl+C) ends it, and the device cannot reconnect. A new session needs a new code, and shows as a new device you can delete afterwards. Finished one-time sessions on the same machine are not flagged as **enrolled twice**; a live one, or an installed device on that machine, still is. The install scripts refuse one-time codes.

| | macOS / Linux | Windows |
|---|---|---|
| Where to paste | Terminal | **Command Prompt**. In PowerShell, type `cmd` and press Enter first. |
| What it needs | the built-in `ssh` | the built-in `ssh`: Windows 10 1809 or later, Windows 11, Windows Server 2019 or later. Windows Server 2016 and older have no ssh client: use the PowerShell script, or Microsoft's portable Win32-OpenSSH. |
| Services | SSH (Remote Login) or Screen Sharing must already be on | Remote Desktop must already be on |

**Older Macs (OS X 10.9 Mavericks, 10.10 Yosemite).** Their ssh is too old for the commands above (it cannot make the key type they use), and their web downloads cannot reach your server, so the install scripts do not work either. For a code with machine type **Any** or **macOS**, the **No script (ssh)** tab also shows an **Older Mac** command. It works the same way, with a key type those Macs support (RSA). Use it only on those Macs: newer Macs should use the regular command, which uses newer, stronger signatures. While its window is open the Mac does not go to sleep. (An installed Mac, from the script, does not sleep while plugged in either; on battery it sleeps as usual, and its screen still turns off and locks.) The page shows that command's own server key fingerprint. Like every typed command, it does not survive a restart by itself. To keep the Mac connected, run the **install command** the window prints (also on the device page, **Keep it connected after a restart**): it asks for an administrator password and installs the same background service as the install script, over ssh. You can run it yourself from the Mac's SSH session in RemoteHound; that session drops once when the service takes over.

The command first saves the server's key, so ssh never asks "Are you sure you want to continue connecting?". The page shows the key's fingerprint if you want to compare it.

**Which machine is it?** The device takes its name and group from the code. RemoteHound also records the address it connects from, its ssh version (for example `OpenSSH_for_Windows_9.5`), and the hostname and OS that the person's shell fills in (the older-Mac command, and every installed Mac, also reports the model, macOS version and who is signed in at the screen). These are reported by the machine, not proven. While the session is live, the person's window and the device page both show a four-character **Connection code**: ask them to read it out to be sure you are on the right machine.

**Will security software still notice?** Possibly. There is no download, no script, no service and no registry change, but `ssh` opening a reverse tunnel (`-R`) matches some detection rules. Tell your security team to expect `ssh.exe` / `ssh` connecting to your RemoteHound server on port 2222.

## Wait for it to join

Keep the Enroll page open. It shows **Waiting for the device…** and checks every three seconds. When the device's tunnel connects, the page shows that it joined and links to the device.

## Provisioning codes (for build scripts)

A **provisioning code** is a reusable enrollment code for build scripts that rebuild machines without anyone watching — an Azure Virtual Desktop session host redeployed with `az vm run-command`, or a Linux server made with a CustomScript extension. Only admins can create, see and revoke them, and creating or revoking one asks for your passkey when [step-up confirmation](/docs/passkeys) is on.

1. Under **Connection type**, pick **Provisioning: reusable, for build scripts**.
2. Give it a **Label** (it is shown on every device it enrolls and in the new-device email), pick the **Group** and the **Machine type** (macOS, Linux or Windows — required).
3. Choose **Enrollments allowed** (1–100, default 10) and **Valid for** (up to 365 days, default 90).
4. Choose **Device tasks allowed**: **Off** or **Catalog** (built-in tasks only). This becomes the device's console limit: each device still decides for itself whether to run tasks (`--tasks=` / `RH_TASKS` in the build script), and a reusable code can never allow custom scripts.
5. Optionally turn on **Replace the old entry of a rebuilt machine**.
6. Select **Add provisioning code**.

**The code is shown once.** It starts with `rhp_` and is 36 characters long, so it cannot be guessed the way a short code could. **Treat it like a password**: copy it straight into your secret manager (for example Azure Key Vault), give it to the build script in the environment variable `RH_PROVISION_CODE`, and never put it in a script, a repository, a ticket or a log. If it may have leaked, **revoke** it in the list below: it stops working at once, and machines it already enrolled stay.

The page shows two commands. Build scripts should use the **build-script** one: it reads the code from `RH_PROVISION_CODE` and sends it in a header, so the code is not in the address (which ends up in proxy logs and shell history) or in the process list. The other one, with the code in the address, is for trying the code once by hand. On Windows, do not pass the code to the machine as a run-command parameter, not even a protected one: Windows writes it to an event log that signed-in users can read. The guide shows two ways that avoid this. See [Unattended enrollment from a build script](/docs/provisioning) for complete PowerShell and Linux examples.

**Replace.** A rebuilt machine enrolls as a new device. With **Replace** on, that enrollment deletes the machine's older entries — but only entries that are **offline**, **active** (not disabled), in the **same group**, report the **same hostname and operating system**, and were enrolled with **this provisioning code or one you have since revoked**. An online device, a disabled one, another group's, one a person enrolled with a one-time code, or one another (unrevoked) provisioning code enrolled is never deleted. When you replace a code, revoke the old one so the new one takes over its machines. Each deletion is audited (`device.delete` by the system, reason *replaced by …*) and listed in the new-device email. The first time you switch a machine from a one-time code to a provisioning code, delete its old entry by hand once.

**Watching the codes.** The **Provisioning codes** list shows each code's uses left, when and from which address it was last used, when it expires and its options. Every enrollment with a provisioning code is emailed to admins (category *New devices*) with the code's label, and the device page shows **Enrolled with provisioning code "…"**. A machine you did not expect, or a last-used address you do not recognize, may mean the code leaked: disable the device and revoke the code.

## Managing codes

The list under the wizard shows every code: *Open* (still usable), *Used* (a device enrolled with it) or *Expired*, and who created it.

- **Edit** an open code to fix the device name, group or machine type before it is used. The code itself stays the same.
- **Revoke** an open code you no longer need: nobody can enroll with it after that.
- **Delete** a used or expired code to remove it from the list. A device it enrolled stays.
- **Clear used & expired** removes every used and expired code you can manage in one go. Open codes stay.

Used and expired codes cannot be edited; create a new code instead.

## Troubleshooting

> Codes use letters and digits that cannot be confused: there is no 0, o, 1, l or i.

- **"This code is not valid or has expired."** The code was mistyped, revoked or expired. Create a new one. A used or expired code says so ("this code was already used", "this code has expired").
- **Which IP address is this machine coming from?** Read the **Public IP** line of the script's Diagnostics block (see [What the person sees](#what-the-person-sees-and-how-to-read-it)).
- **"RemoteHound is busy … try again in a minute."** Too many wrong codes were tried recently from this network (or, during an attack, from everywhere). Your code was not checked and is still good: wait a minute and run the same command again.
- **Waiting never finishes.** The device must reach the SSH tunnel port (2222 by default). Look at the last lines the script printed, then at the device's **Client logs**.
- **macOS asks for Full Disk Access.** Turning on Remote Login from a script needs it for Terminal. The script prints where to grant it.
- **"This code is for a … machine, but this one reports …"** (`ENROLL_WRONG_OS`). The code was made for another kind of machine. Run it on the right one, or create a code for this OS. The code was not used up.
- **"This provisioning code has reached its limit of enrollments" / "has expired".** Create a new provisioning code, replace the old one in your secret manager, and revoke the old one.
- **The ssh command says "Host key verification failed".** Run the whole command again exactly as copied (its first part saves the server's key). If it still fails, the SSH host or port in Settings does not match where the machine connects.
- **Windows prints `The ampersand (&) character is not allowed` or `The token '&&' is not a valid statement separator`.** That is PowerShell; nothing was run. Type `cmd`, press Enter, and paste again.
- **"RemoteHound could not connect this machine: …"** The ssh window shows why (wrong machine type, code used or expired). For a wrong machine type the code is still usable.
- **Re-running on an enrolled machine** with a new code is safe and replaces the old registration on the machine. RemoteHound keeps the old entry, which shows **Check identity** (enrolled twice): open the new entry, select **Move saved logins…** to keep your usernames and passwords, then delete the old one.
