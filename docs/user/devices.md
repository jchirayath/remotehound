# Devices

The Devices screen lists every machine you can see. Open one to connect to it, change its details, manage its services or diagnose its tunnel.

## Finding a device

- **Search** matches the device name and the hostname it reported.
- **Presence**: *Online* devices have a live tunnel right now; *Offline* ones do not.
- **Status**: *Active* (normal), *Pending* (enrolled but never connected) or *Disabled* (blocked by an operator).
- **Group** and **OS** narrow the list further.
- **Health**: *Needs attention* shows devices with a warning or critical check; or pick one level. The
  **Health** column shows each device's worst result and how many issues it has; select it to open the
  device's **Health** tab. See [Device health](health.md).

Filters are stored in the address bar, so you can bookmark or share a filtered view. Presence refreshes every 20 seconds. **CSV** and **JSON** export the rows currently loaded.

- The **Install** column shows how the enrollment script installed the tunnel: **Permanent** (starts at boot), **Temporary · *user*** (runs only while that user is logged in) or **Not reported** (older script). See [Enroll](enroll.md).

## Connecting

On the device page, each configured service has a **Connect** button: SSH, RDP or VNC.

- On a computer the session opens in a new tab; on a phone it opens in the same tab.
- A button is disabled when the device is offline, disabled, or not forwarding that service. The reason is shown on the button.
- The connection link is valid for about a minute and works only for you: it opens one remote session, and reloading that tab returns to the same session. Nobody else can use the link, even if you send it to them. If a tab shows an expired or used link, select **Connect** again.

Viewers cannot connect; Operators and Admins can.

## Connecting as yourself

Below each Connect button, **Use my own login** opens a form for your personal username and password for that service. Once saved, Connect signs you in as yourself and the button shows *your login*. Your login is encrypted for you alone: nobody else — admins included — can read or use it. Manage all your saved logins on your [Profile](/docs/profile).

## Reinstalling the client

When a Mac or Linux device no longer connects because its RemoteHound client is broken, reinstall it in place. The device keeps its entry, its key and everyone's saved logins.

1. Open the device and, on **Overview**, select **Reinstall client…**. You need to be an Operator or Admin.
2. Run the command shown on the device, in a terminal, within the hour. For a system-wide install it asks for an administrator password; for a per-user install, run it as the account named.
3. Wait for *Connected*. If it stops half way, run it again. Once the device connects, the command stops working; select **Reinstall client…** again if you need another run.

The command works only on that machine, because it logs in with the key stored there. Task level and passkey sign-in stay as they were set on the device, and SSH, screen sharing and remote desktop are neither turned on nor off. If the server's firewall requires knocking and the command cannot connect, ask an admin to allow the machine's address on the **Firewall** screen first.

Reinstalling does not help when the machine's RemoteHound folder is gone (a wiped disk, or the client was uninstalled) and is not available for Windows. Enroll the machine again and move the logins, as below. If you think someone copied the device's key, do not reinstall: delete the device and enroll it again, because a reinstall keeps the key.

## Moving saved logins after enrolling again

A machine you enroll again gets a new entry, and the logins saved on the old one do not follow by themselves: any machine could claim that name. Move them yourself:

1. Enroll the machine again and open its new entry. Keep the old entry for now.
2. Wait until the old entry has been offline for 10 minutes. The page says how long is left.
3. Under *Logins are saved on …*, select **Move saved logins…**.
4. Compare the two entries (hostname, address, when each was last seen or enrolled), then select **Move logins**. You may be asked for your [passkey](/docs/passkeys).
5. Delete the old entry.

Your own logins move. When an admin does this, the shared logins move too; operators cannot move those. Other people who saved their own login on the old entry see the same offer and move theirs, so wait for them before you delete it.

Continue only if it is the same machine: from then on, RemoteHound sends those passwords to the new entry. If someone else enrolled it, the dialog says so; ask them first.

**Why a login stays or the button is missing**

- The old entry is connected or was until a few minutes ago, or it kept connecting after the new one was enrolled (two machines).
- One of the two entries is disabled or at risk.
- The new entry already has a login for that service (it is never overwritten) or does not have that service.
- The old entry checks the RDP certificate or requires NLA, and the new one does not. Set the same on the new entry's service first.
- The two entries are in different groups, or do not report the same hostname and system, or the same serial number.
- The old entry was deleted, and its logins with it. A provisioning code with **Replace** deletes the old entry during enrollment.

## Signing in over SSH with your passkey

On a Mac or Linux machine, you can open a terminal with your passkey instead of the machine's password. It is off until someone with root turns it on there, for one account.

**Connecting.** When it applies to you, **Connect SSH** says *as ada, with your passkey*. Select it, confirm with your passkey, and the session opens in a new tab. If your browser holds the tab back, select **Open the session**. One confirmation covers 5 minutes. **Connect with a password instead** is below the button. If you saved your own login, that is used first, and **Connect as ada with my passkey** is below it. File transfer works in these sessions too, when **Enable file transfer (SFTP)** is on for the service.

**What you need.** A [passkey](passkeys.md) added **at least 24 hours ago**. The wait gives everyone time to notice a passkey that somebody else added. Only admins can use it at first; an admin can allow operators too.

**Turning it on.** Open **Overview → Passkey sign-in (SSH)**, type the account, and run the command it shows on the machine:

- macOS: `sudo sh "/Library/Application Support/RemoteHound/remotehound-login" enable ada`
- Linux: `sudo sh /etc/remotehound/remotehound-login enable ada`

It checks that the machine's SSH server would accept this, and says why if not. It never changes the SSH server's settings. `root` cannot be used, and `sudo` in the session still asks for the account's password. It needs a system-wide install and client version 6; the card says so when the client is older.

**Who may use it.** On the card, admins select **Allow operators too** or **Allow admins only**. Changing it asks for your passkey.

**Turning it off.** **Turn off** on the card stops it at once. Running the same command with `disable` on the machine also removes the line it added to the account's `authorized_keys`. After either, only the command on the machine can turn it on again.

**If it does not work**

- **Refused right after connecting.** Wait a minute before you try again: after several failed sign-ins the machine's SSH server pauses everyone who connects through RemoteHound. Then check the machine's clock. Each certificate lasts only a few minutes, so a wrong clock makes it invalid.
- **Waiting for the device.** The machine has not confirmed it yet. Run the command with `status` on the machine to see why.
- **The button does not offer your passkey.** The card says when your passkey is too new or you have none.

Everyone who may use it can do anything that account can do, and so could someone who took over the RemoteHound server. Turn it on only where that is acceptable.

## Editing details

In the **Overview** tab, change the **Name**, **Group**, **Tags** and **Notes**, then select **Save changes**. If someone else saved a change after you opened the page, you are asked to **Reload** first, so nobody's edit is silently overwritten.

### Product and serial number

Macs and Linux machines with client version 9 or later report their **Product** name (for example *Mac Studio (2025)*, or the maker and model of a Linux PC) and their **Serial number** each time they connect. Everyone who can see the device sees the product; only admins see the serial number. A Linux PC reports its serial only when the tunnel was installed with sudo; Raspberry Pis and other boards report their model and serial either way. Some PCs and virtual machines have no real serial at all, so none is shown. Windows doesn't report either yet.

The device reports these facts and they are not proven. If two devices report the same serial number under different names, both show a **This machine may be enrolled twice** warning.

## Online/offline alerts

The **Overview** tab's **Alerts** card has two switches, both off for a new device:

- **Notify when it comes online** — sent when the device connects again after it had been offline for at least 5 minutes. Its very first connection after enrollment is not announced.
- **Notify when it goes offline** — sent once the device has stayed offline for 10 minutes. If it reconnects sooner, nothing is sent.

The notice goes to every admin who keeps **Device online/offline** on in their [Profile](profile.md#e-mail-notifications), and to push and chat channels that take that kind ([Settings](settings.md#push-and-chat-notifications)). The e-mail has a button that opens the device. A device that keeps dropping and coming back sends at most one "online" and one "offline" every 30 minutes, and these notices have their own limit of 10 e-mails an hour (the rest are counted in the digest), so a flaky connection cannot flood anyone or crowd out the other notifications. An admin can change the 5 and 10 minutes in **Settings → Notifications: device online/offline**.

When RemoteHound itself restarts (for example during an upgrade), every tunnel drops and reconnects. Devices that come back within the offline time are not announced. A device with **Notify when it goes offline** on that was connected just before the restart and does not come back gets one "went offline" notice when that time is up.

To change several devices at once, tick them in the **Devices** list and select **Alerts…**, then choose **On**, **Off** or **Leave as it is** for each switch. Anyone who may edit a device (operators in its group, admins) may change its alerts; viewers see them but cannot change them. Each change is recorded in the audit log as `device.update`.

## Seen from

The **Overview** tab's **Seen from** table lists the last 20 addresses the device enrolled and connected from: first and last time, how many tunnel connections came from each, and which one it enrolled from. IPv6 addresses count once per /64, because devices change the rest of the address by themselves.

When a device's tunnel connects from an address that is not in this list, admins get a **"Device connected from a new address"** e-mail (category *New devices* on their Profile), once per address, and the audit log records `device.new_address`. The very first connection after enrollment never alerts: that is the address the device was just set up from. A laptop that travels or a home connection that gets a new address will alert too — that is expected; an address you cannot explain is a reason to disable the device. These e-mails count towards the 20-an-hour limit, so a device that roams a lot cannot flood your inbox.

## Connection history

The **Connections** tab shows when the device was connected and when it was not, over the last 24 hours, 7, 30 or 90 days, with its uptime, the number of drops and the longest gap. Below it is every recorded connection with its duration, address and the reason it closed. To compare devices, open **Connections** in the menu. See [Connections](connections.md).

## Services

A service is a remote-access port on the device that the tunnel forwards:

- **SSH**: port 22.
- **RDP**: port 3389 (Windows Pro/Enterprise, or GNOME Remote Desktop on Linux).
- **VNC**: port 5900 (macOS Screen Sharing, or a VNC server on Linux).

For each service you can set the **Port on the device**, a shared **Username**, and optionally a shared **Password** used by everyone who has no saved login of their own. Passwords are encrypted on the server and never shown again; leave the password empty to be asked at each connection. **Options** depend on the protocol:

- **RDP security mode**: `any` works for most machines; try `nla` for modern Windows.
- **Color depth**: fewer colors for slow connections.
- **Enable file transfer (SFTP)**: drag files in and out of the session. In an SSH session to a Mac or Linux machine, a file you drop on the session lands in the login's home folder (`/Users/<login>` or `/home/<login>`); otherwise open the session menu (Ctrl+Alt+Shift), go to the folder you want and select **Upload Files**.
- **View only**: watch without sending keyboard or mouse input.

After adding a service, use **Diagnostics → Ask device to reconnect** so the device starts forwarding it.

Adding or changing a service asks for your passkey when step-up confirmation applies to you (see [Passkeys](/docs/passkeys)): the shared password is sent to whatever answers on that port.

### Services added on the device

Besides SSH, RDP and VNC, someone with root on a Mac or Linux machine (client version 13 or later, installed
for the whole machine), or an Administrator on a Windows PC (client version 8 or later, below), can add up to 16
more services there: another port on the machine itself, or a
machine on its own network that is not enrolled, such as a NAS or a Windows PC next to it.

```
sudo sh /etc/remotehound/remotehound-services add rdp 192.168.1.20:3389
```

On a Mac the folder is `"/Library/Application Support/RemoteHound"`. `list` shows what is there and `remove
<identity>` takes one away. Only private addresses (192.168.x.x, 10.x.x.x, 172.16–31.x.x, 169.254.x.x) and
names that resolve to them are accepted.

On **Windows** (client version 8 or later, installed from an Administrator PowerShell), an Administrator runs the
same commands with PowerShell:

```
powershell -ExecutionPolicy Bypass -File "C:\ProgramData\RemoteHound\remotehound-services.ps1" add rdp 192.168.1.20:3389
powershell -ExecutionPolicy Bypass -File "C:\ProgramData\RemoteHound\remotehound-services.ps1" list
powershell -ExecutionPolicy Bypass -File "C:\ProgramData\RemoteHound\remotehound-services.ps1" remove 10000
```

The rules are the same as on a Mac or Linux machine. The list is kept in `C:\ProgramData\RemoteHound\services.conf`,
which only SYSTEM and Administrators may change: if anyone else can, RemoteHound stops using it (the device's
log says so) until an Administrator deletes it and adds the services again. A Windows install made without
Administrator rights cannot add services. Running the install command again (also to get a newer client)
enrolls the machine afresh, without its added services.

The service then shows under **Added on the device**, **waiting for approval**. Nothing can reach it until an
operator or admin of the device's group selects **Approve**. Approving one that leads to another machine always
asks for your passkey, made at least a day ago, whatever the step-up setting. **Refuse** closes it again and ends
sessions through it. Approved services appear in the Connect bar under their name; **Edit** renames them and
sets a shared login.

The console can never add a service or change where it leads. If the device changes one (another address, port
or protocol), it becomes a new service that waits for approval again, and everyone's saved logins for the old
one are deleted. If the device stops reporting it, it disappears.

### Web pages on the device

With client version 14 (Windows: 8), root (on Windows, an Administrator) can also add a **web page**: a router's admin page, Home Assistant, a NAS console or
a dev server on the machine.

```
sudo sh /etc/remotehound/remotehound-services add http localhost:8123
sudo sh /etc/remotehound/remotehound-services add https 192.168.1.1:443
```

Use `https` when the page itself speaks TLS (most routers and NAS consoles, usually with a self-signed
certificate). Web pages may not use 169.254.x.x addresses: that is where cloud machines keep their credentials.

It is approved like any other added service. Then **Open** shows the page in a new tab, on its own address under
the server's service domain (for example `https://k7q2mxp4ab.rh-services.net`), never on RemoteHound's own address.
The page asks for its own login, if it has one; RemoteHound never stores one for it.

Opening signs you in on that address only, for up to 8 hours and never longer than your RemoteHound sign-in. It
ends at once when you sign out, when you can no longer connect to the device, when the page is refused or
changed, or when the device is put at risk. An admin or the session's owner can also **End** it under
**Sessions**, where each opening counts as one session. When the browser next reaches the page after it has
ended, it is told to forget what the page stored on its address (its local storage and caches).

A page opened this way cannot install a service worker, so parts of the page that need one (working offline,
push notifications) do not work. If the page sends you to its own address on the device (for example
`http://localhost:8123/login`), RemoteHound sends you to the same path on the page's RemoteHound address instead.
Redirects to any other site are not changed. These apply to public links too.

For an `https` page RemoteHound remembers the certificate the page presents the first time it is opened
(**Certificate: Remembered**). If it presents a different one later, the page shows **Certificate: Changed**:

- People opening it first see a warning with both fingerprints. **Continue anyway** opens it for their own sign-in
  only, and is recorded.
- Admins get an e-mail, and the page's public links stop until the change is accepted.
- An admin selects **Accept the new certificate** when the change is expected (the service was reinstalled or
  renewed its certificate). The new one is remembered and nobody sees the warning.

Under **Edit** an admin can instead pin the certificate (the SHA-256 fingerprint, as for RDP): the page then opens
only while it presents that certificate, with no way past. For a page that makes a new self-signed certificate at
every start, **Accept any certificate** turns the check off.

Web pages need the server to have a **service domain** (`RH_SERVICE_DOMAIN`, a domain separate from
RemoteHound's own, with wildcard DNS). Without one, web pages show **Web pages are off on this server** and cannot be
approved or opened.

### Public links

A **public link** shares one web page added on the device with anyone who has the link, for 1 hour to 7 days
(24 hours unless you choose otherwise). The person opening it does not sign in to RemoteHound. Use it to show a
dashboard to someone outside your organization, or to let a vendor reach a device's admin page for a day.

Three agreements are needed, and any one of them can end it:

1. **An admin** turned on **Settings → Public links** (off by default; see [Settings](/docs/settings)).
2. **Root on the device** allowed it for this page (client version 15 or later):

   ```
   sudo sh /etc/remotehound/remotehound-services public <identity> on
   ```

   or added the page with `--public` (`remotehound-services add https 192.168.1.1:443 --public`). On a Mac the
   folder is `"/Library/Application Support/RemoteHound"`. On Windows (client version 8 or later), an
   Administrator runs `powershell -ExecutionPolicy Bypass -File "C:\ProgramData\RemoteHound\remotehound-services.ps1" public <identity> on`. `public <identity> off` withdraws it again. Each web
   page's card shows **Sharing allowed by the device** or **Sharing not allowed by the device**, with the exact
   command for this device. The console can never allow it on the device's behalf.
3. **An operator or admin of the device's group** makes the link: **Share…** on the approved page, choose how
   many hours it lasts, then **Make link**. It always asks for your passkey, one added at least a day ago, and
   one confirmation makes one link. Admins are e-mailed for every new link.

The link is then shown **once**, with a copy button. **Copy it now**: RemoteHound keeps only a fingerprint of it
and cannot show it again. If you lose it, revoke it and make another.

**What visitors see.** The link opens on its own address under the server's service domain (for example
`https://abcdefgh2345.rh-services.net`). The first visit shows a short page, "You are opening a service shared
from <server>", that names the server, never the device; continuing opens the web page, which asks for its own
login if it has one. Search engines are told not to index it. Each link allows 60 requests a minute per address,
request bodies up to 10 MiB and 20 requests at once.

**Public links** on the **Services** tab lists the device's links, live ones first: the page, its address, when it
ends or why it ended, and who made it. **Revoke** ends a live link at once and cuts off anyone using it. A link
also ends by itself when:

- it expires;
- root on the device withdraws sharing (`public <identity> off`, or removes the page);
- the page changes on the device, or is refused;
- the device is put at risk, disabled or deleted;
- the person who made it is removed, disabled or loses access to the device's group;
- an admin turns public links off in Settings, or the server's service domain is removed.

A web page can have 5 live links at a time, and the server 50 (`PUBLIC_LINK_LIMIT`). Ended links stay listed for 30
days.

### From your own SSH client

Admins who use [terminal access](/docs/profile) (turned on in Settings, then opened on their Profile) see a
**From your own SSH client** section at the bottom of the **Services** tab. It has a ready-made command for each
SSH, RDP and VNC service on the device, its own and approved added ones, with a copy button:

- **SSH**: `ssh -J <you>+jump@<host>:<port> [-p <port>] <account>@<ID>.rh`. The device's own services use the
  device ID and the port on the device; an added service uses its own ID and its identity port (10000–10999).
  The account is your saved login's user name, or the service's shared one; without either, ssh uses your local
  user name.
- **RDP** and **VNC**: `ssh -p <port> -N -L <local port>:<ID>.rh:<port> <you>+jump@<host>`. Leave it running and
  point your Remote Desktop or VNC app at `localhost:<local port>` (13389 for RDP, 15900 for VNC, the identity for an
  added service).

The section says whether your terminal window is open; if it is closed, open it on your Profile first. Web pages are
not listed: they open only with **Open**. Each connection is checked like **Connect** and is a session in connection
history. You need OpenSSH 7.3 or later.

### RDP certificate

The RDP service shows **Certificate** (whether Guacamole checks the machine's RDP certificate) and the **Pinned fingerprint**:

- **Not checked**: any certificate is accepted. This is the default (Settings → **RDP certificates**: *Ignore*).
- **Verified**: Guacamole accepts the certificate only if it matches the pinned fingerprint, or is valid from a certificate authority for the address it connects to (rarely the case through the tunnel). Anything else is refused, so a machine pretending to be this one never gets your password.
- **Verify, nothing pinned**: checking is on but no fingerprint is pinned. Windows certificates are self-signed, so connections will most likely fail until you pin one.

Admins select **Change…** to choose **Use the server setting**, **Verify** or **Ignore** for this machine, and to pin, replace or clear the fingerprint. Saving asks for your passkey and is recorded in the audit log. Operators cannot change it.

**Get the fingerprint on the Windows machine itself** (not over the connection you want to protect). In PowerShell as Administrator:

```powershell
$t = (Get-CimInstance -Namespace root\cimv2\TerminalServices -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-tcp'").SSLCertificateSHA1Hash
$c = Get-ChildItem Cert:\LocalMachine -Recurse | Where-Object Thumbprint -eq $t | Select-Object -First 1
($([Security.Cryptography.SHA256]::Create().ComputeHash($c.RawData)) | ForEach-Object { $_.ToString('X2') }) -join ':'
```

It prints the SHA256 fingerprint as 32 pairs separated by colons; paste it as is (dashes or no separators also work). Windows renews its self-signed certificate from time to time: when connections start failing with a certificate error, read the new fingerprint and pin it again.

With checking on, the RDP security mode `any` (or none) connects with NLA, and `rdp` is refused at Connect because it has no certificate to check (`RDP_CERT_UNVERIFIABLE`): choose another mode, or set this machine to **Ignore**.

## Sessions and client logs

- **Sessions** lists sessions opened to this device.
- **Client logs** shows the last lines from the tunnel script on the device, sent each time it connects. Turn on **Auto-refresh** while you watch a device reconnect.

## Tasks

The **Tasks** tab (for people who can see tasks) shows whether the device runs [tasks](tasks.md):

- **Set on the device**: the task level its administrator chose — *off*, *catalog* (built-in tasks) or *custom* (also admin-written scripts). Only someone at the device can change it; the tab shows the command they run as root, for example `sudo sh /etc/remotehound/remotehound-tasks enable catalog` on Linux.
- **Console limit** and **What RemoteHound sends**: the console can only lower the level. **Pause tasks on this device** stops every task from RemoteHound; **Allow catalog tasks only** stops custom scripts; **Lift the console limit** removes the limit (needs permission to edit the device).
- **Client protocol**: tasks need a client that logs in with `agent v2`. An older device shows why it cannot run tasks and how to update.
- **Last runs** lists the five newest runs; select one to read its output. **Run task…** opens the Run dialog for this device.

Typed connections, one-time sessions and per-user installs cannot run tasks; the tab says so and why. Windows devices installed as Administrator run catalog tasks that support Windows (software install and update, restart).

To run a task on several devices, tick them on **Devices** and select **Run task on …**.

## Diagnostics

- **Run probe** connects to each service through the tunnel and reports whether it answered, its greeting (for example `SSH-2.0` or `RFB 003.008`) and the latency, with a hint when it fails.
- **Ask device to reconnect** makes the device drop and re-open its tunnel.
- **Debug logging** records every tunnel event for this device, even when the server log level is higher. Turn it off when you are done.

## Danger zone

- **Disable** closes the tunnel immediately and refuses new logins until you **Enable** it again. Both are dangerous actions: depending on the step-up policy, you confirm them with your [passkey](/docs/passkeys).
- **Delete** revokes the device's key and deletes every login saved for it. You must type the device name to confirm. To bring the machine back, enroll it again.

## Troubleshooting

- **Connect is disabled: service not forwarded.** Add the service, then ask the device to reconnect.
- **RDP connects then drops.** Try a different security mode and enable *Ignore the RDP server certificate*. Windows Home editions cannot accept RDP.
- **"This device isn't registered".** The device was deleted, or its enrollment never finished. Select **Register a machine**, create a code, and run the command it shows on the machine: `curl -fsSL https://<your RemoteHound>/e/<code> | sh` on macOS or Linux, `irm https://<your RemoteHound>/e/<code> | iex` in Windows PowerShell. In session history and on the Enroll page, a deleted device shows as "<name> (removed) · register again"; select it to open Enroll with the name filled in.
- **The device is offline and RemoteHound was removed from it.** Open the device and select **Get the install command**. Enroll opens with the name filled in; run the new command on the machine, then delete the old entry.
- **"Check identity" / "This may not be the machine its name says".** The machine reports a different OS than its name says (for example a code named *office-linux* run on a Mac). Select **Rename to <hostname>** to name it after the machine it really is, then enroll the intended machine with a new code. Pick a **Machine type** on Enroll to stop this happening.
- **"This machine may be enrolled twice".** Two devices in the group report the same hostname and OS. [Move your saved logins](#moving-saved-logins-after-enrolling-again) to the newer entry, then delete the one you no longer use. For machines a build script rebuilds, a [provisioning code](/docs/provisioning) with **Replace** removes the old offline entry by itself.
- **"Enrolled with provisioning code …"** on the device page. A build script enrolled this device with a reusable provisioning code, not a person with a one-time code. If you did not expect it, disable the device and revoke the code on [Enroll](/docs/enroll#provisioning-codes-for-build-scripts).
- **"No security updates" next to a Mac's OS.** That macOS version no longer gets security fixes from Apple (in practice only the three newest versions do). Everything in RemoteHound still works; plan an upgrade if the Mac's hardware allows. Windows is not marked, because its version number alone does not tell Windows 10 from a still-supported Windows Server.
- **Screen Sharing to a Mac asks for a login first.** macOS only accepts Apple's own sign-in for screen sharing, so RemoteHound needs your macOS username (the short account name) and password. Connect opens the login form when none is saved; after saving, select **Connect** again. The account must be allowed under **System Settings → General → Sharing → Screen Sharing** (or *All users*); on macOS 12 and older, including OS X 10.9 Mavericks, that is **System Preferences → Sharing → Screen Sharing**. A wrong password or a user who is not allowed ends with "The remote desktop server is currently unreachable".
- **Remote Desktop asks for a login first.** Windows uses Network Level Authentication by default, which needs the username and password before the desktop starts. Save them with **Use my own login** (or ask an admin for a shared device login).
- **The device keeps going offline.** Read its client logs; repeated `ssh exited` lines usually mean the network blocks the tunnel port.
