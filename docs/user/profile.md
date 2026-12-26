# Profile

Your profile is where you manage your own account. Open it by selecting your name at the bottom of the sidebar, or **More → Profile** on a phone.

## Appearance

Choose **System**, **Light** or **Dark**. *System* follows your device's setting. The choice is saved to your account, so it follows you to other browsers.

## Sign-in methods

This lists every provider linked to your account, with the email it reported and when you linked it.

- **Link** adds another provider. You are sent to that provider to sign in, then come back here.
- **Unlink** removes one. You must always keep at least one method: if you try to remove your only one, RemoteHound refuses with *This is your only way to sign in* (`LAST_IDENTITY`). Link another provider first. A passkey does not count: it confirms actions, it does not sign you in.

If your organization signs you in through its own proxy, there is nothing to link here.

## Passkeys

A passkey (Touch ID, Windows Hello, your phone or a security key) confirms **dangerous actions** — deleting a device or a user, changing someone's role, firewall deletions, downloading recordings, sign-in settings — so a stolen session cannot do them. You still sign in as before.

- Type a name if you like, then select **Add a passkey** and confirm on your device. Add a second one in case you lose the first; adding it asks you to confirm with the first.
- **Rename** or **Delete** a passkey from the list. Deleting asks you to confirm with a passkey.
- *Other address* means the passkey was made for a previous public URL and cannot be used here.

Whether you are asked depends on **Settings → Step-up confirmation**. If it is *Admins with a passkey* and you are an admin without one, a reminder appears at the top of the screen. If it is *Required*, dangerous actions are blocked for you until you add one. Full details, including what to do if you lose your passkey: [Passkeys](/docs/passkeys).

## Terminal access

*Admins only, and only when an admin has turned on **Settings → Terminal access** (it is off by default).*

Terminal access lets you reach devices from your own SSH client instead of the browser: `ssh` and `scp` to a machine's SSH service, or an RDP or VNC app through a port forward. RemoteHound is the jump host. Your client signs in to it as `<your user ID>+jump` with an SSH key you added here, and only while your terminal window is open. Each connection is checked like **Connect** (your access to the device's group, the device enabled, not at risk, the service approved and forwarded), is a session in the device's connection history, and **End** in the console closes it. Web pages on devices open only from the console.

You need OpenSSH 7.3 or later (`ssh -V`), which has `-J`.

### SSH keys

1. Paste one line from your client's public key file (for example `id_ed25519.pub` in your `.ssh` folder) into **Public key**, give it a **Name**, and select **Add key**. Never paste the private key.
2. Confirm with your passkey: adding a key always asks, whatever the step-up policy.

Keys must be ed25519, or RSA of 3072 bits or more. You can have up to 5. **Remove** (the bin icon) takes a key away at once, ends your open terminal logins and revokes any certificates you got (below).

### The window

Choose how long (1, 2, 4, 8 or 12 hours; 8 by default) and select **Open terminal access**. It always asks for your passkey, and only a passkey you added **at least 24 hours ago** counts (`PASSKEY_TOO_NEW` otherwise), so a passkey somebody else slipped onto your account cannot open it. You need at least one SSH key (`NO_SSH_KEY`).

While it is open the card says **Open until** a time. It closes, and your open terminal logins end at once, when the time runs out, when you select **Close**, when you sign out of RemoteHound, or when your role changes. Removing an SSH key, or an admin turning terminal access off in Settings, also ends your open terminal logins at once.

### A certificate instead of a key on this computer

When you are on a computer whose key you have not added (a borrowed laptop, a fresh install), you can get a certificate while your window is open:

1. Select **Get a certificate** and confirm with your passkey. It always asks, and needs a passkey you added at least 24 hours ago.
2. The page makes a new ed25519 key pair itself and sends RemoteHound only the public half. Select **Download private key** and **Download certificate**. Keep both files together: OpenSSH finds `<key>-cert.pub` next to the key. RemoteHound never sees the private key and cannot show it again.
3. Run the command the card shows, for example:

   ```
   chmod 600 ~/Downloads/rh-rh.example.com-20261222-1805 && ssh-add -t 3600 ~/Downloads/rh-rh.example.com-20261222-1805 && rm ~/Downloads/rh-rh.example.com-20261222-1805 ~/Downloads/rh-rh.example.com-20261222-1805-cert.pub
   ```

   It loads the key and its certificate into your SSH agent until the window ends, then deletes the files. After that the commands below work as they are. (`ssh -i` alone is not enough with `-J`: OpenSSH does not pass it on to the jump login, so use the agent.)

The certificate works only for your jump login and only until your window ends. Closing the window, removing any SSH key, signing out, a change to your role, a passkey reset and an admin turning terminal access off revoke it at once, even if the files are still somewhere. You can hold up to 10 at once. The card lists the ones still valid, and you and every admin are e-mailed for each one. It is still a second way into your account for as long as the window is open, so delete the files once loaded. You still need one SSH key listed to open the window.

### The commands

To a device's own SSH service (port 22):

```
ssh -J usr_xxxx+jump@rh.example.com:2222 ACCOUNT@dev_xxxx.rh
```

- `usr_xxxx+jump` is your jump login, and `rh.example.com:2222` is the server's SSH tunnel host and port; the card shows yours.
- `dev_xxxx.rh` is the device's ID (on its **Overview** tab) followed by `.rh`. `ACCOUNT` is your user name on the machine.
- If the machine's SSH listens on another port, add `-p <port>`.
- A service **added on the device** is reached by its own ID and its identity port: `ssh -J … -p 10003 ACCOUNT@svc_xxxx.rh`.

For RDP or VNC, forward a local port through the jump login and leave the command running:

```
ssh -p 2222 -N -L 13389:dev_xxxx.rh:3389 usr_xxxx+jump@rh.example.com
```

Then point your Remote Desktop app at `localhost:13389` (or your VNC app at `localhost:15900` with `…:15900:dev_xxxx.rh:5900`).

You do not have to build these by hand: each device's **Services** tab has a **From your own SSH client** section with the exact command for every SSH, RDP and VNC service on it.

Before your first connection, copy the **Server host key** line from the card into `~/.ssh/known_hosts`, so your client checks it is really RemoteHound instead of asking you to trust whatever answers. The device's own host key is still asked for the first time.

If your SSH agent holds several keys (a password manager, several `id_*` files), add `-i ~/.ssh/<the key you added> -o IdentitiesOnly=yes`: the server stops after two keys that are not yours.

Everyone with an admin account is e-mailed when you add a key or open terminal access, and so are you, so one added by someone else is noticed. Adding a key and opening terminal access each ask for your passkey every time, even if you confirmed something else a minute ago, and both need a passkey you added at least 24 hours ago. A key you add while terminal access is open shows **Not yet**: it signs in only after you open terminal access again. If an admin resets your passkeys, your SSH keys are removed too. Session recording does not cover terminal access: RemoteHound records each connection and its size, not what is typed.

The jump login can only forward to `<ID>.rh` targets: it gives no shell on the RemoteHound server, and `-R`, agent forwarding and X11 are refused.

## My saved logins

A saved login is your own username and password for one service (SSH, RDP or VNC) on one device.

> Connect uses your own login, so you get your own session; nobody — admins included — can read it.

1. Select **Save a login**.
2. Choose the **Device** and the **Service**. Only devices you can connect to, and only the services each device offers, are listed.
3. Enter the **Username** and **Password** you use on that device, then select **Save login**.

The password is encrypted for you alone and never shown again — to change anything, type the password again. Select a saved login to edit or delete it.

Did you enroll the machine again? Open its new entry under **Devices** and select **Move saved logins…** before you delete the old one. See [Moving saved logins](/docs/devices).

**Windows accounts.** For a local account on the PC write `.\name` (for example `.\admin`); for a domain account `DOMAIN\name`. On a PC joined to Microsoft Entra ID use `AzureAD\you@company.com`, and the account needs a password: Remote Desktop through the browser cannot do a passwordless (passkey or Authenticator) sign-in.

**SSH keys.** Many Linux servers accept keys only (no passwords). For an SSH service you can paste a **private key** instead: the whole key, from `-----BEGIN … PRIVATE KEY-----` to the `END` line. If the key has a passphrase, put it in the password box; otherwise leave the password empty. The device must list the matching public key in that user's `~/.ssh/authorized_keys`. Use a key made for RemoteHound, not your personal one: it is stored encrypted for you alone, but a dedicated key can be revoked on its own.

You can also save a login from a device's page: select **Use my own login** below its Connect button.

Saved logins need permission to connect to devices (Operator or Admin role).

## E-mail notifications

Admins receive e-mail from RemoteHound (when an admin has set up e-mail on the server). On your Profile, turn each kind on or off:

- **New devices**: one e-mail each time a device joins or is created, with its name, system, group and the address it enrolled from. If you did not expect it, disable the device from the link in the e-mail. Also one e-mail when a device's tunnel connects from an address it has not used before (once per address, never for its first connection after enrollment; see [Devices](devices.md#seen-from)).
- **Firewall changes**: one e-mail when an allowlist entry is added or changed, a knock command is created (not the Auto credential a device gets at enrollment: the new-device e-mail covers it), or a knock opens a **new** address. A knock from an address that a knock or a device came from before (for IPv6, the same network) sends nothing, whichever device it is; it is in the **Audit** log. Each knock command remembers its last 20 addresses, also after a restart.
- **Security digest**: at most one e-mail every 15 minutes, and only when something worth a look happened. It covers refused or forged knocks, port sprays against knock commands, wrong enrollment codes, failed sign-ins, and jumps in blocked traffic, with the counts and the top source addresses. Wrong-port knocks also name whose knock it was (the device, or the knock command's label) and say when the address is the one that knock last opened: a device on flaky Wi-Fi that loses part of a knock makes 2 or 3 of these, so fewer than 5 in 15 minutes do not send an e-mail on their own.
- **Device online/offline**: one e-mail when a device whose alerts are on comes online again or stays offline (see [Devices](devices.md#onlineoffline-alerts)). Short drops are ignored, and each device sends at most one of each every 30 minutes.
- **Accounts**: one email when a person's role changes as they sign in, because their groups at the identity provider now map to another role (Settings → Sign-in roles); their open sessions end so the new role applies at once. And, behind a sign-in proxy, once a day a count of sign-ins that were refused (people the proxy let through who have no RemoteHound account, or a disabled one), with the addresses seen most. Each address is counted at most once an hour, since the proxy sends every one of their requests.
- **Devices at risk**: one email when a device is quarantined because its own malware protection reported a threat, or an admin marked it (see [Posture](posture.md)).
- **Device tasks**: one e-mail when a task run on a device fails, times out, is interrupted or refused — the first failure of each task in an hour; further failures of that task are counted in the digest (five or more send it). See [Tasks](tasks.md).

Two security alerts go at once both to the admins and to the person they are about, whatever either chose here: a **passkey that may have been copied** (it confirmed something with a signature counter that went backwards; passkeys that never count, which always send 0, are ignored), and a **link to a device's web page used from another browser** than the console session that opened it (the link leaked, or someone replayed it; the page was not opened). If it was not you, sign out, which ends every session of your account, and tell an admin.

**Integrity alerts** are not on this list because they cannot be turned off: every admin gets them. RemoteHound sends one when it sees something that only an intruder or a leaked server secret should cause: a remote-desktop connection nobody selected Connect for, a forged connect link or sign-in, its state file or audit log edited behind its back, or a restart with a different version or configuration (expected after each upgrade). Each e-mail says what it can mean and what to do; the operator's steps are in the runbook, "If the server is compromised". They have their own limit of 10 an hour and are never held back by other alerts.

Admins can also send these notifications to ntfy or a Slack, Teams or Discord channel (Settings → Push and chat notifications); the choices on your Profile apply to your e-mail only.

No more than 20 single e-mails are sent per hour, and no more than 3 an hour about one device connecting from new addresses or one knock command opening addresses. Anything beyond that is counted in the next security digest. If you get the kind of e-mail that was held back but not the security digest, you get a short "alerts held back" count instead, so a burst or an attack never floods your inbox and you still hear about it. The full detail is always on the **Audit** screen.
