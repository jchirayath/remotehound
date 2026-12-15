# Profile

Your profile is where you manage your own account. Open it by selecting your name at the bottom of the sidebar, or **More → Profile** on a phone.

## Appearance

Choose **System**, **Light** or **Dark**. *System* follows your device's setting. The choice is saved to your account, so it follows you to other browsers.

## Sign-in methods

This lists every provider linked to your account, with the email it reported and when you linked it.

- **Link** adds another provider. You are sent to that provider to sign in, then come back here.
- **Unlink** removes one. You must always keep at least one method; if you try to remove the last one, RemoteHound refuses and says so.

If your organization signs you in through its own proxy, there is nothing to link here.

## Passkeys

A passkey (Touch ID, Windows Hello, your phone or a security key) confirms **dangerous actions** — deleting a device or a user, changing someone's role, firewall deletions, downloading recordings, sign-in settings — so a stolen session cannot do them. You still sign in as before.

- Type a name if you like, then select **Add a passkey** and confirm on your device. Add a second one in case you lose the first; adding it asks you to confirm with the first.
- **Rename** or **Delete** a passkey from the list. Deleting asks you to confirm with a passkey.
- *Other address* means the passkey was made for a previous public URL and cannot be used here.

Whether you are asked depends on **Settings → Step-up confirmation**. If it is *Admins with a passkey* and you are an admin without one, a reminder appears at the top of the screen. If it is *Required*, dangerous actions are blocked for you until you add one. Full details, including what to do if you lose your passkey: [Passkeys](/docs/passkeys).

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
- **Device tasks**: one e-mail when a task run on a device fails, times out, is interrupted or refused — the first failure of each task in an hour; further failures of that task are counted in the digest (five or more send it). See [Tasks](tasks.md).

**Integrity alerts** are not on this list because they cannot be turned off: every admin gets them. RemoteHound sends one when it sees something that only an intruder or a leaked server secret should cause: a remote-desktop connection nobody selected Connect for, a forged connect link or sign-in, its state file or audit log edited behind its back, or a restart with a different version or configuration (expected after each upgrade). Each e-mail says what it can mean and what to do; the operator's steps are in the runbook, "If the server is compromised". They have their own limit of 10 an hour and are never held back by other alerts.

Admins can also send these notifications to ntfy or a Slack, Teams or Discord channel (Settings → Push and chat notifications); the choices on your Profile apply to your e-mail only.

No more than 20 single e-mails are sent per hour, and no more than 3 an hour about one device connecting from new addresses or one knock command opening addresses. Anything beyond that is counted in the next security digest. If you get the kind of e-mail that was held back but not the security digest, you get a short "alerts held back" count instead, so a burst or an attack never floods your inbox and you still hear about it. The full detail is always on the **Audit** screen.
