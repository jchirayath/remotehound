# Passkeys and step-up confirmation

A passkey is a key that lives on your device — Touch ID or Face ID on a Mac or iPhone, Windows Hello, an Android phone, or a security key such as a YubiKey. RemoteHound uses it for **step-up confirmation**: before a dangerous action, it asks you to confirm with your passkey. Someone who steals your browser session, a page that tricks your browser into sending a request, or a person at your unlocked computer cannot do those actions without your passkey and your fingerprint, face or PIN.

You still sign in the usual way (your identity provider or your organization's sign-in proxy). Passkeys do not replace that.

## Add a passkey

1. Open your **Profile** (your name at the bottom of the sidebar).
2. Under **Passkeys**, type a name if you like (for example *Work laptop*), then select **Add a passkey**.
3. Your browser asks where to save it: this device, your phone, or a security key. Confirm with your fingerprint, face or PIN.

You can add up to 10 passkeys. Add a second one (for example a security key, or your phone) so that losing one device does not block you. Adding a passkey when you already have one asks you to confirm with an existing passkey first, so a stolen session cannot add its own.

Passkeys work only at the server's public HTTPS address (Settings → Public URL), in a current browser.

## Confirming an action

When you do a dangerous action, a dialog **Confirm with your passkey** names the action. Select **Use passkey** and confirm on your device. The action then runs.

One confirmation covers dangerous actions in the same browser for **5 minutes**. It ends when you sign out.

## Signing in to machines

Your passkey can also open a terminal on a Mac or Linux machine, instead of the machine's password, where someone with root on it has turned that on. This always asks for your passkey, whatever the policy below. It works with a passkey you added at least 24 hours ago. See [Devices](devices.md#signing-in-over-ssh-with-your-passkey).

## Actions that ask for confirmation

These actions ask for confirmation:

- Signing in to a machine over SSH with your passkey; changing who may do that on a device.
- Provisioning codes: creating or revoking one (reusable enrollment for build scripts).
- Firewall: adding an allowlist entry, changing its address, ports or expiry, deleting one (or a group that has some), creating or deleting a knock command, closing a knock opening.
- Deleting a device; disabling a device, and enabling a disabled one again.
- Changing a user's role, adding an admin, unblocking an admin, changing the email of an admin who has not signed in yet, deleting a user, removing someone's passkeys.
- Downloading a session recording.
- Settings: the public URL, sign-in roles, session lifetimes, session recording, how long recordings and audit events are kept, RDP certificate checking, and the step-up policy.
- Tasks: running, scheduling, retrying or resuming a task on devices, and adding a custom script or a new version of one. Read-only tasks (**Collect health facts**, **Analyze error logs**) are not confirmed: they change nothing.
- Adding a push or chat notification channel; creating an enrollment code.
- Moving saved logins to a machine that was enrolled again.
- Adding or changing a device's service (port, shared login or options); changing a device's RDP certificate checking or pinned fingerprint.
- Adding a passkey when you already have one; deleting a passkey (one made for an old address can be deleted without confirming).

## Who is asked

An admin chooses the policy in **Settings → Step-up confirmation**:

| Policy | What happens |
|---|---|
| **Off** | Nobody is asked. Servers that existed before passkeys start here. |
| **Admins with a passkey** | Admins who have a passkey confirm with it. Admins without one see a reminder to add one; their actions are not blocked. New servers start here. |
| **Required for everyone** | Anyone doing a dangerous action must confirm. Without a passkey, the action is blocked until you add one on your Profile. |

Before switching to **Required**, Settings lists the admins who have no passkey yet. You need a passkey yourself to switch to Required, and saving asks you to confirm with it — nobody can switch on a rule they could not meet.

## Manage your passkeys

- **Rename**: the pencil button next to a passkey.
- **Delete**: the bin button. Deleting asks you to confirm with a passkey (any of yours, including the one you are deleting).
- **Other address**: a passkey made when the server had another public URL. It cannot be used here; delete it and add a new one.

## If you lose your passkey

- **You have another passkey**: use it, then delete the lost one on your Profile.
- **You have none left**: ask another admin to open **Users**, edit you, and select **Remove passkeys**. Then add a new one on your Profile.
- **You are the only admin and cannot confirm**: whoever runs the server sets `RH_STEPUP_RECOVERY` to a new random value and restarts RemoteHound. Step-up is then off for that start, for at most one hour, and every action it lets through is recorded in the audit log. Fix things (add a new passkey, or change the policy), then remove the variable. The same value never works twice. See the [runbook](https://github.com/jchirayath/remotehound/blob/main/docs/RUNBOOK.md#passkey-step-up-recovery).

## Changing the public URL

Passkeys belong to the server's address (its host name). While step-up is on and passkeys exist, RemoteHound refuses to change the public URL's host, because every passkey would stop working. Set the policy to **Off**, change the address, then ask everyone to add their passkeys again.

## Privacy

RemoteHound stores only each passkey's public key, its name, when it was added and last used, the kind of authenticator it reported, and a usage counter. Your fingerprint or face never leaves your device.
