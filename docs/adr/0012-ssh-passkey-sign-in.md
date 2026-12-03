# ADR-0012 — SSH sessions without the machine's password (short-lived certificates)

Status: **proposed** (2026-12-03), not implemented. Builds on ADR-0007 (consent on the device) and
ADR-0009 (passkey step-up). Four decisions are open; see the end.

## Context
To open an SSH session today, a person types the machine's password, or RemoteHound stores one: a
personal saved login, a saved private key, or the device's shared login. All three are long-lived
secrets. They work from anywhere the machine can be reached, and they stay valid until someone changes
them. Saved keys also need a public key copied to each machine by hand.

We want: select **Connect**, confirm with a passkey, get a shell. Nothing typed and no reusable secret
stored.

Scope is SSH on macOS and Linux. RDP and VNC are out: macOS Screen Sharing wants an account or VNC
password, and browser RDP cannot do a passwordless sign-in (docs/user/profile.md).

## Decision
When someone connects, RemoteHound signs an **SSH user certificate** for that one connection. It lasts a
few minutes. The device accepts it only for one account, only from itself (the tunnel's end), and only
if someone with root on the device turned this on.

### 1. Consent lives on the device
- Off by default, including on every device already enrolled. It is independent of the task level.
- Root turns it on, for one named account:
  - at enrolment: `… | sudo sh -s -- --ssh-login=ada`
  - later: `sudo sh "<dir>/remotehound-login" enable ada`, and `… disable`, `… status`
- The server can never turn it on or change the account. The console can only turn it **off**.
- System-scope script installs only, as for tasks. `root` and any other UID 0 account are refused.
- Provisioning codes cannot turn it on in this version.

### 2. What the device trusts
Each device gets its **own** certificate authority (CA) key pair, made by the server when the device turns
the feature on. The device receives only the public half and writes one marked line to the account's
`authorized_keys`:

```
cert-authority,restrict,pty,from="127.0.0.1,::1",principals="<device ID>" ssh-ed25519 AAAA… remotehound:<device ID>
```

| Part | What it enforces, on the device |
|---|---|
| the file it is in | this account only |
| `from=` | only connections from the machine itself, which is where the tunnel delivers them |
| `principals=` | only certificates made for this device |
| `restrict,pty` | a terminal, but no port, agent or X11 forwarding |

- The client builds the line itself. From the server it takes only the key, which must parse as one
  `ssh-ed25519` public key with no options or comment.
- It writes the file **as the account**, not as root, so a symlink in the home folder cannot redirect a
  root write. It replaces only its own marked line.
- `enable` first checks `sshd -T` for that account and stops with a reason if public key sign-in is off,
  `AuthorizedKeysFile` does not include the account's `.ssh/authorized_keys`, or OpenSSH is older than 7.2
  (no `restrict`). It never edits `sshd_config`.
- `disable`, `uninstall.sh` and a `revoked` answer from the server remove the line.

### 3. Getting the CA key to the device
A new login, `<device ID>+login`, uses the device's own key and the pinned host key, like `+task`. It
accepts one command and closes:
- `login-ca v1 enable <account>`: makes a new CA pair, replaces any earlier one, returns the public key
- `login-ca v1 disable`: deletes the CA pair

Every other channel, request and command is refused. The agent line gains `login=<account>`, for display
and to hide the option when it is off. Servers before this version ignore unknown facts, so a new client
still connects to an old server; `enable` then fails with "this server does not support it".

### 4. Connecting
`POST /api/v1/devices/{id}/connect` gains an optional `login`: `auto` (default), `passkey` or `password`.
With `auto`, the order is personal saved login, then passkey, then the shared login, then a prompt. For a
passkey sign-in:

1. Run every check that exists today (role, group, device active, online, SSH forwarded), then check that
   the feature is on and this person may use it. Refusals come before any passkey prompt.
2. **Require a passkey confirmation.** This is a new step-up action, `session.passkey_login`, and it is
   always enforced: the `off` and `admins` policies and `RH_STEPUP_RECOVERY` do not skip it. Someone
   without a passkey cannot use this path. As for other actions, one confirmation covers 5 minutes.
3. Make a new ed25519 key pair in memory and sign its certificate:

   | Field | Value |
   |---|---|
   | Principal | the device ID |
   | Valid | from 5 minutes ago until the connect token expires, plus 2 minutes |
   | Key ID | `rh:<user ID>:<connection ID>` (no name or e-mail) |
   | Extensions | `permit-pty` only |
   | Serial | random 64-bit |

4. Pass the private key and certificate to guacd as `private-key` and `public-key`, inside the sealed
   connect token that already carries passwords. Neither is stored or logged by RemoteHound.

The validity limits **signing in**, not the session: sshd checks it once. Open sessions end as they do
today (End, sign-out, session expiry, access change). Reconnecting an old tab after the certificate has
expired fails, and the person selects Connect again.

### 5. Who may use it
A per-device setting, changed by admins only and itself a step-up action: `off`, `admins` (the default
once the device turns the feature on), or `operators` (people who may already connect to that device).

### 6. Storage and lifecycle
- The CA private key is sealed in `state.json` like service passwords (AES-256-GCM, bound to the device
  ID). The API never returns it.
- Deleting the device, or turning the feature off in the console, deletes the key. The line left on an
  offline device is then inert: nothing can sign for it.
- Rotation is running `enable` again on the device.
- No new Go module: `golang.org/x/crypto/ssh` signs certificates.

### 7. Audit and notice
- `device.login_enable`, `device.login_disable` and `device.login_policy`. Turning it on also notifies
  admins.
- `session.open` records `credentials: certificate`, the account and the serial.
- The device's own sshd log names the key ID and serial, so its log can be matched to our audit log.

### 8. UI
- **Connect SSH** shows "as *ada*, with your passkey" when it applies. **Use my own login** stays.
- The device page gets a **Passkey sign-in** card: state, account, who may use it, **Turn off**, and the
  command to run on the device when it is off.

## Evidence
Tested on 2026-12-03 in throwaway containers: our pinned `guacamole/guacd:1.6.0`, OpenSSH 9.6 on Ubuntu
24.04, the `authorized_keys` line above, and an account with no password.

| Case | Result |
|---|---|
| Valid certificate, over loopback | shell opened |
| The same key without its certificate | refused |
| Expired certificate | refused ("expired") |
| Certificate for another device | refused ("not contain an authorized principal") |
| Certificate from another CA | refused |
| Valid certificate, not over loopback | refused ("not from a permitted host") |

**Not tested yet:** macOS's sshd, other Linux distributions and older OpenSSH, certificates signed by Go,
and the whole path through the Guacamole web app and our tunnel. The first implementation step covers
these, because a failure on macOS would change the design.

## Security
**What gets better.** No reusable password for this path is stored, typed or sent. A leaked connect token
is useful for minutes, for one account on one device, and only through that device's loopback. A fake
device that answers in place of the real one learns nothing it can reuse. A stolen browser session is not
enough without the passkey.

**What gets worse.** Whoever controls the RemoteHound server can sign in to the chosen account on every
device that turned this on. The passkey does not prevent that, because the server is what checks it.
Today, a device with tasks off and no saved login still asks such an attacker for a password.

What bounds it:
- it needs root on each device to turn on, and is never `root` itself
- `sudo` still asks for the account's password, unless the machine is set up not to
- the device enforces the account, the source address and the device ID
- a stolen `state.json` is useless without `RH_SECRET_KEY`; with both, an attacker still has to reach the
  device's loopback

Devices at task level `custom` already let the server run admin scripts as root, so for them this adds
little. For `off` and `catalog` devices it is a real increase.

**Also note**
- The account's owner can edit their own `authorized_keys`, including this line. They gain nothing: it is
  their own account.
- A device clock more than about 5 minutes behind, or a few minutes ahead, refuses valid certificates.
  The error text has to say so.
- On a Mac, a key sign-in does not unlock the login keychain.

THREAT_MODEL gets a new row (S9) and a new asset (device CA keys) with the implementation.

## Alternatives considered
| Option | Why not |
|---|---|
| One CA for all devices, through `TrustedUserCAKeys` | Edits `sshd_config`, applies to every account, and one key opens the whole fleet |
| RemoteHound keeps one permanent SSH key per device | Simpler, but the key never expires, and neither sshd's log nor the key says who used it |
| Add and remove a one-time key through a device task for each connection | Slow, needs tasks on, and leaves keys behind when a connection drops |
| A shell run by our own client, without sshd | We would own login, terminal and session accounting as root |
| Do nothing: saved logins and saved keys | Works today; leaves the long-lived secrets |

## Build order
1. **Prove it on real machines:** a Go-signed certificate through our tunnel and Guacamole to a Mac and to
   Ubuntu. Stop here if macOS refuses.
2. **Server:** CA keys, the `+login` command, signing in Connect, the always-on passkey gate, audit.
   Denied-path tests for each refusal above, including other groups (404), no passkey and recovery mode.
3. **Client v6** for macOS and Linux: `remotehound-login`, the flag, uninstall; with CLIENT_PROTOCOL and
   `client/test/run.sh`.
4. **UI, help, user docs, THREAT_MODEL**, then a security review and the release gate.

Existing devices need client v6 and then `enable` run on the machine. Nothing changes for a device that
does neither.

## Open decisions
| # | Question | Recommendation |
|---|---|---|
| 1 | Who may use it by default once a device turns it on? | Admins only; widen per device |
| 2 | Ask for the passkey on every connection, or once per 5 minutes? | Once per 5 minutes, like other dangerous actions |
| 3 | One account per device, or several? | One; several can be added later without changing the protocol's shape |
| 4 | Should SFTP file transfer work with it? | Not in the first version: it needs a second certificate path in guacd that has not been tested |
