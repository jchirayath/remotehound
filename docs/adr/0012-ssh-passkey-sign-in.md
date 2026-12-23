# ADR-0012 — SSH sessions without the machine's password (short-lived certificates)

Status: accepted (2026-12-03). Built: the server, client v6, the UI and the user docs. Still to do before a
release that offers it: a check against a Mac's own Remote Login in a browser, and the release gate. Builds on ADR-0007 (consent on the device) and ADR-0009 (passkey
step-up).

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
  - at enrollment: `… | sudo sh -s -- --ssh-login=ada`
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
   without a passkey cannot use this path. As for other actions, one confirmation covers 5 minutes. Only a
   passkey added at least 24 hours ago counts (see "Settled while building the server").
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
- The screen always sends `login: passkey` or `login: password`, whichever the button says, never `auto`. Your
  own saved login comes first; the other way is a smaller button below.
- The session's tab opens after the passkey prompt, because the prompt needs the page in front. If the browser
  blocks the tab by then, a dialog offers **Open the session**.

## Evidence
Tested on 2026-12-03 with certificates signed by Go, through the real tunnel server, a real `ssh -R`, our
Guacamole 1.6.0 build and the pinned guacd, to a real sshd. The valid case typed a command into the session
and checked that it ran as the account. The Ubuntu account had no password.

| Device | OpenSSH | Valid certificate | Six bad cases | Port forwarding |
|---|---|---|---|---|
| macOS 26.6.2 | 10.3 | shell opened | all refused | refused |
| Ubuntu 20.04 | 8.2 | shell opened | all refused | refused |
| Ubuntu 22.04 | 8.9 | shell opened | all refused | refused |
| Ubuntu 24.04 | 9.6 | shell opened | all refused | refused |
| Ubuntu 26.04 | 10.2 | shell opened | all refused | refused |

The bad cases: the key without its certificate, expired, not valid yet, another device's certificate,
another CA, and a source address the line does not permit.

**Not tested yet:**
- the Mac's own Remote Login service. The test ran Apple's sshd as an ordinary user on loopback with its
  own settings, so PAM and the Remote Login access list were not involved.
- RemoteHound's `/guacamole` proxy and a browser (the test spoke to Guacamole directly)
- older Macs, and Linux distributions other than Ubuntu

### Repeated with the finished server (2026-12-03)
The certificate now came from RemoteHound's own Connect, after `login-ca v1 enable` over the tunnel and a
passkey confirmation (a software authenticator). It opened a shell on macOS 26.6.2 and Ubuntu 20.04, 24.04 and
26.04 with the same setup as above, and each sshd logged our key ID and serial.

### Found by the test: failed sign-ins block everyone for a while
OpenSSH 9.8 and later pauses an address after failed sign-ins (`PerSourcePenalties`, on by default). Every
RemoteHound session reaches the device from loopback, so they all share one address. On macOS 26, a few
failures in a row made sshd drop **every** connection through the tunnel for about 20 seconds; the limit is
10 minutes. (The table above was measured with this turned off, so each case was judged alone.)

This already happens today with a wrong saved password. Certificates make it rarer, since a fresh one does
not normally fail. The design does not edit `sshd_config` to avoid it. Instead:
- RemoteHound never retries a failed certificate sign-in by itself, or falls back to a password after one
- the error text and the user docs say to wait a minute and check the device's clock
- someone on the device can cause the pause on purpose; that blocks SSH sessions but gives no access

## Security
**What gets better.** No reusable password for this path is stored, typed or sent. A leaked connect token
is useful for minutes, for one account on one device, and only through that device's loopback. A fake
device that answers in place of the real one learns nothing it can reuse. A stolen browser session is not
enough without a passkey that is at least a day old, or one confirmed in that browser in the last 5 minutes.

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
- The 24-hour rule gives time to notice a stranger's passkey; it does not refuse one for good. If nobody
  removes it, a thief who can still get a session after a day gets in.
- A certificate already issued keeps working until it expires (3 minutes by default, 12 at most), also after
  the feature is turned off.

THREAT_MODEL has the row (S9) and the asset (device CA keys).

## Alternatives considered
| Option | Why not |
|---|---|
| One CA for all devices, through `TrustedUserCAKeys` | Edits `sshd_config`, applies to every account, and one key opens the whole fleet |
| RemoteHound keeps one permanent SSH key per device | Simpler, but the key never expires, and neither sshd's log nor the key says who used it |
| Add and remove a one-time key through a device task for each connection | Slow, needs tasks on, and leaves keys behind when a connection drops |
| A shell run by our own client, without sshd | We would own login, terminal and session accounting as root |
| Do nothing: saved logins and saved keys | Works today; leaves the long-lived secrets |

## Build order
1. **Prove it** (done, see Evidence): a Go-signed certificate through our tunnel and Guacamole to a Mac and
   to Ubuntu.
2. **Server** (done): CA keys, the `+login` command, signing in Connect, the always-on passkey gate, audit.
   Denied-path tests for each refusal above, including other groups (404), no passkey and recovery mode.
3. **Client v6** (done) for macOS and Linux: `remotehound-login`, the flag, uninstall; with CLIENT_PROTOCOL and
   `client/test/run.sh`.
4. **UI, help, user docs, THREAT_MODEL** (done), then a check against a Mac's own Remote Login
   in a browser, and the release gate.

Existing devices need client v6 and then `enable` run on the machine. Nothing changes for a device that
does neither.

## Settled while building the server
- **A passkey opens SSH sessions only 24 hours after it was added.** The security review found that a
  stolen session can often add its own passkey without any confirmation: when the person has none yet, when
  the policy is `off`, for operators under `admins`, and during `RH_STEPUP_RECOVERY` (ADR-0009). It could then
  confirm with that one and get a shell, so the forced confirmation alone did not keep the promise above.
  Now only a confirmation made with a passkey at least 24 hours old counts here (`PASSKEY_TOO_NEW` before
  that), and the passkey's owner and the admins are mailed as soon as it is added, where e-mail is set up; the
  owner cannot opt out. The cost: a new person, or
  someone who lost their authenticator, uses a password for a day. Forcing a confirmation to add a passkey
  was not enough: it leaves the first passkey open, and locks out whoever lost theirs.
- A certificate is made only while the device's live tunnel names the **same account** the CA was made for.
  Until then the device shows as *waiting*. The agent line is therefore more than display: a mismatch is
  refused.
- Running `enable` again for the same account keeps who may use it; another account starts at `admins`.
- `auto` never fails because of this feature: someone who may not use it, or has no passkey, gets what they
  got before. `login: passkey` gives a certificate or an error.
- The connection options' `enable-sftp` is dropped for a certificate session, since there is no SFTP yet.
  (Superseded by ADR-0021 5d: it is kept, and SFTP signs in with the same certificate.)
- The server refuses every certificate that would be valid for more than 20 minutes, whatever the settings.

## Settled while building the client
- **More is checked before `enable` asks the server:** that a key alone is enough (`AuthenticationMethods`),
  that ed25519 certificates are accepted (a FIPS policy refuses them), that a Mac's Remote Login allows the
  account, and that sshd will not ignore the file because others can change it. Each would otherwise show up
  only as a failed sign-in, and failed sign-ins pause the others.
- **Enrolling again as another device turns it off** and removes the old line. Pass `--ssh-login` again to keep it.
- **With a provisioning code `--ssh-login` warns and stays off**, rather than failing an unattended enrollment.
- **One script file carries everything**, and an enrolled client accepts an update of at most 196,608 bytes.
  v6 is close to that, so a test now checks it. A larger client needs a way around the limit first.

## Decided (2026-12-03)
| Question | Decision |
|---|---|
| Who may use it by default once a device turns it on? | Admins only; widen per device |
| Passkey on every connection, or once per 5 minutes? | Once per 5 minutes, like other dangerous actions |
| One account per device, or several? | One; several can be added later without changing the protocol's shape |
| SFTP file transfer? | Not in the first version: it needs a second certificate path in guacd that has not been tested |
