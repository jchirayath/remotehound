# ADR-0021 — Device services, the follow-ups (ADR-0020 phase 5)

Status: **accepted** (2026-12-22, see "Decisions"). Nothing is built yet. Each part ships alone, as its own PR,
behind its own setting where it adds a way in, with its own threat-model entries.

## Context
ADR-0020 shipped in four phases: services added on the device (1), web pages (2), terminal access (3) and public
links (4). It left five things open, and the maintainer chose to do all of them next:

1. Web-page sign-in links are not tied to the browser that asked for one (THREAT_MODEL E10, residual 7): someone
   who may open a page can send their own unused link to another person, who then uses the page as the sender.
2. An `https` page's certificate is not checked unless an admin pins it (E10, residual 1).
3. Terminal access needs a key the person stored on their Profile; a key copied off the laptop works in every
   window until it is removed. ADR-0020 §4 promised a short-lived certificate to download instead.
4. Sessions that sign in with a certificate (ADR-0012) have no file transfer: guacd opens SFTP with a login of
   its own, which has no certificate, so `enable-sftp` is dropped for them.
5. Windows devices cannot add services: `remotehound-services` exists only in the macOS and Linux client.

## Decision

### 5a. Web-page links bound to the console session
Redeeming a link (`/__remotehound/open?token=…`) no longer signs the browser in directly. The service host sends
the browser, top level, to the console: `GET /api/v1/web/confirm?l=<link ID>`. A top-level navigation carries the
console's own `SameSite=Lax` session cookie, so the console can see who the browser belongs to. The console checks
that this session is the link's owner (the same user, session ID and generation) and only then sends the browser
back to the service host with a second one-time code (30 s), which the proxy exchanges for its cookie. A browser
signed in as someone else, or not at all, gets a page that says so, and the link is spent. The first token alone
can no longer sign anyone in, so a forwarded link is useless. Behind a sign-in proxy, the proxy's identity header
is used the same way. Audited as today; a mismatch is `session.web_denied` with reason `wrong_browser`.

This closes residual 7. It costs one more redirect (about 50 ms) when a page is opened.

### 5b. https certificates remembered on first use
An `https` target with no pin gets its certificate remembered the first time it is reached (`cert_seen`, the
SHA-256 shown on the device page). When a later certificate differs, the person opening the page first sees a
warning page of the proxy's own: the certificate changed, the old and new fingerprints, and what that can mean.
They can **Continue anyway**, which holds for their sign-in on that page only; it is audited
(`session.web_cert_changed`) and the device's admins get an e-mail. The page stays in warning for everyone until an
admin selects **Accept the new certificate** (a passkey confirmation; audited `device.service_certificate` with
`accepted: true`), which makes it the remembered one. An admin pin still wins and is still a hard refusal. The
device reporting another target (a new service ID) starts over.

Public links (phase 4) never show the warning to visitors: a changed certificate stops the link's page (404 page
of the proxy's own, like a link that ended) until an admin accepts it, because a visitor cannot judge it.

This narrows residual 1 to the very first connection, and makes a change visible instead of silent. A device
whose page makes a new self-signed certificate at every start shows the warning each time; the device page says
so, and an admin can set "any certificate" for it (today's behavior, by choice).

### 5c. Downloadable SSH certificates for terminal access
On the Profile, while the person's terminal window is open, **Get a certificate** makes an ed25519 key pair in
the browser (WebCrypto, so the private key never reaches the server), sends the public key, and gets back an SSH
user certificate. The certificate is signed by a jump CA kept by the server (sealed in state.json like a device's
login CA, ADR-0012), with principal `<user ID>+jump`, valid until the window ends (12 hours at most), and serial
and key ID recorded. The page offers both files to download, with the `ssh -i` command. Each certificate is its own
passkey confirmation (`user.ssh_cert_issue`, own confirmation, settled passkey, like adding a key), and is mailed
to the owner and the admins.

The jump login accepts such a certificate as well as a listed key, with every other check unchanged: the
setting, the admin role, the window open, the certificate's serial not revoked. Closing the window, signing out,
any access change and a passkey reset revoke every certificate the person holds (their serials go on a list
kept until the certificates expire). Stored keys keep working, so nobody is forced to change.

Not built: certificates for people who are not admins (terminal access stays admins only); a certificate that
outlives the window.

### 5d. File transfer for certificate sign-in sessions
guacd's SFTP for an SSH connection rides the same SSH session, so for the **SSH** kind, certificate sign-in sessions
get `enable-sftp` back: guacd needs no second login. For **RDP** and **VNC**, SFTP is a second SSH login to the
device. RemoteHound signs a second certificate for it, with the same lifetime and principals as the session's
own, and passes it as `sftp-private-key` / `sftp-public-key` in the sealed connection. This needs a guacd that
reads `sftp-public-key`. If the bundled guacd does not, the RDP/VNC part waits, and the ADR says so once it has
been tested. (As built, transfers are not audited one by one: the session is, as for password sessions.)

### 5e. remotehound-services on Windows
Windows client version 8 gains `remotehound-services.ps1`, run by an Administrator, with the same commands and
rules as macOS and Linux (CLIENT_PROTOCOL §14): `add <kind> <target> [--public]`, `remove`, `list`,
`public <identity> on|off`. Entries go in `%ProgramData%\RemoteHound\services.conf`, which only Administrators and
SYSTEM can write (the same ACL checks as `tasks.conf`). The tunnel task reads it, adds one `-R` per entry and
reports `svc=` on its agent line. Targets are checked on the device as they are on macOS and Linux (localhost or a
private address, names resolved at each connect). Nothing changes on the server: it already takes `svc=` from any
system-scope script device. Windows OpenSSH's `-R` is tested on Windows 10 1809 and later, and on Server 2019 and
later, before release.

### 5a as built (2026-12-22)
As above, plus one thing the design missed: the console's way back (`/__remotehound/back?r=…`) could itself be
forwarded by the link's owner, so the first hop also sets a one-time host-only cookie (`__Host-rh_svc_open_<id>`, one per link, 60 s)
and the way back needs it. Each hop's code is single-use, kept as its SHA-256, and lasts 30 seconds. A server with no
public URL refuses to open pages instead of skipping the check. THREAT_MODEL E10 residual 7 is closed.

Review follow-ups (tunnel-security-reviewer, P3 only): each link gets its own
open cookie, so two pages opened at once both work; a browser not signed in
to the console is told to sign in there; `c=` and `r=` are masked in
Caddy's logs; the remaining page-script case is recorded in E10.

### 5b as built (2026-12-22)

- The proxy checks the certificate once the TLS handshake is complete (so the service has proven it holds the
  certificate's key; nothing is remembered, recorded or cleared for a certificate merely replayed) and before any
  request is sent, so a page that fails the check never sees the person's request or cookies. The warning is a page of the proxy's own (409, not a server
  error); **Continue anyway** is a same-origin POST that a person's click must send (`Sec-Fetch-User`; a script's
  request never sees the fingerprint), and holds only for that sign-in and that certificate. A sign-in that continued
  still reports the change to admins (under the same limits).
- Pinning settles a pending change; unpinning makes the pinned certificate the remembered one; turning "any" on or
  off forgets what was remembered, so the next certificate is remembered afresh.
- Admins are mailed when the change is first seen (`service.cert_changed`), not when someone continues: a public
  link's visitors never continue, and admins need to know either way. Each continue is audited
  (`session.web_cert_changed`). Each distinct certificate is recorded (changes and restores together 4 at once, then one
  every 30 seconds per service, for a page that keeps changing), the mail at most once every 10 minutes per service
  and 3 an hour per device. Changes not mailed are counted in the security digest. The page
  presenting its remembered certificate again clears the pending change; Accept refuses (409) a change older than
  the last time the remembered certificate was seen, even before that is written (that sighting is kept in memory:
  after a restart, only a restore that went unwritten because the page was flipping certificates is forgotten). An accept resets the limits.
- Accept, any and pin share one endpoint (`PUT …/certificate`, one field per request) and its step-up action, as
  the pin always had. Accept names the fingerprint the admin saw, so a newer change is never accepted by mistake.
- The first certificate is remembered when the page is first reached through the proxy (an Open or a public link),
  not when the service is approved: nothing connects to it before that.

### 5c as built (2026-12-22)

- **A live list, not a revocation list.** The jump login takes a certificate only if its serial is one of the
  person's live certificates (`users[].ssh_certs`, with the key's fingerprint), so revoking is clearing that list:
  closing the window, removing a listed key, signing out, any access change, a passkey reset and terminal access
  turned off in Settings. Each certificate is also bound to the
  window it was issued in (`terminal_opened_at`), and opening a window clears the list, so one issued in an earlier
  window never works again even if it has not expired. Expired entries are pruned when the next one is issued. At
  most 10 live at once.
- **What the CA signs.** Exactly one principal, `<user ID>+jump`, no extensions and no critical options, valid from
  5 minutes before issue until the window ends (12 h 10 m at most). The login refuses a certificate whose principal
  list is not exactly its own login: x/crypto treats an empty list as valid for any login. It also refuses a host
  certificate, a certificate inside a certificate, a device key, and an unknown serial; every listed-key check
  (setting, admin role, window, every 15 s) applies unchanged.
- **The CA** is ed25519, made on first use (`server.jump_ca_create`), sealed with AAD `jump-ca`, separate from the
  device login CAs. ed25519 and not a post-quantum signature: OpenSSH certificates have none yet, and ADR-0012's
  login CA is ed25519 too.
- **Only ed25519 keys are certified.** That is what the page makes with WebCrypto; an RSA key or a device's key is
  refused (400).
- **`ssh-add`, not `ssh -i`.** OpenSSH does not pass `-i` on to the jump login it starts for `-J`, so the card shows a
  command that loads both files into the agent until the window ends (`ssh-add -t`) and deletes them. The files are
  two downloads, one button each, so a browser's "several downloads" prompt cannot drop one.
- **Opening the window still needs one listed key** (`NO_SSH_KEY`), as in ADR-0020 §4: getting a certificate is done
  inside a window, never instead of opening one.
### 5d as built (2026-12-22)

- **SSH only.** Certificate sign-in (ADR-0012) is SSH only (`passkeyAllowed`), so RDP and VNC never have a
  certificate session, and the second certificate this section planned for them is not needed. It would be, if
  certificate sign-in ever covered RDP or VNC.
- **No second certificate for SSH either.** guacd 1.6.0 opens SFTP as a second SSH login straight after the first
  (`src/protocols/ssh/ssh.c`, "Reconnecting for SFTP"), with the same user, so the same private key and
  certificate (`public-key`), which is valid for the connect link's lifetime plus a grace. So the change is that a
  certificate session keeps the service's `enable-sftp` option instead of dropping it.
- **The device allows it.** The device's `cert-authority,restrict,pty` line does not block subsystems; checked against
  a real OpenSSH sshd (download and upload worked with the certificate, and were refused without it).
- The second login comes from guacd's address for the same device and service as a session that just started, so
  it is recorded like the SFTP login of a password session today (ADR-0018: a Guacamole reconnect, no alert).
- SFTP gives the account's files, which the shell already gives: nothing new is reachable, except in a read-only
  session, where guacd still lets the owner upload and download. So SFTP is dropped from every read-only session,
  whatever the login (a password session had the same gap). It is dropped from an at-risk "connect anyway" too:
  the override admits one connection, guacd's SFTP login would be refused and guacd ends the whole session (it
  already did so for password sessions). `session.open` says so (`sftp_dropped`: `read_only` or `posture_override`).
- **Attribution.** guacd's SFTP login is a second connection on the same forward, so a Connect with SFTP leaves two
  pending entries (the person's shell and their SFTP login), and the SFTP login no longer uses up another person's
  pending click. That applies to password sessions too, which could always lose a click that way. It shows as a
  second session of the person's in connection history. When two people's clicks for the same device and service
  are pending at once, a connection is still recorded without an owner, as before (ADR-0018). The full fix is a
  listener per Connect link, a separate change.

### 5e as built (2026-12-22)

- **Client:** Windows client version 8. `bootstrap.ps1` embeds `remotehound-services.ps1` and writes it only for
  an Administrator install (next to `remotehound-tasks.ps1`); a per-user install gets none and reports no `svc=`.
  Its commands, messages, exit codes, target rules, limits and `services.conf` format follow `bootstrap.sh`'s
  `remotehound-services` line by line (CLIENT_PROTOCOL §14.4). `tunnel.ps1` reads `services.conf` at every connect,
  adds one `-R <identity>:<address>:<port>` per valid entry after the §2 forwards and reports `svc=` last on its
  `agent v2` line. After `add`, `remove` or a `public` that changes something, the command stops the tunnel's
  `ssh.exe` (as `remotehound-tasks.ps1` does) and the watchdog connects again. Enrolling again deletes
  `services.conf`; uninstalling deletes the folder.
- **ACLs:** the existing helpers (`Test-RhTrustedDirectory`, `Set-RhProtectedAcl`) live inside the bootstrap's
  enrollment function and are not available to the scripts it writes, so the watchdog and the command carry
  their own small check (`Test-RhPrivatePath`, the rule and mask of the task runner's `Test-RhTrustedPath`
  without TrustedInstaller): owner SYSTEM or Administrators, no link, no write-type right for another SID, for
  both the folder and the file. A `services.conf` that fails it is not used at all: no `svc=` (so the server keeps
  its services rather than deleting them) and no `-R`. The command writes a new file, gives it a protected DACL
  with owner Administrators, swaps it in with `File.Replace` (never a moment without the file, which would report
  `svc=none`) and sets the DACL again, since `Replace` keeps the old file's.
- **Review follow-ups** (tunnel-security-reviewer: no P1; one P2, fixed): names are resolved with
  `Resolve-DnsName -Type A -DnsOnly` instead of `Dns.GetHostAddresses`, so a machine on the LAN cannot answer an
  LLMNR/NetBIOS/mDNS lookup and redirect an approved service; a single-label or `.local` name that only those know
  does not resolve on Windows. A `services.conf` that cannot be read at that moment reports nothing instead of
  `svc=none` (a deliberate difference from the sh watchdog). E9 now says the install scope is what the enroller
  reported. The ACL check exists in two small copies (watchdog and command) besides the bootstrap's own; a
  Windows run against a real folder with a `Users:(M)` entry is still to do.
- **Server: one change after all.** The design said nothing changes on the server; that was wrong.
  `Device.ExtraSupported` was `LoginSupported`, which is macOS and Linux only, so a Windows device's `svc=` was
  ignored and its `-R` for an identity refused. It now takes system-wide script installs on Windows too;
  `LoginSupported` (certificate sign-in) stays macOS and Linux. The console's **Added on the device** section shows
  the Windows command for Windows devices, needs client 8 there (13 elsewhere), and the public-link hint names
  client 8 on Windows. No version gate on the server needed changing: it checks entries, not client versions.
- **Tested here:** `client/test/services_ps1.ps1` under pwsh 7 on macOS (132 checks): every command and refusal of
  `services.sh` (public addresses, 169.254.x for web pages, `0x` labels, leading zeros, short and plain-number
  addresses, IPv6, the 16-entry cap, identities, duplicates, ports, kinds, usage), `public on|off`, tampered
  files, the lock, the ACL refusal (stubbed), not Administrator, a per-user folder, the watchdog's `-R` and `svc=`
  for each case, the agent line under 2048 bytes with 16 longest entries, and `Invoke-Session` against a fake
  `ssh` (argument order). It also writes its inputs and results, and `services.sh` runs the same through the sh
  client: the same command sequence leaves a byte-identical `services.conf`, and each `services.conf` gives the
  same `svc=` and `-R`. Server: `TestExtraServiceWindows` (integration) and `TestExtraSupported` (model).
- **Not tested:** nothing ran on Windows. The ACL check itself (`Get-Acl` is Windows-only; only its fail-closed
  path ran), the DACL the command sets, `File.Replace` over an existing file on NTFS, `Dns.GetHostAddresses` on
  Windows, `Win32_Process` to stop `ssh.exe`, PowerShell 5.1 passing `--public` through `-File`, and above all
  Windows OpenSSH's `-R` with these forwards on Windows 10 1809 and later, Windows 11 and Server 2019 and later
  were **not** tested. That is required before release (see above). Windows has no signed client updates
  (CLIENT_PROTOCOL §12.12 is macOS and Linux), so devices take version 8 when an Administrator runs the install
  command again, which enrolls them afresh. That is also why enrolling again keeps `services.conf` on Windows (as
  it keeps `tasks.conf`): the services come back on the new device entry, each waiting for approval again.

## Order
5a first (it closes a known gap), then 5b, 5c, 5d and 5e. Each one needs a review by the `tunnel-security-reviewer`
agent and the usual checks. 5c and 5e change what a key can do on the tunnel or on a device, so each also gets
denied-path tests in `internal/tunnel/server_test.go`.

## Consequences
- No new Go module: x/crypto signs certificates. The browser makes the 5c key pair with WebCrypto, not a library.
- Opening a web page takes one more redirect (5a).
- Admins get a new e-mail when a page's certificate changes (5b) and when a certificate is issued (5c).
- Windows client version 8 needs signing like the others before devices can take it (5e).

## Decisions (2026-12-22)
1. **5b: warn, then open.** A changed certificate shows a warning the person can continue past, for their own
   sign-in, audited and mailed to admins, until an admin accepts it. An admin pin stays a hard refusal, and public
   links stop instead of warning visitors.
2. **5c: a download.** The browser offers the private key it made and the certificate as files, named for the
   server and the window's end, with the `ssh -i` command. The server never sees the private key.
3. **5e: Windows 10 and 11, and Server 2019 or later.** These have the built-in OpenSSH with a working `-R`.
   Server 2016 is not supported.
