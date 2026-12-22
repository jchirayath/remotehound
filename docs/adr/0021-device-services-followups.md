# ADR-0021 — Device services, the follow-ups (ADR-0020 phase 5)

Status: **proposed** (2026-12-22). Nothing is built. Each part ships alone, as its own PR, behind its own setting
where it adds a way in, with its own threat-model entries.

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
SHA-256 shown on the device page). A different certificate later is refused, like a wrong pin, with a page that
says the certificate changed. The device's admins get an e-mail, and an admin can **Accept the new certificate**
(a passkey confirmation; audited `device.service_certificate` with `accepted: true`). An admin pin still wins.
Turning a device service off and on again, or the device reporting another target (a new service ID), starts
over. Public links (phase 4) use the same check.

This narrows residual 1 to the very first connection. A device whose page makes a new self-signed certificate at
every start trips it each time; the device page says so, and the admin can pin "any" for it (today's behavior,
by choice).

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
been tested. Uploads and downloads are audited per session, as today.

### 5e. remotehound-services on Windows
Windows client version 8 gains `remotehound-services.ps1`, run by an Administrator, with the same commands and
rules as macOS and Linux (CLIENT_PROTOCOL §14): `add <kind> <target> [--public]`, `remove`, `list`,
`public <identity> on|off`. Entries go in `%ProgramData%\RemoteHound\services.conf`, which only Administrators and
SYSTEM can write (the same ACL checks as `tasks.conf`). The tunnel task reads it, adds one `-R` per entry and
reports `svc=` on its agent line. Targets are checked on the device as they are on macOS and Linux (localhost or a
private address, names resolved at each connect). Nothing changes on the server: it already takes `svc=` from any
system-scope script device. Windows OpenSSH's `-R` is tested on Windows 10 1809 and later, and on Server 2019 and
later, before release.

## Order
5a first (it closes a known gap), then 5b, 5c, 5d and 5e. Each one needs a review by the `tunnel-security-reviewer`
agent and the usual checks. 5c and 5e change what a key can do on the tunnel or on a device, so each also gets
denied-path tests in `internal/tunnel/server_test.go`.

## Consequences
- No new Go module: x/crypto signs certificates. The browser makes the 5c key pair with WebCrypto, not a library.
- Opening a web page takes one more redirect (5a).
- Admins get a new e-mail when a page's certificate changes (5b) and when a certificate is issued (5c).
- Windows client version 8 needs signing like the others before devices can take it (5e).

## Open questions
1. 5b: refuse on a changed certificate (proposed), or warn and let the page open?
2. 5c: allow downloading the private key the browser made, or only offer it to the browser's own download (the
   same thing in practice)? Proposed: a download, named for the server and the window's end.
3. 5e: which Windows versions must work: Windows 10/11 and Server 2019+ (proposed), or also Server 2016?
