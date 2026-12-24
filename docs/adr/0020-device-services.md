# ADR-0020 — Device services: web pages, machines on the device's network, terminal access and public links

Status: **accepted** (2026-12-21; the maintainer's answers are under "Decisions"). Phases 1 and 2 are built (client
versions 13 and 14, see "Phase 1 as built" and "Phase 2 as built"); each later phase starts with its own threat-model entries. Builds on ADR-0002 (the tunnel policy), ADR-0007 (consent on the device), ADR-0009 (passkey
step-up), ADR-0012 (SSH certificates) and ADR-0015 (posture gate).

## Context
RemoteHound reaches a device's **desktop or shell** through Guacamole: RDP, VNC or SSH, one service per kind,
each forwarded with `ssh -R <identity>:localhost:<port>`. People who compare it with a mesh VPN such as
Tailscale ask for four things it cannot do today:

1. **A web page on the device.** Examples: a router's admin page, Home Assistant, a NAS console, a dev server on
   `localhost:3000`. Today the only way is a desktop session and a browser inside it.
2. **Another machine on the device's network.** Examples: the printer, a NAS or a camera next to the device.
   Today that needs a second enrolled device, and most of these machines cannot run the client.
3. **Their own terminal.** `ssh`, `scp`, `rsync`, a database client or an IDE's remote mode, instead of a
   terminal in the browser.
4. **A public link.** Show a service to someone with no RemoteHound account, for a limited time.

What RemoteHound will **not** copy: direct device-to-device paths and NAT traversal. They need software on every
device and a second transport. That would end the "no client install" property and bypass the one tunnel policy
in `internal/tunnel/server.go`. Every byte keeps going through the RemoteHound server.

File transfer is not new work either. RDP, VNC and SSH services already accept `enable-sftp`
(`internal/device/service.go`). The one gap is that a session signed in with a certificate drops it (ADR-0012),
which is left as a follow-up below.

### Facts the design rests on
- **The device chooses where a forward goes.** In `-R 8080:localhost:8080` the server sees only the identity
  port (8080). The target `localhost:8080` lives in the device's own configuration, and the server cannot see or
  check it. So reaching a web page or a LAN machine is first a decision for whoever controls the device, just as
  the task level is (ADR-0007).
- **One service per kind.** `Device.Service(kind)` and the identity port being the conventional port (22, 3389,
  5900) assume one SSH, one RDP and one VNC per device. Several web pages, or an SSH to a NAS next to the device's
  own SSH, break that.
- **The console's origin is the trust anchor.** Anything served on RemoteHound's own origin can call its API
  with the user's cookie. Guacamole already lives there under a weaker CSP, and THREAT_MODEL R3 records that as
  an accepted risk. A device's web page is code written by someone else, on a machine that may be compromised. It
  must never run on that origin.
- **Device keys never reach the server side** (THREAT_MODEL I1: `direct-tcpip` is refused). That rule stays.
  Terminal access must not loosen it for device keys.

## Decision

### 1. Services become named records, declared on both sides
- A service gets a stable ID (`svc_…`), a **name** (for example "Home Assistant"), a **kind** and an **identity
  port**. Kinds: the existing `ssh`, `rdp` and `vnc`, plus `http`, `https` (the target speaks TLS, usually with a
  self-signed certificate) and `tcp` (terminal access only, §4). The conventional ports stay the identities of
  the first SSH, RDP and VNC services, so existing devices and their forwards do not change. More services take
  identities from a fixed range, 10000–10999, at most 16 per device. Lookups move from kind to service ID; the
  JSON store migrates the existing ones in place.
- **Consent on the device.** A new forward exists only after root on the device adds it:
  `sudo sh "<dir>/remotehound-services" add <kind> <target-host>:<target-port> [--name "…"]`, plus `remove` and
  `list`. It can also be added at enrollment with `--service=<kind>:<target>` (repeatable). The command writes
  `services.conf` in the root-only install folder. The watchdog reads it at every connect and reports each entry
  as `svc=<kind>:<identity>:<target>` on the `agent v2` line (charset- and length-limited, and shown as the
  device's claim). Only system-scope script installs on macOS and Linux get it in this version. User-scope,
  typed and Windows devices keep today's three services.
- **Approval on the server.** A service the device reports but the server does not know shows as **waiting for
  approval** on the device page. A person with `device.update` in the device's group approves it
  (`device.service_approve`, audited). A service whose target is the device itself (`localhost`) needs no
  passkey confirmation: root on the device already chose to expose it, and the device's own desktop is
  reachable anyway. A target on the device's network (§3) always needs one, whatever the step-up policy
  (ADR-0009), and so does every public link (§5). The forward binds only after approval.
  Until then nothing listens for it (as built, the tunnel accepts and holds the request: see "Phase 1 as built"). Removing it on either side removes
  it. A server-side delete sends `reconnect`, so the forward is cancelled.
- Approval does not mean everyone can use it: opening a service uses the same `device.connect` check as a
  desktop (other groups get 404), and the posture gate (ADR-0015) applies to every new connection.

### 2. Web pages: an authenticating proxy on a separate origin
- The server proxies `http` and `https` services on their own origin. Each service gets a host name under
  `RH_SERVICE_DOMAIN`, a new environment key. It must be a **separate registrable domain** from the console,
  for example `rh-services.net` for a console at `rh.example.com`. That way service pages are another *site*:
  `SameSite` cookies, the cookie jar and HSTS never cross between a device's page and the console. Config
  refuses a service domain that equals the console's host, or sits under it or under its parent domain. That
  check is an approximation (there is no public-suffix list, by ADR-0002), so the docs state the rule too. The
  label is `<random 10>` and
  stays fixed for the service's life, so links in bookmarks keep working. Device-supplied names never form part
  of a DNS label. Wildcard DNS points at the server. The bundled Caddy gets the certificates with **on-demand
  TLS** and asks RemoteHound first (`GET /internal/tls-ask?domain=`, internal network only), so it never
  requests a certificate for a label that does not exist. No DNS-provider credentials are needed.
- **Sign-in on that origin.** The console's **Open** mints a one-time link (60 s, bound to the user, session and
  service, like a Guacamole connect token). Redeeming it sets a host-only cookie on that service's host only
  (`__Host-`, `Secure`, `HttpOnly`, `SameSite=Lax`, 8 h at most and never longer than the console session). Every
  request checks, from memory, that the console session is still live, `device.connect` still holds and the
  device is not at risk. Sign out, access changes and session expiry end it, as they end Guacamole sessions
  today. The console cookie is never sent to a service host, and the proxy forwards no RemoteHound cookie,
  identity header or `Authorization` it added itself.
- **The proxy** rewrites nothing in bodies. It sets `Host` to the target as the device reported it (a self-hosted
  app often checks it) and adds `X-Forwarded-*`. It passes WebSockets through. It removes
  `Strict-Transport-Security` (so a device cannot pin the whole wildcard domain) and any `Set-Cookie` with a
  `Domain` attribute (so one service cannot set cookies for another), and adds `X-Robots-Tag: noindex`. Request
  and response bodies are streamed, never buffered. Each user may open 32 connections at a time per service.
- **Upstream TLS for `https` services:** off by default. An admin may pin the target's certificate SHA-256 per
  service, as for RDP (THREAT_MODEL R1).
- **Audit:** opening a service is audited (`service.open`) with the user, service and address. Individual HTTP
  requests are not audited; their count and bytes go into connection history (ADR-0016).

### 3. Machines on the device's network
- They are services whose target is not `localhost`, added by root on the device as in §1
  (`add http 192.168.1.20:80 --name "NAS"`), and they get no other new mechanism. Any kind works: `http` for an
  admin page, `ssh`, `rdp` or `vnc` for Guacamole, `tcp` for terminal access.
- Targets are limited on the device to private addresses (RFC 1918, ULA, link-local) and host names that
  resolve to them. Loopback and the device's own addresses count as `localhost`. A public address is refused, so a
  device cannot be made into a relay to the internet. The server checks the reported target against the same
  rule, refuses to approve one outside it, and shows it next to the approval button. Approving one always needs
  a passkey confirmation (§1).
- The service page names the device that relays the connection and the target. The machine behind it gets no
  health, posture, tasks or connection-history entry of its own.

### 4. Terminal access through the tunnel server (jump host)
- **Admins only.** A new grant, `terminal.use`, is held by the admin role alone. Operators and viewers cannot
  add SSH keys, open a window or sign in as `+jump`. Whether operators get it later is a new decision, not a
  setting. Every jump sign-in and every channel checks the role again, so a demoted admin's open window and
  live channels end at once (as `user.sessions_ended` does for desktops).
- An admin adds an **SSH public key** on their Profile (ed25519, or RSA of 3072 bits or more; a passkey
  confirmation; audited `user.ssh_key_add`; at most 5 keys).
- Terminal access is opened in the console per person, not per key: **Open terminal access** needs a passkey
  confirmation and lasts 1–12 hours (default 8). It is audited as `user.terminal_open` and ends with sign out,
  any access change or **Close**. Outside that window the key cannot sign in, so a key file copied off a laptop
  is useless by itself.
- The person signs in to the existing SSH port as `<user ID>+jump`. That namespace is separate from device IDs,
  like `+task` and `+login`, and it needs a person's key. It allows **only** `direct-tcpip` channels to
  `<service-id>.rh:<identity>`. Each one is checked like a Connect (`device.connect`, posture gate, an approved
  service) and connected to that service's tunnel listener. No shell, exec, pty, forwards, agent or another
  target. A device key still gets every `direct-tcpip` refused (THREAT_MODEL I1 stays true). The console prints
  the command:
  `ssh -J <user ID>+jump@rh.example.com:2222 <account>@<service-id>.rh`. It works with OpenSSH 7.3 and later.
  `-L` through the same jump reaches `tcp` services (databases, for example).
- Each channel is a session in connection history, attributed to the person, so R2's "unattributed" does not
  apply. `session.open` is audited, and **End** in the console closes it.
- Signing in to the machine at the end is the device's own business: a password, the person's own key, or an
  ADR-0012 certificate. The console can offer a certificate to download for `ssh -i`, signed after the same
  passkey confirmation, lasting at most 12 minutes, with the same device-side restrictions. That is a
  follow-up, not part of this phase.

### 5. Public links (off by default)
- An admin turns public links on in Settings (step-up, audited). The device must allow them too:
  `remotehound-services add … --public`, so a service root did not mark public can never get one.
- A public link belongs to one `http`/`https` service. It is created by someone with `device.update` with a
  passkey confirmation, and lasts 1 hour to 7 days (default 24 h). It is audited `service.public_create`, listed
  on the device page with **Revoke**, mailed to admins (instant category, normal budget), and in the security
  digest while live. It is served under its own random host name, and it ends when the service, device or link
  ends, or when posture puts the device at risk.
- Limits per link: 60 requests a minute per address, 10 MiB request bodies, 20 concurrent connections,
  `X-Robots-Tag: noindex`, and a short banner page before the first visit ("You are opening a service shared
  from <server name>"). The page names the server, never the device.

## Alternatives
- **Embed Tailscale (`tsnet`) or run `tailscaled` beside the server.** It brings direct paths and any port. But
  it adds dozens of Go modules (ADR-0002, `ci/guards.sh`), a client on every device, and a second way in that
  RemoteHound's authz, posture gate and audit do not see. Rejected. Running `tailscaled` in a separate container
  as an optional transport for machines already on a tailnet stays possible later, as its own ADR.
- **Proxy web pages under a path on the console's origin (`/svc/<id>/…`).** No DNS or certificates needed, but
  device code would run on the origin that holds the API, and most apps break under a path prefix. Rejected.
- **Show a web page through a browser inside a desktop session.** Works today, but needs a desktop, is slow and
  cannot reach a headless machine. It remains the fallback when no service domain is set.
- **Server-chosen targets** (an admin types `192.168.1.20:80`). The server cannot make a device forward
  anywhere: the target lives on the device. It would mean a new server-to-device instruction that turns a stolen
  admin session into a scanner of every device's network. Rejected: root on the device decides, the server
  approves.
- **Jump host with the device CA only (no person keys).** Fewer moving parts, but every `ssh` would need a fresh
  passkey prompt in a browser first. A person key gated by a passkey-opened window keeps the passkey strength
  with less friction.

## Consequences
- **Bigger surface, all in existing places.** New: an HTTP reverse proxy (`internal/svcproxy`) on new
  origins, and `direct-tcpip` for a new login namespace in `internal/tunnel/server.go`. Both are security
  changes. THREAT_MODEL gains entries for the proxy origin (cookies, HSTS, header handling), LAN relaying,
  the jump login and public links, each with denied-path tests (`internal/tunnel/server_test.go`,
  `internal/integration`). The `tunnel-security-reviewer` agent reviews each phase.
- **No new Go module.** The proxy is `net/http/httputil`, and SSH stays on `golang.org/x/crypto`.
- **A device root can expose its network.** That was already true of anyone with root on it. The new part is
  that RemoteHound users in the device's group can reach what root exposed, only after an approval and only
  through RemoteHound's checks. Admins should treat approving a LAN target like adding a device.
- **Operators need a second domain with wildcard DNS** for web pages and public links. Without `RH_SERVICE_DOMAIN`, the `http` and
  `https` kinds stay hidden and nothing else changes.
- **Client v13** (macOS and Linux) for `remotehound-services`, `services.conf` and the `svc=` fact.
  `docs/specs/CLIENT_PROTOCOL.md` and `client/test/run.sh` change together. It goes out as a signed update
  (ADR-0013). Windows follows later; until then Windows devices keep RDP, VNC and SSH only.
- **Public links can host a phishing page** under the server's domain if a device is compromised. Mitigations:
  off by default, two-sided consent, expiry, the banner page, a separate host per link, mails to admins.
  Residual: a page shown during a live link's life.
- **Connection history and SLOs:** HTTP traffic counts against the server's bandwidth like desktop sessions.
  `docs/SLO.md` gets a proxy latency budget (p95 overhead under 20 ms for the first byte).

### Config and docs touched when built
`internal/core/config.Keys` (`RH_SERVICE_DOMAIN`), `docs/CONFIG.md`, `deploy/.env.example`,
`deploy/Caddyfile` (on-demand TLS block for `*.{$RH_SERVICE_DOMAIN}`), `api/openapi.yaml` (services by ID,
approve, open, public links, SSH keys, terminal window), `docs/OBSERVABILITY.md` (new audit producers),
`docs/DATA_INVENTORY.md` (people's SSH public keys, service names and targets), `web/ui/help/registry.json` and
`docs/user/` pages for the device's Services card, Profile SSH keys and public links.

## Phases
Each phase ships alone, behind its own setting, with its own threat-model entries.
1. **Named services + device consent + approval** (§1) with the existing kinds. It already gives a second SSH or
   RDP on a LAN machine through Guacamole.
2. **Web pages** (§2) and LAN targets (§3) for `http`/`https`.
3. **Terminal access** (§4).
4. **Public links** (§5).

### Phase 1 as built (2026-12-22)
Built as §1 describes, with these differences; CLIENT_PROTOCOL §14 and THREAT_MODEL E9 are the contract.
- **Held, not refused.** The tunnel answers `-R` for an identity in 10000–10999 with success even before approval
  and keeps the request, binding a listener only once the service is approved. Refusing it would end the whole
  tunnel (the watchdog runs with `ExitOnForwardFailure`). Approving, refusing or removing binds or closes the
  listener on the live connection (`tunnel.SyncExtra`), so nothing reconnects and other sessions stay up.
- **The first three services are not migrated.** SSH, RDP and VNC keep their kind as their key; only added
  services get a `svc_…` ID, kept in a separate `extra_services` field so an older server drops them on rollback
  instead of exposing a waiting one.
- **A changed target is a new service.** Another kind, host or port gets a new ID, waits again, and everyone's
  saved logins for the old one are deleted, so a password never reaches another machine.
- **Refuse** is a state, not a delete: the console cannot remove what the device reports; root removes it.
- **Not built in phase 1:** `--name` on the device (people name it in the console), `--service=` at
  enrollment, and a separate setting: root on the device and a person's approval are both required already.
- A network target's approval needs a passkey at least 24 hours old (`device.service_approve_network`), so a
  stolen session cannot add its own passkey and approve.

### Phase 2 as built (2026-12-22)
Web pages (§2) for `http` and `https` services, on the device or a machine on its network (§3); THREAT_MODEL E10 is the
contract. Differences from §2:
- **No new listener and no tunnel change for device keys.** The proxy (`internal/svcproxy`) reaches an approved
  service through `tunnel.DialService`, which opens a `forwarded-tcpip` channel on the device's existing forward,
  after the same session gate as a listener connection. I1 is unchanged.
- **Audit names:** opening is `session.open` with `web: true` (not a new `service.open`), and refused links and
  ended sign-ins are `session.web_denied` and `session.web_expired`. Each sign-in is one session in connection
  history with its bytes; End in the console ends it.
- **Link-local addresses are refused for web kinds** (on the device and by the server), because 169.254.169.254
  is cloud metadata. Other kinds keep accepting them.
- **The certificate pin** reuses the RDP pin's format; it has its own step-up action and audit event,
  `device.service_certificate` (gated like `device.rdp_certificate`); changing it ends open sign-ins on the page.
- **Idle limit:** use of the page counts as activity; the absolute limit and the 8-hour cap still apply.
- **No setting of its own:** `RH_SERVICE_DOMAIN` is the switch. Without it, web kinds cannot be approved or opened
  (`WEB_PAGES_OFF`), `/internal/tls-ask` answers 404 and nothing else changes.
- **Not built:** per-request audit (by design), the SLO latency budget measurement beyond the request metrics
  (`http_server_request_duration_seconds{http_route="WEB"}` carries it), and Windows `remotehound-services`.

### Phase 3 as built (2026-12-22)
Terminal access (§4); THREAT_MODEL E11 is the contract. Differences from §4:
- **Its own setting:** Settings `terminal_access`, off by default; turning it on is a security setting (step-up
  `settings.security`), turning it off ends every open jump login.
- **Targets** are `<device ID>.rh` at one of the device's own service ports (`dev_….rh:22`) as well as
  `<service ID>.rh` at an added service's identity port, so a device's primary SSH is reachable too. Kinds `ssh`,
  `rdp` and `vnc` (the last two with `-L`); web pages are refused (they keep the proxy of §2). There is no `tcp`
  kind yet, so "databases through `-L`" waits for one.
- **Confirmation:** adding a key and opening the window are always confirmed with a passkey, each with a
  confirmation made for that action and used up by it (not one left from another in the last 5 minutes); both
  need a passkey at least 24 hours old. A key added while a window is open waits until the window is opened again. The owner and admins
  are e-mailed for both; an admin's passkey reset removes the person's keys.
- **Checks:** sign-in, every 15 seconds and before every channel: terminal access on, an enabled admin, the window
  open, the key still listed. Close, sign out, any access change, removing a key and the setting going off also
  end open logins at once. At most 4 logins per person and 16 connections per login.
- **Sessions** carry `via: terminal` (web-page sign-ins now carry `via: web`); neither can be shared.
- **No new Go module and no device change:** connections ride `forwarded-tcpip` on the device's existing forward
  (`dialService`, as phase 2), so clients and CLIENT_PROTOCOL are unchanged. I1 stays true and is tested with
  terminal access on.
- **Not built:** the downloadable short-lived SSH certificate for `ssh -i` (a follow-up, as §4 said).

### Phase 4 as built (2026-12-22)
Public links (§5); THREAT_MODEL E12 is the contract. Differences from §5:
- **A key in the link.** The host name alone would not do: certificate transparency logs publish every host that
  gets a certificate. Each link has its own 12-symbol host and a 256-bit key (`/__remotehound/share?k=…`), stored
  as its SHA-256 and shown once. Without it, a link's host answers like one that does not exist.
- **The banner** is passed with a same-origin POST, which sets a host-only cookie holding the key. It names the
  console's host and has no link to the console.
- **The device's consent** is a fifth field `:public` on the service's svc= entry (client v15), on http and https
  only, changed in place: withdrawing it keeps the service's ID and approval and ends its links.
- **Ended is final.** Every check is made on every request. The first one that fails ends the link in the store,
  as do turning the setting off and the device withdrawing consent or changing the service, so nothing that is
  given back later makes an old link work again.
- **Who:** device.update (operators and admins of the device's group), not admins only. The creator must keep
  device.update there, or the link stops.
- **Limits:** 5 live links per service and 50 per server, ended links kept 30 days.
- **The digest** names how many links are live whenever it goes out. It does not send a digest only for that.

Follow-ups, not in this ADR: SFTP for certificate sign-in sessions; downloadable SSH certificates for `ssh -i`;
Windows `remotehound-services`.

## Decisions (2026-12-21)
1. **Passkey confirmation:** only for approving a target on the device's network and for public links. A
   `localhost` service is approved without one (§1).
2. **Terminal access:** admins only (§4).
3. **Public links** stay in scope, as phase 4 (§5).
4. **16 services per device** and identities 10000–10999 (§1).
5. **`RH_SERVICE_DOMAIN` must be a separate registrable domain** from the console, enforced in config as far
   as it can be without a public-suffix list (§2).
