# ADR-0006 — Host firewall helper (rh-firewall): per-device IP allowlist and knocking

Status: accepted (2026-11-29)

## Context
The tunnel port (2222) is open to the whole internet; only the SSH key stops strangers, and every
stranger can still spend handshake CPU (THREAT_MODEL D1). Operators want to close it to the addresses
their devices actually use, and to manage that per device from the console rather than by editing a
cloud firewall by hand (as was done for one device on 2026-11-26). A device whose address changes
(home ISP, travel, CGNAT) must be able to let itself back in without an operator. The same need exists
for other ports on the host (admin SSH, mail submission, a web admin page).

Constraints:
- A cloud network firewall (Azure NSG, AWS SG) drops traffic before the host sees it, so knocks must
  reach the host; and cloud APIs need cloud credentials that anything on the VM could then use.
- Docker-published ports (2222) bypass the host's INPUT chain (ufw), so filtering must happen before
  Docker's DNAT.
- RemoteHound is internet-facing and must not gain host privileges (ADR-0004's reasoning).
- One external Go module (x/crypto): no netlink library.
- Old clients (OS X 10.9) have `nc`, `openssl` 0.9.8 and no modern TLS.

## Decision
### A separate helper owns the host firewall
- `remotehound firewall` (**rh-firewall**): same binary, its own container, compose profile `firewall`
  (off by default). `network_mode: host` (it must see real source addresses and the knock ports),
  `cap_add: [NET_ADMIN]` only (nft runs as root inside the container; every other capability is
  dropped), read-only root, `no-new-privileges`. The image adds the `nft` binary; the helper drives it
  with `nft -f -` (atomic batches) — no netlink code.
- It owns exactly one table, `inet remotehound`, and never touches ufw, Docker's chains or other tables.
  The table hooks `prerouting` at priority −150 (before Docker's DNAT at −100) and filters only
  traffic **addressed to the host** (`fib daddr type local`) on the **protected ports** it is
  configured with. Traffic routed through the host (containers reaching an outside mail relay or git
  server on the same port) and all other ports are untouched. Established connections are accepted
  (`ct state established,related`), so a change affects new connections only.
- **Port profiles** are static configuration (`RH_FIREWALL_PROFILES`, e.g.
  `tunnel=tcp/2222;admin-ssh=tcp/22;submission=tcp/587`) — on a managed host they live in the host's
  repo, not in the console. tcp/25 (inbound mail) and tcp/80 (ACME renewal) are refused. Per profile:
  `st_<p>_v4/v6` (allowlist, interval sets), `kn_<p>_v4/v6` (`flags timeout`: knocked openings, removed
  by the kernel), `sn_<p>_v4/v6` (dynamic: sources not allowed in the last day) and counter `ct_<p>`.
  Each kind has its own prefix, so no profile name can collide with another object.
  `RH_FIREWALL_ALWAYS_ALLOW` fills `always_v4/v6`, a break-glass set no console action can change
  (`0.0.0.0/0` is refused there).
- **Modes:** `monitor` (count and remember what would be dropped; accept everything) and `enforce`.
  A rollout starts in monitor mode until the Firewall screen shows no unexpected would-drops.
- **Desired state comes from RemoteHound**; the helper replaces every set's contents in one atomic
  batch on every change and every 60 s. Pushes are serialised and carry a generation (wall-clock
  nanoseconds); the helper refuses one older than the last it applied, so a slow sync cannot undo a
  newer change. The API listens on the Docker `edge` network's gateway address and answers only
  `RH_FIREWALL_ALLOW_FROM` (RemoteHound's pinned address) and local addresses, with a bearer token
  as rh-control. If RemoteHound is unreachable the helper keeps the last applied state.
- **Rebuilds keep the allowlist.** The table is rebuilt when it is missing, differs from the spec
  (signature in its comment) or has lost rules (a flushed chain). The rebuild loads the old table's
  allowlist and knocked sets, re-validated, into the new table in the same transaction, so a mode
  change or a helper restart never leaves only the break-glass list. `/healthz` is unhealthy while the
  table is missing or not current.
- **Failure:** on a reboot the protected ports are open (fail-open) until the helper starts, unless the
  host loads the boot table (`remotehound firewall-render`: enforce mode, break-glass list only:
  fail-closed) before Docker starts. Managed hosts should install it.

### IP allowlist (console)
- Entries: CIDR (IPv4 /16–/32, IPv6 /48–/128; broader, loopback and link-local are refused),
  profile(s), owner (a device, a group, or a named entry such as "Ada home"), optional expiry, note.
  Changes need `firewall.write` (admins) and are audited (`firewall.entry_*`); `firewall.read`
  (operators: entries of their groups' devices and groups, 404 otherwise; admins: all). An entry stops
  applying when its device is disabled or deleted, or its group deleted (the delete removes it).
- The device's own last tunnel address is shown next to its entries with a one-click "allow this".

### Knocking
- Each knock credential (per device, or standalone for a person/app) has a 256-bit secret, a profile
  list and an open duration (default 8 h, max 24 h). Secrets are sealed in `state.json` (as service
  credentials) and pushed to the helper over the token-authenticated channel; never logged.
- **Sequence:** window `w = floor(unix/30)`; `h = HMAC-SHA256(secret, "rh-knock-v1|" + id + "|" + w)`;
  three ports, each `base + (uint16(h[2i..2i+1]) mod range)` (range 1024, e.g. UDP 40000–41023).
  Packet *i* is a UDP datagram to port *i* whose payload is `rh1 <id> <i>`. 2³⁰ sequences per window.
- The helper listens on the whole UDP range (host network) and **never replies**. A source must hit the
  three ports in order within 10 s; any other packet resets it. Window `w` and `w−1` are accepted
  (clock skew); each (credential, window) opens at most once (replay of a sniffed knock is refused).
  Success adds the source address to `kn_<p>_v4/v6` with the credential's timeout and is audited
  (`firewall.knock_open`) with credential, address and profiles. Failures are counted per source;
  20 bad knocks in 10 min ignore that source for 10 min. Metrics: `remotehound_knock_total{result}`.
- **Client:** `nc -u` + `openssl dgst -sha256 -hmac` one-liner (macOS 10.9+, Linux), PowerShell
  `UdpClient` + `HMACSHA256` (Windows). The device watchdog knocks before reconnecting after a refused
  or timed-out connect, so a device that changes address heals itself. Typed (`ssh-manual`) devices
  get the one-liner on their device page.
- **Knocking is not authentication.** It only lets an address *try*: the tunnel still needs the device
  key, admin SSH its key, mail its password. It exists to shrink who can reach the port.
- Inbound mail (25) cannot be knock-gated (senders cannot knock); the profile list refuses it.

## Consequences
+ The tunnel port is reachable only from known or knocked addresses; strangers cost no handshake CPU.
+ No cloud credentials anywhere; changes apply in milliseconds; entries expire in the kernel.
+ The same mechanism protects other host ports.
− rh-firewall holds NET_ADMIN in the host network namespace: a compromise can rewrite the host's
  packet filter (open or close any port) and change routes, addresses and traffic control (enough to
  intercept other containers' traffic), and it can reach services bound to the host's loopback; it
  cannot read files or run code elsewhere. Mitigations: tiny API, token, source allowlist, bound to the
  edge gateway, no other capability, read-only root. Recorded in THREAT_MODEL (TB-7) and
  STANDARD_EXCEPTIONS.
− A compromised RemoteHound can push any allowlist (the breadth limits do not stop it adding its own
  addresses) or an empty one, taking enforcing devices offline; it cannot touch unprotected ports or
  the break-glass list.
− The cloud firewall must pass the protected ports and the knock range to the host (once).
− A device behind a NAT shares its opened address with everyone behind that NAT (they still need keys).
− An on-path observer who sees a knock can race it from another address within the same 30 s window
  (first use wins); residual, as knocking is not authentication.
− Fail-open across reboots unless the boot-time template is installed.
