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
  list and an open duration (default 8 h, 5 min–24 h). The secret is sealed in `state.json`
  (AES-GCM, AAD `knock/<id>`), shown once in the creation answer (inside the commands), and **never
  leaves RemoteHound otherwise** — the helper holds no knock secrets.
- **Sequence:** window `w = floor(unix/30)`; `h = HMAC-SHA256(key = the secret's hex text,
  "rh-knock-v1|" + id + "|" + w)`; three ports, each `base + (uint16 big-endian of h[2i..2i+1]) mod
  range` (`RH_FIREWALL_KNOCK_PORTS`, 64–4096 ports, e.g. UDP 40000–41023: 2³⁰ sequences per window at
  1024). Datagram *i* carries `rh1 <id> <i>`. The key is the hex *text* so a shell can pass it to
  `openssl dgst -hmac` unchanged (a test checks openssl and Go agree).
- **Split of duties.** The helper listens on the whole UDP range (host network), **never replies**,
  and records datagrams (source, port, payload ≤ 64 printable bytes) in a bounded ring (4096; at most
  200 per source per 10 s). RemoteHound fetches them every 2 s (`GET /v1/knocks?after=<seq>`, job
  `firewall-knocks`) and verifies: the three ports in order within 10 s, tracked per (source,
  credential) so datagrams naming another credential cannot reset a sequence, with a miss budget of 3
  wrong datagrams per (source, credential, window) before that window is burned (forged misses
  cannot break a genuine knock; a port spray cannot walk the ports); window `w` or `w−1`
  (clock skew); datagrams older than 60 s are ignored, and a fresh RemoteHound skips the helper's
  backlog (it remembers no used windows yet); each (credential, window) opens at most once (a sniffed
  knock cannot be replayed); 20 bad datagrams in 10 min throttle the source's *bad* datagrams, but a
  datagram on the right port for its credential still counts (it proves the secret), so spoofed junk
  with a victim's address cannot lock the victim out.
  Success stores an opening (address, profiles, expiry — a repeat knock extends it) and pushes it as
  a temporary entry: the kernel set `kn_<p>_v4/v6` drops it at expiry. Audited:
  `firewall.knock_create/delete`, `firewall.knock_open` (credential, address, profiles, expiry),
  `firewall.knock_refused` (a known credential's replay or wrong final port; at most one record per
  credential per minute — unknown credentials and junk are never audited, as they cost an attacker
  nothing), `firewall.knock_close`.
- **Client:** `bash` + two `openssl dgst -sha256` runs (HMAC built by hand: the 64-byte key is one block) + bash's `/dev/udp`; the secret is read from a here-document on stdin, so it is never in any process's arguments (`ps`) (macOS 10.9+, Linux; no
  netcat needed), and PowerShell 5+ `HMACSHA256` + `UdpClient` (Windows). The device page shows
  "Create knock command"; the commands are built server-side from allow-listed values only (hex
  secret, ID by regex, the SSH public host by regex, integers).
- **Auto-knock (the watchdog knocks by itself; CLIENT_PROTOCOL §11, client version 2).** When the
  helper has knocking on, enrolment that installs a watchdog — the script redeem and `install v1` for a
  typed device — creates a **device-owned credential** (`auto: true`, "created at enrolment"), for the
  profiles holding the tunnel port, default open duration, audited `firewall.knock_create` (no e-mail of
  its own: the new-device mail covers it); `install v1` replaces the device's previous one (a script
  re-enrolment makes a new device, whose old entry keeps its own until deleted). The device gets `{id, secret, base, range, host}` (all
  allow-listed) and stores it as `knock.conf` beside its key, as privately. The watchdog knocks on start
  and before reconnecting after a refused or timed-out connect (not after an auth failure), at most
  once per 30 s window, then waits 1.5 s; macOS/Linux use `knock.sh` (bash for `/dev/udp`, the watchdog
  stays `/bin/sh`), Windows `HMACSHA256` + `UdpClient`. Deleting the credential in the console only
  stops auto-knocking until the next enrolment. Choices beyond the first sketch, and why:
  - *Only clients that say they can store it* (`client_version` ≥ 2) get one: a saved older script
    would discard the secret, leaving a live credential nobody uses.
  - *The secret is never on a command line.* The one-liner's `openssl dgst -hmac <secret>` shows the key
    to every local user in `ps`; `knock.sh` instead builds HMAC-SHA256 from two plain
    `openssl dgst -sha256 -binary` runs over key⊕ipad / key⊕opad (the 64-byte hex key is exactly one
    block, so no key hashing or padding). Same bash 3.2 / OpenSSL 0.9.8 floor as the one-liner.
  - *knock.sh is a file*, written verbatim like `tunnel.sh`, not a `bash -c` string: it can be
    syntax-checked, and the integration test runs the very script the device installs.
  - *Profiles*: those whose ports include `tcp/<ssh_public_port>`, else a profile named `tunnel`, else no
    credential — never every profile, so a device secret cannot open admin SSH or mail unless the operator
    put those ports in the tunnel's profile (the docs say to keep it on its own).
  - *Rotation keeps the device reachable*: the replaced credential's openings move to the new one in the
    same transaction, so an install over a knocked tunnel does not lock itself out.
  - *The knock host must equal the tunnel host*, checked by the server and the client, so a credential
    can never point knocks anywhere else.
  - Plan (status, sealing) happens before the store transaction, only for a code that can be redeemed,
    and storing inside it (re-checking the SSH host and port); a helper that is down is asked at most
    every 30 s. A missing helper, knocking off or a full table (2000) never fails an enrolment (a full
    table is logged and audited as `auto_knock: not_stored`).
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
− Auto-knock puts a knock secret on every installed device (when knocking is on). Stolen, it opens only
  the thief's own address to the tunnel port; they still need the device key, which sits beside it with
  the same protection (THREAT_MODEL S5b).
+ A device whose address changes heals by itself: no one runs its knock command.
− An on-path observer who sees a knock can race it from another address within the same 30 s window
  (first use wins); residual, as knocking is not authentication.
− Fail-open across reboots unless the boot-time template is installed.
