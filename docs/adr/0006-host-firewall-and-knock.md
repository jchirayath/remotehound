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
  batch on every change and every 60 s. Pushes are serialized and carry a generation (wall-clock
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
  `firewall.knock_create/delete`, `firewall.knock_open` (credential, address, profiles, expiry, owning device, label, automatic, previous address),
  `firewall.knock_refused` (a known credential's replay or wrong final port; at most one record per
  credential per minute — unknown credentials and junk are never audited, as they cost an attacker
  nothing), `firewall.knock_close`.
- **Client:** `bash` + two `openssl dgst -sha256` runs (HMAC built by hand: the 64-byte key is one block) + bash's `/dev/udp`; the secret is read from a here-document on stdin, so it is never in any process's arguments (`ps`) (macOS 10.9+, Linux; no
  netcat needed), and PowerShell 5+ `HMACSHA256` + `UdpClient` (Windows). The device page shows
  "Create knock command"; the commands are built server-side from allow-listed values only (hex
  secret, ID by regex, the SSH public host by regex, integers).
- **Auto-knock (the watchdog knocks by itself; CLIENT_PROTOCOL §11, client version 2).** When the
  helper has knocking on, enrollment that installs a watchdog — the script redeem and `install v1` for a
  typed device — creates a **device-owned credential** (`auto: true`, "created at enrollment"), for the
  profiles holding the tunnel port, default open duration, audited `firewall.knock_create` (no e-mail of
  its own: the new-device mail covers it); `install v1` replaces the device's previous one (a script
  re-enrollment makes a new device, whose old entry keeps its own until deleted). The device gets `{id, secret, base, range, host}` (all
  allow-listed) and stores it as `knock.conf` beside its key, as privately. The watchdog knocks on start
  and before reconnecting after a refused or timed-out connect (not after an auth failure), at most
  once per 30 s window, then waits 1.5 s; macOS/Linux use `knock.sh` (bash for `/dev/udp`, the watchdog
  stays `/bin/sh`), Windows `HMACSHA256` + `UdpClient`. Deleting the credential in the console only
  stops auto-knocking until the next enrollment. Choices beyond the first sketch, and why:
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
    every 30 s. A missing helper, knocking off or a full table (2000) never fails an enrollment (a full
    table is logged and audited as `auto_knock: not_stored`).
- **Knocking is not authentication.** It only lets an address *try*: the tunnel still needs the device
  key, admin SSH its key, mail its password. It exists to shrink who can reach the port.
- Inbound mail (25) cannot be knock-gated (senders cannot knock); the profile list refuses it.

### Enrollment address (added 2026-11-29)
- Setting `firewall_auto_allow_enrolment` (default **off**): after a successful enrollment (script
  redeem or typed ssh), RemoteHound adds an allowlist entry for the address the device enrolled from
  (`client_ip`: the API's one client-address rule, `X-Forwarded-For` only from `RH_TRUSTED_PROXIES`;
  the tunnel's peer address for ssh). The entry is a single address (`ParseEntryPrefix`; loopback,
  link-local and the like are skipped), owned by the device (deleted with it, not applied while it is
  disabled), labeled `enrollment address`, created by `system`, on `firewall_auto_allow_profile`
  (default `tunnel`; a profile the helper does not report adds nothing) and expires after
  `firewall_auto_allow_days` (default 30, 1–365). Audited as an ordinary `firewall.entry_create`
  with `by: system`, `reason: enrollment`; the push runs in the background so enrollment never waits
  for the helper.
- **Why:** without it, a device enrolled after the switch to enforce redeems its code over HTTPS (not
  protected) and then cannot open its tunnel. With it, the address that just proved a valid code is
  on the tunnel profile before the device dials, so enforce mode does not need an admin watching for
  new devices. It grants nothing new: a code holder already gets a device key; the entry only lets
  their own single address *try* that key, for a bounded time.

### Automatic bans (added 2026-11-29)
- Setting `firewall_auto_ban` (default **off**). A source address that keeps failing gets a temporary
  **deny on every protected port**. Signals, per address, over 10 minutes:
  - **tunnel auth failure**: a tunnel handshake that ended without a login after a credential was
    refused (wrong key, unknown device, refused enrollment code). Reported by `internal/tunnel`
    through `Config.OnAuthFailure`, fed by x/crypto's `AuthLogCallback`: it observes, never decides,
    and fires once per failed handshake (an agent that offers a wrong key, then the right one, logs in
    and is not counted). A *correct* key refused by policy (disabled or attended device) is not
    counted, so a disabled device's watchdog cannot get its NAT banned. Each failed handshake counts
    once, with one exception: a handshake with **exactly one** refused attempt, for the username of
    an **existing device** (a watchdog holding a stale key, retrying forever), carries that device ID
    as a retry key and counts once per window per (address, device), so a fleet cannot ban its own
    NAT. Any other failure — unknown device IDs, enrollment codes, several attempts or usernames in one
    handshake — has no key and always counts; the key is never a free client choice. Threshold
    `firewall_ban_tunnel_failures` (default 10, 3–1000).
  - **wrong enrollment code**: a code that matches no enrollment, over HTTPS or as an SSH username
    (`enroll.Service.OnWrongCode`), one signal per lookup — an SSH connection can try 3 codes and
    counts 3, plus one tunnel failure for the handshake; paused callers are not checked and not
    counted. Threshold `firewall_ban_wrong_codes` (default 10).
  - **knock spray**: the verifier throttled the source (20 junk/forged datagrams in 10 min).
- **Spoofing.** The tunnel and code signals arrive over TCP after a completed handshake (and TLS or
  an SSH key exchange), and the code path's address comes from the one client-address rule
  (`X-Forwarded-For` only from `RH_TRUSTED_PROXIES`): an off-path attacker cannot make them carry a
  victim's address. **Knock datagrams are UDP and their source can be forged**, so a flood "from" a
  victim is free. Therefore **knock signals alone never ban.** A knock flag only lowers the bar for
  *that* address to 3 TCP-verified failures (tunnel + codes) within the window — so the most a
  spoofer achieves is that the victim's own third real failure in 10 minutes bans them, instead of
  the tenth. We rejected "knock bans only on the knock path" (the knock listener already ignores a
  throttled source's bad datagrams, which is that ban), and "ban on knocks above a high threshold"
  (any threshold is free to reach with forged packets). `firewall_ban_ignore_knocks` removes the
  knock contribution entirely (knock signals are then dropped as they arrive).
- **Forged knocks cannot evict real counters.** TCP-verified failures and knock flags are kept in
  separate tables (8192 each). A knock signal never creates a failure-table entry; it only sets a
  flag in its own table, and when that table is full of live flags a new knock-only source is
  refused (fail closed for the spoofable signal). The failure table holds only real sources; when
  full it evicts an entry whose window has passed, else the one with the fewest failures. So a
  flood of forged-source knocks cannot reset or evict a real attacker's count (found in review;
  tested).
- **Never banned:** the break-glass list (RemoteHound skips it; the helper also leaves such bans out,
  and its rule order — always-allow accepted in `prerouting` before any profile chain — makes a ban of
  it harmless anyway); `RH_TRUSTED_PROXIES` (a misattributed failure must not ban the proxy);
  loopback, link-local, multicast and unspecified addresses (both sides). Addresses on the allowlist
  (an active entry) or open by a knock are not banned unless `firewall_ban_allowlisted` is on.
- **Durations:** `firewall_ban_minutes` (default 60) for a first ban; an address banned within the
  last 7 days gets `firewall_ban_repeat_minutes` (default 1440, at most 7 days = `MaxBanTTL`).
- **State:** one record per address in `state.json` `firewall_bans` (reason, counts, offences,
  start, expiry), so bans survive restarts; expired records are kept 7 days for escalation, then
  pruned; at most 2000 (the one expiring first is dropped). The decision runs in job `firewall-bans`
  every 5 s (signals only update the in-memory, bounded tables above); a new ban is pushed at once.
- **Helper:** per profile `bn_<p>_v4/v6` (`flags timeout`, the kernel lifts a ban at expiry) and
  counter `bc_<p>`; each profile chain starts `ip saddr @bn_<p>_v4 counter name "bc_<p>" drop`, before
  the allowlist and knock sets. Bans drop in **both modes**: monitor mode is about the allowlist
  rollout; a ban is an explicit decision. Desired state gains `profiles.<p>.bans` (single addresses
  with expiry; omitted when empty, and only sent when the helper's status shows ban sets, so an
  older helper — which refuses unknown fields — keeps taking allowlist and knock changes; TTLs are
  sent at most an hour under `MaxBanTTL`, so a helper clock running behind cannot make it refuse the
  whole state); the helper validates them
  (single client address, ≤ `MaxBanTTL`, ≤ 4096 per set) and carries ban sets across a rebuild.
- **Admin:** Firewall → **Banned now** (admins; `GET /api/v1/firewall/bans`), **Unban**
  (`DELETE /api/v1/firewall/bans/{id}`, which also forgets the offenses). Audited `firewall.ban`
  (system; addr, reason, counts, offences, minutes, expires_at) and `firewall.unban`; bans are a line in
  the security digest (always worth an e-mail), never an instant e-mail.
- IPv6: a ban is one address, not the /64; an attacker rotating inside its /64 is slowed only by the
  existing per-/64 limits. Accepted for now.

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
