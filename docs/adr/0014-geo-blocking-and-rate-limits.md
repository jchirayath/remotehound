# ADR-0014 — Country blocking and per-source rate limits (tunnel, knocks, web console)

Status: **accepted** (2026-12-07; proposed 2026-12-05). The maintainer's answers to the open questions are under "Decisions" at the end and override the text above them where they differ. Builds on ADR-0006 (rh-firewall, allowlist,
knocking, bans) and ADR-0009 (step-up). Depends on the geo module (a separate PR: an in-repo reader for DB-IP Lite
MMDB files and a monthly download job), which this ADR uses but does not design.

## Context
The maintainer asked for "settings to block DDoS attacks, and IPs from bad locations like China, Russia". Today:
- The tunnel port (2222) has per-client handshake limits in `internal/tunnel/server.go` (THREAT_MODEL D1), and
  rh-firewall can close it to allowlisted and knocked addresses (ADR-0006). Many operators still run it in monitor
  mode, so every address on the internet can reach the port.
- The knock UDP range has no packet filter. The helper's user-space ring caps each source at 200 datagrams per
  10 s, but every datagram still reaches user space.
- The web console limits requests per IP (public 30/min, sign-in 20/min) and per user
  (`RH_RATE_LIMIT_USER_PER_MINUTE`, default 600) (D2). It has no idea where a request comes from.

Decisions already made by the maintainer:
- **Location data:** DB-IP Lite (country and city, CC BY 4.0, attribution required), downloaded monthly and read
  locally. No address is ever sent to a third party.
- **Scope:** both the device tunnel (2222 and the knock range, in rh-firewall) and the web console/API (RemoteHound
  refuses requests whose client address is in a blocked country).
- **Monitor first,** like the firewall's own mode. Admins switch to enforce.
- **Admin-only settings,** step-up confirmed, audited.

**Not goals:** surviving a volumetric DDoS on one VM (see "Honest limits"); blocking VPNs or proxies; city-level
rules; changing how authentication works. A country block is noise reduction. The SSH key, the passkey and the IdP
remain the controls that keep attackers out.

## Decision
### What the geo module must provide
This design needs only these things from the geo module:
- `Country(addr) (code string, ok bool)`: ISO 3166-1 alpha-2. IPv4-mapped IPv6 is unmapped first. Private,
  reserved and unknown addresses return `ok = false`, and **unknown is never blocked**.
- `Networks(codes) (v4, v6 []netip.Prefix)`: every network of the given countries, by walking the MMDB tree. Without
  this, nftables sets cannot be built.
- `Info()`: build date from the file's metadata, download time, a content hash, network count, and state
  (`loaded`, `missing`). The hash changes only when the data changes.
- A generation counter (or callback) that changes when a new file is swapped in. Swaps are atomic; lookups never
  block on a download.
- Sanity on update: a new file that fails to parse, or has 20% fewer networks than the current one, is refused and
  the current one is kept (logged). A damaged or truncated download must not shrink the block.
- A configurable file path (`RH_GEO_DB_FILE` or similar), so tests and the Azure gate can load a small test file.

### Where things are blocked
| Surface | Who decides | How | Exempt |
|---|---|---|---|
| Tunnel profiles (default: the profile holding the tunnel port) | rh-firewall | nft interval sets `geo_v4`, `geo_v6` | break-glass, allowlist, knock openings |
| Knock UDP range | rh-firewall | the same sets, in a new knock chain | break-glass; all of a blocked country's knocks pass when **knock bypass** is on (below) |
| Tunnel, when rh-firewall is not running | `internal/tunnel/server.go` | `Country(peer)` on accept, before the SSH handshake | the same three lists |
| Web console, API, enrollment routes, Guacamole tunnel | RemoteHound middleware | `Country(clientIP)` | break-glass, allowlist, knock openings |

- **One pair of country sets**, shared by every profile that opts in. Not per profile: that would multiply the
  memory by the number of profiles.
- **RemoteHound builds the sets; the helper does not parse MMDB files.** The helper holds NET_ADMIN in the host's
  network namespace (TB-7). It must not parse a file downloaded from the internet. RemoteHound calls `Networks`,
  aggregates the result (the existing `Aggregate`), and pushes plain prefixes in a new `PUT /v1/geo` call
  (generation, hash, prefixes). The helper validates them as addresses only, caps them, and keeps them.
- **Pushed only when they change.** The 60 s sync sends the hash; the helper reports the hash it applied in
  `/v1/status`; RemoteHound pushes the full list only on a mismatch (new file, changed countries, helper restart
  without the sets). This keeps a multi-megabyte body out of the regular sync. The geo endpoint gets its own body
  limit (16 MiB); every other endpoint keeps today's.
- **Older helpers are not sent geo state.** As with bans, RemoteHound sends it only when the helper's status shows
  geo support, because the helper refuses unknown fields.
- **Rebuilt atomically.** `flush set` plus `add element` in one `nft -f -` batch, so there is no moment with an
  empty set. A table rebuild carries the geo sets across, as it does the allowlist and bans.

### Rule order (each line wins over the ones below it)
```
prerouting: ct state established,related accept          # open tunnels are never cut
            iif lo accept
            saddr @always accept                         # break-glass: beats bans, countries, limits
            fib daddr type local tcp dport {…} jump p_<profile>
            fib daddr type local udp dport <knock range> jump knock
p_<profile>: saddr @bn_<p> drop                          # bans (ADR-0006)
             saddr @st_<p> accept; saddr @kn_<p> accept  # allowlist, knocked openings
             saddr @geo  update @gs (seen) counter gc_<p> drop | (monitor) continue
             ct state new: per-source new-connection rate  counter rc_<p> drop | continue
             ct state new: per-source connection count     counter cc_<p> drop | continue
             (existing) seen set, counter ct_<p>, allowlist verdict
knock:       saddr @geo drop | continue                  # only when knock bypass is off
             per-source packet rate (and a total cap) drop | continue
             accept
```
- **The break-glass list and the allowlist always win.** An admin address on `RH_FIREWALL_ALWAYS_ALLOW` never meets
  a country rule or a rate limit. An allowlist entry or a knock opening beats a country block.
- **Established connections are never cut.** A switch to enforce affects new connections only.
- Country sets have no `auto-merge` (they are aggregated before the push, and auto-merge is slow on large sets).

### How large the sets get
Rough figures, to be measured on the real file before the caps are fixed: CN and RU are each about 8,000–15,000
IPv4 intervals and a few thousand IPv6 ones after aggregation. A list of five to ten countries is expected to be
30,000–80,000 intervals per family. nftables interval sets (rbtree) handle hundreds of thousands of elements; the cost
is kernel memory (tens of MB at most) and load time (seconds). Proposed caps: **250,000 intervals per family**, set
with an explicit `size` on each set. A push above the cap is refused by RemoteHound before it is sent, and the
Settings screen says which countries make it too big. The Docker nft test measures load time, swap time and memory at
the cap before this is accepted.

### Lockout and recovery
An admin traveling must not lock themselves out. In order of how often each one helps:
1. **The allowlist and knock openings exempt an address everywhere,** including the web console. A personal knock
   credential (ADR-0006, standalone) is the travel kit: knock from the hotel, and that address can reach both the
   tunnel and the console. The Settings screen recommends making one before switching to enforce.
2. **The break-glass list exempts everywhere.** RemoteHound now reads `RH_FIREWALL_ALWAYS_ALLOW` too (today it is
   rh-firewall only), so the web gate and the helper use one list. The console cannot change it.
3. **Enforce is refused if it would block you.** Switching geo to enforce, or adding a country while enforcing,
   answers 409 when the admin's own current address would be blocked. The answer says to add an allowlist entry
   first.
4. **Enforce is refused without data.** No loaded file, no enforce (409).
5. **A host-level switch:** `RH_GEO_DISABLE=true` (new config key) turns every country rule off at the next start,
   whatever Settings say. It is the counterpart of the break-glass list for people who can reach the host but not the
   console. The host's admin SSH profile is **not** country-blocked by default, so this path stays open; the cloud
   provider's serial console or run-command is the last resort (docs/RUNBOOK.md gets the steps).
6. **Monitor first.** Before enforce, the screen shows the devices, users and addresses that would have been
   blocked in the last 7 days. Turning enforce on is step-up confirmed.

### Devices whose address moves into a blocked country
- **Tunnel already open:** stays open (established). It is blocked at its next reconnect.
- **On each tunnel login,** RemoteHound looks up the peer's country. If it is blocked (the device got in through an
  exemption, or geo is in monitor mode), the device page shows a warning, a `geo.device_location` event is logged,
  and the security digest has a line. No instant e-mail: travel is not an incident.
- **Auto-knock devices:** setting **knock bypass** (`geo_knock_bypass`, default **on**). On: knock datagrams from a
  blocked country reach RemoteHound; a correct knock opens the address as today, and the opening exempts it from the
  country rule, so the device heals itself. `firewall.knock_open` gains `country` and `geo_blocked: true`, and the
  knock e-mail says "from a blocked country". Off: the knock chain drops them; the device stays out until an admin adds
  an allowlist entry. A stolen knock secret already opens only the thief's address and still needs the device key
  (THREAT_MODEL S5b), so bypass adds little risk.
- In monitor mode the "would block" list names the device when the address belongs to one (last tunnel address, or
  a knock credential it owns).

### Rate limits
**rh-firewall (kernel, before any CPU is spent in user space).** For profiles that opt in (default: the tunnel's):
- **New connections per source:** a dynamic set with `limit rate over`, default 120/min, burst 60. This is a
  backstop above the tunnel's own handshake limit (2/s, burst 20), which stays the fine-grained control.
- **Open connections per source:** `ct count over`, default 64. One device holds one tunnel; the margin is for
  NATs with many devices.
- **Knock packets per source:** default 10/s, burst 30, plus a total cap of 5,000/s for the whole range.
- IPv4 is keyed per address; IPv6 per /64 (`ip6 saddr & ffff:ffff:ffff:ffff::`), as in the app's limits.
- Dynamic sets are bounded (65,536 entries, 2 min timeout). When full, new sources are not tracked and pass: the
  in-app limits still apply.
- Allowlisted and knocked addresses skip these limits (a NAT with many devices reconnecting after an outage must not be
  throttled by the backstop); the in-app limits still apply to them.

**RemoteHound (web).** The per-IP limits for public routes (30/min) and sign-in (20/min) move from constants into
Settings (`rate_limit_public_per_minute`, `rate_limit_login_per_minute`, bounded 5–1000), because runtime-tunable
behavior belongs there. The per-user limit stays the env key. The per-IP tables keep their size cap and their
IPv6 /64 key (`ids.ClientKey`). No new auto-ban from HTTP 429s: console traffic arrives through a proxy on 443, which
the helper does not filter.

**Mode:** `rate_limit_mode` off | monitor | enforce, separate from geo. Monitor counts what would be dropped. The web
per-IP limits are always enforced, as today; the mode covers the new kernel limits only.

### Honest limits
- **One VM cannot absorb a volumetric DDoS.** Once the link or the NIC is full, nothing in nftables helps: the
  packets arrive before any rule runs. Spoofed-source SYN floods defeat per-source limits and fill the conntrack table.
  These need the cloud provider. On Azure: the free infrastructure protection always applies but has high thresholds;
  **Azure DDoS IP Protection** (per public IP, paid monthly) or Network Protection covers 2222 and the knock range.
  Front Door or Application Gateway WAF can geo-filter HTTP only, not 2222. An NSG has no country filter.
- **Host settings** belong in the host's repo: SYN cookies on, a sized `nf_conntrack_max`. On betty that is
  `~/code/azure/PodcastHost`.
- **On betty, Caddy sits in front of the console** (separate repo). The web country gate runs in RemoteHound, after
  Caddy has finished TLS, so a flood still costs Caddy CPU. Country-blocking 443 in rh-firewall is not an option
  there: betty serves other sites on the same port. A Caddy-level geo filter is a change in the PodcastHost repo
  (open question).
- **VPNs, proxies and cloud hosts in allowed countries walk past a country block.** It removes background scanning,
  not a determined attacker.
- **DB-IP Lite is not perfect.** Some addresses are in the wrong country. The allowlist fixes a single case.

### Missing or stale data: fail open
- **Missing** (no file ever loaded): country rules are inactive. Settings shows "Not active: no location data",
  `/readyz` stays ready, health shows degraded, and enforce is refused.
- **Stale:** keep using the last good data. Warn after 45 days (event and Settings), health degraded after 90 days.
  Allocations change slowly; month-old data is still almost entirely right.
- **The file disappears after loading:** RemoteHound keeps the copy in memory, the helper keeps the applied sets.
- **Why fail open:** failing closed would block every device everywhere because one download failed: a
  self-inflicted outage of a remote-access tool, which is exactly what this feature tries to prevent. Fail open loses
  only noise reduction. Authentication is unchanged either way.
- On a host reboot the country sets are absent until the helper starts and RemoteHound pushes them (the boot table,
  break-glass only, is unchanged). The tunnel's in-app check covers the gap once RemoteHound is up.

### Settings and API (outline)
Admin only (`settings.write`); any change to a field below needs a step-up (added to `settingsStepUp`); audited as
`settings.update` with `geo_*` and `rate_limit_*` fields and before/after attrs.

| Field | Values | Default |
|---|---|---|
| `geo_mode` | off, monitor, enforce | off |
| `geo_countries` | ISO codes, at most 250 | empty (the screen suggests, never pre-selects) |
| `geo_web` | bool: apply to the console and API | true |
| `geo_profiles` | helper profiles that apply it | the tunnel's profile |
| `geo_knock_bypass` | bool | true |
| `rate_limit_mode` | off, monitor, enforce | off |
| `rate_limit_tunnel_new_per_minute`, `…_conns_per_source`, `…_knock_per_second` | bounded integers | 120, 64, 10 |
| `rate_limit_public_per_minute`, `rate_limit_login_per_minute` | 5–1000 | 30, 20 |

- `GET /api/v1/geo/status`: data date, age, state, hash, set sizes, the hash the helper applied, attribution text.
- `GET /api/v1/geo/blocked?surface=web|tunnel|knock`: would-block or blocked addresses (address, country, surface,
  count, last seen, device if known), from the helper's `gs_*` sets and an in-memory table on the web side (both
  bounded, 4,096).
- `GET /api/v1/geo/lookup?ip=`: "which country is this address", for admins checking a complaint.
- A blocked web request gets 403 problem+json, code `geo_blocked`, with the request ID: "Access from your location
  is blocked by this server's administrator." `/healthz` and `/readyz` are never blocked.
- **Screen:** Settings → Security → "Location and rate limits", with the four states (loading, empty, error with
  request ID, data). It shows the data age, a country picker, the would-block list, the self-lockout warning, and
  "IP geolocation by DB-IP" with a link (CC BY 4.0). Help copy in `web/ui/help/registry.json` and `docs/user/`.

### Observability (docs/OBSERVABILITY.md)
- **Events:** `geo.data` (loaded, refused update, missing, stale), `geo.apply` (pushed to the helper; set sizes;
  refused), `geo.web_blocked` (sampled: at most one per address per 10 min), `geo.device_location`; helper
  `firewall.geo_apply` (sizes, duration, refused).
- **Audit:** `settings.update` (fields above); `firewall.knock_open` gains `country`, `geo_blocked`. A blocked
  request is not a state change and is not audited.
- **Metrics:** `remotehound_geo_blocked_total{surface, mode}`, `remotehound_geo_data_age_seconds`,
  `remotehound_firewall_geo_dropped_total{profile}`, `remotehound_firewall_rate_limited_total{profile, kind=new|conns|knock}`
  (helper counters read through `/v1/status`). No country label: the address list carries it.
- **Digest:** counts per surface and country, and devices seen in a blocked country.

### Threat model changes
- **D1:** add the kernel limits (new connections, open connections per source) and country sets ahead of the
  handshake limits.
- **D2:** add the web country gate and tunable per-IP limits; note Caddy's TLS cost on betty.
- **New D5 — lockout by country rules** (a mistaken list, wrong data, a compromised admin): break-glass, allowlist
  and knocks win; self-lockout refused; `RH_GEO_DISABLE`; fail open.
- **New D6 — knock floods:** a per-source limit keyed on a UDP source can be spent by a spoofer using the victim's
  address, and the total cap by anyone. **Residual:** during a knock flood auto-knock fails; allowlisted devices and
  open tunnels are not affected.
- **TB-7:** the helper parses a larger body (prefixes only, capped). It still parses no downloaded file.
- **Residual:** country blocks are bypassed by any VPN; they are not an authentication control.

## Consequences
+ Background scanning from chosen countries never reaches the SSH handshake or the sign-in page.
+ Per-source floods are dropped in the kernel before they cost user-space CPU.
+ No address leaves the server; the data is local and monthly.
+ An admin with the allowlist, a knock credential or the break-glass list cannot be locked out by a country rule.
− The country sets use kernel memory and take seconds to load; a monthly push is a few MB.
− A device that moves into a blocked country with knock bypass off is offline until an admin acts.
− Wrong country data blocks a few legitimate addresses; each needs an allowlist entry.
− More settings to understand. Mitigated by monitor mode and the would-block list.
− Real DDoS protection still costs money at the cloud provider.

## Test plan
- **Unit:** set building from a test MMDB (aggregation, IPv4/IPv6, unknown never blocked); nft render golden tests
  for the rule order (break-glass before bans, bans before allowlist, allowlist and knocks before geo, geo before
  limits); helper validation (caps, prefixes only, refused when too large); settings validation (codes, bounds);
  the web gate (enforce, monitor, exempt lists, unknown, `X-Forwarded-For` only from trusted proxies); missing and
  stale data with a fake clock.
- **Integration (`internal/integration`), with denied paths:** an operator cannot read or change these settings;
  a change without step-up is refused; enforce refused with no data and when it would block the caller; a request from
  a blocked test address gets 403 `geo_blocked` in enforce and passes (with an event) in monitor; allowlisted,
  knocked and break-glass addresses pass; the tunnel without the helper closes a blocked peer before the handshake;
  an open tunnel survives the switch to enforce; each change is audited once.
- **Docker nft test:** 250,000 intervals per family load and swap atomically under traffic; `ct count` and
  `limit rate` in dynamic sets work at prerouting priority −150; IPv6 /64 keys; memory measured.
- **Azure release gate (`e2e/azure/run.sh`):** a test MMDB that places one Ubuntu client's address in a test
  country. Monitor lists it; enforce drops its next tunnel connection while its open one stays up until reconnect; an
  allowlist entry lets it in; auto-knock with bypass on heals it, and with bypass off does not; the Mac's console and
  browser stages still pass; a burst of connects from one client VM is counted and dropped while another device stays
  online; the break-glass address (the suite's own) is never affected.

## As built (part 2, rh-firewall)
Differences from the decision above, found while building it:
- **One profile list** (`geo_profiles`) holds both the country sets and the per-source limits; empty means the
  profile holding only the tunnel port. Profile names the helper does not have are ignored.
- **Counters are rule comments** (anonymous counters named by the rule) rather than named counter objects, and the
  helper reads one chain or set at a time, never the whole table (a table with 250k ranges lists slowly).
- **Two pushes:** the policy (`PUT /v1/policy`, 64 KiB) and the sets (`PUT /v1/geo`, 16 MiB, ranges not only
  prefixes: the helper parses "a" and "a-b" and re-renders them). A policy change rebuilds the table, carrying the
  allowlist, knock, ban and country sets.
- **Measured** (Docker, real kernel): 250,000 IPv4 + 50,000 IPv6 ranges apply in 4.5–5.6 s, a rebuild carrying them
  in 6.3 s, about 40 MiB of kernel memory. Ten countries from the real DB-IP file are about 33k IPv4 + 29k IPv6 ranges.
- **No new metrics yet:** the packet counters come from the helper's status and show in Settings.
- **The Azure gate stages are not built yet;** covered by the Docker nft test and the in-process integration tests.

## Decisions (maintainer, 2026-12-07)
1. **Country list ships empty.** An admin picks the countries; nothing is blocked after the upgrade.
2. **Knock bypass on by default.** A device's own knock gets it past a country block; the knock e-mail says the
   country was blocked.
3. **Block list only.** No "allow only these countries" mode in the first version.
4. **Open tunnels and sessions stay open** when enforce starts; only new connections are refused.
5. **No minimum monitor time.** Settings show who would have been blocked so far, and enforce is refused if it would
   block the admin's own address or no data is loaded.
6. **Nothing outside RemoteHound for now:** no Caddy country filter, no Azure DDoS IP Protection. Revisit if betty is
   ever flooded.
7. **Enrollment follows the same rules** as the web console (`geo_web`): `/e/{code}`, redeem and enrollment over SSH.
