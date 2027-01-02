# RemoteHound — Architecture

> Browser-based remote access to Linux, macOS and Windows machines **without installing a client** and
> **without anyone approving the session at the other end**. A device joins with one short command the
> person types by hand; from then on an operator opens SSH, RDP or VNC sessions to it from any browser,
> including a phone.

Status: v0.1 design + foundation. Built to the
[engineering standard](https://github.com/jchirayath/engineering-standard) in **client** mode
(`standard.config.json`). Rule IDs (`SEC-6`, `LOG-5`, …) refer to that standard.

---

## 1. The problem and the constraints

| Requirement | What it forces |
|---|---|
| No client install on the remote machine | Use only what the OS ships: `ssh`, `curl`/`irm`, sshd, RDP, Screen Sharing, GNOME/KDE RDP. |
| No approval at the other end | Unattended access. Consent is given **once**, by the person who runs the enrollment command. |
| Machines behind NAT | The device dials **out**. `ssh -R` (built into Windows 10+, macOS, Linux) is the tunnel. |
| One short, typed command | `curl -sL <host>/e/<code> \| sh` / `irm <host>/e/<code> \| iex`. Everything else is done by the script it downloads. |
| Full desktop in the browser | Apache Guacamole renders SSH / RDP / VNC over HTML5. We do not write protocol code. |
| Fast, multi-session, mobile | Guacamole for the session canvas; RemoteHound's own UI is responsive and touch-first. |
| Self-hosted, open source | Apache-2.0. One `docker compose up` deploys RemoteHound **and** Guacamole as a bundle. |
| Install a client later (optional) | The device registry is transport-agnostic (`transport: ssh-r` today, `agent` later). |

## 2. The shape

```
              ┌──────────────────────── the bundle (docker compose) ───────────────────────┐
              │                                                                             │
 browser ──TLS──► caddy :443 ──► remotehound :8080 ──(/guacamole/* proxy)──► guacamole :8080 │
 (desktop/      │                    │   ▲                                         │        │
  phone)        │                    │   │ JSON-auth token (signed, 60 s)           │        │
                │                    │   └─────────────────────────────────────────┘        │
                │                    │                                     guacd :4822 ◄────┘
                │                    │ tunnel listeners 20000-20999  ◄──── (RDP/VNC/SSH)     │
 device ──SSH──────────────► remotehound :2222 (embedded SSH server, tunnel-only)            │
 (ssh -R)       │                                                                             │
              └─────────────────────────────────────────────────────────────────────────────┘
```

| Container | Image | Role | Networks |
|---|---|---|---|
| `caddy` | `caddy:2` (digest-pinned) | TLS, HTTP→HTTPS, security headers. Optional if you already have a proxy. | `edge` |
| `remotehound` | built from this repo (distroless, non-root) | UI + API, embedded SSH tunnel server, Guacamole broker, reverse proxy to Guacamole, jobs | `edge`, `guac` |
| `guacamole` | `guacamole/guacamole:1.6.0` | The HTML5 client web app. **JSON auth only** — it has no users and no database of its own. | `guac` (internal) |
| `guacd` | `guacamole/guacd:1.6.0` | Protocol engine (FreeRDP, libvncclient, libssh2). Connects to the tunnel listeners. Writes recordings. | `guac` (internal) |
| `vector` *(profile `logs`)* | `timberio/vector` | Optional: collects every container's stdout into one JSONL file RemoteHound shows in the UI. | — |
| `rh-control` + `rh-docker-proxy` *(profile `control`)* | this repo's image (`remotehound control`) + a socket proxy | Optional: start, stop, restart and read the logs of the bundle's own labeled containers for the **Services** screen ([ADR-0004](adr/0004-rh-control.md)). Only rh-control talks to Docker, through the proxy. | `control` (internal) |
| `rh-firewall` *(profile `firewall`)* | `remotehound-firewall` (`remotehound firewall`) | Optional: owns one nftables table on the host (host network, `NET_ADMIN` only): allowlist, knock openings, blocked countries and per-address limits ([ADR-0006](adr/0006-host-firewall-and-knock.md), [ADR-0014](adr/0014-geo-blocking-and-rate-limits.md)). | host |

`guac` is an **internal** network: guacamole and guacd have no route to the internet and nothing
publishes their ports. The only published ports are 443 (caddy) and the SSH tunnel port (2222 by
default). RemoteHound is the single front door — every browser request to Guacamole passes through
RemoteHound's session check first (defense in depth on top of Guacamole's own token).
With the optional `RH_GUAC_HOST` ([ADR-0022](adr/0022-guacamole-own-host.md)) that proxy answers on a host name of
its own instead of the console's: the console only redirects page loads there, and the Guacamole host signs the
browser in by a one-time handoff from the console and re-checks the console session on every request.

## 3. Key decisions (ADRs in `docs/adr/`)

1. **Guacamole as the protocol engine, JSON auth as the integration** ([ADR-0001](adr/0001-guacamole-json-auth.md)).
   RemoteHound is the only authority for *who can open what*. For each click it mints a signed,
   encrypted JSON blob (HMAC-SHA256 + AES-128-CBC, Guacamole's `guacamole-auth-json` format) holding one
   connection, valid for 60 s. Guacamole needs no database, no user sync and cannot drift from
   RemoteHound's permissions.
2. **Embedded SSH server instead of OpenSSH in a container** ([ADR-0002](adr/0002-embedded-ssh-tunnel-server.md)).
   `golang.org/x/crypto/ssh` lets RemoteHound decide *per device* which forwards are allowed, allocate
   the internal port itself, see presence instantly, count bytes, kick a session, and refuse everything
   that is not a remote forward (no shell, no local forwards, no agent forwarding).
3. **Server-assigned ports; the client never knows them.** The device asks for `-R 3389:localhost:3389`;
   the requested port is only the *service identity*. The server binds its own stable internal port per
   (device, service) from the configured range. The bootstrap command never changes when ports do.
4. **Go, one static binary, one external module** (`golang.org/x/crypto`). Same approach as secscan:
   stdlib HTTP, `log/slog`, embedded UI with **no build step**, JSON-file store behind an interface.
5. **JSON document store first** ([ADR-0003](adr/0003-json-store.md)). A single-writer store with atomic
   writes, last-good backup and per-record ETags is enough for hundreds of devices and keeps the bundle to
   zero databases. The `store.Store` interface is the seam for Postgres later.
6. **Two kinds of configuration.** *Infrastructure* (listeners, data dir, secrets, auth provider) is
   environment config validated at boot (CORE-1) and changes need a restart. *Behavior* (public host
   name, enrollment TTL, recording, retention, role mapping, log level) is stored in the database and
   managed from the **Settings** screen at runtime.
7. **Short bootstrap, idempotent stage-2.** The typed command only fetches a script. The script is
   re-runnable, does its work in numbered stages, and installs a *supervisor* (systemd / launchd /
   Scheduled Task) that keeps the tunnel up. Nothing is installed — only files, a key and a service entry.
8. **Script-free enrollment for locked-down machines** ([ADR-0005](adr/0005-scriptless-enrolment.md)).
   Endpoint security often blocks the script. A code can instead be typed as the SSH username of a
   plain `ssh -R` command: *attended* codes (no key, one session, nothing installed) or *persistent*
   codes with a key the person generated (reconnects only when they rerun the printed command).
9. **Host firewall through a separate helper: per-device IP allowlist and knocking**
   ([ADR-0006](adr/0006-host-firewall-and-knock.md)). Optional **rh-firewall** container
   (host network, NET_ADMIN only) owns one nftables table that filters configured ports (the tunnel
   port, admin SSH, …) before Docker's DNAT. RemoteHound holds the desired state (allowlist entries,
   knock credentials) and pushes it; devices whose address changes reopen it with a time-based UDP
   knock. Knocking narrows who can *reach* a port; it never replaces the key.
10. **Device tasks with consent on the device** ([ADR-0007](adr/0007-device-tasks.md); macOS and Linux,
    Windows for part of the catalog).
    Scheduled and one-off maintenance (patch, update software, add user, power settings, restart,
    custom scripts) delivered over the tunnel (`agent v2`). Each device's task level (`off` / `catalog`
    / `custom`) is set on the device and enforced there; the console can only lower it. Catalog tasks
    are code inside the client — the server sends a name and checked parameters, not commands.
11. **Email notifications** ([ADR-0008](adr/0008-email-notifications.md)). One SMTP sender
    (`internal/notify`) and per-user channels: one email per event that needs action (new device, firewall
    change, a knock from a **new** address, a device at risk), and a rate-limited security digest for
    the rest, so a flood never becomes a flood of mail. Each device and knock command has its own budget.
12. **Passkey step-up for dangerous actions** ([ADR-0009](adr/0009-passkey-step-up.md)). WebAuthn,
    verified with the standard library only (`internal/webauthn`). Actions listed in `internal/stepup`
    (settings, users, firewall, moving logins, clearing a device at risk, …) need a fresh, user-verified
    assertion bound to the user and session, when the policy says so.
13. **Device health and posture** ([ADR-0010](adr/0010-device-health.md),
    [ADR-0015](adr/0015-device-posture.md)). Read-only catalog tasks report an inventory and the machine's
    own malware and OS protections; the server never trusts them as sent, evaluates its own rules, and a
    reported threat puts the device **at risk**: new sessions are refused until an admin clears it with
    a passkey. A **security scan** ([ADR-0025](adr/0025-security-scan.md)) looks further, at level 1, 2 or 3,
    and may install approved tools on the device; its report is for admins, and only confirmed malware puts
    the device at risk.
14. **Provisioning codes** ([ADR-0011](adr/0011-provisioning-codes.md)): reusable, bounded codes for
    unattended enrollment from build scripts.
15. **SSH sign-in with a passkey** ([ADR-0012](adr/0012-ssh-passkey-sign-in.md)): a per-device CA
    (`internal/sshca`) signs a key that lasts minutes, for one connection; the machine's root turns it on.
16. **Signed client updates** ([ADR-0013](adr/0013-signed-client-updates.md)): a device at task level
    `catalog` accepts a new client only if it is signed with a key it got at enrollment; the private key
    never touches a server (`remotehound client-sign`), and a version that doesn't connect rolls back.
17. **Country rules and per-address limits** ([ADR-0014](adr/0014-geo-blocking-and-rate-limits.md)).
    Locations come from DB-IP's Lite databases, downloaded monthly and read locally (`internal/geo`);
    `internal/geoblock` decides per address for the console, the tunnel and knocks (monitor or enforce),
    and rh-firewall applies the same list and the limits in the packet filter.
18. **Connection history** ([ADR-0016](adr/0016-connection-history.md)): every tunnel connection and the
    server's own running times, kept 90 days by default, drawn as timelines and uptime.
19. **Moving saved logins after a re-enrollment** ([ADR-0017](adr/0017-move-saved-logins.md)): only on
    request, from an older entry of the same machine that has been offline 10 minutes, re-sealed for the
    new entry in one store update; shared logins by admins only.
20. **Integrity signals** ([ADR-0018](adr/0018-integrity-signals.md)): RemoteHound notices what only an
    intruder or a leaked secret should cause (a connection nobody asked for, a forged connect link or
    session, its state file or audit log edited, a restart with changes) and sends an email that cannot be
    turned off. A sign-in ledger makes forged session cookies detectable; it does not stop root on the host.
21. **Reinstalling the client in place** ([ADR-0019](adr/0019-reinstall-in-place.md)): a person opens one hour,
    in which the device's existing key may fetch the install script over SSH; the device's first connection after
    the fetch closes it early. Entry, key and saved logins stay.
22. **Device services** ([ADR-0020](adr/0020-device-services.md); built in four phases, 2026-12-22): named services that
    root on the device adds and a person approves (with a passkey for a target on the device's network). Web
    pages are served through an authenticating proxy on a separate registrable domain. Admins get terminal
    access through a passkey-opened `+jump` login, and expiring public links are off by default. Every byte
    still goes through the server: no direct device-to-device paths.
23. **Device services, the follow-ups** ([ADR-0021](adr/0021-device-services-followups.md); accepted, built one PR
    at a time): web-page links bound to the console session, https certificates remembered on first use, downloadable
    SSH certificates for terminal access, SFTP for certificate sign-in sessions, and `remotehound-services` on
    Windows (`remotehound-services.ps1`, Windows client 8; not yet tried on a real Windows machine).
24. **Guacamole on a host name of its own** ([ADR-0022](adr/0022-guacamole-own-host.md); optional, `RH_GUAC_HOST`):
    Guacamole's web app off the console's origin, so a script flaw in it cannot act as the console user. Signed in
    there by a sealed, single-use, 60 s handoff bound to the browser and the console session; host-only cookie.
25. **Signed client updates on Windows** ([ADR-0024](adr/0024-windows-signed-updates.md); Windows client 10): a
    second manifest for `bootstrap.ps1` in the same signed file, checked with .NET on the device; backup in
    `previous\` and automatic rollback when the new version does not connect, as on macOS and Linux (ADR-0013).
    Not yet tried on a real Windows machine.

## 4. Components inside the binary

```
cmd/remotehound/            main: subcommands serve | version | healthcheck | gen-secret | config-doc | setup |
                           control (rh-control) | firewall (rh-firewall) | client-sign | client-verify
internal/core/              ── platform core (§1 of the standard), the ONLY implementations ──
  config/   CORE-1          typed env config, validated at boot, documented keys
  secrets/  CORE-2          data-encryption key, AES-GCM seal/open, guac JSON key
  logx/     CORE-3          slog JSON in the OTel log data model, redaction, ring buffer, runtime level
  audit/    CORE-4          record(ctx, event, outcome, attrs) → log + append-only hash-chained audit
  authz/    CORE-5          Actor, roles, Can(actor, action, resource) — deny by default
  httpx/    CORE-6          outbound client: timeouts, retry+jitter, circuit breaker, SSRF guard, traceparent
  apierr/   CORE-7          typed errors with stable codes → RFC 9457 problem+json
  store/    CORE-8          Store interface + JSON-file implementation, ETags, atomic persist, backups
  validate/ CORE-9          field validation helpers producing apierr field errors
  jobs/     CORE-10         registry: schedule, single-flight lock, panic recovery, backoff, status for UI
  help/     CORE-16         help registry served to the UI (keys checked by test)
internal/auth/              provider registry (Entra, Google, Apple, Facebook, GitHub, OIDC) | trusted proxy | dev; identities, sessions, CSRF
internal/tunnel/            embedded SSH server: device auth, forward policy, port allocator, presence, kick, metrics
internal/guac/              JSON-auth sealer, Guacamole REST client, integration checks, connect URL builder
internal/svcproxy/          web pages on devices: one-time links, per-host sign-ins, reverse proxy through the tunnel (ADR-0020)
                            (terminal access, ADR-0020 §4: the `<user ID>+jump` login is internal/tunnel/jump.go, its checks internal/device/jump.go)
internal/enroll/            enrollment codes, script rendering (sh / ps1), redeem
internal/device/            device service: CRUD, services, credentials (sealed), probes
                           moving saved logins to a machine's new entry (loginmove.go, ADR-0017)
internal/connections/       connection history: records per device, server running times, timelines and uptime (ADR-0016)
internal/presence/          device came online / went offline notices for devices that ask for them
internal/health/            device health: inventory parsing, health and posture rules, fleet summary (ADR-0010)
internal/posture/           security posture reports, policy and the at-risk (quarantine) state machine (ADR-0015)
internal/secscan/           security scan reports: checks, approved tools, levels, parsing, comparison (ADR-0025)
internal/tasks/             device tasks: catalog, schedules, runs, the broker for task-fetch over the tunnel (ADR-0007)
internal/clientsign/        signing and checking a client version (`client-sign`, `client-verify`; ADR-0013)
internal/clientupdate/      which signed client version a catalog device is offered (ADR-0013)
internal/sshca/             per-device SSH CA and short-lived certificates for passkey sign-in (ADR-0012)
internal/webauthn/          passkey registration and assertion checks, standard library only (ADR-0009)
internal/stepup/            which actions need a passkey, challenges, and the step-up policy (ADR-0009)
internal/integrity/         integrity signals (audit, log, metric) and the keyed configuration fingerprint (ADR-0018)
internal/notify/            email and push/chat channels, per-event mails, budgets and the security digest (ADR-0008)
internal/firewall/          rh-firewall (nftables), its client, the allowlist and knock service (ADR-0006)
internal/geo/               IP location from DB-IP Lite, downloaded monthly, read locally (ADR-0014)
internal/geoblock/          country rules for the console, the tunnel and knocks (ADR-0014)
internal/control/           rh-control: start, stop, restart and logs of labeled containers (ADR-0004)
internal/services/          the Services screen: one card per part of the bundle
internal/api/               HTTP handlers (/api/v1), middleware (request id, logging, authz, rate limit, CSRF)
internal/web/               server assembly, security headers, static UI, Guacamole reverse proxy
internal/setup/             first-run wizard (`remotehound setup`): questions → .env + bundle files, checked by config.Load
web/ui/                     the SPA (vanilla ES modules, no build step), generated tokens.css, icons
client/                     bootstrap.sh, bootstrap.ps1 (templates rendered by internal/enroll)
deploy/                     compose.yml, Caddyfile, .env.example, vector.toml (embedded for setup), install.sh
docs/                       this file, ADRs, threat model, runbook, SLOs, observability, user docs
```

**Shared-seam table (§1 "This repo" column)** — enforced by semgrep (`.semgrep/standard/`) and
`ci/guards.sh`:

| Core | Module | Banned elsewhere |
|---|---|---|
| CORE-1 Config | `internal/core/config` | `os.Getenv`, `os.LookupEnv` |
| CORE-2 Secrets | `internal/core/secrets` | reading key files / env secrets directly |
| CORE-3 Logger | `internal/core/logx` | `fmt.Print*`, `log.Print*` outside `cmd/` CLI output |
| CORE-4 Audit | `internal/core/audit` | writing audit lines directly |
| CORE-5 AuthZ | `internal/core/authz` | role string comparisons in handlers |
| CORE-6 Outbound HTTP | `internal/core/httpx` | `http.Get`, `http.DefaultClient`, `&http.Client{}` |
| CORE-7 Errors | `internal/core/apierr` | `http.Error` with free text |
| CORE-8 Persistence | `internal/core/store` | `os.WriteFile` of state outside store |
| CORE-9 Validation | `internal/core/validate` | ad-hoc field checks in handlers |
| CORE-10 Jobs | `internal/core/jobs` | bare `go func()` loops / `time.Ticker` outside jobs and tunnel |
| CORE-11 UI primitives | `web/ui/lib/ui.js` (grid, page chrome, states) | hand-rolled tables |
| CORE-12 Data fetch | `web/ui/lib/api.js` | `fetch(` anywhere else in the UI |
| CORE-13 Tokens/icons | `design/` → `web/ui/tokens.css`, `web/ui/lib/icons.js` | raw hex, inline SVG outside the registry |
| CORE-14 Notifications | `internal/notify` (SMTP + channels, budgets, digest) | sending mail or channel messages anywhere else |
| CORE-15 Flags | settings `features.*` in the store | `if env == "prod"` branches |
| CORE-16 Help | `web/ui/help/registry.json` + `docs/user/` | help text in screen code |

## 5. Data model

All records carry `id` (opaque, prefixed), `created_at`, `updated_at` (RFC 3339 UTC) and `etag`.

| Collection | Key fields | Notes |
|---|---|---|
| `devices` (`dev_…`) | `name`, `group_id`, `os`, `hostname`, `status` (`pending`/`active`/`disabled`), `transport` (`ssh-r`), `key_fingerprint`, `public_key`, `services[]`, `client_version`, `last_seen_at`, `last_ip`, `notes`, `tags[]`, `debug` | `online` is computed from live presence, not stored. |
| `services` (inside device) | `kind` (`ssh`/`rdp`/`vnc`), `remote_port` (port on the device, e.g. 3389), `internal_port` (server-assigned), `username`, `credential_sealed`, `options` (e.g. RDP `security`, allow-listed), RDP only: `cert_mode` (""/verify/ignore, admin-only) and `cert_fingerprint` (pinned SHA-256) | `credential_sealed` is AES-GCM ciphertext; the API never returns it. |
| `enrollments` (`enr_…`) | `code_hash` (SHA-256), `code_hint` (last 2 chars), `name`, `group_id`, `expires_at`, `used_at`, `device_id`, `created_by` | The plain code is shown once at creation. |
| `groups` (`grp_…`) | `name`, `description`, `color` (domain token name) | Device scoping for operators/viewers. |
| `users` (`usr_…`) | `subject` (IdP `sub` or proxy identity), `email`, `display_name`, `role` (`admin`/`operator`/`viewer`), `group_ids[]`, `disabled`, `last_login_at` | Admin sees all groups. |
| `sessions` (`ses_…`) | `device_id`, `service`, `user_id`, `started_at`, `ended_at`, `bytes_in`, `bytes_out`, `client_address`, `recording` | Derived from tunnel-listener connections — so it is true even if the browser lies. **Live sessions only:** a session that ends moves to the history file (below). |
| `credentials` | per user, device and service: `credential_sealed` (AAD `cred/<user>/<device>/<kind>`) | Each person's own saved login; moved only on request (ADR-0017). |
| `passkeys`, `step_up_recoveries` | WebAuthn credential ID, public key, sign count, owner | ADR-0009. Recovery values are stored hashed and work once. |
| `firewall_entries`, `knock_credentials`, `knock_openings`, `firewall_bans` | allowlist entries; knock keys (sealed) with their last and recently known addresses; addresses a knock opened, until they expire; temporary bans | ADR-0006. |
| `notify_channels` | push/chat channels: kind, categories, URL and token sealed | ADR-0008. |
| `task_schedules`, `task_runs`, `task_scripts`, `task_sets` | catalog or custom task, targets, schedule; one run per occurrence × device | ADR-0007. |
| `client_rollouts` (`rol_…`) | one signed client version going out by itself: phase, soak start, batch, pause, and each device it started an update on (wave, state) | ADR-0023. At most 10; each wave is a `task_schedules` entry with `system: client_update`. |
| `device_health`, `device_posture` | the latest inventory and posture report per device, history, at-risk state | ADR-0010, ADR-0015. |
| `device_scans` | the last 5 security scan reports per device | ADR-0025. |
| `provisioning_codes` | hashed reusable code, OS, group, maximum uses, expiry, task-level cap | ADR-0011. |
| `settings` (singleton) | see §8 | ETag-protected; every change is audited. |
| `sign_ins` | the sign-in ledger: hashed session ID → user, issued at; per-user eviction marks | ADR-0018. Newest 50 sessions per user; pruned past the absolute session limit. |
| `last_start` | version and keyed per-setting fingerprints of the previous start | ADR-0018. Compared at start; names only in the audit record, never values. |
| connection history (blob store `connections/`) | per device: connected, closed, why, address; the server's own running times | ADR-0016. Beside `state.json`, not in it; kept 90 days by default. |
| IP location (blob store `geo/`) | DB-IP Lite country/ASN (and optional city) databases | ADR-0014. Downloaded monthly once turned on. |
| audit (append-only file) | OTel-shaped record + `prev_hash`, `hash` | Hash chain verified by the `audit-verify` job. |
| history (`history.jsonl`, append-only) | one JSON line per finished record: `k` (kind, `session`; `anchor` after retention emptied it), `id`, `t` (end time, what retention counts from), `d` (the record as it was in the state), `p` (the previous line's MAC), `m` (HMAC-SHA256 of the record, `p` included, with the session key under the purpose `history`) | Ended sessions, kept `session_retention_days` (default 90) by the `retention` job. `internal/core/store` (history.go), own lock: appends, reads and pruning never take the state lock. See below. |

**State file and history.** `state.json` holds live state only and is written compact (no indentation);
it is rewritten on every change, so what only grows lives beside it. When an `Update` ends a session
(sets `ended_at`), the store appends the session to `history.jsonl` and fsyncs it *before* writing the
state without it, so a session is always in one of the two and a crash in between leaves it in both;
the next start (and, after a failed state write, the next `Update`) drops it from the state without
appending it again. The one-time upgrade is the same step at start: ended sessions in an older
`state.json` are appended once (those already in the history are not), and the state is written by
`SetMAC` at start. Readers stream the history with bounded memory: the sessions list reads it twice
(count and page token, then only the page's sessions), the overview and the unclaimed-session check
read it backward and stop at the first record older than they need. A torn last line is cut off at
start. **Tamper evidence** (ADR-0018, as for `state.json`): each line's MAC is keyed with the session key
and covers the previous line's MAC, and every state write records the newest MAC as `history_head` in
`state.json`, which is checksummed itself; retention records the start (`history_start`: the previous MAC
the first line must carry). So an edited, forged, moved or removed line breaks the chain, and cutting off
the newest or the oldest lines disagrees with the ends. A prune writes its new start as
`history_start_next` before its rename and makes it `history_start` after; either is accepted, and the next
start completes a prune a crash interrupted; a prune first makes final a pending start the file already
begins at, so it never overwrites it. `history_start_known` tells "never pruned" from "never recorded" (a
state from before the start was recorded, or from an older version): a start recorded without the marker
is known and kept (the marker is added); only when none of `history_start`, `history_start_next` and the
marker is there is the start taken from the first line, once, when that line checks out. Retention checks every line it drops (MAC and chain from the
start) and writes an anchor only after the last line this process wrote; otherwise it changes nothing and
fails (`ErrHistoryBroken`), and the integrity check reports the file. Checks go on past every problem, and
a finding is reported again when its problems change: each bad line counts by its number and content (so
editing it again counts), all of them count (not only the 20 listed), and the file's end only through a
problem with the end, so records appended after a report do not repeat it. A file none of whose lines
checks out (the key was rotated), or one that is gone, starts a new chain from reset ends (`history_head`,
`history_start`, `history_start_next` all empty); an unverifiable one is first moved aside as
`history.jsonl.unverified-<time>`. The reset ends are written at `SetMAC` (after `VerifyMAC`); after a start that
stopped before that, the next one simply finds the history gone against the old ends and reports it once
more (one extra alert), then resets. A moved-aside file is never read to decide anything: its contents
are not authenticated, and a forged one could otherwise reset the ends. If records were appended to the
new file before such a stop, the old ends keep reporting it at each start until an operator moves that
file aside too. Past
an unreadable line the next readable line is bound into the finding, so removing lines after the damage
is reported again; an unreadable *last* line has no next line yet, so the first append after it causes one
extra report. Retention deletes such files after the session retention. Open verifies the whole file against the head
before appending anything (lines after the head are a crash between the two writes and are accepted);
the `state-integrity` job verifies it every minute against what this process wrote. A failure is
`integrity.state_changed` (`when` `history_stopped` / `history_running`). Readers skip any line whose MAC
does not match (`store.history_corrupt`), so a forged record never reaches the Sessions screen or the
unclaimed-session, join and share checks. A record is never changed, so a share taken away after the
session ended (removed by the owner, or by `EndUserAccess` / `EndDeviceAccessLost`) is kept in the live
state as `share_revocations` (session and grantee, until the share would have expired, at most
`model.ShareTTLMax`) and dropped from every ended session read from the history (the Sessions list and the
single-session lookups). The file-transfer audit (`session.file_transfer`) finds a connection's device in
the state, then in the history newest first. Pruning works like the audit log's: it drops only the leading
run of old records (the first kept line's previous MAC is then accepted as it is) by filtering a snapshot
of the file outside the lock, then copies what was appended meanwhile and renames under it; when it drops
every record it writes an `anchor` line so the chain and the head go on. Damaged lines end the run: they
stay as evidence. An older binary reads the new
`state.json` (same schema, same `sessions` key) but does not read the history: after a rollback the
sessions list shows only what ended under it; nothing is lost, and going forward again moves those.

## 6. Flows

### 6.1 Enrollment (what the person at the device does)

```
operator UI ── POST /api/v1/enrollments {name, group}  ──► code "k7q2mx" (shown once, 15 min, single use)
                                                            command: curl -sL rh.example.com/e/k7q2mx | sh
person types command
  GET /e/k7q2mx            (User-Agent picks sh vs ps1; code is checked but NOT consumed)
  script stage 1  detect OS, admin rights, local services (22, 3389, 5900)
  script stage 2  ssh-keygen -t ed25519 (private key never leaves the device)
  script stage 3  POST /api/v1/enroll {code, public_key, hostname, os, services}   ← code consumed here
                  ← {device_id, ssh_host, ssh_port, known_hosts_line, forwards[]}
  script stage 4  enable built-in services (needs admin; skipped with a message if not)
  script stage 5  write tunnel watchdog + supervisor unit; start it
  script stage 6  wait until the server reports the tunnel online → "Connected as laptop1 ✓"
```

Script-free alternative (§3.8, [CLIENT_PROTOCOL.md §9](specs/CLIENT_PROTOCOL.md)):

```
person types   mkdir … && echo '<known_hosts line>' > ~/.remotehound/<host>-<port>/known_hosts && \
               ssh -o StrictHostKeyChecking=yes … -R 3389:localhost:3389 k7q2mx@rh.example.com hello v1 os=… host=…
tunnel server  username is a code → wrong-code limiter → none (attended) / ed25519 publickey (persistent)
               -R requests held · hello → code consumed + device created (transport ssh-attended | ssh-manual)
               → held forwards bound → "connected as …, connection code 4F7K" in the person's terminal
```

### 6.2 The tunnel (what runs forever on the device)

```
ssh -T -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -o ServerAliveCountMax=3 \
    -o StrictHostKeyChecking=yes -o UserKnownHostsFile=<dir>/known_hosts -i <dir>/id_ed25519 \
    -R 3389:localhost:3389 -R 22:localhost:22 -p 2222 dev_xxx@rh.example.com  agent v1 <facts>
```
- The remote command `agent v1 os=… ver=… services=…` lets the server update facts on every connect.
- The client's last 50 log lines are piped on **stdin**; the server keeps them as the device's log tail
  (centralized client logging over the same authenticated channel).
- The server keeps the session channel open and writes control lines (`ok`, `reconnect`, `revoked`).
- A new connection for a device replaces the old one (half-open sessions after a network change heal
  themselves).

### 6.3 Opening a session (operator)

```
UI "Connect RDP" ─► POST /api/v1/devices/{id}/connect {service:"rdp"}
   authz.Can(actor, device.connect, device)        (group-scoped; viewer is denied)
   device online? service has an internal port?    (else 409 DEVICE_OFFLINE with help)
   guac.Seal({username: actor, expires: now+60s, connections: {"laptop1 · RDP": {rdp, hostname: remotehound,
              port: 20017, recording…}}})
   audit: session.open (success|denied|failure)
 ◄─ {url: "/guacamole/?data=<sealed>#/client/<b64(name\0c\0json)>"}
UI opens the URL in a new tab (or full-screen on mobile). Guacamole redeems the data, guacd connects to
remotehound:20017, which opens a `forwarded-tcpip` channel to the device → localhost:3389.
```

### 6.4 Multi-user sessions

- **Ownership.** A session belongs to the user whose click minted its token (matched at the tunnel, so it
  is true even if a browser lies). Each user saves **their own login** per device service (Profile → Saved
  logins, sealed with AAD `cred/<user>/<device>/<service>`), so Connect opens *their* OS session. The device's
  admin-set shared login is a fallback; with neither, Guacamole prompts.
- **Sharing is invite-only.** Each connection is minted with a Guacamole connection `id`. The owner shares a
  live session with a user for 5–480 minutes as **view** (read-only) or **control**; the grantee's Join mints a
  token whose single connection is `{"join": <id>}` — it carries no credentials.
- **Admins see and end, never join.** `authz.CanJoinSession` is ownership + live share only — no role
  bypasses it. `session.read_all` (admin) shows every session's metadata; admins (and owners) can end any
  session at the tunnel, audited with `by_admin`. Grantees can neither re-share nor end.
- **Same box, many users:** SSH and Linux xrdp/GNOME remote-login give each OS user their own session;
  Windows client editions allow one interactive session (a second login takes over); macOS Screen Sharing
  and VNC show the shared console.

### 6.5 Sign-in providers
`internal/auth` is a provider registry (Entra, Google, Apple, Facebook, GitHub, generic OIDC — any mix).
OIDC providers are verified by ID token (pinned RS256/ES256, JWKS, iss/aud/azp/exp/nonce, PKCE); OAuth-only
providers by their user API over TLS. Users may link several identities; matching is by
`provider:subject`, and only a *verified* email binds a first sign-in to a pre-authorized user. Setup:
[AUTH_PROVIDERS.md](AUTH_PROVIDERS.md).

## 7. Self-healing and recovery

| Layer | Failure | What heals it |
|---|---|---|
| Client tunnel | network drop, sleep/wake, server restart | `ServerAliveInterval` detects; watchdog loop reconnects with exponential backoff + jitter (2 s → 5 min, reset after 60 s stable). |
| Client process | watchdog killed, crash, reboot | Supervisor: systemd `Restart=always` / launchd `KeepAlive` / Scheduled Task at startup + every 5 min (`IgnoreNew`). |
| Client config | server moved / host key rotated | Server sends `reconnect`; `revoked` makes the watchdog stop and remove its unit. Re-running the bootstrap with a new code is always safe (idempotent). |
| Half-open SSH | NAT dropped the flow silently | Server keepalive every 30 s; 3 misses → close; a new login for the same device replaces the old session. |
| Port listener | port taken | Allocator skips busy ports and records the new one; the next connect uses it (connections are minted per click, so nothing stale exists in Guacamole). |
| Guacamole / guacd down | crash, OOM | Compose `restart: unless-stopped` + healthchecks; `guac-health` job probes every 30 s behind a circuit breaker; UI shows "Guacamole degraded" instead of failing per click. |
| RemoteHound crash | panic in a job or handler | Panics are recovered per request and per job run (logged as `ERROR`, job backs off); compose restarts the process; devices reconnect on their own. |
| State file | corrupt / partial write | Writes are temp-file + fsync + rename; `state.json.bak` is the last good copy (a hard link to the previous file, made before the rename, so it costs no second write; copied where links are not supported); boot falls back to the newest valid backup and raises a banner (and `integrity.state_changed`). A keyed checksum (`state.json.mac`) is checked at start, and the file on disk against the last write every minute (ADR-0018). Daily snapshot job keeps 7; it counts, deletes and recovers from only the dated names it writes itself (`snapshots/state-<date>T<time>Z.json`). |
| Audit chain | tampered / truncated | `audit-verify` job recomputes the chain and reports the first bad record. |
| History file | torn last line / damaged line | A torn last line (a crash in a write, never acknowledged) is cut off at start (`store.history_torn`); damaged, forged, moved or removed lines and a cut-off end are an integrity signal (`integrity.state_changed`, `when` `history_*`), at start and every minute; readers skip lines that fail their MAC. |

## 8. Runtime settings (UI-managed)

`public_url`, `ssh_public_host`, `ssh_public_port`, `enrollment_ttl_minutes` (default 15),
`connect_token_ttl_seconds` (60), `recording.enabled`, `recording.retention_days` (30),
`recording.max_gb` (3), `log_level` (`info`), `session.idle_minutes` (30), `session.absolute_hours` (12),
`roles.claim` (e.g. `groups`) + `roles.map` (claim value → role), `default_group_id`,
`features.vnc_enabled`, `features.client_logs`, `retention.audit_days` (365), `retention.sessions_days` (90).

Later features added their own sections to the same singleton: connection history retention (90 days),
host firewall and automatic bans, device tasks, client updates, device health, security posture,
location and rate limits, IP location, online/offline notices and step-up confirmation. The full list,
with defaults and limits, is the `Settings` schema in [api/openapi.yaml](../api/openapi.yaml); what each
one does is in the user guide's [Settings](user/settings.md) page.

## 9. Observability and debugging

- **One logger** (`logx`): JSON on stdout in the OTel log data model (LOG-1), redacted at the logger
  (LOG-4), `event.name` on every record, `trace_id`/`span_id` from W3C `traceparent`, `app.request.id`
  echoed as `X-Request-Id`.
- **One audit call** (`audit.Record`) for every state change and privileged read (LOG-5/6). Producer ×
  sink table in [OBSERVABILITY.md](OBSERVABILITY.md).
- **Centralized**: RemoteHound logs (ring buffer + stdout), **client logs** (piped over the tunnel),
  **bundle logs** (guacamole/guacd/caddy via the optional `vector` profile) — all searchable in the
  **Logs** screen with level / event / device / request-id filters and a live tail (SSE).
- **Debug screen** (admin): build + runtime stats, live tunnels with bytes and channel counts, job table
  with *Run now*, per-device debug logging toggle, service probe (TCP + protocol banner: `SSH-2.0`,
  `RFB 003.00x`, RDP X.224 confirm), runtime log level, and a **redacted diagnostics bundle** download.
- **Services screen** (admin): one card per part — RemoteHound, tunnel server, store, Guacamole, guacd —
  with status, version, ports (public/internal), and the last hour's warnings/errors from the log ring
  and, with rh-control, from container output. The read-only Guacamole configuration lives here too
  (no Guacamole admin UI exists: JSON auth, no user database).
- **Container control (optional, ADR-0004)**: `remotehound control` runs as a separate **rh-control**
  container holding the Docker socket, reachable only by remotehound with a shared token; it can
  start/stop/restart and tail logs of **labeled** containers only, and never returns their environment.
  RemoteHound authorizes (admin), audits, and can only restart itself.
- **Host firewall (optional, ADR-0006)**: `remotehound firewall` runs as **rh-firewall** (compose
  profile `firewall`): applies the allowlist and knock openings to its own nftables table, listens for
  knocks on a UDP range, and reports applied state and knock results back for the **Firewall** screen.
- **Metrics**: Prometheus text on the internal listener (`127.0.0.1:9090/metrics`, loopback only): request duration histogram,
  tunnels online, bytes, job `last_success_timestamp`, guac probe state. `pprof` only when
  `RH_DEBUG_PPROF=true`, internal listener only.

## 10. Security summary (full model: [THREAT_MODEL.md](THREAT_MODEL.md))

- Operators authenticate with **any mix of providers** (Entra ID, Google, Apple, Facebook, GitHub, any OIDC —
  MFA is the IdP's job) or a **trusted authenticating proxy**. No local passwords exist.
- Sessions are private to their owner; joining needs the owner's invitation; admins can end but not join.
- Devices authenticate with an **ed25519 key generated on the device**; the server stores only the public key.
- Enrollment codes: 6 chars from a 31-letter unambiguous alphabet (887 M), CSPRNG, stored hashed,
  single use, 15 min, rate-limited per IP.
- The SSH server accepts **only** `tcpip-forward` for the device's declared services and a session
  channel for the `agent` command. No shell, no exec of anything else, no local forwards, no agent/X11 forwarding.
- Tunnel listeners bind on the internal `guac` network only — a device's desktop is reachable only by guacd.
- Connect tokens live 60 s, carry one connection, and are scoped to the requesting user.
- Every connect, enroll, revoke, setting change and debug action is audited with actor + role + IP.
- Dangerous actions can require a **passkey** (step-up, ADR-0009); a few always do (clearing a device
  at risk, Connect anyway, SSH sign-in with a passkey).
- A device whose own protection reports a threat is **at risk** and refuses new sessions (ADR-0015).
- Optional **country rules** and per-address limits, in RemoteHound and in the host firewall (ADR-0014);
  knocks reopen a device's changed address without widening what its key can do (ADR-0006).
- Saved logins never move between device entries by themselves (ADR-0017).
- Forged sessions and connect links, edits to the state file or audit log, connections nobody asked for and
  restarts with changes raise **integrity emails** that cannot be turned off (ADR-0018). Root on the host
  is caught from outside it (RUNBOOK, "If the server is compromised").

## 11. Optional client (later)

`transport: agent` devices will use a small signed binary (Go) that keeps one outbound TLS/WebSocket
connection and can also stream its own screen (for Windows Home and Macs without Screen Sharing). It
plugs in at `internal/tunnel` behind the same `PortAllocator` and presence API; enrollment, Guacamole
connect, sessions and the UI do not change.
