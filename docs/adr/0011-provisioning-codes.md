# ADR-0011 — Provisioning codes: reusable, unattended enrollment for build scripts

Status: accepted, implemented (2026-12-01). Builds on ADR-0005 (enrollment), ADR-0007 (task levels) and
ADR-0009 (step-up).
Contract: docs/specs/CLIENT_PROTOCOL.md §1, §1b and §2; `/api/v1/provisioning-codes`, `GET /e` and the
`provisioning_*` fields of `Device` in api/openapi.yaml.

## Context
The VM-on-Demand platform rebuilds machines from templates: an Azure Virtual Desktop session host by a
deploy script (`az vm run-command`), a Linux server by a CustomScript extension. Each rebuild needed a
person to create a single-use, 15-minute enrollment code in the console and paste it into the build, and
left the old machine's entry behind, flagged DUPLICATE_HOST. Build systems already keep secrets (Azure
Key Vault); RemoteHound does not need to know about them.

## Decision
### A separate, reusable code
A **provisioning code** is a new kind of enrollment code with its own record (`state.provisioning_codes`),
not a flag on the one-time `Enrollment`: its lifecycle (uses, months-long expiry, replace) differs, and
one-time codes stay visible to operators while these are admin-only.

- **Format:** `rhp_` + 32 symbols of the one-time code alphabet (`ids.ProvisionCode`). 31³² ≈ 2¹⁵⁸:
  a reusable secret used unattended must resist guessing by itself, not rely on a short life as the
  6-letter code does (THREAT_MODEL S5a). The prefix lets log redaction (`logx`: `rhp_…` anywhere) and
  secret scanners recognize one. Every character is safe in a URL path, an HTTP header and a
  single-quoted sh or PowerShell literal; the path is 36 characters, far below any URL limit.
- **Storage:** HMAC-SHA256 with the enrollment key, like one-time codes; shown once; the last 4 characters
  are shown to the creator only.
- **Choices** (admin, at creation): label (shown in e-mails and on devices), group, machine type —
  required, never "any", because the group/OS pair bounds what a leaked code can do — enrollments allowed
  (1–100, default 10), expiry (1–365 days, default 90), task level (off / catalog) and replace (off by
  default). At most 200 codes exist at once.
- **Who:** admins only (`provisioning.manage`); creating and revoking are step-up actions
  (`provisioning.create`, `provisioning.revoke`), added next to the existing list (the step-up branch adds
  `enrollment.create` for one-time codes; these are separate actions, consistent in naming). Revoking
  deletes the record: the code stops working at once; enrolled devices keep the label.

### Same doors, same limits
The code works wherever a one-time code does for scripts — `GET /e/{code}`, `POST /api/v1/enroll` — so
the existing one-liners and options (`curl …/e/<code> | sh`, `irm …/e/<code> | iex`, `--tasks=`,
`RH_TASKS`) need no change; the scripts only accept the longer shape. It goes through the same per-client
and global wrong-code limits and bans (a wrong or revoked one is a wrong code), and is never accepted as
an SSH login name (typed enrollment stays one-time only).

**Code in a header, not a URL.** A URL lands in proxy and access logs, shell history and `ps`. `GET /e`
reads the code from `X-RemoteHound-Code` and answers exactly like `GET /e/{code}`. The documented
build-script forms read the code from `RH_PROVISION_CODE` and never put it on a command line:
`printf 'X-RemoteHound-Code: %s\n' "$RH_PROVISION_CODE" | curl -fsSL -H @- https://…/e | sh` (`printf`
is a builtin; curl ≥ 7.55 reads headers from stdin) and
`irm -Headers @{ 'X-RemoteHound-Code' = $env:RH_PROVISION_CODE } https://…/e | iex`. A header rather
than a POST body because the scripts are fetched with GET by `curl … | sh` / `irm … | iex` and must stay
one line; the redeem itself already sends the code in a POST body. The bundled Caddy masks the header and
`/e/<code>` in its logs; the server never logs either.

### Use counting
Each successful redeem takes one use inside the store transaction that creates the device (the store
serializes transactions), so two machines racing for the last use cannot both get it (tested with 8
concurrent redeems). A refused redeem (wrong OS, expired, used up, deleted group) takes none.

### Task level: a ceiling, never `custom`
ADR-0007 keeps consent on the device: only root there sets the level. The code's level is therefore
stored as the device's **console limit** (`task_cap` `off` or `catalog`): it can lower what the device
chose, never raise it, and the build script still opts in (`--tasks=catalog`, `$env:RH_TASKS`). The
generated commands include that opt-in when the code allows catalog. `custom` (admin scripts and client
updates as root) is refused by the API: a long-lived secret held by build systems must never be a way to
get arbitrary scripts run as root on machines it enrolls; a device that needs custom gets it from a person
on the device, and an admin lifts its limit.

### Replace: delete, not disable
With replace on, a successful enrollment **deletes** older devices that are the same machine — and only
those that are:
- **offline** (live tunnel presence, checked in the redeem transaction),
- **active** (a device an admin disabled, e.g. while investigating, is kept),
- in the **code's group**,
- the same machine by the DUPLICATE_HOST identity (OS + hostname, ".local" and case ignored, never a
  placeholder hostname), and
- enrolled with **this provisioning code, or one since revoked** (a rotation: create a new code, update
  the secret, revoke the old one).

Each is removed exactly as a manual delete (credentials, firewall entries, knock credentials, health
data; tunnel kicked), audited `device.delete` by the system with reason `replaced by <new id>`, and named
in the redeem's audit record and the new-device e-mail.

*Delete* over *disable*: the old VM is gone for good, its key with it; disabled entries would pile up one
per rebuild, keep raising DUPLICATE_HOST and keep their saved logins. The abuse case — a leaked code
claiming another machine's hostname — is bounded by the conditions above instead: it can never touch an
online device, another group, anything a person enrolled with a one-time code (laptops, the user's Mac),
or what another live provisioning code enrolled (a leaked test-pipeline code cannot delete the production
pool's entries). The last conditions mean a machine moved from one-time codes to a provisioning code
needs its old entry deleted by hand once. The new device inherits nothing (new ID and key; no credentials
or settings), so there is nothing to take over. The online check and the delete are one store
transaction; a tunnel whose login was authenticated just before and registers just after is closed by
the tunnel server, which looks the device up again right after registering a tunnel (a gap that ordinary
deletes had too, closed here for both).

### Noticing misuse
Every enrollment with a provisioning code is audited with the code's ID and label (refused ones too) and
mailed to admins under the existing `devices` category and instant-mail cap: "enrolled with provisioning
code "<label>"", enrollments left, entries replaced. The device page shows "Enrolled with provisioning code
<label>"; the list shows uses left, last use and the last enrolling address.

## Consequences
- Unattended rebuilds need no person and leave no stale entry.
- A leaked code enrolls at most its remaining uses into one group and machine type until revoked or
  expired; keep limits and expiries tight, one code per pipeline (THREAT_MODEL S8, E4).
- Proxies other than the bundled Caddy may log `/e/<code>` or the header; the docs recommend the header
  form and say so.
- No client version change: the scripts only accept a longer code. Older saved scripts never see one.
- Not covered: rotating a code automatically, per-code address restrictions, carrying a replaced device's
  name, tags or saved logins over to its successor.

## Addendum (2026-12-02) — the code is not in the PowerShell script
Found on an AVD host built by the documented commands: the code was in its event logs twice. Windows
PowerShell logs its command line (`Windows PowerShell` log, events 400/403/600), which includes the
*protected* parameters of an Azure run command, and script text it finds suspicious or is told to log
(event 4104), which included the served script with the code in its literal. Interactive users can read
both logs.

- `GET /e` with the header serves the PowerShell script **without** a provisioning code; the script reads
  `$env:RH_PROVISION_CODE`, which the documented command already uses. A build script that kept the code
  under another name now stops with a line saying so (nothing changed, no use taken).
- `GET /e/{code}` still fills it in: the address is in the typed command anyway, and it is for trying a
  code by hand. One-time codes are unchanged: they are normally spent within
  seconds of being logged, and otherwise expire within their short life.
- The script sends the redeem request from a stream: with module logging on (event 4103, off by default)
  PowerShell records text and byte-array parameters, and the request holds the code.
- A connected install now sets `$LASTEXITCODE` to 0, as CLIENT_PROTOCOL §1a says. It was left unset, so
  the documented build script reported a failure after a successful enrollment in a fresh process.
- The guide no longer recommends protected parameters for Windows. It uses custom data (deleted by the first script)
  for a new VM and a one-time key on the machine for a running one.
- Not chosen: giving the machine an identity that can read the code from the vault, since anything running
  on the machine could then read it at any time.

## Addendum (2026-12-01) — keep only the newest N machines

**Context.** AVD session hosts get a new random hostname on every rebuild (`avdh<hex>`), so *replace*
(same group + OS + hostname) never matches: each rebuild leaves an offline entry behind.

**Decision.** A code may have a pool size `keep_newest` (1–100; absent or null = off, the default; chosen
at creation, so step-up gated and audited with `provisioning.create`). After a successful enrollment, inside
the redeem transaction and **after** *replace* (both may be on; what replace removed no longer counts):
- the **pool** is the active devices enrolled with **this same code**, in the code's group and OS, ranked by
  enrollment time with the new device first; a disabled device is neither counted nor deleted;
- of the members beyond the newest N, only those **offline** (live presence; presence unknown deletes
  nothing) and **not active within the last 15 minutes** (`PoolRecentGuard`) are deleted, exactly as a
  manual delete, audited `device.delete` by the system with reason `pool: kept newest N of code <label>`,
  named in the redeem record (`trimmed`, `trimmed_names`, `keep_newest`) and in the new-device e-mail.

*Active* is the latest of the device's enrollment (`CreatedAt`), the last login or logout of its registered
agent tunnel (`LastSeenAt`; install and task logins do not count), when the tunnel server removed its live
tunnel (`GoneAt`, in memory, set in the same critical section that makes it offline, before the
Disconnected hook writes `LastSeenAt` — otherwise a redeem in between would see a host that was up for
days as offline since its last login), and the server's start (`enroll.Service.StartedAt`): after a
restart presence is empty, a crash leaves `LastSeenAt` at the last login, and clients reconnect with up to
~7.5 minutes of backoff, so nothing is trimmed for 15 minutes after a start. Pool membership uses the OS
the device last reported; a device can only leave its code's pool that way, never join another.

*Same code only, not revoked ones* (unlike replace): a pool is defined by its code, and a hostname match
is what made replace safe to extend across a rotation; without it, a new code would sweep up every
offline device the old one ever enrolled. After a rotation, the old code's leftovers are deleted by hand
once. *The 15-minute guard:* a leaked code can enroll N fake machines in seconds and push real pool
members out; the guard keeps a host that is rebooting, or that enrolled moments ago and has not
connected yet, and the e-mail names every deletion. It also means the entry of a host that went away
moments before its replacement enrolled — and any member still online — is trimmed only at a later
enrollment, so the pool may exceed N for a while. Each rebuild still takes a use; the help suggests
generous limits for pools (e.g. 100 uses / 365 days).

**Consequences.** A leaked code with keep newest N can, with N uses, delete every pool member that has
been offline for more than 15 minutes (THREAT_MODEL E5); repaired by the next rebuild or a
re-enrollment. Not covered: trimming without an enrollment (a periodic sweep), a per-code guard time.
