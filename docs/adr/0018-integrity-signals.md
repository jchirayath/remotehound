# ADR-0018 — Integrity signals: noticing that the server's secrets or files are being misused

Status: accepted (2026-12-14)

## Context
RemoteHound is the root of trust for every enrolled machine. Whoever has root on its host, or a copy of
`RH_GUAC_JSON_SECRET` or `RH_SECRET_KEY`, can reach any device without RemoteHound's permission checks: mint
Guacamole connections, forge a signed-in session, read saved logins, or edit `state.json` (THREAT_MODEL, the
secrets table and E3). The design limits who can get there but did not notice anyone who did. Several of these
misuses leave marks RemoteHound can see, because only RemoteHound should ever do the thing in question:

1. Every remote-desktop connection starts with someone's **Connect**. A tunnel listener connection with no
   Connect behind it was recorded silently, without an owner.
2. Every connect link the Guacamole gate sees was minted by this server run. One that opens with the JSON key but
   was never minted means someone else holds the key. The gate already refused it; it was only counted in the
   security digest.
3. Session cookies are self-contained: a correct signature was enough. A cookie forged with `RH_SECRET_KEY` was
   indistinguishable from a real one.
4. Only RemoteHound writes `state.json`, and it keeps the state in memory.
5. The audit chain check found edits, but only logged them.
6. A restart with another version or configuration went unremarked.

## Decision
RemoteHound raises an **integrity signal** for each of these. A signal is one audit record
(`integrity.*`, outcome `failure`, or `success` for a restart), a `WARN` or `ERROR` log line and a metric
(`remotehound_integrity_signals_total{signal}`), and an **instant e-mail** in the new `integrity` category:

- **Not optional.** Admins cannot opt out of it on their Profile (a stolen admin session must not be able to
  silence it), and channels that take every category get it. It has its own budget, 10 an hour (beyond: the
  digest), so other alerts cannot crowd it out and it cannot crowd them out.

The signals:

| Signal | When | What it suggests |
|---|---|---|
| `integrity.session_unclaimed` | (At most 5 an hour per device and service; the rest are counted in the next.) A tunnel listener connection with no Connect click pending, **and** either it comes from an address other than guacd's, or nobody had a session on that device and service in the previous 12 hours | A Guacamole connection minted outside RemoteHound (the JSON key), or something else on the internal network. The time window keeps Guacamole's own reconnects (which carry no click) quiet; betty had 20 such ownerless reconnects in three weeks, all within minutes of a real session. |
| `integrity.guac_link_forged` | A connect link reaches the gate that opens with the JSON key, has not expired, and was not minted by this server run (not one expiring within 10 minutes, the longest link lifetime Settings allow, of a restart, when a link minted before it may still arrive; not a join link whose session has since ended) | Someone has `RH_GUAC_JSON_SECRET`. The link is refused, as before. |
| `integrity.session_forged` | A correctly signed session cookie issued after the **sign-in ledger** started whose session was never issued | Someone has `RH_SECRET_KEY`. The cookie is refused. |
| `integrity.state_changed` | `state.json` differs from what RemoteHound last wrote (checked every minute); or at start its keyed checksum (`state.json.mac`) does not match, is missing although an earlier start wrote one, or RemoteHound had to start from a backup | Someone edited the state, for example to add an admin, or removed the checksum to hide an edit. After `RH_SECRET_KEY` is rotated the keyed checksum cannot match, so it is raised then too, with a hint (`key_changed`) when every setting fingerprint differs. Only a hint: those fingerprints live in the same file, so they never silence it. While running, RemoteHound keeps its own copy and overwrites the file at its next change; the edited file is kept as `state.json.changed-<time>` for inspection (the newest 3). |
| `integrity.audit_broken` | The 6-hourly audit chain check fails | A record was edited or removed. |
| `integrity.restart_changed` | RemoteHound starts with another version, or with environment values that differ from its last start (names only, never values; the settings plus the proxy and certificate variables Go reads itself, such as `HTTPS_PROXY` and `SSL_CERT_FILE`); or it finds users but no record of an earlier start (`first_start`) | A deploy, or someone changing the program or its configuration. Expected after every deploy, and once on the first start of a version with these checks; worth a look when nobody deployed. |

**The sign-in ledger** (signal 3) records a hash of each session ID RemoteHound issues, with the user and issue
time, and a cookie passes only when all three match: a person can read their own session ID, so a key holder
could otherwise re-sign it for an admin. Entries are kept for the longest session Settings allow (168 hours, plus
one), so raising the limit never makes a live session unknown. Each user keeps their newest 50 sessions; a 51st ends that
user's oldest (its cookie is refused, but not signaled as forged: the ledger remembers the newest issue time it
dropped per user). There is no overall cap: only existing users sign in, so the ledger holds at most 50 per
user, and no account can fill it to push out, or lock out, anyone else. A cookie issued before the ledger started (the first start
of this version, or after a rollback dropped the ledger) is accepted for 24 hours, so nobody is signed out by the
upgrade, and then refused: such a cookie cannot be told from a backdated forgery. A start that finds the state
restored, recovered from a backup or changed sets a **restore mark**: sessions issued before it that the ledger
lacks were lost with the restore, and are refused without a signal. Ledger times in the future (only an edit puts them
there; a `Since` years ahead would let every forged cookie pass as "from before the ledger") are reset to now at
start and reported as `integrity.state_changed` (`future_times`). Proxy mode has no cookies and no ledger.

**What an intruder with file access could remove.** The checksum lives beside `state.json` and the last-start
record inside it, so whoever can edit the file can delete both. Neither may vanish quietly: a missing checksum
after a start that wrote one, a start from a backup, and a start that finds users but no start record are each
signaled. A cookie claiming an issue time at or before a user's eviction mark is refused without a signal; it
gains nothing.

**Keys.** The state checksum and the configuration fingerprints are HMAC-SHA256 under a key derived from the
session key with its own purpose label (like the CSRF token), so neither can be recomputed without the server's
secret, and a fingerprint never reveals a value.

## What this does not do
- **It does not stop root.** Root on the host can stop RemoteHound, change its program, delete the e-mail
  settings or read the secrets and act from elsewhere. These signals catch a **leaked secret used from outside**,
  a **careless intruder**, and edits made while RemoteHound runs. Signals that survive a root compromise must
  come from outside the host: the host's own monitoring and the cloud provider's activity log (the operator's
  runbook, "If the server is compromised").
- Reconnects inside the 12-hour window, or a forged connection to a device someone used today, are not flagged by
  signal 1; signal 2 covers forged links that come through the proxy.
- Secret **files** (`*_FILE`) are fingerprinted by path; their contents are covered only where RemoteHound
  derives keys from them (the session and Guacamole keys).

## Alternatives
- **Refuse ownerless listener connections.** Breaks Guacamole's reconnects; and an attacker with the JSON key
  inside the network could time a click anyway.
- **Server-side sessions instead of signed cookies.** A larger change; the ledger gives the same detection and
  refusal for forged cookies with one map in the state.
- **A host agent in RemoteHound's image.** It would run with RemoteHound's privileges, which root can take
  away; host monitoring belongs to the host.

## Consequences
- One e-mail after every deploy (`integrity.restart_changed`).
- `state.json.mac` sits beside `state.json`; restoring a backup by hand raises `integrity.state_changed` at the
  next start (expected; the e-mail says so).
- An older binary drops the ledger and the last-start record on its next write; the next upgrade starts both
  afresh (no forged-session alarms, one restart e-mail).
