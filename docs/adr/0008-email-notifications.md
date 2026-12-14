# ADR-0008 — E-mail notifications to admins

Status: accepted (2026-11-29)

## Context
Admins want to know when something changes access to their machines — a new device joins, the host
firewall's allowlist changes, a knock opens an address — and when someone is probing: forged or
replayed knocks, port sprays, wrong enrollment codes, failed sign-ins, floods against the tunnel port.
The audit log already records every state change, but nobody reads it continuously.

Constraints: one external Go module (x/crypto) — so `net/smtp` from the standard library; e-mail must
never become a flood amplifier (most of the security signals are free for an attacker to trigger);
notifications must not slow down or break the request that caused them.

## Decision
- **Source:** the audit log gets one subscriber (`audit.Log.Subscribe`), called after each record is
  written. The notifier only queues or counts there (it may run under the audit lock, possibly inside a
  store transaction, so it never reads the store — device names and links are filled at send time).
  Traffic that is deliberately *not* audited (junk knocks) reaches the digest as counters from the
  firewall service; blocked-packet counts come from the helper's status.
- **Instant e-mails** (category `devices`, `firewall`): `enrollment.redeem` and `device.create`
  successes; `firewall.entry_create/update`, `firewall.knock_create` (not a device's own auto credential, which its enrollment mail covers); `firewall.knock_open` only from a
  new address (`known_addr: false`: no knock command and no device came from it before, IPv6 by /64; kept in the
  state since 2026-12-14, before that once per (credential, address) per 6 h); `device.new_address` (category `devices`, below). At most **20 per
  hour** in total; beyond that, events are folded into the next digest as counts. Sent by job
  `notify-send` every 10 s. Firewall e-mails name whose entry or knock it is (2026-12-01): the
  device by name, OS and group, else the group, else the entry's or command's label; a knock
  e-mail also says whether it was the device's automatic knock and the previous address, and its
  button opens the device's Firewall tab. Names are looked up at send time (never under the
  audit lock); one deleted since shows as its ID marked "no longer exists".
- **Added passkey** (added 2026-12-03, ADR-0012): `passkey.register` (category `security`) is an instant
  e-mail to admins **and to the passkey's owner**, who cannot opt out and need not be an admin. Each
  account has its own budget of 20 an hour and the queue cap does not apply, so neither other events nor
  another account's passkeys can keep it from being sent.
- **Passkey sign-in turned on** (added 2026-12-03, ADR-0012): `device.login_enable` (category `devices`).
  Devices trigger it, so it has its own budget: 3 an hour per device and 20 in total, the rest in the digest.
- **New device address** (added 2026-11-29): each device keeps its last 20 addresses
  (`Device.seen_addrs`: address, first/last seen, tunnel logins, enrolled-from flag) inside its own
  record, so the history is written in the same single-writer store transaction as the presence
  update (ADR-0003) and goes away with the device. IPv6 is matched per /64 (privacy addresses rotate
  inside it). A tunnel login from an address not in the history, by a device that has logged in
  before, is audited `device.new_address` once; the enrollment address is seeded at redeem and the
  first login after enrollment never alerts. Devices from before the history existed are seeded with
  their `last_ip`. An address dropped from the full history alerts again if it returns.
- **Security digest** (category `security`): job `notify-digest` every 15 min builds a summary of
  denied/failed audit events (refused knocks, wrong codes, failed/refused sign-ins, authz denials,
  CSRF, Guacamole link misuse, and automatic firewall bans — any ban makes the digest worth sending) with counts and top sources, plus junk/miss/throttled knock counters
  and blocked-packet growth per profile. It is sent **only when a threshold is crossed** (any refused
  knock, wrong-port or throttled knock traffic, ≥ 10 junk knocks, ≥ 5 wrong codes, ≥ 3 failed sign-ins,
  ≥ 500 blocked packets on a profile, ≥ 20 of any kind, or folded instant events). Background noise
  sends nothing.
- **Recipients:** every enabled admin with an e-mail address, minus the categories they turned off on
  their Profile (`User.NotifyOff`, `PUT /api/v1/me/notifications`, audited `user.notifications`). One
  message per recipient (no shared To/Cc).
- **Transport:** SMTP submission with TLS always required — STARTTLS (refusing a server that does not
  offer it) or implicit TLS on 465; certificate verified; 15 s timeout. `RH_SMTP_HOST/PORT/USER/FROM`
  and `RH_SMTP_PASSWORD(_FILE)`. Headers are refused if they contain CR/LF; subjects are RFC 2047
  encoded; `Auto-Submitted: auto-generated`.
- **Content:** what the audit log says (device name, OS, group, the enrolling address; entry address
  and ports; knock address and expiry) and a link to the console. Never secrets: knock commands,
  passwords and keys are not in any e-mail.
- **Admin tools:** Settings shows status (sent/failed, last error, recipients) and **Send me a test
  e-mail** (`POST /api/v1/notifications/test`, admin, audited `notify.test`).
- The SMTP password is resolved by the notifier (value or file), not by `core/secrets`, which only holds
  the master key and shared tokens today; moving it there is a follow-up.

### Push and chat channels (added 2026-11-29)
- Admins add channels in Settings: **ntfy** (topic URL + optional access token, sent as a bearer
  token; text body, `Title` header) and **incoming webhooks** for Slack (`{"text": …}`), Microsoft
  Teams (MessageCard `{"@type":"MessageCard","summary","title","text"}`) and Discord
  (`{"content": …}`). At most 10; each can be limited to categories (default all).
- **Same events, same limits:** channels are delivery targets inside the existing notifier — the
  instant queue (20/hour) and the digest feed e-mail and channels alike, so a channel adds no new
  amplification. Per-user opt-outs apply to e-mail only (a channel is not a person).
- **Secrets:** the URL and token are credentials. Sealed with `core/secrets` (AES-GCM, AAD
  `notify/<id>/url` and `notify/<id>/token`), never returned by the API (the view has the host only),
  opened only into the notifier's memory. Outbound calls use `core/httpx` with `SecretURLs` (path and
  query never logged; transport errors carry the host, not the URL) and the SSRF guard on — no
  private, loopback, link-local, CGNAT or metadata address, checked after DNS on every send (also on
  redirects — which are not followed at all for channels, so a body or bearer token never goes to
  plain http); the URL must be https, without credentials, and private host names and IP literals are
  refused at save. POST is never retried. Errors shown to admins name the host and HTTP status only.
- `notify-send` / `notify-digest` are always registered (channels can be added at runtime).
- **Admin tools:** Settings → Push and chat notifications: add, remove, **Test**
  (`/api/v1/notifications/channels…`, settings.read/write). Audited `notify.channel_create`,
  `notify.channel_delete`, `notify.channel_test` (outcome; the error text, which never holds the URL).

## Consequences
+ New devices and firewall changes are noticed within seconds; probing shows up within 15 minutes with
  the source addresses, without anyone watching the audit screen.
+ An attacker cannot turn RemoteHound into a mail flood: at most 20 instant e-mails an hour plus four
  digests an hour, whatever happens.
− E-mail content (device names, addresses) sits in admins' mailboxes; admins can opt out per category.
− A mail-server outage loses those e-mails (the audit log keeps everything; failures are counted and
  shown on Settings).
− In-memory queue: a restart drops unsent e-mails and the current digest window.
− Channel messages (device names, addresses) sit with a third party (ntfy.sh, Slack, Microsoft,
  Discord); admins choose the categories per channel.
− A leaked webhook URL lets its holder post into that chat channel (not into RemoteHound); remove and
  re-create the channel with a new URL.

## Addendum (2026-12): device online/offline

A new category, `device_status` ("Device online/offline"), for devices whose alert switches are on
(`notify_online`, `notify_offline`; off by default; set by whoever may edit the device —
`device.update`, so operators on their groups' devices and admins anywhere — with
`PATCH /api/v1/devices/{id}/alerts`). `internal/presence` owns the decision and the timing, fed by
the device service's tunnel hooks; the notice is an audit event (`device.came_online`,
`device.went_offline`) that `OnAudit` queues as an instant e-mail; the digest fold-over, per-admin
opt-outs and per-channel categories apply unchanged.

- **Own budget:** device_status has its own hourly budget (10; beyond it the notices are counted in
  the digest) and never draws on the shared 20. Devices drive this volume and an operator can switch
  alerts on for a whole group, so a few flapping laptops (or a device cycling its key) must not push
  new-device, firewall and knock e-mails into the digest (THREAT_MODEL D3).

- **Debounce:** "went offline" waits `alert_offline_after_minutes` (Setting, default 10) and is
  canceled by a reconnect; "came online" needs the device to have been offline at least
  `alert_online_after_minutes` (default 5); the first connection after enrollment never counts.
- **Cooldown:** one notice per direction per device per 30 minutes, a constant (a noise guard, not a
  policy), persisted on the device (`online_alerted_at`, `offline_alerted_at`) so a restart neither
  resets it nor repeats a notice.
- **Restarts:** for `alert_offline_after_minutes` after a start, reconnects the process has not seen
  go offline are not announced (a deploy drops every tunnel). When that grace period ends, watched
  devices last seen within twice that time before the start, not back, and not already told about,
  get one "went offline" (`after_restart`). Shutdown cancels pending notices. A crash (no clean
  close) can miss a device that never returns, because its last-seen time is its last login.
- **Content:** the device's description (name, OS, host, group — as for the other device e-mails),
  when it went offline, how long it was away, and a link to the device. No address, no user.
- **Formatting:** 🟢 *Online* (`status.success`) and 🔴 *Offline* (`status.danger`).
