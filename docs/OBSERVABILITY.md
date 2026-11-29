# Observability (LOG-6 producer × sink table)

One logger (`internal/core/logx`, OTel log data model on stdout), one audit call (`audit.Record` → log +
hash-chained `audit.jsonl`), one metrics registry (`/metrics` on the internal listener).

| Producer | Log events | Audit events | Metrics |
|---|---|---|---|
| HTTP layer | `http.request` (one per request), `http.error`, `http.denied`, `http.panic` | `auth.csrf`, `authz.denied` | `http_server_request_duration_seconds` |
| Auth | `auth.providers` | `auth.login` (attr provider), `auth.logout` (attr guacamole_sessions revoked), `auth.identity_link`, `auth.identity_unlink` | — |
| Enrolment | `enrollment.script` | `enrollment.create` (attr mode), `enrollment.redeem` (attr method: script default, `ssh-attended` / `ssh-key` for script-free enrolment, ADR-0005; attr auto_knock: the device's knock credential ID when one was made, or not_stored when the credential table was full), `enrollment.revoke` | `remotehound_enroll_throttled_total{scope=client\|global}` (wrong-code pauses; `global` rising = guessing flood, everyone sees "busy") |
| Tunnel server | `tunnel.open/close/replace/auth/forward/exec/keepalive_lost/port_busy`, `tunnel.enrol` (code login → device, or refused; too many requests before hello), `tunnel.install` (an `<id>+install` login was served the install script, or refused) | `device.connect_tunnel`, `device.service.upsert` (attr source=tunnel: a typed device forwarded a conventional port it had not declared), `device.install` (attr step=fetch: install script served or refused, attr auto_knock when it carries a knock credential, or not_stored; step=promote: the installed watchdog's first `agent v1` made a typed device a script device, or was refused because it never fetched the script) | `remotehound_tunnel_*` (incl. `remotehound_tunnel_auth_total{outcome=enrol_attended\|enrol_key}` for code logins; `remotehound_tunnel_preauth_refused_total`, `remotehound_tunnel_preauth_evicted_total`, `remotehound_tunnel_preauth_rate_limited_total`: a rising rate means a handshake flood), `remotehound_tunnels_online` |
| Devices | `device.presence`, `session.start/end` | `device.update/delete/enable/disable/probe/reconnect`, `device.service.*`, `session.open` (attr credentials: personal/shared/prompt), `session.share`, `session.unshare`, `session.join`, `session.terminate` (attr by_admin), `credential.save/delete`, `recording.download` | — |
| Groups / users / settings | — | `group.*`, `user.*`, `user.preferences` (attr theme; the user's own theme change), `user.sessions_ended` (attrs reason, sessions; when a role/group/disabled change, deletion or IdP role change closes the user's live sessions), `settings.update` | — |
| Host firewall (ADR-0006) | `firewall.enabled`, `firewall.sync` (warn: a change was saved but not yet applied), `firewall.knock` (an address opened; a secret that could not be opened), jobs `firewall-sync`, `firewall-knocks` | `firewall.entry_create`, `firewall.entry_update`, `firewall.entry_delete` (attrs cidr, profiles, owner), `firewall.sync` (admin "Apply now"; outcome failure when the push failed), `firewall.knock_create` (also from enrolment and `install v1`: attr auto=true, replaced = the device's earlier auto credential IDs), `firewall.knock_delete` (attr openings_closed), `firewall.knock_open` (attrs addr, profiles, expires_at), `firewall.knock_refused` (denied; attrs addr, reason replay / bad_port; known credentials only, at most one per credential per minute), `firewall.knock_close` | — (status from the helper on the Firewall screen) |
| rh-firewall helper (own process) | `firewall.ready`, `firewall.listen`, `firewall.knock_listen`, `firewall.table_created` (warn: the table was missing or differed and was rebuilt), `firewall.apply` (generation; error when nft refused), `firewall.ensure`, `firewall.unauthorized` | — | — |
| E-mail notifications (ADR-0008) | `notify.enabled`, `notify.sent`, `notify.failed` (warn), jobs `notify-send`, `notify-digest` | `notify.test` (admin test e-mail), `user.notifications` (attr off: categories a user turned off) | — (sent/failed/folded counts and the last error on Settings) |
| Guacamole integration | `integration.state`, `guacamole.revoke_failed`, `guacamole.stale_token` (info; a token RemoteHound no longer tracks — typically a browser tab left open across a restart or sign out — was stripped before forwarding; attr `app.count`) | `integration.test`, `session.guacamole_denied` (outcome denied; attr reason: a connect link used by another user or after revocation, or a Guacamole token presented by someone it was not issued to) | `remotehound_guacamole_up` |
| Jobs | `job.<name>.finish`, `job.panic`, `store.snapshot`, `audit.verify`, `retention.run` | `audit.retention` | `remotehound_jobs_failing` |
| Debug | `debug.pprof` | `debug.log_level`, `debug.bundle`, `job.run` | — |
| Devices (client logs) | ring only, `source=client` | — | — |
| Bundle containers (vector profile) | ring only, `source=bundle` | — | — |
| System | `system.listener_failed`, `store.recovered` | `system.start`, `system.stop` | — |

**Alerts (LOG-9):** error-rate burn (SLO.md), `auth.login` failure spike, `remotehound_jobs_failing > 0`
for 30 min, `audit.write_failed` (any), `audit.verify` failure (any), `remotehound_guacamole_up == 0` for 5 min.

**Retention:** container logs 30 MB per container (json-file rotation) — ship stdout to your collector
for 30 days; audit 365 days (`audit_retention_days`); sessions 90 days; recordings 30 days.
