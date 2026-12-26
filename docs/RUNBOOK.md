# Runbook (OPS-5, REL-3)

## Deploy

1. DNS: point the console's name at the host. Open TCP 80, 443 and the SSH tunnel port (default 2222).
2. Register an OAuth app with your sign-in provider (the wizard prints the redirect URI and where to click).
3. Run the installer, which checks Docker and the ports, asks the questions, writes the bundle and starts it:
   ```bash
   curl -fsSL https://raw.githubusercontent.com/jchirayath/remotehound/main/deploy/install.sh | sh
   ```
   Or by hand, in an empty directory (no git clone needed: the bundle files come from the image):
   ```bash
   docker run --rm -it --user "$(id -u):$(id -g)" -v "$PWD:/bundle" ghcr.io/jchirayath/remotehound setup --dir /bundle
   docker compose up -d --wait
   ```
   Unattended: `setup --yes --domain … --admin … --provider google|entra|github|oidc --client-id … --client-secret-file …`
   (plus `--tenant` and `--entra-trust-email yes|no` for Entra, `--issuer`/`--issuer-name` for OIDC). Nothing is
   written unless the answers pass the server's own configuration check. The installer with `RH_INSTALL_INPUT`
   (answers from a file) installs Docker only with `RH_INSTALL_DOCKER=1`. The bundle directory must be yours and
   not writable by others; both refuse it otherwise. To check the image first:
   `gh attestation verify oci://ghcr.io/jchirayath/remotehound:<version> --repo jchirayath/remotehound`, then
   install that version with `REMOTEHOUND_VERSION=<version>`.
4. Sign in → **Integration**: every check green → **Settings**: confirm SSH public host/port. The Overview's
   checklist covers the rest (first device, passkey, e-mail alerts, inviting the team).

`setup` writes `.env` (0600, fresh `RH_SECRET_KEY` and `RH_GUAC_JSON_SECRET`, the image's version pinned in
`REMOTEHOUND_VERSION`) from `.env.example`, so every other setting is there, commented, to change later.
Running it again keeps `.env` and refreshes the bundle files; a file you edited is kept and the new one
written beside it as `<name>.new`. `--force` starts over with new secrets: every sealed credential, session
and enrollment link is then lost, so do not use it on a live server.

Behind an existing proxy (no Caddy): delete the `caddy` service, publish remotehound `8080` to your proxy,
set `RH_TRUSTED_PROXIES` to its address, and proxy WebSockets with no read timeout.

## Release

No version is tagged until `e2e/azure/run.sh` (the full end-to-end suite on real Windows,
Linux and macOS clients) has passed on the commit being tagged, and its results folder is
attached to the release. The steps are in [RELEASE.md](RELEASE.md).

## Upgrade / roll back

```bash
# setup pins REMOTEHOUND_VERSION in .env: set the new version there first (or leave it at latest).
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/bundle" ghcr.io/jchirayath/remotehound:<new> setup --dir /bundle
                                                      # refreshes compose.yml & co. (keeps .env and edited files)
docker compose pull && docker compose up -d          # upgrade
REMOTEHOUND_VERSION=<previous> docker compose up -d   # roll back (state schema is forward-checked: a newer
                                                      # schema refuses to start on an older binary — restore the
                                                      # pre-upgrade snapshot from /data/snapshots if you must)
```
Take a snapshot first: Debug → Jobs → `store-snapshot` → Run now. To keep a copy longer than the 7 daily ones,
name it `before-<version>.json`, not `state-….json`: releases up to 0.7.0 count that as one of the 7.

**Session history (`history.jsonl`).** From this release ended sessions live in `history.jsonl`, not in
`state.json`, which is written compact. The first start moves the ended sessions out of `state.json` once
(log `store.sessions_moved`). Rolling back is safe: an older binary reads the compact `state.json` (same
schema version, nothing it needs is gone) but not `history.jsonl`, so its Sessions screen shows only the
sessions that end while it runs, which it keeps in `state.json` again. Nothing is lost: upgrading again
moves those to the history too. The pre-upgrade snapshot still holds the ended sessions, if you restore it.

## Backups and restore (OPS-3) — RPO 24 h, RTO 30 min

Back up the `rh-data` volume (`state.json`, `audit.jsonl`, `history.jsonl`, `ssh_host_ed25519_key`, `ssh_host_rsa_key`, `blobs/`, `snapshots/`). `history.jsonl` holds every ended session (the Sessions screen's history; `state.json` holds live ones only): without it the history is gone, nothing else. Without `blobs/` uploaded files are gone, for example signed client versions: Settings → Client updates then says which to upload again. Both host keys are pinned by devices (the RSA one by older Macs): a restore without them makes new ones, and those devices must re-enroll.
**The host key matters:** devices pin it; losing it means every device must re-enroll.
```bash
docker run --rm -v remotehound_rh-data:/d -v "$PWD":/b alpine tar czf /b/rh-data-$(date +%F).tgz -C /d .
# restore
docker compose stop remotehound
docker run --rm -v remotehound_rh-data:/d -v "$PWD":/b alpine sh -c 'rm -rf /d/* && tar xzf /b/rh-data-<date>.tgz -C /d && rm -f /d/state.json.mac'
docker compose start remotehound
```
Removing `state.json.mac` tells RemoteHound the state was restored: it sends one "State file checksum was
deleted" e-mail (expected) and quietly signs out whoever signed in after the backup, instead of reporting
their sessions as forged (ADR-0018). Restore test each quarter: restore into a scratch project (`docker compose -p rh-restore …`) and check
the device list and `audit-verify`.

## Rotate secrets

| Secret | How | Effect |
|---|---|---|
| `RH_SECRET_KEY` | New value in `.env`, `docker compose up -d remotehound` | All operators signed out; stored service passwords become unreadable — re-enter them; open enrollment codes stop working. Two e-mails at the next start, both expected: "RemoteHound restarted with changes" (every setting) and "State file changed while RemoteHound was stopped" saying the key seems to have changed (the integrity checks are keyed with it), plus "Session history was edited" if any session has ended: the history's records are keyed with it too, so RemoteHound moves the old file aside as `history.jsonl.unverified-<time>` and starts a new one (sessions from then on are protected again). Earlier ended sessions no longer show on the Sessions screen; the moved file is kept for you (plain JSON lines) and deleted after the session retention (90 days). |
| `RH_GUAC_JSON_SECRET` | New value in `.env`, `docker compose up -d remotehound guacamole` | In-flight connect links fail; nothing else. |
| OIDC client secret | IdP → new secret → `.env` → restart remotehound | None. |
| SSH host keys | Delete **both** `/data/ssh_host_ed25519_key` and `/data/ssh_host_rsa_key`, restart | **Every device must re-enroll** (pinned key). Only after a host compromise. Deleting only one leaves the other compromised key in use. |
| A device key | Device page → Delete (or Disable) | Tunnel closed immediately; re-enroll the device. |

## Smoke test

```bash
cd deploy && docker compose -f compose.yml -f test/compose.e2e.yml --env-file test/e2e.env up -d --build
# e2e overlay = proxy auth that stamps admin@example.com — TEST ONLY
```
Then follow `.claude/commands/smoke.md`: set public URL / SSH host via the API, create a code, run the
one-liner in an Alpine container sharing Caddy's network namespace, probe, connect.

## Incidents

**Restarting a part:** Services screen → the card → **Restart** (needs the `control` profile). Without
it: `docker compose restart guacamole` (or `guacd`, `remotehound`). Every UI action is in Audit as
`service.action`. RemoteHound can only restart itself from the UI.

**Sign-in loops / "Your sign-in did not reach RemoteHound"** (proxy mode, `PROXY_IDENTITY_MISSING`):
the proxy authenticated the user but RemoteHound got no identity. Check, in order: the proxy sets the
header named by `RH_PROXY_EMAIL_HEADER`; it sends `X-RemoteHound-Proxy-Secret` matching `RH_PROXY_SECRET`
(a mismatch logs `auth.proxy_rejected` reason `secret_mismatch` at WARN); its address is inside
`RH_TRUSTED_PROXIES`; with `RH_PROXY_SUBJECT_HEADER` set, that header is present (reason `no_subject`). **Caddy:** `request_header` runs *after* `forward_auth` unless wrapped in a
`route { }` block, so header strips placed before the gate silently delete the identity the gate just
copied — wrap strip → gate → proxy in `route`.

Severities: **SEV1** outage of sign-in or connect, or any suspected unauthorized access · **SEV2**
degraded (Guacamole down, devices flapping) · **SEV3** minor. One incident lead; for SEV1/2 post a status
note to users; blameless postmortem within 5 business days (REL-4).

| Alert / symptom | First steps |
|---|---|
| Integration red | Integration screen → each failing check has a hint. `docker compose ps`, `docker compose logs guacamole guacd`. |
| Many devices offline | Is :2222 reachable from outside? `docker compose logs remotehound | grep tunnel.` — auth failures (`tunnel.auth denied`) after a restore mean the host key changed. |
| `job.*` failing repeatedly | Debug → Jobs shows the last error; Run now after fixing. |
| `audit.verify` failed | Treat as SEV1 security incident: preserve `/data`, compare with backups, rotate `RH_SECRET_KEY`. |
| `store.recovered` banner | state.json was unreadable; RemoteHound started from the backup named in Debug → Runtime. Check disk space; compare device list. |
| Suspected compromise | Follow **If the server is compromised** below. |
| An "Integrity" e-mail (`integrity.*` in Audit) | See **Integrity e-mails** below: each one names what only an intruder or a leaked secret should cause. |
| "Device connected from a new address" e-mail | Device → Overview → **Seen from** shows its earlier addresses. Expected (travel, a new home connection, mobile data): nothing to do. Unexplained: disable the device (its tunnel closes at once), check Audit for `session.open` on it, and re-enroll it after checking the machine. |
| `firewall.ban` in Audit / bans in the digest | Firewall → **Banned now**: the reason and counts. A device or person of yours: **Unban**, allowlist the address, fix the failing key or code. Otherwise nothing to do; it lifts by itself. |
| Devices offline after enforcing the firewall | Firewall screen → **Blocked in the last day**: allow the device's new address, or give it a knock command (device → Firewall → Create knock command). Break-glass: set `RH_FIREWALL_MODE=monitor` and `docker compose --profile firewall up -d rh-firewall` (seconds), or `nft delete table inet remotehound` on the host. |

**Push/chat channels** (Settings → Push and chat notifications): a channel whose test fails shows the
host and HTTP status (401/403/404: the webhook was revoked or the token is wrong — remove and add it
again with a new URL; "resolves to a private address": the URL points inside your network, which is
refused by design). A webhook URL that leaked: delete the channel, revoke the webhook at the service,
add a new one. Channel URLs are sealed with `RH_SECRET_KEY`; rotating that key means re-adding them.

## If the server is compromised

RemoteHound is the root of trust for every enrolled machine, so treat any of these as **SEV1**: an
unexplained integrity e-mail, someone who should not have root on the host, or a leaked `.env`.

**What each kind of access gives** (THREAT_MODEL, the secrets table):

| Access | What it gives | What RemoteHound notices (ADR-0018) |
|---|---|---|
| Root on the host | Everything below: the `.env` secrets, `state.json` and the saved logins in it, direct connections to every device's tunnel listener, the program itself. It can also stop RemoteHound or its e-mail. | Edits to `state.json`, a restart with another version or configuration, and connections nobody asked for, **unless** root silences RemoteHound first. Root must be caught from outside the host: the host's own monitoring and the cloud provider's activity log. |
| `RH_SECRET_KEY` | Signed-in sessions as anyone; with a copy of `state.json`, the saved logins, stored service passwords and channel URLs. | A forged session is refused (`integrity.session_forged`). Reading a stolen copy of the state leaves no mark. |
| `RH_GUAC_JSON_SECRET` | Guacamole connections to any device, outside RemoteHound's permissions. | Through the proxy: refused (`integrity.guac_link_forged`). From inside the host's network: `integrity.session_unclaimed`, unless someone used that device and service in the last 12 hours. |
| A device's key | That device's tunnel only. | Firewall bans and "new address" e-mails. |

**Steps, in this order:**

1. **Contain.** If root on the host is possible, take the host off the network first (cloud firewall or
   network security group: inbound 443 and 2222 closed), because secrets rotated on a host the intruder
   still controls are read again at once. Only a leaked secret, the host itself clean: skip to step 3.
2. **Keep the evidence.** Snapshot the disk, or at least copy the data volume and the host logs (`auth.log`
   or `journalctl`, `docker events --since 72h`, `docker ps -a`). Export the audit CSV. Run `audit-verify`
   (Debug → Jobs).
3. **Rebuild, or rotate.** Root was possible: build a new host and restore the data volume from a backup
   taken **before** the earliest suspicious audit record. Then rotate on the clean host (**Rotate secrets**
   above), in this order:
   1. `RH_SECRET_KEY`. This signs everyone out, makes the saved logins unreadable, and ends forged
      sessions.
   2. `RH_GUAC_JSON_SECRET`.
   3. `RH_PROXY_SECRET` (proxy mode), the OIDC client secret, the SMTP password, and the push/chat webhooks
      (revoke them at each service).
   4. The SSH host keys (both of them). Every device must re-enroll.
4. **Fix the devices.** The saved logins were readable by whoever had the key and the state: **change
   those passwords on the devices themselves**; re-entering them in RemoteHound is not enough. On each
   device someone may have used, look for new local accounts, remote-access tools and scheduled tasks.
5. **Review RemoteHound.** In Audit: `integrity.*`, `user.*` (new admins, role changes), `passkey.*`,
   `device.*` (enrolled or re-enabled), `firewall.*` (allowlisted addresses), and `session.open` on
   devices nobody used. Check the Settings page for changes you did not make.
6. **Review the host** (when it was not rebuilt): who signed in and when; `sudo` use; `docker exec` into
   RemoteHound's containers; `authorized_keys`, cron and systemd units; containers or images you do not
   run; the running image digests against the released ones; and the modification times of `.env`,
   `compose.yml` and the data folder.
7. **Write it up** (blameless postmortem, REL-4), including how the access was gained.

### Integrity e-mails

They go to every admin and to the channels that take every category, and cannot be turned off
(ADR-0018). Each one names what to do; in short:

| E-mail | Expected when | Otherwise |
|---|---|---|
| Connection nobody asked for | Rarely: a Guacamole reconnect long after the session started. | End it on the Sessions screen; then steps 1–3 (`RH_GUAC_JSON_SECRET`, or a process on the internal network). |
| Forged connect link refused | Never. | Rotate `RH_GUAC_JSON_SECRET`; find out how it leaked (steps 1–3). |
| Forged sign-in refused | Never (sign-ins lost with a restore or a key rotation are refused without it). | Rotate `RH_SECRET_KEY`; steps 1–3. |
| State file changed while stopped / checksum deleted | You restored a backup or copied the data folder by hand. | Review users, roles, devices and firewall entries (step 5); steps 1–3. |
| State file changed by something other than RemoteHound | Never. RemoteHound kept the edited file as `state.json.changed-<time>`: compare it with `state.json`. | Steps 1–3. |
| State file holds sign-in times in the future | Never. | Steps 1–3. |
| Started from a backup of its state | A full disk or a crash during a write. | Check the disk; then as above. |
| Session history was edited | You restored `history.jsonl` and `state.json` from different backups, or rotated `RH_SECRET_KEY` (every earlier record then fails: the e-mail names `history.jsonl.unverified-<time>`, where the old file was moved, and a new one is started). Otherwise never: a crash leaves only a torn last line, which is cut off quietly. | Keep a copy of `history.jsonl`; compare it with your backups and the audit log's `session.open` records; steps 1–3. |
| Audit log was edited | A crash or a full disk can leave the last line cut short: check the disk and the error the e-mail names. Otherwise never. | Keep a copy of `audit.jsonl`; compare it with your backups; steps 1–3. |
| Restarted with changes / without a record of earlier starts | You deployed, changed `.env`, or upgraded to the first version with these checks. | Someone changed the server: steps 1–3. |

## Guacamole on its own host (optional, ADR-0022)

Serves Guacamole's web app on a host name of its own, so a script flaw in it cannot act as the signed-in user in
the console (THREAT_MODEL R3, E13). Off unless `RH_GUAC_HOST` is set.

1. Pick the name. Strongest: a separate registrable domain (`guac-rh.net` for `rh.example.com`); a sibling
   (`guac.example.com`) works and still keeps the console's cookie and API answers out of reach. Not the console's
   own name on another port, not under `RH_SERVICE_DOMAIN`.
2. DNS: an A/AAAA (or CNAME) record for the name pointing at this server.
3. `.env`: `RH_GUAC_HOST=guac.example.com`.
4. `deploy/Caddyfile`: uncomment the `{$RH_GUAC_HOST}` block (compose passes the variable to Caddy). Behind your own
   proxy instead: route the name to remotehound:8080 with the Host header kept, WebSockets allowed and no read
   timeout, and mask `?data=`, `?token=` and `?c=` in its logs, in request URIs **and in response `Location`
   headers** (the bundled `rh_log_filter` does both). Do not put the name behind a sign-in proxy.
5. `docker compose up -d`. The start log has `guacamole.own_host`.
6. Check: Connect to a device. The session tab ends up on `https://guac.example.com/guacamole/…`; Audit shows one
   `session.guacamole_handoff` success. `https://guac.example.com/` answers 404, and so does
   `https://<console>/guacamole/api/…`.

Sessions already open keep running; their next page load moves to the new host. **Roll back:** remove
`RH_GUAC_HOST` (and comment the Caddy block again), `docker compose up -d`: Guacamole is back on the console's
`/guacamole`.

A `session.guacamole_handoff` denied with reason `wrong_browser` or `wrong_session` means a sign-in link reached
another browser or another console session: usually two tabs racing, worth a look if it repeats for one person.

## Web pages on devices (ADR-0020)

Off until `RH_SERVICE_DOMAIN` is set. To turn it on:
1. Pick a domain that is **not** under the console's (for `rh.example.com`, use something like `rh-services.net`,
   never `svc.example.com`): config refuses one that shares the console's site.
2. Point wildcard DNS `*.<domain>` (A/AAAA) at the server.
3. Set `RH_SERVICE_DOMAIN=<domain>` in `.env` (the bundle passes it to Caddy too) and `docker compose up -d`.
   Caddy's `on_demand_tls` asks `http://remotehound:8080/internal/tls-ask` before each certificate; that answer
   is given only to a peer in `RH_TRUSTED_PROXIES` (the bundle's default covers Caddy). Behind your own proxy,
   do the same: on-demand certificates with that ask URL, and pass every host under the domain to RemoteHound.
4. Check: approve a web page on a test device, **Open** it, and see its certificate issued in Caddy's log.
5. Recommended for a long-lived domain: submit it to the private section of the Public Suffix List
   (publicsuffix.org). Browsers then treat every service host as its own site, so one device's page cannot set
   cookies for another's or fill their shared cookie quota (THREAT_MODEL E10, residual 5).

To turn it off, remove `RH_SERVICE_DOMAIN` and restart: open sign-ins end, and web pages show as off.

**Public links** (ADR-0020 §5) also need this domain, and stay off until an admin turns on **Settings → Public
links**. Each link gets its own host, so each gets its own certificate. If people make many links, the
certificate authority's weekly limit (Let's Encrypt: 50 per registered domain) can run out, and new web pages then
get no certificate. In that case, give Caddy a wildcard certificate for `*.<domain>` through a DNS-01 challenge,
which needs your DNS provider's Caddy module and API token. Turning public links off in Settings ends every link at
once. Removing `RH_SERVICE_DOMAIN` ends them too, at the next sweep.

**Rolling back below phase 4:** an older server drops a client v15 device's shared services (`:public`), so those
services come back as new ones waiting for approval, without their saved logins. Roll the devices' clients back
first, or plan to approve those services again.

## Device tasks (ADR-0007)

Tasks only reach devices whose **own** level allows them (Device → Tasks shows the level, the console
limit and why a device is not eligible). The console can lower a level, never raise it.

- **A device should run tasks:** at the device, as root: `sudo sh /etc/remotehound/remotehound-tasks enable catalog`
  (macOS: `"/Library/Application Support/RemoteHound/remotehound-tasks"`); the tunnel reconnects and the
  device page shows the level within seconds. "Client too old (agent v2 needed)": re-run the enroll
  command (or `client.update` on a `custom` device).
- **Stop everything now (incident):** set `tasks_operators_run` off; stop or pause every schedule on the
  Tasks → Scheduled tab (pending runs are canceled by Stop); for a device, Device → Tasks → Pause tasks
  (`PUT /api/v1/devices/{id}/tasks {"cap":"off"}`), which also turns its waiting runs not eligible. Runs
  already on a device finish (the runner's own timeout still applies). At the device:
  `remotehound-tasks disable`.
- **Runs stay `sent`:** the device got the line but did not fetch: check its `tasks/tasks.log` and
  `remotehound-tasks status` on the device; the server re-sends every 5 minutes until the window ends
  (then `missed`). Runs stay `running` until the device reports — results are queued on the device and
  re-sent on reconnect, so an offline device reports later.
- **A rollout paused itself:** Scheduled shows "stopped automatically: N of M finished runs failed";
  read the outputs in History, fix, then Resume.
- **Retention:** finished runs and their output (`<data>/blobs/task-output/`) are deleted after
  `task_output_retention_days` (default 90) by the `task-retention` job. Back up `blobs/` with `state.json`.
- **Rollback** past this version: older binaries drop the `task_*` maps on their next write (no schema
  bump), losing schedules and history; devices keep working (they still accept `agent v1`-only servers
  as no tasks).

## Host firewall (ADR-0006)

Optional `firewall` profile: **rh-firewall** owns the nftables table `inet remotehound` on the host and
filters only the ports in `RH_FIREWALL_PROFILES`.

**Enable (monitor first):**
1. `.env`: `RH_FIREWALL_TOKEN` (from `remotehound gen-secret`), `RH_FIREWALL_URL=http://172.29.0.1:9092`,
   `RH_FIREWALL_PROFILES` (e.g. `tunnel=tcp/2222`), `RH_FIREWALL_ALWAYS_ALLOW=<your admin address>`,
   `RH_FIREWALL_MODE=monitor`.
2. Host: the cloud firewall must pass the protected ports to the VM; ufw must allow the edge network to
   reach the helper: `ufw allow from 172.29.0.0/24 to 172.29.0.1 port 9092 proto tcp`.
3. `docker compose --profile firewall up -d --build` and restart remotehound (it reads `RH_FIREWALL_URL` at start).
4. Firewall screen: status **Monitoring only**, helper answering. `nft list table inet remotehound` on
   the host shows the table.
5. Knocking (optional): `RH_FIREWALL_KNOCK_PORTS=40000-41023` for the helper; let that UDP range in at
   the cloud firewall and on the host (`ufw allow 40000:41023/udp`); recreate the helper. The Firewall
   screen's Knocking section then shows the range. Test: create a knock command for a device, run it
   from another network, and see the address under **Open by knock now** within a few seconds
   (`firewall.knock_open` in Audit). A knock that does nothing: check the device's clock, the UDP
   range at both firewalls, and `firewall.knock_refused` in Audit (reason replay / bad_port, at most
   one per credential per minute). A credential that was deleted is silently ignored. Right after a
   RemoteHound restart the first knock may be skipped (backlog guard); knock again.

**Enforce:** first turn on Settings → Host firewall → **Allow the address a device enrolls from**, so
devices enrolled after the switch can open their tunnel (each gets a 30-day entry for its enrollment
address; `firewall.entry_create` by system in Audit). Then, after several days in monitor with every
expected address allowed (nothing unexpected under *Would be blocked*), set `RH_FIREWALL_MODE=enforce` and `docker compose --profile firewall up -d rh-firewall`.
The mode change rebuilds the table and carries the allowlist and knocked addresses into it in the same
transaction. **Existing connections stay up** (`ct state established` is accepted): a device that is not
allowed keeps its current tunnel and goes dark at its next reconnect, possibly days later. So before
enforcing, compare the online devices' "last connected from" addresses with the allowlist, and after
enforcing, use Debug → Tunnels → reconnect on a device to prove it gets back in.

**Country sets and kernel limits (ADR-0014):** need an rh-firewall image from this release; an older
helper is sent nothing and Settings → Location and rate limits says it needs an update. Set
`RH_FIREWALL_ALWAYS_ALLOW` on `remotehound` too (same value as the helper). Under **Host firewall**:
check the profiles (default: the one holding only the tunnel port — keep the host's admin SSH profile out),
then turn **Host firewall limits** to Monitor and watch the counters for a few days before Enforce. Pushes
take a few seconds (the `firewall-rules` job, every minute; `geo.apply` in the log). Changing the
profiles or a mode rebuilds the table, which resets the counters but keeps established connections.
Undo: country mode Off and limits Off (empty sets, no limit rules), or `RH_GEO_DISABLE=true` on
remotehound; break-glass as below.

**Undo / break-glass:** `RH_FIREWALL_MODE=monitor` + recreate the helper; or stop it and run
`nft delete table inet remotehound` (the protected ports are then open to everyone again). Nothing else on
the host is touched by either.

**Reboots (fail-closed boot):** the helper does not persist the table, so without this the protected
ports are open from boot until it starts. Render the boot table with the same profiles and break-glass
list as the helper, and load it before Docker:

    docker run --rm --env-file .env --entrypoint remotehound ghcr.io/jchirayath/remotehound-firewall firewall-render \
      | sudo tee /etc/nftables.d/remotehound.nft
    # load at boot, e.g. include it from /etc/nftables.conf, or a oneshot unit Before=docker.service:
    #   ExecStart=/usr/sbin/nft -f /etc/nftables.d/remotehound.nft

It is always enforce mode with only the break-glass list: from boot until the helper starts, only your
admin address reaches the protected ports; the helper then replaces it (and RemoteHound re-pushes the
allowlist). Re-render it whenever `RH_FIREWALL_PROFILES` or `RH_FIREWALL_ALWAYS_ALLOW` changes.

**Rolling back RemoteHound** past the version that added the firewall drops the stored allowlist on its
next write (the field is unknown to it). Export the entries (Firewall → JSON) first.

**Automatic bans** (Settings → Automatic bans, off by default): sources with too many failed tunnel
logins or wrong enrollment codes in 10 minutes (or a knock spray plus 3 such failures) are dropped on
every protected port for 1 h, 24 h if banned again within 7 days. Firewall → **Banned now** lists them
(`firewall.ban` in Audit, a line in the security digest); **Unban** lifts one at once. The break-glass
list is never banned, so an admin on it cannot be locked out. Someone else locked out: unban them,
then allowlist their address (allowlisted addresses are exempt unless Settings say otherwise). On the
host, `nft list set inet remotehound bn_tunnel_v4` shows the bans; a stuck ban can be removed with
`nft delete element inet remotehound bn_tunnel_v4 { <addr> }` (RemoteHound re-pushes its own list
within a minute, so unban in the console too). Bans live in `state.json` and survive restarts.

**Token:** prefer `RH_FIREWALL_TOKEN_FILE` with a compose secret over the env var: a container's
environment is visible to `docker inspect` (and so to anything that can inspect containers).

**Test bundle:** the e2e overlay runs the helper in monitor mode; its table stays in the Docker host's
network namespace after `compose down`. Remove it with
`docker run --rm --network host --cap-add NET_ADMIN --entrypoint nft rh-firewall:e2e delete table inet remotehound`.

**Audit:** `firewall.entry_*`, `firewall.sync`. Helper logs: `docker compose logs rh-firewall`
(`firewall.apply` errors mean nft refused a change; `firewall.table_created` at runtime means someone
flushed or replaced the table and the helper rebuilt it).

## Locked out by a country rule (ADR-0014)

Settings → Location and rate limits refuses to save Enforce when it would block the admin saving it, but data
can be wrong and admins travel. In order:

1. **Use an exempt address.** Addresses on `RH_FIREWALL_ALWAYS_ALLOW`, with a live allowlist entry, or opened by
   your knock command are never blocked. Knock first (Firewall → your knock command), then open the console.
2. **Turn country rules off on the host.** Through the host's admin SSH (port 22 is not a RemoteHound profile and
   is never country-blocked) or the cloud provider's serial console / run-command: add `RH_GEO_DISABLE=true` to
   RemoteHound's environment (on betty, through the PodcastHost repo like every change), restart the `remotehound`
   container, sign in, fix the list or switch to Monitor, then remove the variable and restart again. Settings shows
   *Switched off on the server* while it is set. `geo.disabled` is logged at start.
3. **Add your address to the break-glass list** (`RH_FIREWALL_ALWAYS_ALLOW`, set the same value for `remotehound`
   and `rh-firewall`) if you need a permanent way in.

Nothing here touches open tunnels: devices that were connected stay connected throughout.

## Passkey step-up recovery

Step-up (ADR-0009) can lock an admin out of dangerous actions when they lose their only passkey. In
order of preference:

1. **Another admin** opens Users → edits them → **Remove passkeys**; they add a new one on Profile.
2. **No other admin can confirm** (e.g. the only admin lost their key under policy *Required*):
   ```bash
   # on the host, in deploy/.env: a NEW random value every time (a used value is refused)
   echo "RH_STEPUP_RECOVERY=$(openssl rand -hex 16)" >> .env
   docker compose up -d remotehound          # restart with it
   ```
   For that start step-up is **off for at most 1 hour** (`stepup.recovery` audit + WARN log; every
   dangerous action it lets through is audited as `stepup.ok` with `recovery: true`; Settings and
   Profile show a banner). Add a passkey or change the policy, then **remove the line and restart**.
   A crash-restart with the same value re-enables step-up (the value's hash is kept in state).
3. **Restore/rollback** is never needed for this; do not hand-edit `state.json`.

Risk: anyone who can set the container's environment can turn step-up off for an hour — the same
people who can already read the data volume and master key. The security digest e-mail
(ADR-0008) reports each use.

Changing the public URL's **host** while step-up is on is refused (the host is every passkey's RP
ID): set the policy to Off first, change it, and have people register passkeys again.

**Rollback:** an older binary drops `passkeys` and `step_up_recoveries` from `state.json` on its next
write (and the `step_up_policy` setting); after rolling forward again, people re-register passkeys.

## Emergency patch (VULN-5)

Build from the fix commit (`docker compose build remotehound`), run `go test ./...` (never skipped), deploy
with `docker compose up -d remotehound`. Devices reconnect on their own within seconds.
