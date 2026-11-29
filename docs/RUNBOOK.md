# Runbook (OPS-5, REL-3)

## Deploy

1. DNS: point `RH_DOMAIN` at the host. Open TCP 80, 443 and the SSH tunnel port (default 2222).
2. `cd deploy && cp .env.example .env && chmod 600 .env`
3. `docker run --rm ghcr.io/jchirayath/remotehound gen-secret >> .env`, then set `RH_DOMAIN`, `RH_PUBLIC_URL`,
   OIDC values and `RH_BOOTSTRAP_ADMIN`.
4. `docker compose up -d` → sign in → **Integration**: every check green → **Settings**: confirm SSH public host/port.

Behind an existing proxy (no Caddy): delete the `caddy` service, publish remotehound `8080` to your proxy,
set `RH_TRUSTED_PROXIES` to its address, and proxy WebSockets with no read timeout.

## Upgrade / roll back

```bash
docker compose pull && docker compose up -d          # upgrade
REMOTEHOUND_VERSION=<previous> docker compose up -d   # roll back (state schema is forward-checked: a newer
                                                      # schema refuses to start on an older binary — restore the
                                                      # pre-upgrade snapshot from /data/snapshots if you must)
```
Take a snapshot first: Debug → Jobs → `store-snapshot` → Run now.

## Backups and restore (OPS-3) — RPO 24 h, RTO 30 min

Back up the `rh-data` volume (`state.json`, `audit.jsonl`, `ssh_host_ed25519_key`, `ssh_host_rsa_key`, `snapshots/`). Both host keys are pinned by devices (the RSA one by older Macs): a restore without them makes new ones, and those devices must re-enrol.
**The host key matters:** devices pin it; losing it means every device must re-enrol.
```bash
docker run --rm -v remotehound_rh-data:/d -v "$PWD":/b alpine tar czf /b/rh-data-$(date +%F).tgz -C /d .
# restore
docker compose stop remotehound
docker run --rm -v remotehound_rh-data:/d -v "$PWD":/b alpine sh -c 'rm -rf /d/* && tar xzf /b/rh-data-<date>.tgz -C /d'
docker compose start remotehound
```
Restore test each quarter: restore into a scratch project (`docker compose -p rh-restore …`) and check
the device list and `audit-verify`.

## Rotate secrets

| Secret | How | Effect |
|---|---|---|
| `RH_SECRET_KEY` | New value in `.env`, `docker compose up -d remotehound` | All operators signed out; stored service passwords become unreadable — re-enter them; open enrolment codes stop working. |
| `RH_GUAC_JSON_SECRET` | New value in `.env`, `docker compose up -d remotehound guacamole` | In-flight connect links fail; nothing else. |
| OIDC client secret | IdP → new secret → `.env` → restart remotehound | None. |
| SSH host keys | Delete **both** `/data/ssh_host_ed25519_key` and `/data/ssh_host_rsa_key`, restart | **Every device must re-enrol** (pinned key). Only after a host compromise. Deleting only one leaves the other compromised key in use. |
| A device key | Device page → Delete (or Disable) | Tunnel closed immediately; re-enrol the device. |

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

Severities: **SEV1** outage of sign-in or connect, or any suspected unauthorised access · **SEV2**
degraded (Guacamole down, devices flapping) · **SEV3** minor. One incident lead; for SEV1/2 post a status
note to users; blameless postmortem within 5 business days (REL-4).

| Alert / symptom | First steps |
|---|---|
| Integration red | Integration screen → each failing check has a hint. `docker compose ps`, `docker compose logs guacamole guacd`. |
| Many devices offline | Is :2222 reachable from outside? `docker compose logs remotehound | grep tunnel.` — auth failures (`tunnel.auth denied`) after a restore mean the host key changed. |
| `job.*` failing repeatedly | Debug → Jobs shows the last error; Run now after fixing. |
| `audit.verify` failed | Treat as SEV1 security incident: preserve `/data`, compare with backups, rotate `RH_SECRET_KEY`. |
| `store.recovered` banner | state.json was unreadable; RemoteHound started from the backup named in Debug → Runtime. Check disk space; compare device list. |
| Suspected compromise | Disable affected users (sessions end immediately), disable devices, rotate `RH_GUAC_JSON_SECRET` and `RH_SECRET_KEY`, export the audit CSV. |
| Devices offline after enforcing the firewall | Firewall screen → **Blocked in the last day**: allow the device's new address, or give it a knock command (device → Firewall → Create knock command). Break-glass: set `RH_FIREWALL_MODE=monitor` and `docker compose --profile firewall up -d rh-firewall` (seconds), or `nft delete table inet remotehound` on the host. |

## Device tasks (ADR-0007)

Tasks only reach devices whose **own** level allows them (Device → Tasks shows the level, the console
limit and why a device is not eligible). The console can lower a level, never raise it.

- **A device should run tasks:** at the device, as root: `sudo sh /etc/remotehound/remotehound-tasks enable catalog`
  (macOS: `"/Library/Application Support/RemoteHound/remotehound-tasks"`); the tunnel reconnects and the
  device page shows the level within seconds. "Client too old (agent v2 needed)": re-run the enrol
  command (or `client.update` on a `custom` device).
- **Stop everything now (incident):** set `tasks_operators_run` off; stop or pause every schedule on the
  Tasks → Scheduled tab (pending runs are cancelled by Stop); for a device, Device → Tasks → Pause tasks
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

**Enforce:** after several days in monitor with every expected address allowed (nothing unexpected under
*Would be blocked*), set `RH_FIREWALL_MODE=enforce` and `docker compose --profile firewall up -d rh-firewall`.
The mode change rebuilds the table and carries the allowlist and knocked addresses into it in the same
transaction. **Existing connections stay up** (`ct state established` is accepted): a device that is not
allowed keeps its current tunnel and goes dark at its next reconnect, possibly days later. So before
enforcing, compare the online devices' "last connected from" addresses with the allowlist, and after
enforcing, use Debug → Tunnels → reconnect on a device to prove it gets back in.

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

**Token:** prefer `RH_FIREWALL_TOKEN_FILE` with a compose secret over the env var: a container's
environment is visible to `docker inspect` (and so to anything that can inspect containers).

**Test bundle:** the e2e overlay runs the helper in monitor mode; its table stays in the Docker host's
network namespace after `compose down`. Remove it with
`docker run --rm --network host --cap-add NET_ADMIN --entrypoint nft rh-firewall:e2e delete table inet remotehound`.

**Audit:** `firewall.entry_*`, `firewall.sync`. Helper logs: `docker compose logs rh-firewall`
(`firewall.apply` errors mean nft refused a change; `firewall.table_created` at runtime means someone
flushed or replaced the table and the helper rebuilt it).

## Emergency patch (VULN-5)

Build from the fix commit (`docker compose build remotehound`), run `go test ./...` (never skipped), deploy
with `docker compose up -d remotehound`. Devices reconnect on their own within seconds.
