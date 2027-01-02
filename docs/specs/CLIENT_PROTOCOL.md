# Client protocol (bootstrap scripts ⇄ server)

Version: **v1**, with `agent v2` for device tasks (§12). The bootstrap scripts in `client/` and `internal/enroll` + `internal/tunnel` implement
this. Changing anything here is a breaking change for every enrolled device: bump the version and keep
v1 working (API-2).

Client version (`client_version` in the redeem, `ver=` on `agent v1`, `RH_CLIENT_VERSION`): **18** for macOS and Linux, **13** for Windows.
Version 18 (Windows 13) adds `security.scan` (§12.15); nothing else changes on the wire.
Windows 10 adds signed client versions on Windows (ADR-0024): `client.signed` at level `catalog`, `update-keys`,
`updates=` on the agent line and `.connected`, with backup and automatic rollback (§12.14). macOS and Linux are
unchanged.
Version 16 (Windows 9) changes no command, control line or payload. `uninstall.sh|ps1` names any step that did not
work and exits 1 instead of saying RemoteHound was removed (§8); a stale lock is taken over by exactly one of several
at once, for the runner (§12.5), `remotehound-login` (§13.1) and `remotehound-services` (§14); and the new key pair
replaces the old one without either being lost if a step fails (§2, §10; Windows: stage 5).
Version 15 lets root on the device allow public links for a web page (`remotehound-services … --public`,
`public <identity> on|off`) and adds the optional `:public` to its `svc=` entry (§14).
Version 14 adds the kinds `http` and `https` (web pages) to the services added on the device, never at
`169.254.x` (§14).
Version 13 adds more services, added on the device with `remotehound-services`, and the `svc=` fact (§14).
Version 12 is the script that can reinstall a client in place (§10a); the files it installs work like those of 11.
Version 11 makes the posture probes name a probe that failed instead of reading it as "no threats" or "off" (§12.13).
Version 10 adds `security.posture` (§12.13).
Version 9 adds the hardware facts `product=` and `serial=` to the agent line (§4); nothing else changes.
Version 8 is the first signed version and otherwise the same as 7.
Version 7 adds signed client versions at level `catalog`: the task `client.signed`, the trusted keys and the
`updates=` fact (§12.12). Version 6 adds passkey sign-in over SSH (§13). Both are for macOS and Linux only.
Version 5 adds Microsoft Store apps on Windows (§12.9), joins the lines of a Windows event message
(§12.9, §12.11) and no longer lets `mkdir` decide who holds the sh runner's lock (§12.5); no command,
control line or payload changes. Version 4 adds `logs.errors` (§12.11).
Version 3 adds `software.install` (§12.8) and, on Windows, the task runner and `agent v2` (§12.9).
Version 2 adds the watchdog's own knock (§11) and the read-only `system.inventory` task (§12.7); the
commands and control lines are unchanged, and the server keeps accepting version 1 clients (they get no
knock credential, cannot run `system.inventory`, and work as before).

## 1. Script delivery

- `GET /e/{code}` → the server reads `client/bootstrap.sh` or `client/bootstrap.ps1` (embedded), and
  replaces exactly four placeholders, each inside a single-quoted sh / PowerShell literal:
  - `__RH_BASE_URL__` → the public base URL from settings, e.g. `https://rh.example.com` (no trailing slash),
    re-checked at render against `^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$` (https
    outside development). If the stored value fails, the server sends a tiny script that says the
    server's public address is not set up correctly and exits 1 — it never substitutes it.
  - `__RH_CODE__` → the code, already validated against `^[a-hjkmnp-z2-9]{6}$` (a one-time code) or
    `^rhp_[a-hjkmnp-z2-9]{32}$` (a reusable provisioning code, §1b). Both scripts check it again
    against `^([a-hjkmnp-z2-9]{6}|rhp_[a-hjkmnp-z2-9]{32})$` before anything else and never print it.
  - `__RH_SEEN_IP__` → the address that requested the script, as the server sees it (the same client
    address the rest of the API uses: `X-Forwarded-For` is honored only from `RH_TRUSTED_PROXIES`,
    rightmost untrusted hop). It must parse as an IP address (`net/netip`) and is written in canonical
    form, IPv4-mapped addresses unmapped and any IPv6 zone dropped, so only `[0-9a-f.:]` can appear;
    anything else becomes `''`. Diagnostics only (§1a): the script checks it again
    (`^([0-9]{1,3}(\.[0-9]{1,3}){3}|[0-9a-fA-F:.]{2,45})$`) and never uses it in a command.
  - `__RH_SSH_ADDR__` → `<ssh_public_host>:<ssh_public_port>` from settings if the host passes the
    hostname allow-list and the port is 1–65535, else `''`. Diagnostics only (the tunnel uses the
    redeem answer's `ssh_host` / `ssh_port`).
  A script older than these placeholders simply has none; the install script of §10 leaves the two
  diagnostics placeholders unfilled, and the script treats an unfilled or invalid value as "not known".
  - `__RH_KNOCK_ID__`, `__RH_KNOCK_SECRET__`, `__RH_KNOCK_BASE__`, `__RH_KNOCK_RANGE__`,
    `__RH_KNOCK_HOST__` → always `''` here: a downloaded script gets its knock credential in the redeem
    answer (§2, §11), never in the script. Only the install script of §10 fills them.
  - `__RH_UPDATE_KEYS__` → the public keys that may sign client versions, 0 to 4, separated by
    spaces (§12.12; in `bootstrap.ps1` from Windows client 10, §12.14). `''` when the server has none.
- `GET /e` with the code in the `X-RemoteHound-Code` request header answers as `GET /e/{code}` (§1b): for
  build scripts that must not put a reusable code in a URL. One difference: in the **PowerShell** script
  `__RH_CODE__` is `''` when the code is a provisioning code, because Windows writes script text to an
  event log; the script then takes the code from `$env:RH_PROVISION_CODE`. No header, or a wrong code, is
  the "not valid" script below and counts as a wrong code.
- PowerShell is chosen when the User-Agent contains `PowerShell` (Windows PowerShell 5.1 and pwsh both
  send it), or the path ends `.ps1`. Otherwise sh.
- A code that cannot be used → a tiny script that prints one line saying why and what to do, then the
  diagnostics block (§1a; computer name and OS read locally, public IP, server, SSH tunnel), and exits 1
  (PowerShell: sets `$LASTEXITCODE` 1, never `exit`). The code is **not** consumed by this GET. The line:
  unknown or revoked → `RemoteHound: checking the code failed: this code is not valid or has expired
  (…). Fix: …`; used → `… this code was already used. Fix: …`; expired → `… this code has expired.
  Fix: …` (`POST /api/v1/enroll` tells these apart already: 404 / 410 / 410); a provisioning code with
  no uses left → `… this provisioning code has reached its limit of enrollments. Fix: …`.
- Too many wrong codes from this client (IPv4 address / IPv6 /64: 10 a minute) or from everyone (300 a
  minute) → a tiny script that prints `RemoteHound is busy: … try again in a minute.` and exits 1; the
  code was not checked. `POST /api/v1/enroll` answers `RATE_LIMITED` (429) with the same `detail`.

## 1a. What the person sees: diagnostics and failure lines

Both scripts print a **diagnostics block** right after stage 1, and again after any failure, so a
person helping remotely can read it off the screen (7 lines; no code, no key):
```
  Diagnostics (read these out to the person helping you):
    Computer:    ada-laptop, macOS 14.5            (hostname and OS/version, charset-limited)
    Public IP:   203.0.113.7 (as the server sees it)   (__RH_SEEN_IP__, then the redeem's client_ip)
    Server:      https://rh.example.com
    SSH tunnel:  rh.example.com:2222               (__RH_SSH_ADDR__, then ssh_host:ssh_port)
    Client:      RemoteHound script v2, OpenSSH_9.6p1   (protocol version, first word of `ssh -V`)
    Install:     system-wide (running as root)     (or: this user only (not root; …))
```
A value not known yet reads `not known` / `not checked yet`. Every failure is **one line**:
`✗ Step <n> of 6 (<stage>) failed: <why>. Fix: <what to do>` (before stage 1: `✗ Could not start:
…`), followed by the block. Exit status (sh; PowerShell sets `$LASTEXITCODE`): `0` connected, `1`
error (nothing changed on a failed enrollment), `2` registered but the tunnel is not up (the watchdog
keeps retrying; §7), `3` (macOS only) connected, but Screen Sharing and Remote Login are both off, so
nothing can be reached (§7).

## 1b. Provisioning codes (ADR-0011)

A provisioning code is a reusable code for unattended enrollment from build scripts: `rhp_` followed by
32 characters of the one-time code alphabet (about 158 bits), made by an admin for one group and one
machine type, with a use limit (1–100) and an expiry (≤ 365 days). It goes through exactly the same
doors as a one-time code — `GET /e/{code}`, `GET /e` with `X-RemoteHound-Code`, and the redeem (§2) — with
the same wrong-code limits; the scripts need no option and behave the same (`--tasks=`, `RH_TASKS`).
It is never accepted by the SSH enrollment of §9 (the login name must be a one-time code).

Differences in the server's answers: each successful redeem takes one use (atomically: two machines
racing for the last use cannot both get it); with no uses left the redeem answers `ENROLL_CODE_USED`
(410) and the script line says the limit was reached; `ENROLL_WRONG_OS` takes no use. The device's
name is the reported hostname, its console task limit (`task_cap`) is the code's (`off` or `catalog`;
the device still reports its own level, §12), and when the code has *replace* on, the server deletes
older entries of the same machine (same group, OS and hostname) that are offline, active and were
enrolled with the same provisioning code or one since revoked. None of this changes what the scripts send or receive.

`bootstrap.ps1` with an empty code literal reads `RH_PROVISION_CODE` from its own process (surrounding
white space and letter case forgiven), requires `^rhp_[a-hjkmnp-z2-9]{32}$`, and stops with `Could not
start: RH_PROVISION_CODE …` before changing anything when it is missing or wrong. It never prints it. A
code the server did fill in wins over the variable. `bootstrap.sh` always has the code filled in: `sh`
reads it from a pipe and nothing logs it.

Recommended unattended forms (the code in `RH_PROVISION_CODE`, never on a command line or in a URL):
```sh
printf 'X-RemoteHound-Code: %s\n' "$RH_PROVISION_CODE" | curl -fsSL -H @- https://rh.example.com/e | sh -s -- --tasks=catalog
```
```powershell
$env:RH_TASKS = 'catalog'; irm -Headers @{ 'X-RemoteHound-Code' = $env:RH_PROVISION_CODE } https://rh.example.com/e | iex
```

## 2. Redeem

`POST {base}/api/v1/enroll` with JSON (see `api/openapi.yaml` → `EnrollRequest`):
```json
{"code":"k7q2mx","public_key":"ssh-ed25519 AAAA... rh","hostname":"laptop1","os":"macos",
 "os_version":"15.1","services":[{"kind":"ssh","remote_port":22},{"kind":"vnc","remote_port":5900}],
 "client_version":"2","install_scope":"user","install_user":"ada"}
```
`install_scope` is `system` (installed as root / Administrator: starts at boot) or `user` (one account's
logins only); `install_user` names that account and is sent only with `user`. Both are optional: an
older script omits them and the device shows the install type as not reported. Other values are dropped.
Response `201 {"data": EnrollResult}`:
```json
{"device_id":"dev_8f3k…","device_name":"laptop1","ssh_host":"rh.example.com","ssh_port":2222,
 "known_hosts_line":"[rh.example.com]:2222 ssh-ed25519 AAAA…",
 "forwards":["22:localhost:22","5900:localhost:5900"],"fingerprint":"SHA256:…","client_ip":"203.0.113.7",
 "knock":{"id":"kn_…","secret":"<64 hex>","base":40000,"range":1024,"host":"rh.example.com"}}
```
`knock` (optional) is the device's own knock credential for its watchdog (§11). It is present only when
the server's host firewall helper has knocking on, a helper profile holds the tunnel port and
`client_version` is a number ≥ 2 (an older script would drop the secret). Older servers, and servers
without knocking, omit it; the scripts then do not knock. The answer is sent `Cache-Control: no-store`.
`client_ip` is the address this request came from, by the same rule and in the same form as
`__RH_SEEN_IP__` (§1), or `""`. Scripts show it in the diagnostics block (and say so if it differs from
the address that fetched the script); a value that is not an IP literal is ignored. Older servers omit it.
`code` may be a provisioning code (§1b). Errors are problem+json with `code`: `ENROLL_CODE_INVALID` (404), `ENROLL_CODE_USED` (410; for a provisioning code: no uses left),
`ENROLL_CODE_EXPIRED` (410), `ENROLL_WRONG_OS` (400: the code is for another OS; not consumed), `ENROLL_KEY_INVALID` (400), `RATE_LIMITED` (429). Scripts print `detail`
in their failure line with a fix per `code` (a new code; wait a minute; the right machine; the ssh
command), or "the server has a problem" for a 5xx. No answer at all → "Could not reach the server at
<base> (no answer: network, proxy, firewall or TLS problem). Fix: …".

Service detection the scripts do before redeeming (localhost TCP connect, 1 s timeout):
`ssh` 22 · `rdp` 3389 · `vnc` 5900. Services that were just enabled by stage 4 are included even if not
yet listening. If nothing is detected, send `ssh:22` anyway (the operator can add services later).

## 3. Files written on the device (nothing else is installed)

| OS | Root / admin | Not admin |
|---|---|---|
| Linux | `/etc/remotehound/` + systemd system unit `remotehound-tunnel.service` | `~/.config/remotehound/` + systemd **user** unit (prints the `loginctl enable-linger` hint) |
| macOS | `/Library/Application Support/RemoteHound/` + LaunchDaemon `/Library/LaunchDaemons/net.remotehound.tunnel.plist` | `~/Library/Application Support/RemoteHound/` + LaunchAgent `~/Library/LaunchAgents/net.remotehound.tunnel.plist` |
| Windows | `%ProgramData%\RemoteHound\` + Scheduled Task `RemoteHound Tunnel` (SYSTEM, at startup + every 5 min, IgnoreNew) | `%LOCALAPPDATA%\RemoteHound\` + Scheduled Task for the current user at logon |

Directory contents: `id_ed25519` (+ `.pub`; private key mode 600 / Windows ACL owner+SYSTEM only —
OpenSSH refuses keys readable by others), `known_hosts` (the pinned line), `device.conf` (KEY=VALUE:
`RH_BASE_URL`, `RH_DEVICE_ID`, `RH_SSH_HOST`, `RH_SSH_PORT`, `RH_FORWARDS` space-separated,
`RH_CLIENT_VERSION`), `tunnel.sh`|`tunnel.ps1` (the watchdog), `tunnel.log` (rotated at 1 MB, keep 1),
`uninstall.sh`|`uninstall.ps1`; `knock.sh` (macOS/Linux: the watchdog's knock, bash, always written) and,
only with a knock credential (§11), `knock.conf` (KEY=VALUE: `RH_KNOCK_ID`, `RH_KNOCK_SECRET`,
`RH_KNOCK_HOST`, `RH_KNOCK_BASE`, `RH_KNOCK_RANGE`; mode 600 in the 700 folder / the folder's protected
ACL on Windows, exactly like the private key) and `.knock_window` (the last window it knocked in).
Re-enrollment removes `knock.conf` when the new answer has no credential.
Linux/macOS also: `remotehound-tasks` (the device task runner, §12),
`tasks.conf` (the task level, §12.1; `off` unless root chose otherwise) and, once tasks run, `tasks/`.
Linux/macOS root installs from client v6: `remotehound-login` (§13) and, while passkey sign-in is set up,
`login.conf` (mode 600). That feature is the only one that also writes outside the directory: one line in
one account's `~/.ssh/authorized_keys`.
Windows, Administrator installs only: `remotehound-tasks.ps1`, `tasks.conf`, `tasks\` (§12.9) and, from client 10, `update-keys` (§12.14).

## 4. The tunnel connection

```
<recent log> | ssh -T -i <dir>/id_ed25519 \
  -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=<dir>/known_hosts \
  -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -o ConnectTimeout=15 \
  -p <RH_SSH_PORT> -R 22:localhost:22 -R 3389:localhost:3389 … \
  <RH_DEVICE_ID>@<RH_SSH_HOST> agent v2 os=<os> ver=<client_version> host=<hostname> services=<kind:port,…> \
  tasks=<off|catalog|custom> [login=<account>] [model=<hw.model> user=<console user> osver=<macOS version>] \   ← Mac facts: macOS only
  [product=<product name> serial=<serial number>]                                                           ← hardware facts: macOS + Linux, client 9
```
(`agent v2` = the v1 facts plus `tasks=`, §12.2. Older watchdogs send `agent v1 …` without it; the
server accepts both. Windows sends `agent v2 os=windows ver=… host=… services=… tasks=<off|catalog>`
from client version 3 (§12.9); a Windows client 2 still sends `agent v1`.)
- Username = device id. Auth = public key only.
- `login=` (client v6, root installs): passkey sign-in is in place for that account, §13.3.
- Mac facts (optional, each left out when empty): `model` = `sysctl -n hw.model` (e.g. `MacBookPro11,1`),
  `user` = `stat -f%Su /dev/console` (`root` at the login window; `^[A-Za-z_][A-Za-z0-9._-]{0,31}$`),
  `osver` = `sw_vers -productVersion` (`^[0-9]{1,3}(\.[0-9]{1,3}){0,3}$`). Device-reported, shown as such.
  Unknown keys are ignored, so older servers accept them.
- Hardware facts (client v9, macOS and Linux, `agent v2` only; each left out when empty). Read once per
  watchdog start, not per connect:
  - `product`: macOS — `product-name` from `ioreg -r -k product-name -d1` (Apple silicon, e.g.
    `Mac Studio (2025)`), else `Model Name` from `system_profiler SPHardwareDataType` (Intel, e.g.
    `MacBook Pro`). Linux — `/proc/device-tree/model` (Raspberry Pi and other boards), else
    `/sys/class/dmi/id/sys_vendor` + ` ` + `product_name`.
  - `serial`: macOS — `IOPlatformSerialNumber` from `ioreg -rd1 -c IOPlatformExpertDevice`. Linux —
    `/proc/device-tree/serial-number`, else `/sys/class/dmi/id/product_serial` (readable by root only, so
    a user install on a PC sends none; the device-tree file is readable by everyone).
  - Encoding, because the line splits on spaces: `product` writes a space as `_` and `(` / `)` as `~`,
    drops every other character outside `[A-Za-z0-9._,-]` and keeps 80 characters
    (`Mac_Studio_~2025~`); the server checks `^[A-Za-z0-9._,~-]{1,80}$` and turns `_` back into a space
    and `~` into `(` at the start of a word, `)` elsewhere. `serial` keeps `[A-Za-z0-9._-]`, 64
    characters, and the server checks `^[A-Za-z0-9._-]{1,64}$`.
  - The server drops firmware placeholders (`To be filled by O.E.M.`, `Default string`, `Not Specified`,
    `System Serial Number`, `0123456789`, one character repeated, …) and keeps the last reported value
    when a line has none. Device-reported, shown as such; the serial is shown to admins only.
- On macOS the watchdog runs `caffeinate -s -w <its pid>` (OS X 10.8+): on AC power the Mac does not
  sleep while it runs (on battery it sleeps as usual; the display still sleeps and locks). The
  assertion ends with the watchdog.
- **stdin** = the last 50 lines of `tunnel.log` (then EOF). The server stores them as the device's client
  log tail (max 200 lines, each truncated to 500 bytes; invalid UTF-8, control characters other than
  tab, Unicode format characters (bidi, zero-width, BOM, tags) and line/paragraph separators are stripped).
- **stdout** = control lines from the server, one per line, appended to `tunnel.log`:
  - `ok <device_id>` — accepted; forwards bound.
  - `ping` — informational heartbeat (every 60 s).
  - `reconnect` — server asks the client to reconnect (session will be closed by the server).
  - `revoked` — the device was disabled or deleted. The watchdog must **stop** (exit 0 and not restart):
    it writes `revoked` into `<dir>/state` and the supervisor sees it and stays down. Client v6 also
    removes its passkey sign-in line (§13.2).
  - `task <run-id>` — (`agent v2`, level not `off`) a device task waits: a root watchdog starts
    `remotehound-tasks run <run-id>`, which fetches and checks it itself (§12.3). After `ok` a root
    watchdog also starts `remotehound-tasks flush`. The runner is started outside the tunnel's service
    (a transient `systemd-run` unit, else a new process group that ignores `HUP`, never through `nohup`:
    macOS 26's refuses to run in a system service; Windows: WMI `Win32_Process.Create`,
    §12.9), so stopping the tunnel never kills a task.
- The requested remote bind port is the **service identity**, not the server port. The server binds its
  own internal port. Allowed: the ports in the device's `services`. Anything else is refused (and with
  `ExitOnForwardFailure=yes` ssh exits — the watchdog logs it and retries with backoff).
- Exec of anything other than `agent v1|v2 …`, shell, pty, X11, agent forwarding and `direct-tcpip`
  (local forwards) are rejected. (Typed tunnels use `hello v1` instead: §9. The separate
  `<device_id>+task` login runs only `task-fetch v1` / `task-result v1`: §12.4; the `<device_id>+login`
  login runs only `login-ca v1`: §13.)

## 5. Watchdog behavior (self-healing)

```
backoff = 2; knock_next = true                # knock on start, if there is a credential
loop:
  if state file says revoked: exit 0
  if knock_next: knock()                      # §11; nothing without knock.conf
  start = now
  run the ssh command above (blocking)
  rc = exit code; log "ssh exited rc=<rc>"
  if tunnel.log's last control line is "revoked": write state=revoked; exit 0
  knock_next = ssh's stderr contains "Connection refused", "timed out" or "Timeout, server"
                                              # unreachable, not "Permission denied"
  if now - start > 60: backoff = 2            # it was a healthy session; reconnect fast
  else: backoff = min(backoff * 2, 300)
  sleep backoff + random(0..backoff/2)        # jitter
```
Log lines: `<RFC3339 UTC> <LEVEL> <message>`, never the private key, never full environment.
The supervisor restarts the watchdog if it dies (systemd `Restart=always RestartSec=5`, launchd
`KeepAlive` + `ThrottleInterval 10`, Windows task repeats every 5 min with `MultipleInstances IgnoreNew`).

## 6. Stage 4 — enabling built-in services (needs admin; each step skips with a clear message otherwise)

- **Linux**: start/enable `sshd`/`ssh` via systemctl if installed. GNOME: `grdctl rdp enable` (+ hint
  that credentials must be set with `grdctl rdp set-credentials`, which needs the user's session). KDE: hint
  for krdp. Never install packages.
- **macOS**: `systemsetup -setremotelogin on` (may need Full Disk Access for Terminal — print how). Screen
  Sharing cannot be turned on from a script on current macOS: open
  `x-apple.systempreferences:com.apple.Sharing-Settings.extension` and print the one toggle to flip.
- **Windows**: `Set-ItemProperty HKLM:\System\CurrentControlSet\Control\Terminal Server -Name fDenyTSConnections 0`
  (Pro/Enterprise only — detect Home via `(Get-CimInstance Win32_OperatingSystem).Caption` and skip RDP with an
  explanation). Optional OpenSSH Server via `Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0`.
  **Do not** enable the "Remote Desktop" firewall rule: the tunnel connects to localhost, so RDP stays
  closed to the LAN.

## 7. Status poll (stage 6)

`GET {base}/api/v1/enroll/status?device_id=…&fingerprint=…` every 2 s for up to 60 s →
`{"data":{"online":true,"forwards":["22:localhost:22"]}}`. Print `Connected as <name> ✓`.

Otherwise the script reads the lines `tunnel.log` gained since stage 5 (Windows: the whole log, written
fresh in stage 5). Once ssh has exited at least twice and one of its own errors (`WARN ssh: …`) is
recognized, it stops waiting; after 60 s it stops anyway. It prints the last 6 log lines, that the
device is registered and keeps retrying, and one failure line (§1a), exit status 2:

| ssh's error contains | Failure line says | Fix |
|---|---|---|
| `Host key verification failed`, `IDENTIFICATION HAS CHANGED`, `host key is known` | host key mismatch | do not work around it; tell the helper |
| `remote port forwarding failed for listen port N` | the server refused to forward port N | the helper adds/removes that service |
| `Connection refused` | the SSH port host:port refused the connection | server's SSH service down or wrong port in Settings |
| `timed out`, `No route to host`, `Network is unreachable`, `Operation not permitted` | could not reach host:port (timed out or blocked) | a firewall blocks outgoing TCP port N; try another network |
| `Could not resolve hostname`, `not known`, `nodename nor servname` | could not look up the SSH host (DNS) | check the connection / DNS |
| `Permission denied` | the server refused this device's key | device deleted or disabled; new code |
| `Unable to negotiate`, `no matching` | no encryption method in common | update OpenSSH (OS X 10.9/10.10: the Older Mac command) |
| none of these | the server has not seen the tunnel within 60 s | read the log lines to the helper |

**macOS, after `Connected`:** the script checks localhost 5900 and 22 (§2's probe). If it opened the
Sharing pane in stage 4 it first waits up to 60 s for Screen Sharing. Screen Sharing off but Remote
Login on → a warning (terminal only), exit 0. Both off → failure line "connected, but Screen Sharing and
Remote Login are both off …", exit 3. If the probe cannot tell (no `nc`, no `bash`), it says nothing.

Test hooks (only with `RH_TEST_MODE=1`, used by `client/test/run.sh`): `RH_TEST_SSH_ERR` makes stage 5
log that ssh error twice, as the watchdog would; `RH_TEST_SHARING=off|ssh` simulates the macOS check.

## 8. Uninstall

`uninstall.sh|ps1` in the directory: stop + remove the supervisor entry, delete the directory (with
the task runner, `tasks.conf` and every run folder). Before the directory goes, client v6 removes its
passkey sign-in line from the account's `authorized_keys` (§13.2); if it cannot, it says which line to
delete by hand. It does not disable sshd/RDP (the person may rely
on them) but says so. Changes a task made (updates, a user, power settings) stay.

Every step is tried even when one fails. From client v16 (Windows 9) each is then checked: the service stopped
(`systemctl is-active`; `launchctl print`, or `launchctl list net.remotehound.tunnel` on OS X 10.9, which has no
`print`; on Windows the Scheduled Task gone), the unit or plist file gone, the watchdog process gone, no process
left whose command line names the directory (an `ssh -R` that outlived its watchdog: sent SIGTERM first; on
Windows the same ssh/PowerShell query as before), the passkey line removed, the directory gone. If anything is still there, the last lines say `RemoteHound could not be removed completely.
Still there: <what>.` and how to fix it, and the exit status is 1; only a complete removal prints
`RemoteHound has been removed from this computer.` and exits 0. (Earlier clients said "removed" in every case.)
`RH_TEST_MODE=1` still only prints what it would run, and checks nothing.

## 9. Script-free enrollment over SSH (ADR-0005)

No script is downloaded or run: the person types one command that uses the system's own OpenSSH client
(Windows 10 1809+ / 11 / Server 2019+, macOS, Linux). The enrollment code is the SSH username.

**Code modes** (`POST /api/v1/enrollments` → `mode`):
- `persistent` (default): the scripts (§1–8), **or** ssh with an ed25519 key (RSA for the
  older-Mac command) → device transport `ssh-manual`.
- `attended`: ssh with **no key** → device transport `ssh-attended`; one session, never logs in again.
  `GET /e/{code}` answers a script that explains and exits 1; `POST /api/v1/enroll` answers
  `ENROLL_WRONG_METHOD` (400). Neither consumes the code.

**The commands** (`EnrollmentCreated.ssh.unix` / `.windows`, built by the server from allow-listed
values, or not at all):
```sh
# unix (attended); persistent inserts the two ssh-keygen steps and "-i … -o IdentitiesOnly=yes"
D=~/.remotehound/rh.example.com-2222    # (spelled out in the real command) one folder per server host+port
mkdir -p $D && echo '[rh.example.com]:2222 ssh-ed25519 AAAA…' > $D/known_hosts && \
  ssh -o StrictHostKeyChecking=yes -o UserKnownHostsFile=$D/known_hosts -o ServerAliveInterval=15 \
  -p 2222 -R 22:localhost:22 -R 5900:localhost:5900 k7q2mx@rh.example.com hello v1 os=$(uname -s) host="$(hostname)"
```
```bat
:: windows (cmd.exe; PowerShell users type cmd first)
mkdir "%USERPROFILE%\.remotehound\rh.example.com-2222" 2>nul & (echo [rh.example.com]:2222 ssh-ed25519 AAAA…)>"%USERPROFILE%\.remotehound\rh.example.com-2222\known_hosts" && ssh … -R 3389:localhost:3389 -R 22:localhost:22 k7q2mx@rh.example.com hello v1 os=windows host=%COMPUTERNAME%
```
Persistent keys: `rm -f` then `ssh-keygen -q -t ed25519 -N '' -C remotehound -f ~/.remotehound/<host>-<port>/id_ed25519`
(cmd: `del /q … & ssh-keygen … -N ""`) — a fresh key every time, like the script. The folder is per server
(`<host>-<port>`), so one machine can be enrolled on several RemoteHound servers. ssh expands the `~` in
`-i` / `UserKnownHostsFile` itself, also on Windows.
Forwards by machine type: Windows 3389 + 22, macOS 22 + 5900, Linux 22 + 3389, any 22 + 3389 + 5900.

**Older Macs** (`EnrollmentCreated.ssh.mac_legacy`; for codes with machine type Any or macOS). OS X
10.9 and 10.10 ship OpenSSH 6.2, which Apple builds **without ECC**: no ed25519 (added in 6.5 anyway),
no ECDSA, no ECDH or curve25519 key exchange, and (being older than 7.2) no `rsa-sha2-*` signatures.
Any command naming an ECC type fails before connecting ("Bad protocol 2 host key algorithms"). Their
curl cannot negotiate the console's TLS either, so neither the scripts nor the commands above work
there. The server therefore also has an **RSA host key** (3072-bit `ssh_host_rsa_key` next to the
ed25519 one, made on first start) and offers both; OpenSSH prefers the type already pinned in
`known_hosts`, so existing devices are unaffected. The older-Mac command is the unix command with: the
RSA pin instead of the ed25519 one, `-o HostKeyAlgorithms=ssh-rsa`, an RSA key
(`-t rsa -b 3072 -m PEM`, file `id_rsa`; PEM because 6.2 cannot read the newer key format) for
persistent codes, `caffeinate -is` in front of `ssh` (attended: only while the window is open), and
`os=macos host="$(hostname)" model=$(sysctl -n hw.model) user=$(stat -f%Su /dev/console) osver=$(sw_vers -productVersion)`.
It negotiates `diffie-hellman-group-exchange-sha256`, `aes128-ctr` and `hmac-sha2-256(-etm)`, with
the RSA host key and the device's key both signing as `ssh-rsa` (SHA-1: the only RSA signature 6.2
has; see THREAT_MODEL S4b). No SHA-1 key exchange or MAC. A device enrolled with an RSA key gets a
reconnect command with `id_rsa` and the same host key option;
every Mac reconnect command starts with `caffeinate -is`. Every typed command and reconnect command names
the one host key type it pins (`-o HostKeyAlgorithms=ssh-ed25519` or `ssh-rsa`): OpenSSH
prefers the pinned type by itself only when no `HostKeyAlgorithms` is configured, and these commands read
the user's ssh config. `ssh.mac_legacy_host_key_fingerprint` is the RSA key's SHA256 fingerprint
(OpenSSH 6.2 itself prints MD5 fingerprints). Reconnect commands printed before this option existed do
not have it; a machine whose ssh config sets `HostKeyAlgorithms` runs the full command again.

**Authentication.** Username = code (case-insensitive, `^[a-hjkmnp-z2-9]{6}$`). Attended: SSH `none`.
Persistent: `publickey`, ed25519 or RSA of at least 2048 bits only, signature verified. Every code
lookup counts against the same wrong-code limiter as `/e/{code}` (§1); any other key type (ECDSA, DSA,
shorter RSA) is refused before any lookup. The script redeem (`POST /api/v1/enroll`) still takes ed25519 only. At most 3 code
lookups per TCP connection, and at most 2 logins per code (64 in total) may wait for hello at once.
`none` is refused for any other username.

**Before hello.** The login is no device yet. **Every** global request (`tcpip-forward`, keepalives, …)
is held in order (at most 8, else the connection closes) and answered after hello. The client must open
one session channel and send `exec "hello v1 [os=<linux|macos|windows|Linux|Darwin>] [host=<name>] [model=… user=… osver=…]"`
(values `^[A-Za-z0-9._:,-]{1,128}$`, the Mac facts as in §4; others are dropped) or a bare `shell` request (= `hello v1`)
within **10 s**, or the connection is closed. If `os` is absent, `OpenSSH_for_Windows` in the client
banner means `windows`.

**Hello.** The server consumes the code and creates the device in one transaction: name/group from the
code (else the hostname), services = the held `-R` requests for 22/3389/5900, `client_version` = the
banner without `SSH-2.0-` (charset-limited, 64 chars). `ExpectedOS` mismatch → refused, **not**
consumed. On refusal the server writes `RemoteHound could not connect this machine: <reason>` and
closes with exit status 1.

**stdout** (plain text for a person, not control lines):
```
RemoteHound: connected as "<device name>".
Connection code: 4F7K (read it to the person helping you).
To reconnect later without a new code, run:          ← persistent only
  ssh -i ~/.remotehound/rh.example.com-2222/id_ed25519 -o IdentitiesOnly=yes … -p 2222 -R … dev_8f3k…@rh.example.com hello v1
Keep this window open. Close it, or press Ctrl+C, to end the session.
```
The connection code is 4 characters, new per connection, shown on the device page (`connection_code`).
No `ping` lines; `revoked` / `reconnect` become a sentence. **stdin is never read** (it is a keyboard,
not a log): typed devices have no client log.

**Later logins (`ssh-manual`).** Username = device ID, the bound key; `hello v1` (or shell) instead of
`agent v1` — each command only on its own transport. A `-R` for 22/3389/5900 not yet declared is
declared then bound (clients need not send their `-R` requests before hello); any other port is
refused. `ssh-attended` devices are refused at authentication. Nothing restarts a typed tunnel
(unless it is made permanent: §10).

## 10. Making a typed device permanent over SSH

For an `ssh-manual` device on macOS or Linux, the hello text after enrollment and the device page
(`install_command`) show:
```sh
ssh -i ~/.remotehound/<host>-<port>/<id_rsa|id_ed25519> -o IdentitiesOnly=yes -o HostKeyAlgorithms=<pinned type> \
  -o StrictHostKeyChecking=yes -o UserKnownHostsFile=~/.remotehound/<host>-<port>/known_hosts … \
  -p <port> <device_id>+install@<host> install v1 | sudo sh
```
**The install login.** Username `<device_id>+install`, the device's bound key (same checks as a device
login). It is never registered as the device's tunnel, so a live typed tunnel stays up; one per device
at a time. Allowed: one session channel running ONE command:
- `install v1` → stdout: the install script, exit status 0. Recorded on the device (`install_fetched_at`).
- `rekey v1 <ssh-ed25519|ssh-rsa> <base64>` → stdout `ok`, exit 0: the key replaces the
  device's key (only within an hour after `install v1`; not a key already in use, this device's
  included). Recorded (`install_rekeyed_at`). The typed key stops working at once; a tunnel it opened
  earlier is closed after 10 minutes unless the watchdog has replaced it. `install_command` is no
  longer shown.

Refused: every global request (`tcpip-forward`, …), any other channel, shell, pty, any other command
(the session ends). A refusal of `install`/`rekey` by the server is one line on stderr and exit status
1. The connection is closed after 30 s regardless.

**The script** is `bootstrap.sh` in *adopt mode*: the server fills `RH_BASE_URL` and the `RH_ADOPT_*`
values (device ID, SSH host and port, the known_hosts line for the device's key type, the forwards, the
typed key's file name), and the `RH_KNOCK_*` values with the device's knock credential (§11) or `''`;
`RH_CODE` stays a placeholder. Each `install v1` makes a new credential and replaces the device's
previous one. Stages: 1 as usual; 2 makes a **fresh** key in
the install folder (ed25519, or 3072-bit RSA in PEM where ssh-keygen has no ed25519) and finds the typed key in
`~/.remotehound/<host>-<port>/` of the user who ran the typed command (under sudo, `$SUDO_USER`'s home);
3 takes the registration from the script (validated like a stage 3 answer; no HTTP); 4 as usual; 5 first
logs in once more as `<device_id>+install` **with the typed key** and runs `rekey v1 <new public key>` —
anything but `ok` stops the install with nothing installed — then moves the new key into place at once
(from v16 without ever deleting it or the earlier pair first: the new `.pub` is copied beside its place and
renamed over it, the old one kept aside, and the private key is renamed over the old one as the last step; if any
step fails, the old `.pub` goes back, the new pair stays whole as `id_*.new` — the server knows only it now —
and the install stops with exit 1; first-time enrollment's stage 5 does the same, before it stops a running
tunnel or update, so a failed swap leaves the old install running; after a swap no other key type is left,
`.new` files included)
and from then on ignores a hang-up (a session through the typed tunnel may drop), then writes the files
(`device.conf` gains `RH_KEYFILE`) and starts the service; 6 waits
up to 60 s for `server: ok <device_id>` in the lines `tunnel.log` gained since stage 5, instead of polling
HTTPS. No request goes to the web server. Why the rekey: the typed key lives in the user's home, readable
by anything running as that user; after the install only the root-owned key (system install) works.

**Promotion.** The watchdog logs in as the device with `agent v1`. For a typed device that is refused
unless the rekey happened, the command is a valid `agent v1` and this connection logged in with the key the rekey bound; then the device becomes a script
device (`ssh-r`) and stays one
(`device.install` audit, step `promote`). Its typed tunnel, if still open, is replaced, so a session that
came in through it drops once. Afterwards the typed reconnect command is refused (wrong transport) and
`+install` serves nothing more.

**Watchdog** (all installs): `RH_KEYFILE` (the ed25519 key by default, or `id_rsa`) picks the key,
and `-o HostKeyAlgorithms=<type of the known_hosts line>` names the pinned host key type.

## 10a. Reinstalling the client in place (ADR-0019)

For a script device (`ssh-r`) on macOS or Linux whose client is broken but whose install folder still holds its key
and `known_hosts`. A person opens it (`POST /api/v1/devices/{id}/reinstall`), which sets a one-hour window on
the device and returns a command that, inside the install folder, knocks if there is a `knock.conf`, then runs
```sh
ssh -T -F /dev/null -i <id_ed25519|id_rsa> -o UserKnownHostsFile=known_hosts … <device_id>+install@<host> install v1 | sh
```
as root (a system install) or as the install's own account (a user install). It is the install login of §10 with
these differences:
- `install v1` is answered only while the window is open; the script may be fetched more than once in it. The
  device's first tunnel connection after a fetch closes the window (audited `device.reinstall`, step closed); a
  connection before any fetch leaves it open.
- `rekey v1` stays refused: the device keeps its key, so an interrupted run can always be repeated.
- The forwards are exactly the device's declared services (the server refuses a script device any other, and one
  refusal ends the connection). Stage 1 takes `RH_SERVICES` from them; no service is probed or turned on.
- The script has `RH_ADOPT_REINSTALL=1` and the device's public key in `RH_ADOPT_PUB`. Stage 2 derives the public key
  from the key in the install folder; a missing, unreadable or different key stops it with nothing changed. Stage 5
  binds nothing, leaves a per-user install alone, and rewrites the other files and the service entry. `tasks.conf`
  and `login.conf` stay; `update-keys` is written again.
- `RH_KNOCK_*` is the knock credential the device already has (a new one only if it has none). With none in the
  script, an existing `knock.conf` stays.

It needs no particular client version on the device. (Client version 12 is the script with this mode; the files it installs work like those of 11.)

## 11. The watchdog knocks by itself (client version 2; ADR-0006)

When the server's host firewall helper has knocking on, an installed device's tunnel port may be closed
to its address after the address changes. The watchdog then lets itself back in with its **own knock
credential**, made at enrollment.

**Issuing.** On `POST /api/v1/enroll` (client version ≥ 2) and on `install v1` (§10) the server makes a
device-owned credential when the helper reports a knock range and some profile holds
`tcp/<ssh_public_port>` (else a profile named `tunnel`; else none). Its profiles are those, open duration
the default (8 h), `auto: true` (the console shows "Auto: created at enrollment"), audited
`firewall.knock_create` with `auto: true` (and `replaced` on rotation). Any earlier auto credential of
the same device (same device ID: a repeated `install v1`; a script re-enrollment is a new device) is
replaced in the same store transaction, and its open addresses move to the new one.
The device receives `{id, secret, base, range, host}`; every value is allow-listed before it is sent
(`^kn_[a-z0-9]{8,32}$`, 64 lower-case hex, range 64–4096 with base+range−1 ≤ 65535, host = the
settings' SSH host by the hostname allow-list and equal to `ssh_host`). Without a helper, without
knocking, or with a full credential table (2000) enrollment goes on without one. Deleting the credential
in the console stops the device knocking until it enrolls again. A disabled or deleted device's
credential is unknown to the verifier, as for every device credential.

**Device side.** The script re-checks each value (the same patterns, no leading zeros, and `host` must
equal the tunnel host); an unusable credential is dropped with a warning and enrollment goes on. It
writes `knock.conf` (§3) and never prints the secret (not in step output, the diagnostics block or
`tunnel.log`).

**When it knocks** (`tunnel.sh` and `tunnel.ps1`): once on start, and before the next connect after a
session whose ssh errors contain `Connection refused`, `timed out` or `Timeout, server` (the address
could not reach the server) — never after `Permission denied` or other errors. At most once per 30 s
window (`.knock_window`; the server opens each window once anyway; a knock that could not be sent does
not use up its window), then it waits 1.5 s (2 s where `sleep` has no fractions) and connects. Backoff is unchanged. Each knock logs
`INFO knocked <host> <credential id>` (or `WARN knock failed (rc=N)` / `knock failed: <reason>`).

**The knock** is the one from ADR-0006 (`w = floor(unix/30)`; `h = HMAC-SHA256(key = the secret's hex
text, "rh-knock-v1|<id>|<w>")`; port i = `base + uint16be(h[2i..2i+1]) mod range`; three UDP datagrams
`rh1 <id> <i>`, 0.3 s apart):
- macOS/Linux: `bash knock.sh knock.conf`. The watchdog stays `/bin/sh`; bash is used for `/dev/udp`
  only. `knock.sh` reads `knock.conf` itself (parsed, never sourced; values re-validated, exit 2
  otherwise) and builds the HMAC from two plain `openssl dgst -sha256 -binary` runs over the key XOR
  ipad/opad (the 64-byte hex key is exactly one SHA-256 block), so **the secret is never on a command
  line** that other local users could read in `ps` (unlike `openssl dgst -hmac <key>`). Works with
  bash 3.2 and OpenSSL 0.9.8 (OS X 10.9). Without bash or openssl the watchdog logs
  `not knocking: bash or openssl is not installed` once and carries on.
- Windows: `HMACSHA256` + `UdpClient` inside `tunnel.ps1`.

A knock is not a login: the tunnel still needs the device key. As for every knock, the device's clock
must be within about a minute of the server's.

Test hooks (only with `RH_TEST_MODE=1`): `RH_TEST_KNOCK_WINDOW` (+ `RH_TEST_KNOCK_STEP` × attempts)
replaces the watchdog's rate-limit window.

## 12. Device tasks (ADR-0007; protocol `agent v2`)

macOS, Linux and Windows (§12.9; client v3), **system-scope script installs only** (`ssh-r`, root /
SYSTEM). Typed (`ssh-manual`), attended and user-scope installs never run tasks. The device decides what
it will run: the server can ask, and the device refuses anything above its own level. Windows runners
have levels `off` and `catalog` only, and the server caps a Windows device's effective level at
`catalog`; it still checks every task's OS list (a task that does not list `windows` is not eligible).

### 12.1 Consent: the task level (set on the device, never by the server)

| Level | Runs |
|---|---|
| `off` (default; every device enrolled before tasks, every user-scope install) | nothing |
| `catalog` | the catalog tasks below: code shipped in the client; the server sends only a name and parameters |
| `custom` | the catalog, plus admin-written scripts (hash-checked, ≤ 64 KiB) and `client.update` |

From client v7 `catalog` and `custom` also include `client.signed`: new versions of the client, only if they are
signed with a key this device trusts (§12.12). `remotehound-tasks updates off` refuses them and keeps the rest.
Windows from client 10 the same at `catalog` (§12.14; `remotehound-tasks.ps1 updates off`).

Set by root on the device only:
- at enrollment: add `-s -- --tasks=catalog` (or `--tasks=custom`) to the `sh` that runs the script, as
  root (`… | sudo sh -s -- --tasks=catalog`). `--tasks=off` is the default. Without root the flag is
  ignored with a warning (level `off`); any other value stops the script before anything changes.
- later: `sudo sh "<dir>/remotehound-tasks" enable catalog|custom`, `… disable` (back to `off`),
  `… pause` / `… resume` (keep the level, refuse runs meanwhile). The level is stored in
  `<dir>/tasks.conf` (`RH_TASKS=off|catalog|custom`, `RH_TASKS_PAUSED=0|1`, from v7 `RH_UPDATES=on|off`, mode
  600, in the root-only folder); `enable`, `disable`, `pause`, `resume` and `updates` restart the tunnel so the server sees the new level.
- The console can only **lower** it (Device → Tasks → pause = a server-side cap `off` or `catalog`); it
  never raises a device above what the device reported.

### 12.2 The agent line (v2)

The watchdog of this version logs in with `agent v2 …`: the facts of §4 plus `tasks=<level>`
(`off|catalog|custom`; `off` when paused, not root, or no runner), and from client v7 `updates=` (§12.12; Windows from
client 10, §12.14). A v1 line still works and means
`tasks=off`. Any other `tasks=` value is read as `off`. Typed tunnels keep `hello v1` (no tasks).

### 12.3 Control line `task <run-id>`

A new stdout line, sent only to a live `agent v2` tunnel whose level is not `off`:
`task run_<16 lower-case base32>` ("you have work"; the run ID matches `^run_[a-z0-9]{6,40}$`). It
carries nothing else. The watchdog logs it (`server: task run_…`) and starts
`remotehound-tasks run <run-id>` in the background (root only; a user-scope watchdog ignores it). The
line may repeat (the server re-sends a run not fetched within 5 minutes, and on every reconnect); the
runner ignores a run ID it already has. After every `ok <device_id>` the watchdog starts
`remotehound-tasks flush` (re-send queued results, recover interrupted runs, fetch queued run IDs).

### 12.4 The task login: `task-fetch v1` and `task-result v1`

The runner opens its **own** SSH connection with the device key, the pinned host key and the options of
§4 (no `-R`), username `<device_id>+task`. Like the install login (§10) it is never registered as the
device's tunnel, so it never replaces the live one; one task login per device at a time. It is refused
unless the device is an active `ssh-r` device **with a live `agent v2` tunnel**. Allowed: one session
channel running ONE command; every global request, other channel, shell, pty, env, subsystem and any
other command is refused (the session ends). The connection is closed after 60 s regardless.

- `task-fetch v1 <run-id>` → stdout: one line of JSON, exit status 0. Refused (one line on stderr, exit
  1) when the live tunnel's level is `off`. A run ID that is not **this device's** run waiting to be
  fetched answers `not-found` on stderr, exit 1 — the same for another device's run and for an unknown,
  canceled, finished or already-fetched run (no oracle). Payload (strings and integers; only `params`
  nests):
  ```json
  {"run_id":"run_…","task":"power.set","params":{"on":"ac","sleep_minutes":"10"},
   "deadline_unix":1764417600,"deadline":"2026-11-29T12:00:00Z","timeout_seconds":1800,
   "secret_b64":"","script_b64":"","script_sha256":""}
  ```
  `params` values are strings; the runner checks each against its **own** schema (§12.6) and refuses the
  run if one is missing, unknown or out of range. `secret_b64` carries the `user.add` password (base64,
  delivered once: the server wipes its sealed copy when it answers the fetch). `script_b64` +
  `script_sha256` carry a custom script (`"task":"script"`) or the update script (`client.update`); the
  runner refuses unless the SHA-256 of the decoded bytes equals `script_sha256` and it is ≤ 65536 bytes
  (`script`) or ≤ 196608 bytes (`client.update`: the install script, packed, §12.6). The runner reads at most
  307200 bytes of fetch answer and refuses a larger one; it keeps the answer in memory only.
- `task-result v1 <run-id> <status> <exit>` with the run's output on **stdin** (text; the runner sends
  at most the last 262144 bytes, and the server keeps at most that much) → stdout `ok`, exit 0.
  `<status>`: `done|failed|timed_out|refused|interrupted|expired|skipped`; `<exit>`: `-1`…`255` (`-1` =
  the task never ran). A result for a run that is already final answers `ok` again (the server
  deduplicates by run ID: delivery is at-least-once). `not-found` (stderr, exit 1): the run is not this
  device's or no longer expected — the runner drops the result. Any other failure (no answer, refused):
  the result stays queued and is re-sent at the next `flush`.

### 12.5 The runner `remotehound-tasks` (sh, root; written by the bootstrap next to `tunnel.sh`)

- **A fixed `PATH`**: the runner sets `PATH=/usr/sbin:/usr/bin:/sbin:/bin` when it starts (outside test
  mode), before it runs any other command (even the `dirname` that finds its own folder), so no command
  it or its tasks run as root resolves to a folder another account can write (`/usr/local/bin` is often
  the console user's on a Mac with Homebrew). Custom scripts inherit it and name anything else by its
  full path. Known limit: the runner's task login uses the `ssh` found on that `PATH` (the system's, in
  `/usr/bin`); an `ssh` built by hand or installed elsewhere (`/usr/local/bin`, `/opt/…`) is used by
  the tunnel but not by the runner.
- **One run at a time**: whoever creates `tasks/lock/pid` holds the lock. The file is created by the
  shell itself with `set -C` (`O_CREAT|O_EXCL`), never decided by `mkdir` (client v5): uutils coreutils'
  `mkdir` (Ubuntu 26.04) checks first and creates afterwards, so several runners "created" one folder
  and all held the lock. A lock whose PID is gone (or is not a `remotehound-tasks` process) is stale and
  taken over — by one runner only. From client v16: the one that creates `tasks/lock/pid.claim.<dead PID>`
  the same way (`none` for a pid file still empty after a minute) and then still finds that PID in the lock,
  which it replaces by rename, so the pid file is never missing. A claim whose maker is gone is claimed in
  turn (`pid.claim.<dead PID>.<maker>`, at most 3 deep), and claims are deleted only once the lock no longer
  names the dead PID, so no claim can be made twice while it does. A chain 4 deep whose makers are all gone and
  whose newest claim is 5 minutes old (empty claims a full disk left) is deleted and the takeover tried again,
  so it cannot jam the lock for good; whoever holds the lock deletes every `pid.claim.*` left over. (Before v16 the marker was
  `tasks/lock.takeover`, deleted once older than a minute; two runners that both found it old could each
  delete it, the second deleting a new one, and both take the lock. A v16 runner deletes an old one and
  otherwise ignores it. A v15 runner and a v16 one taking the same stale lock at the very moment `client.update`
  starts the first v16 one can both hold it, once, since neither sees the other's marker.) A v4 runner that takes the lock at the very moment `client.update` starts the
  first v5 one can still overlap it, once. A run ID that arrives while busy waits in `tasks/inbox/<run-id>` and is
  processed afterwards.
- **Per run** `tasks/runs/<run-id>/`: `payload.json` (with `secret_b64` and `script_b64` blanked:
  the fetch answer is held in memory and only this blanked copy is written, so the password is never on
  disk, not even if the runner dies right after the fetch; the script is kept as `script.sh`; `flush`
  deletes any `payload.raw` an earlier runner version left), `payload.kv`,
  `params.ok` (the checked parameters), `state`, `output.log`, `exit`, `started`, `finished`, `pid`,
  `timeout`, `boot`. `state` is written (temp file + rename) **before** each step: `received` →
  `running` → `done|failed|timed_out|refused|interrupted|expired|skipped`, and `reboot_pending` for a
  task that may restart the machine (`system.restart`, `os.patch` with `restart=if-required`); `dropped`
  (local only, nothing reported) for a fetch answered `not-found` or a payload naming another run. A run
  ID that has a folder is never fetched or run again. A fetch that gets no answer leaves no folder: the
  run ID goes back to the inbox and is fetched at the next `flush`.
- **Checks, in order**: level `off` or paused → `refused` without fetching (output says why); fetch;
  payload `run_id` ≠ the requested one → dropped; task unknown or above the level (`script` and
  `client.update` need `custom`) → `refused`; a parameter invalid, missing or unknown → `refused`
  (output names it); `deadline_unix` passed → `expired` (not run); OS not supported → `refused`; script
  hash or size, or a `user.add` password that is not 8–128 printable bytes → `refused`; pre-checks →
  `skipped` (output `skipped: <reason>`).
- **Running**: the task runs (as `remotehound-tasks _exec <run-id>`) in its own process group (`setsid`,
  else `perl` `setpgrp`; with neither, the process tree is followed with `pgrep -P`) under a watchdog
  that kills the group (TERM, then KILL after 10 s) at the timeout — the smaller of the payload's
  `timeout_seconds` and the runner's own ceiling (`os.patch` 3 h, `software.install` 1 h, `security.scan` 15 min,
  1 h or 3 h by its level, every other task 30 min) →
  `timed_out`. stdout+stderr go to `output.log`, at most 1 MiB on disk (two rotating halves, so the end
  is kept; lines are cut at 4096 bytes with `fold -b`, so output without newlines cannot fill memory); exit code and duration are recorded. A `user.add` password reaches the task only on its
  stdin (written by the shell's builtin `printf`): never in an argument, the environment or a file.
- **Consent is read again right before anything runs**: the level and pause in `tasks.conf` are
  checked before the fetch, again just before the task starts, and again before an idempotent run is
  run a second time after a crash or restart. Off, paused, or below what the task needs → `refused`
  (queued and reported; the task does not run).
- **Reporting is at-least-once, execution at-most-once**: a result is queued in `tasks/outbox/<run-id>`
  and sent with `task-result v1`; it stays queued until the server answers `ok` (or `not-found`). A run
  that `flush` finds `running` with its process gone (crash, power loss, reboot) is reported
  `interrupted` and **not run again** — except idempotent tasks (`os.patch`, `software.update`,
  `software.install`, `power.set`, `system.inventory`, `logs.errors`, `security.posture`, `security.scan`, and custom scripts with a line `# remotehound: idempotent`), which run again while the
  deadline has not passed. A run `flush` finds still `received` (the runner stopped between fetch and
  start) is reported `interrupted`, exit `-1`, not run. A task that restarts the machine writes
  `reboot_pending` and the boot ID first (Linux `/proc/sys/kernel/random/boot_id`, macOS
  `kern.boottime`); after a successful `shutdown -r` it waits, and `flush` after the reboot (a new boot
  ID) reports it `done` with its output.
- `flush`: recover (above), prune, send queued results, then process the inbox. Pruning (also after
  every `run`) deletes final run folders whose result was delivered once they are 30 days old,
  `dropped` ones after a day, and — beyond 500 run folders — the oldest final ones, so a hostile server
  cannot fill the disk with run IDs. `run` and `flush` send results after every run; a
  result whose sending gets no connection (ssh exit 255) stops sending until the next `flush`.
- `enable`, `disable`, `pause`, `resume` write `tasks.conf` (temp file + rename, mode 600) and make the
  watchdog reconnect (`pkill -P <tunnel.pid> -x ssh`; the watchdog itself keeps running).
- `remotehound-tasks status` (level, paused, signed client updates, current run, queued results), `history` (the
  last 20 runs: ID, task, state, exit, time), `enable catalog|custom`, `disable`, `pause`, `resume`,
  `updates on|off` (the last five as root).


### 12.5a Minimum client version per task

A catalog entry may carry `min_client`: the first client version, per OS, whose runner knows the task
(`system.inventory` 2 on macOS and Linux; `logs.errors` 4 everywhere; `security.posture` 10 on macOS and
Linux, 6 on Windows; `security.scan` 18 on macOS and Linux, 13 on Windows). The server reads the device's reported client version (`ver=` on the agent
line) and does not make a run for a device below it, or one that reported no version: such a device is
*not eligible*, with the reason, and a fleet-wide system schedule (health, posture) skips it. The
device's Health view shows *Client update available*. This is the server being polite, not a security
boundary: a runner still refuses any task it does not know (§12.5). A server test checks that the
clients it ships meet every `min_client`.

### 12.6 The catalog (client code; the runner's schema is the authority)

| Task | Level | Idempotent | Parameters (strings on the wire) | macOS | Linux |
|---|---|---|---|---|---|
| `os.patch` | catalog | yes | `restart`: `never`\|`if-required` (default `never`); `allow_battery`: `true`\|`false` | `softwareupdate -l`, then `softwareupdate -i <label>…` (+ `--restart`) for every listed update **except macOS itself where it could strand the Mac**: an item whose title or label contains `macOS` is skipped when its version's major differs from `sw_vers` (a new major macOS), when either version cannot be read (fail closed), and always on a Mac with OpenCore Legacy Patcher installed (`/Library/Application Support/Dortania`: a point release also removes its root patches); a label starting with `-` is never passed. A line `Skipped <title>: …` says why; nothing left: `No updates to install.`, `done`. The major is the first number, and on 10.x the first two (10.14 → 10.15 is an upgrade). A list with no `* Label:` lines (10.14 and older: `   * <label>` then a tab and `<title> (<version>), …`) is read the same way on 10.14 or older, so those Macs too install by name and never an upgrade; elsewhere it is `failed` 1. `-ia` is never run. Client v17; before, `-ia`, which also installs an upgrade such as Sequoia → Tahoe | `apt-get update` + `dist-upgrade` (non-interactive, keep config) or `dnf -y upgrade`; restart if `/var/run/reboot-required` / `needs-restarting -r` says so |
| `software.update` | catalog | yes | — | `brew update` + `brew upgrade` as the console user if Homebrew is present, under §12.8's rules (the console user an administrator, the trust check; otherwise a line says why and brew is not run); `mas upgrade` only for a `mas` inside that checked Homebrew prefix (`<prefix>/bin/mas`, leading to a file inside the prefix that passes the same check), never one elsewhere | `apt-get upgrade`, `dnf upgrade`, `snap refresh`, `flatpak update -y`, each where present |
| `software.install` (client v3) | catalog | yes (present packages are left alone) | `bundles`, `packages`: comma-separated sets of allowlist IDs (at least one non-empty), §12.8 | an existing Homebrew as the console user (RemoteHound never installs Homebrew), §12.8 | `apt-get install --no-install-recommends` or `dnf -y install`, §12.8 |
| `user.add` | catalog | no (skipped if the user exists) | `username` `^[a-z_][a-z0-9_-]{0,30}$`; `full_name` `^[A-Za-z0-9 .,'-]{0,64}$`; `admin` `true`\|`false`; the password in `secret_b64` (8–128 printable bytes) | **skipped** (see below) | `useradd -m` (never `-p`) + `chpasswd` (password on stdin); admin → group `sudo` or `wheel` |
| `power.set` | catalog | yes | `on`: `ac`\|`battery`\|`both`; `sleep_minutes`, `display_sleep_minutes`, `disk_sleep_minutes`: `0`–`180` (at least one) | `pmset -c`/`-b`/`-a` `sleep`/`displaysleep`/`disksleep` | systemd-logind drop-in `/etc/systemd/logind.conf.d/remotehound-power.conf` (`IdleAction`, `IdleActionSec` from `sleep_minutes`); `gsettings` for the console user's display where present |
| `system.restart` | catalog | no | `delay_minutes` `1`–`60` (default `1`); `force` `true`\|`false` | `shutdown -r +N` | `shutdown -r +N` |
| `system.inventory` | catalog | yes (read-only) | — (none: any parameter is refused) | read-only probes, §12.7 | read-only probes, §12.7 |
| `logs.errors` (client v4) | catalog | yes (read-only) | `hours`: `1`–`168` (default `24`) | `log show` of error and fault entries, summarized on the device, §12.11 | `journalctl -p err` (else `/var/log/syslog` or `/var/log/messages`), summarized on the device, §12.11 |
| `security.posture` (client v10) | catalog | yes (read-only) | — (none: any parameter is refused) | XProtect version and age, Remediator's last run, Gatekeeper, SIP, FileVault, firewall, §12.13 | ClamAV signatures, `clamd`, detections from clamd's own log and journal, rkhunter, chkrootkit, `/etc/ld.so.preload`, SELinux / AppArmor, firewall, disk encryption, §12.13 |
| `security.scan` (client v18) | catalog | yes | `level`: `1`\|`2`\|`3` (default `1`); `tools`: a set of the IDs of §12.15 (an unknown one refuses the run) | sign-ins from the unified log and `last`, accounts, startup items, settings; from level 2 ClamAV and Lynis, at level 3 YARA-X, §12.15 | sign-ins from the journal (else the syslog files) and `last`, accounts, startup items, settings; from level 2 ClamAV (from `apt-get` or `dnf`) and Lynis, at level 3 YARA-X and Trivy, §12.15 |
| `client.update` | custom | no | — (`script_b64` = the server's install script in update mode, packed (below), at most 196608 bytes; the server refuses to send a larger one) | `sh` of the hash-checked script | same |
| `client.signed` (client v7; Windows 10) | catalog | no | — (none: any parameter is refused; the payload's own fields, §12.12) | a signed client version, §12.12 (Windows: §12.14) | same |
| `script` | custom | per header | — (`script_b64`) | `/bin/sh` of the hash-checked script | same |

Pre-checks (`skipped`): `os.patch` needs 2 GiB free on `/` and, on a laptop, AC power unless
`allow_battery=true`; `system.restart` needs nobody signed in (macOS: the console user is `root`, i.e.
the login window; Linux: `who` lists nobody) unless `force=true`; `user.add` skips an existing user;
`software.install` on macOS needs someone signed in at the screen (not `root`) and, when a wanted
package needs Homebrew, that person to be an administrator (`skipped: <user>, signed in at the screen,
is not an administrator; …`) and, when Homebrew is missing and nothing else was asked for, is skipped
(`skipped: Homebrew is not installed on this Mac …`, §12.8).
On macOS `user.add` is always `skipped` ("macOS: the password cannot be set without exposing it on the
command line"): `sysadminctl -addUser … -password` and `dscl -passwd` take it as an argument (visible
in the process list) and their `-` / no-argument forms prompt on a terminal, so there is no unattended
stdin path. The password is never put in any argument on any OS.

**Update mode** (`client.update`). The server renders `bootstrap.sh` with `__RH_BASE_URL__` and
`__RH_UPDATE__` = `1` (every other placeholder stays as it is) and **packs** it: `client/update-unpack.sh`,
whose last line is `#DATA`, then the script as gzip in base64 (lines of 64). That file is `script_b64`, and
`script_sha256` is its SHA-256. It is an ordinary script to every runner since v1, so the 196608-byte limit
counts the packed size. Run by the runner, it unpacks the script to `<its own path>.full` (the run's root-only
folder), runs it with `/bin/sh`, deletes it and exits with its code (after a `KILL` the file stays until the
run's folder is pruned; it holds no secret). It needs `gzip`, and `base64` or `openssl`; if one is missing or
the data is damaged it exits 1 and changes nothing. Run as root, the script finds the system install
(`/etc/remotehound` or `/Library/Application Support/RemoteHound`), validates `device.conf` as the watchdog does, rewrites
`tunnel.sh`, `knock.sh` (§11), `remotehound-tasks` and `uninstall.sh` (temp file + rename), raises `RH_CLIENT_VERSION` only
if the script's is higher, keeps the key, `known_hosts`, `device.conf` and `tasks.conf`, writes `update-keys`
(§12.12) only if the device has none, restarts the
tunnel (systemd, launchd, or the nohup watchdog), prints one line
(`RemoteHound client updated in <dir> (script v<n>); the tunnel restarted.`) and exits 0. No HTTP, no
prompts, no enrollment steps; an invalid install exits 1 with nothing changed.

### 12.7 `system.inventory`: read-only health facts (ADR-0010; client v2)

The first task that changes nothing. Shipped from client version 2 (`RH_CLIENT_VERSION=2`; an older
runner would refuse it as an unknown task, so the server does not send it there: the catalog's
`min_client` (§12.5a) — and shows the device's client as out of date). Level
`catalog`; no parameters; server time limit 600 s (the runner's ceiling is 1800 s); idempotent.

**Probes.** Each runs with stdin from `/dev/null`, stderr discarded, under its own timeout (15 s; 60 s for
`system_profiler`; 120 s for the Linux package manager; 180 s for `softwareupdate -l`): at the timeout it
gets TERM, then KILL 2 s later, and `<probe>_timeout` is added to `errors`. At most 64 KiB of each probe's
stdout is read. A probe that fails or prints something unexpected leaves its facts out and adds its name
to `errors`. Nothing is installed or reconfigured, and the runner writes only in the run's own work
folder; the tools themselves may touch their own caches, locks and logs (`softwareupdate -l` contacts the
update catalog and records the check; `dnf` takes its lock and logs; `apt-get -s` may rebuild its package
cache), but no package lists are refreshed on purpose.

| Facts | macOS | Linux |
|---|---|---|
| `os_name`, `os_version`, `os_build` | `sw_vers` | `NAME`, `VERSION_ID` of `/etc/os-release`; `uname -r` |
| `updates_pending`, `updates_security`, `updates_major` | `softwareupdate -l`: lines `* …`; major (client 17) = a line whose label starts with `macOS` / `OS X` and whose major version (on 10.x the first two numbers) is higher than `sw_vers`'s; security = the other labels with `Security`, `macOS` or `OS X` | `apt-get -s -o Debug::NoLocking=1 dist-upgrade`: `Inst` lines, security = those naming a `-security` suite; else `dnf -q --cacheonly check-update` (exit 0 or 100) and `dnf -q --cacheonly updateinfo list --security` |
| `disk_total_kb`, `disk_free_kb` | `df -Pk /` | `df -Pk /` |
| `boot_unix`, `uptime_seconds` | `sysctl -n kern.boottime` | `/proc/uptime` |
| `battery_present`, `battery_percent`, `battery_cycles`, `battery_condition` | `pmset -g batt` (`InternalBattery`), `system_profiler SPPowerDataType` (`Cycle Count`, `Condition`) | the first `Battery` in `/sys/class/power_supply`: `capacity`, `cycle_count`; condition `Service Recommended` when `energy_full` (or `charge_full`) is under 80 % of its `_design` value, else `Normal`; `battery_present` false when the folder has no battery |
| `sleep_ac_minutes`, `sleep_battery_minutes` | `pmset -g custom`: `sleep` under `AC Power:` / `Battery Power:` | logind: the last `IdleAction` / `IdleActionSec` in `/etc/systemd/logind.conf` and `/etc/systemd/logind.conf.d/*.conf`; `suspend`, `hibernate`, `hybrid-sleep`, `suspend-then-hibernate` → the minutes (default 30), anything else → 0; the same value for both |
| `encryption` | `fdesetup status` | the device `/` is on: `findmnt -no SOURCE /` (a btrfs `[subvolume]` cut off), then `lsblk -rnso TYPE <device>` (it and every device under it) has `crypt` (client v11; before, any `crypt` device on the machine counted). A root that is not a `/dev` device (ZFS, overlay) or no `findmnt`: the probe fails. Only when `lsblk` exists |
| `firewall` | `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate` | `ufw status`, else `firewall-cmd --state` (when present; `running` = on, `not running` = off, anything else fails the probe, client v11) |
| `remote_login`, `screen_sharing` | `launchctl list com.openssh.sshd` / `com.apple.screensharing` exits 0 → `on`, else `off` | — |

**Result.** The run's output ends with exactly one line
`RH-INVENTORY-V1 <json>` (the line before it may say `Some facts could not be read: <errors>`). The JSON
is one flat object, written by the runner from allow-listed values only, at most 8000 bytes (otherwise
`{"v":1,"errors":"too_large"}`):

```json
{"v":1,"disk_total_kb":494384795,"disk_free_kb":201234567,"os_name":"macOS","os_version":"14.6.1","os_build":"23G93",
 "updates_pending":3,"updates_security":1,"boot_unix":1764316800,"uptime_seconds":86400,"battery_present":true,
 "battery_percent":87,"battery_cycles":1042,"battery_condition":"Normal","sleep_ac_minutes":0,"sleep_battery_minutes":10,
 "encryption":"on","firewall":"on","remote_login":"on","screen_sharing":"off","errors":"sharing_timeout"}
```

| Key | Type | Server check (a value that fails is dropped and listed in the stored `dropped`) |
|---|---|---|
| `v` | integer | must be `1` (else the whole line is refused) |
| `os_name` | string | `^[A-Za-z0-9 ._()/+-]{1,64}$` |
| `os_version` | string | `^[A-Za-z0-9._ -]{1,32}$` |
| `os_build` | string | `^[A-Za-z0-9._+-]{1,48}$` |
| `updates_pending`, `updates_security` | integer | 0–100000 |
| `updates_major` | integer | 0–100 (macOS, client 17; a newer major macOS on offer, not counted in `updates_security`) |
| `disk_total_kb` | integer | 1–2^42; `disk_free_kb` 0–2^42 and not above the total |
| `uptime_seconds` | integer | 0–20 years |
| `boot_unix` | integer | 2000-01-01 to now + 1 day |
| `battery_present` | boolean | |
| `battery_percent` | integer | 0–100 |
| `battery_cycles` | integer | 0–100000 |
| `battery_condition` | string | `^[A-Za-z][A-Za-z ]{0,31}$` |
| `sleep_ac_minutes`, `sleep_battery_minutes` | integer | 0–100000 (0 = never) |
| `encryption`, `firewall`, `remote_login`, `screen_sharing` | string | `on` \| `off` |
| `errors` | string | comma-separated probe names `^[a-z_]{1,24}$`, at most 16 |

Every key but `v` is optional (absent = unknown). Unknown keys are ignored (a newer client). The server
refuses the whole line (nothing stored, audited `device.inventory` failure) when it is missing, longer than
8192 bytes, not a JSON object, has more than 64 keys, or is not version 1; the run itself stays `done`.
The last such line in the output counts. The server keeps the latest inventory and the 10 newest per device.

Test hooks (only with `RH_TEST_MODE=1`, used by `client/test/run.sh`): `RH_TEST_DIR` as in §7 (also
for update mode), a stub `ssh` on `PATH`, `RH_TEST_ROOT=1` (act as root: runner, watchdog, and the
bootstrap's `--tasks` check), `RH_TEST_BOOT_ID` (the boot ID), `RH_TEST_NOW` (epoch seconds),
`RH_TEST_OS=linux|macos`, `RH_TEST_KILL_GRACE` (seconds between TERM and KILL), `RH_TEST_NOGROUP=1`
(use the process-tree fallback), `RH_TEST_LOGIND_DIR`, `RH_TEST_POWER_SUPPLY`,
`RH_TEST_REBOOT_REQUIRED`, `RH_TEST_OS_RELEASE`, `RH_TEST_PROC_UPTIME`, `RH_TEST_LOGIND_CONF` (paths used
instead of the system's), `RH_TEST_SOCKETFILTERFW` (the firewall tool's name, found on `PATH`),
`RH_TEST_PROBE_TIMEOUT` (every inventory probe's timeout and the `logs.errors` time limit, seconds),
`RH_TEST_LOG_SHOW` (the path of the `log` command `logs.errors` runs on macOS, instead of `/usr/bin/log`),
`RH_TEST_JOURNALCTL` (the `journalctl` name or path; a name not on `PATH` = no journal),
`RH_TEST_SYSLOG_DIR` (the folder holding `syslog` / `messages`, instead of `/var/log`), `RH_TEST_BREW` (a brew path; for
`software.install` the only one looked at, so a test never finds the computer's real Homebrew),
`RH_TEST_CONSOLE_USER` (the console user; set but empty = nobody signed in), `RH_TEST_PKG_MGR=apt|dnf|none`
(the Linux package manager `software.install` uses instead of looking for `apt-get` / `dnf`),
`RH_TEST_KILL_AFTER_FETCH=1` (the runner kills itself right after a fetch), the internal command
`_lock-probe` (take the lock and hold it 2 s; from v16 `remotehound-login` and `remotehound-services` have one
too, which holds it half a second and prints `HOLD`, or `OVERLAP` if another holder was in at the same time),
`RH_TEST_TASKS_LOG` (the watchdog writes the runner commands it would start there instead of starting
them), and stubbed OS commands on `PATH`.

### 12.8 `software.install`: install packages from the allowlist (client v3)

Level `catalog`; macOS, Linux and Windows (§12.9); idempotent (a package already present is left alone);
server time limit 3600 s, which is also the runner's ceiling for this task. The server sends **package
IDs**, never package-manager names or commands: each client maps an ID to its own package manager's name
(the table below is the contract; a client that does not know an ID refuses the run, §12.5). A package
with no mapping on the device's OS or package manager is **not a failure**: it is listed as
`not available on <os>: <ids>` and skipped.

**Parameters** (strings; at least one of the two must be non-empty):
- `bundles`: a comma-separated set of bundle IDs: `admin-tools`, `network-tools`.
- `packages`: a comma-separated set of package IDs from the allowlist: every ID of the two bundles below,
  plus `whatsapp` (a standalone package in no bundle).

Set rules (server and runner): `^[a-z0-9][a-z0-9-]{0,30}(,[a-z0-9][a-z0-9-]{0,30}){0,63}$` (at most 64
entries), every entry known, no duplicates. The task installs the union of the bundles' packages and
`packages`.

**Bundles.** The packages the VM-on-Demand platform deploys:

| Bundle | Package IDs |
|---|---|
| `admin-tools` (the AVD session host's toolset) | `chrome` `putty` `sysinternals` `powershell` `vscode` `7zip` `notepadplusplus` `winscp` `wireshark` `git` |
| `network-tools` (the AXA server's debugging toolkit) | `mtr` `traceroute` `tcptraceroute` `tracepath` `arping` `iperf3` `speedtest` `iftop` `nload` `bmon` `nethogs` `iptraf-ng` `vnstat` `termshark` `ngrep` `tcpflow` `socat` `net-tools` `conntrack` `ethtool` `ipcalc` `drill` `lsof` `httpie` `swaks` `nmap` `tcpdump` `dig` `whois` `netcat` |

**Package managers.**
- macOS: Homebrew, run as the console user (`sudo -u <user> -H brew install --formula …` and
  `… install --cask …`, from `/`). Nobody signed in at the screen (or root at the login window) →
  `skipped`. **Administrators only:** Homebrew belongs to and runs as that user, and puts its prefix on
  every account's `PATH` (`/etc/paths.d/homebrew`), so it is used only when the console user is in the
  group `admin` (`dseditgroup -o checkmember -m <user> admin`; an administrator can already become root
  with `sudo`); otherwise the pre-check reports `skipped: <user>, signed in at the screen, is not an
  administrator; …` and nothing is installed or run (a run that asks only for `builtin:` packages,
  which need no Homebrew, is not skipped). The check is repeated before brew runs (a run re-started
  after a crash: every brew package `failed`, with that line).
  **Trust check** (before every brew run, also for `software.update`): the brew found, followed through
  symlinks, must be `<prefix>/bin/brew`; that file, its folder, the prefix, `<prefix>/Library/Homebrew`
  and every folder above the prefix up to `/` must belong to the console user or root and not be
  writable by others; group write is accepted only for the group `admin` (gid 80: Homebrew's own
  `drwxrwxr-x <user> admin`); and no access control entry, read with `ls -lde` (the mode's `+` is
  shown as `@` when the file also has extended attributes), may allow any account other than the
  console user or root to write, append, add, delete or chown (deny entries are fine). Otherwise every
  brew package is `failed` with `Homebrew: refused to run <brew> as <user>: <reason>`, and brew is the
  checked file itself (not the link). Symbolic links are followed at most 8 deep: a `brew` (or `mas`)
  that is still a link after 8 hops is refused (`… is a chain of more than 8 symbolic links`). A
  package is present when `brew list --formula|--cask <name>` says so. **An existing Homebrew only:**
  RemoteHound never downloads or installs Homebrew (dropped in client v3 before release: Homebrew's own
  installer package could be redirected to another signed-in, non-admin account, leaving a prefix that
  account owns on every account's `PATH`). An administrator installs it from brew.sh. **Homebrew
  missing** (neither `/opt/homebrew/bin/brew` nor `/usr/local/bin/brew`) and a wanted package needs it:
  if no requested package is a `builtin:` one, the pre-check reports `skipped: Homebrew is not installed
  on this Mac (an administrator can install it from brew.sh); RemoteHound does not install Homebrew, so
  nothing was installed`; otherwise the run goes ahead, checks the `builtin:` packages, prints that
  Homebrew is not installed, and lists the Homebrew packages as `not available on macos (Homebrew is
  not installed): <ids>` (not a failure, like any unavailable package). Nothing is downloaded either
  way. Casks that need a password themselves (an installer of their own that asks for `sudo`) fail
  unattended and are reported `failed`.
- Linux: `apt-get update` (a failed update is reported and the lists on the computer are used), then
  `apt-get -q -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install
  --no-install-recommends …` with `DEBIAN_FRONTEND=noninteractive`; else `dnf -y install …`. Neither
  present → every package `failed`. Never adds repositories. Present = `dpkg-query -W` reports `install
  ok installed` / `rpm -q` succeeds. A package the configured repositories do not offer (`apt-cache show`
  / `dnf list --available` fail; e.g. Ubuntu without `universe`, RHEL without EPEL) is listed as not
  available, like an unmapped one. Where the map gives `a | b`, the first one installed or offered is
  used.
- All packages go to the package manager in one call (macOS: one for formulae, one for casks); if that
  call fails, each package still missing is installed on its own, so one bad package does not hide the
  rest.
- Windows: Chocolatey (§12.9).

**Result.** Output lists `installed:`, `already present:`, `not available on <os>:`, (macOS only) `not
available on macos (Homebrew is not installed):` and `failed:` lines
(package IDs separated by spaces; `<os>` = `macos` | `linux`; a line is left out when empty), after the
package managers' own output. Exit 0 when every available package is installed or present; 1 when any
install failed.

**Package map** (macOS / Linux; Windows has its own in §12.9). `—` = not available; macOS `cask:` = a
Homebrew cask, `builtin:` = a tool macOS ships (present when the file exists, else not available; there
is no Homebrew formula, or only a keg-only one that would not be on `PATH`). Names were checked against
formulae.brew.sh, Debian bookworm/trixie, Ubuntu jammy/noble and Fedora 43 in 2026-11. Chrome, VS Code
and PowerShell need their vendors' repositories on Linux, which the client never adds.

| ID | macOS (brew) | Debian/Ubuntu (apt) | Fedora/RHEL (dnf) |
|---|---|---|---|
| `chrome` | `cask:google-chrome` | — | — |
| `putty` | `putty` | `putty` | `putty` |
| `sysinternals` | — | — | — |
| `powershell` | `powershell` | — | — |
| `vscode` | `cask:visual-studio-code` | — | — |
| `7zip` | `sevenzip` | `7zip` \| `p7zip-full` | `7zip` \| `p7zip` |
| `notepadplusplus` | — | — | — |
| `winscp` | — | — | — |
| `wireshark` | `cask:wireshark-app` | `wireshark` | `wireshark` |
| `git` | `git` | `git` | `git` |
| `mtr` | `mtr` | `mtr-tiny` | `mtr` |
| `traceroute` | `builtin:/usr/sbin/traceroute` | `traceroute` | `traceroute` |
| `tcptraceroute` | `tcptraceroute` | `tcptraceroute` | — |
| `tracepath` | — | `iputils-tracepath` | `iputils` |
| `arping` | `arping` | `iputils-arping` | `iputils` |
| `iperf3` | `iperf3` | `iperf3` | `iperf3` |
| `speedtest` | `speedtest-cli` (deprecated by Homebrew; disabled from 2027-01-18) | `speedtest-cli` | `speedtest-cli` |
| `iftop` | `iftop` | `iftop` | `iftop` |
| `nload` | `nload` | `nload` | `nload` |
| `bmon` | `bmon` | `bmon` | `bmon` |
| `nethogs` | `nethogs` | `nethogs` | `nethogs` |
| `iptraf-ng` | — | `iptraf-ng` | `iptraf-ng` |
| `vnstat` | `vnstat` | `vnstat` | `vnstat` |
| `termshark` | — (disabled in Homebrew) | `termshark` | — |
| `ngrep` | `ngrep` | `ngrep` | `ngrep` |
| `tcpflow` | `tcpflow` | `tcpflow` | `tcpflow` |
| `socat` | `socat` | `socat` | `socat` |
| `net-tools` | — | `net-tools` | `net-tools` |
| `conntrack` | — | `conntrack` | `conntrack-tools` |
| `ethtool` | — | `ethtool` | `ethtool` |
| `ipcalc` | `ipcalc` | `ipcalc` | `ipcalc` |
| `drill` | `ldns` (the `drill` formula is an unrelated HTTP load tester) | `ldnsutils` | `ldns-utils` |
| `lsof` | `builtin:/usr/sbin/lsof` | `lsof` | `lsof` |
| `httpie` | `httpie` | `httpie` | `httpie` |
| `swaks` | `swaks` | `swaks` | `swaks` |
| `nmap` | `nmap` | `nmap` | `nmap` |
| `tcpdump` | `tcpdump` | `tcpdump` | `tcpdump` |
| `dig` | `bind` | `bind9-dnsutils` \| `dnsutils` | `bind-utils` |
| `whois` | `builtin:/usr/bin/whois` | `whois` | `whois` |
| `netcat` | `netcat` | `netcat-openbsd` | `nmap-ncat` |
| `whatsapp` (no bundle) | `cask:whatsapp` (macOS 12 or newer) | — (no official package) | — (no official package) |

### 12.9 Windows tasks (client v3; `logs.errors` from v4, Microsoft Store apps from v5, `security.posture` from v6, `client.signed` from v10, `security.scan` from v13)

The PowerShell equivalent of §12.1–12.5, in `bootstrap.ps1` (`$ClientVersion = '13'`; v3 brought tasks, v4 `logs.errors`, v5 Microsoft Store apps, v6 `security.posture`, v7 posture fixes and the payload blanked before parsing, v8 more services, §14.4, v9 the uninstaller's failure report and the key replaced without losing either pair, v10 signed client versions with rollback, §12.14, v11 the first version a Windows device can take that way, v12 the next one, to try a rollback on a real PC, v13 `security.scan`, §12.15). Windows PowerShell
5.1 (Windows 10/11 built-in) and PowerShell 7. **System-wide (Administrator) script installs only**: the
watchdog runs as SYSTEM. Per-user installs never run tasks (no runner is written, and their watchdog
reports `tasks=off` and ignores `task` lines), like user-scope installs on macOS/Linux.

**Files** (in `%ProgramData%\RemoteHound\`, the SYSTEM + Administrators folder of §3, protected DACL):
`remotehound-tasks.ps1` (the runner), `tasks.conf` (`RH_TASKS=off|catalog`, `RH_TASKS_PAUSED=0|1`, from v10
`RH_UPDATES=on|off`), from v10 `update-keys` and, during a signed update, `next\`, `previous\`, `.connected`,
`.installing` and `.guard` (with the Scheduled Task `RemoteHound Update Guard`; §12.14), and,
once a security scan ran, `scan\seen` and `tools\` (§12.15), and once tasks run, `tasks\` (its own protected DACL: SYSTEM + Administrators, inherited by every run
folder) with `runs\<run-id>\`, `inbox\`, `outbox\`, `tasks.log` (rotated at 1 MB) and `lock.run` (the
current run, for `status`). `uninstall.ps1` also stops a running runner and deletes all of it.

**Consent (§12.1).** Levels `off` (default) and `catalog` only: **Windows has no level `custom`**, so
custom scripts and `client.update` (the server's unsigned client) are never run on Windows (refused as above the
level), and anything other than `RH_TASKS=catalog` in `tasks.conf` reads as `off`. From v10 `catalog` also takes
`client.signed`, only for a version signed with a key in `update-keys` (§12.14); `updates off` refuses it. Set by an
Administrator on the device:
- at enrollment, through the environment of the PowerShell that runs the one-liner (the script runs under
  `irm | iex`, so it takes no parameters):
  ```powershell
  $env:RH_TASKS = 'catalog'; irm https://rh.example.com/e/k7q2mx | iex
  ```
  `off` sets `off`; unset keeps an earlier choice on re-enrollment (a new install starts `off`).
  `custom` or any other value stops the script before anything changes (failure line, exit status 1).
  Without Administrator rights `catalog` is ignored with a warning (per-user install, level `off`).
- later, from an Administrator PowerShell:
  `powershell -ExecutionPolicy Bypass -File "%ProgramData%\RemoteHound\remotehound-tasks.ps1" enable catalog`
  (`enable custom` is refused), `disable`, `pause`, `resume`, from v10 `updates on|off`; `status` and `history` as
  in §12.5. These
  write `tasks.conf` (temp file + `ReplaceFile`) and end the tunnel's `ssh.exe` (the one running
  `agent v…` with the device key), so the watchdog reconnects within seconds with the new level.
  `run` and `flush` also need Administrator or SYSTEM.

**Agent line (§12.2).** `tunnel.ps1` logs in with
`agent v2 os=windows ver=<n> host=<COMPUTERNAME> services=<kind:port,…> tasks=<off|catalog>`, reading
`tasks.conf` before each connect: `catalog` only when it runs as SYSTEM (SID `S-1-5-18`), the runner
exists and the level is `catalog` and not paused; otherwise `off`. From v10, at `catalog` only, it ends with
`updates=<off|none|id,…>` (§12.14).

**Control lines (§12.3).** `ok <device_id>` → the watchdog starts `remotehound-tasks.ps1 flush`;
`task run_…` (matched `^task (run_[a-z0-9]{6,40})$`) → `remotehound-tasks.ps1 run <run-id>`; nothing
else starts anything, and at most 10 runners are started a minute (more lines are logged and skipped:
the server re-sends a run not fetched, and the next `flush` fetches the inbox). The runner is started with WMI (`Win32_Process.Create`,
`powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File …`), so it
is not part of the `RemoteHound Tunnel` Scheduled Task and stopping or restarting the tunnel never kills
a task (fallback: `Start-Process`, logged).

**Task login (§12.4).** Unchanged: `ssh.exe -T -F <dir>\ssh_config -i <dir>\id_ed25519` with
`IdentitiesOnly`, `BatchMode`, `StrictHostKeyChecking=yes` against the pinned `known_hosts`,
`ConnectTimeout=15`, no `-R`, user `<device_id>+task`, one command (`task-fetch v1 <run-id>` with stdin
closed, `task-result v1 <run-id> <status> <exit>` with the output on stdin). At most 307200 characters of
a fetch answer are read (more kills ssh and the run is `refused`); it is parsed with `ConvertFrom-Json`
in memory.

**Runner (§12.5), Windows differences** — everything else is as in §12.5 (states, check order,
consent read before the fetch, before the start and before an idempotent re-run, outbox, recovery,
pruning 30 days / 1 day for `dropped` / 500 folders):
- **One run at a time**: `tasks\lock` held open with `FileShare.None`. It is inside the SYSTEM +
  Administrators folder, so no other account can hold or squat it (unlike a named mutex: any user may
  create `Global\` mutexes). Windows closes the handle when its holder dies, so the next runner takes
  over; `lock.run` (deleted on a clean exit) still being there says so, and it is logged. A run ID
  that arrives while busy waits in `tasks\inbox\`.
- **Private temp**: `_exec` sets `TEMP` and `TMP` to the run's `work\tmp\` for the task and everything
  it starts, and every `choco` call gets `--cache-location=<that folder>`: SYSTEM's default
  `C:\Windows\Temp` lets ordinary users pre-create folders that Chocolatey's installer and choco's
  download cache would unpack and run from as SYSTEM.
- **Per run** `tasks\runs\<run-id>\`: `payload.json` (re-serialized from the parsed answer with
  `secret_b64`, `script_b64`, `manifest_b64`, `signature_rsa_b64` and `signature_ssh_b64` blanked; the answer itself
  is only in memory; for `client.signed` the decoded `manifest`, `manifest.rsa` and `script.gz`, §12.14), `params.ok`, `state`
  (temp file + `ReplaceFile`), `output.log`, `exit`, `started`, `finished`, `timeout`, `boot`, `pid`
  (`<pid> <start time ticks>`: a PID that was reused is not the task), `work\` (the task's working
  folder). `restarting` marks a `system.restart` whose `shutdown.exe` succeeded.
- **Boot ID** = `Win32_OperatingSystem.LastBootUpTime` as unix seconds; it is derived from the uptime and
  can move by a second between reads, so two values within 120 s are the same boot.
- **Running**: the task runs as `powershell.exe … -File remotehound-tasks.ps1 _exec <run-id>` (stdin
  closed, stdout and stderr read as they arrive, one 8 KiB buffer at a time). At the timeout — the
  smaller of `timeout_seconds` and the ceiling (`software.install` 3600 s, `security.scan` by its level (§12.15), every other task 1800 s) — the
  whole process tree is killed (`taskkill /PID <pid> /T /F`, then every descendant found by parent
  process ID; `taskkill` by its full path under `%WINDIR%\System32`) → `timed_out`. Output on disk: two rotating parts of 520000 bytes (at most about 1 MiB, the
  end kept); the result carries the last 262144 bytes. If the task exited but something it started
  still holds the pipes after 3 s, that tree is killed too.
- Nothing receives a password: no Windows task takes one (`user.add` is unknown here).

**Checks, in order** (§12.5): level `off` or paused → `refused` without fetching; fetch (`not-found` →
`dropped`; no answer → back to the inbox); not JSON → `refused`; payload `run_id` ≠ requested →
`dropped`; task not in the Windows catalog → `refused` ("unknown task … on Windows"); `script` /
`client.update` → `refused` (needs `custom`); consent again (for `client.signed` also `updates` on); a parameter unknown, not a string, missing
or invalid → `refused` (output names it); `deadline_unix` passed → `expired`; pre-checks → `skipped`;
consent again; run.

**Windows catalog** (the runner's schema is the authority; every other task is refused as unknown;
task names match case-sensitively, as everywhere in the protocol — `Software.Install` is unknown):

| Task | Idempotent | Parameters | What runs |
|---|---|---|---|
| `software.install` | yes | `bundles`, `packages` (§12.8 set rules exactly: `^[a-z0-9][a-z0-9-]{0,30}(,[a-z0-9][a-z0-9-]{0,30}){0,63}$`, every entry known, no duplicates; at least one non-empty) | Chocolatey, one package at a time: `choco install <choco id> -y --no-progress` (exit 0, 1641 or 3010 = installed). A package whose `<choco root>\lib\<choco id>\<choco id>.nupkg` exists is `already present`. An ID that comes from the Microsoft Store (`whatsapp`) is installed for the signed-in user instead (**Microsoft Store apps** below). Output lines `installed:`, `already present:`, `not available on windows:`, `not available on windows (<reason>):` (Store apps with no one to install them for), `failed:` (package IDs, space-separated, a line only when non-empty); exit 1 only when an available package failed. **Pre-check** (v5): skipped when only Store apps are asked for and there is no one to install them for |
| `software.update` | yes | — (any parameter refused) | `choco upgrade all -y --no-progress` (0, 1641, 3010 = success); without Chocolatey: `Nothing to update with on this computer (Chocolatey is not installed).`, exit 0 |
| `logs.errors` (v4) | yes (read-only) | `hours` `1`–`168` (default `24`; `^[0-9]{1,6}$`, normalized: `007` → `7`) | `Get-WinEvent -FilterHashtable @{LogName='System','Application'; Level=1,2; StartTime=<now − hours>} -MaxEvents 10000`, summarized on the device (§12.11). The source is the event's provider; the message is `[event <id>] <the event text, every run of line breaks, tabs and spaces made one space>` (v4: only the first line, often just a heading) (`(no message text)` when the provider gives none). Reading stops after 300 s (checked between events). No matching events → the "no entries" summary, exit 0; the logs cannot be read → `failed: the event logs could not be read: <reason>`, exit 1 |
| `system.restart` | no | `delay_minutes` `1`–`60` (default `1`), `force` `true`\|`false` (default `false`) | `shutdown.exe /r /t <minutes × 60> /d p:4:1 /c "RemoteHound: restarting in N minute(s)"`; state `reboot_pending` first, reported `done` by the first `flush` after the restart. **Pre-check**: skipped while anyone has a desktop open (an `explorer.exe` process; console or Remote Desktop), unless `force=true` |
| `security.posture` (v6) | yes (read-only) | — (none) | `Get-MpComputerStatus`, `Get-MpThreat`, `Get-MpThreatDetection`, `Get-CimInstance root/SecurityCenter2 AntiVirusProduct`, `Get-NetFirewallProfile`, `Get-BitLockerVolume` on the system drive, each in its own runspace with a 30 s limit; §12.13 |
| `security.scan` (v13) | yes | `level` `1`\|`2`\|`3` (default `1`), `tools` (a set of the IDs of §12.15; an unknown one refuses the run) | Event logs, accounts, startup items and settings; from level 2 `Start-MpScan`; at level 3 the pinned Hayabusa: §12.15, **Windows** |

**Chocolatey** (as SYSTEM). The root is the machine `ChocolateyInstall` variable, else
`%ProgramData%\RemoteHoundChocolatey\chocolatey` if `choco.exe` is there, else `%ProgramData%\chocolatey`.
Because `%ProgramData%` lets any user create a folder, the runner runs nothing from it, checked again
right before every `choco.exe` run, unless the root and its `choco.exe`, `bin`, `lib`, `helpers`, `extensions`, `tools` and
`config` (where present) are each owned by SYSTEM, Administrators or TrustedInstaller, are no junction or
symlink, and grant no write-type right to any other SID (Chocolatey's own installer sets exactly that
on its default folder). **Its ancestors** are checked too, every folder from the root's parent up to
the volume root (a custom `ChocolateyInstall` such as `C:\tools\chocolatey` is only as safe as
`C:\tools`: whoever can rename that folder can put their own `chocolatey` in its place): each must be
owned by SYSTEM, Administrators or TrustedInstaller, be no junction or symlink, and give no other SID
Delete, DeleteChild, ChangePermissions, TakeOwnership or generic all on itself (inherit-only entries do
not apply to the folder itself and are checked on the folder below). Rights to create files and
folders or write attributes are accepted — they cannot remove or replace an existing child, and the
volume root (Authenticated Users: create folders) and `%ProgramData%` (Users: create files and
folders) grant exactly those. A root that is not on a local fixed disk is refused: it must be a drive
path (`X:\…`; no UNC or `\\?\` paths) whose drive `[IO.DriveInfo]` reports as `Fixed` (not `Network`,
`Removable`, `CDRom` or `Ram`), and since DriveInfo reports a `SUBST` drive as the disk underneath, a
drive letter that `%WINDIR%\System32\subst.exe` lists is refused too (an error reading either fails
closed). Mapped and `SUBST` drives are per logon session, so the runner (SYSTEM) sees only its own and
global ones, which only an administrator can create. Otherwise every available package is `failed` with that reason. **Chocolatey
missing:** an existing root without `choco.exe` is refused (Chocolatey's installer treats any existing
install folder as installed and does nothing). Otherwise Chocolatey goes to
`%ProgramData%\RemoteHoundChocolatey\chocolatey`: the runner creates the parent
`RemoteHoundChocolatey` itself, in one step, with a protected DACL (SYSTEM + Administrators full control,
Users read & execute, inherited; no other entries), so no other account can create the `chocolatey`
folder in it. A parent that already exists and is not that private, or a `chocolatey` folder that is
already there, is refused before the download and again immediately before the installer runs; the
installer runs with `ChocolateyInstall` set to that folder (it records it machine-wide), and the
result is checked once more. (Making the default folder first would not work, for the reason above.)
The runner downloads `https://community.chocolatey.org/install.ps1` (TLS 1.2, .NET
`WebClient`) into the run's `work\` folder, refuses to run it unless `Get-AuthenticodeSignature` reports
`Valid` **and** the signer certificate's CN is `Chocolatey Software, Inc` (checked 2026-11-30: DigiCert
"Trusted G4 Code Signing RSA4096 SHA384 2021 CA1"-issued, `C=US, ST=Kansas, L=Topeka, O=Chocolatey
Software, Inc, CN=Chocolatey Software, Inc`; `Chocolatey Software, Inc.` is also accepted for a renewed
certificate), then runs it (`powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File`)
and deletes it. The installer itself downloads the Chocolatey package from community.chocolatey.org;
packages come from the Chocolatey community repository (its moderation is the trust for package
contents). Never adds sources.

**Microsoft Store apps** (client v5). SYSTEM cannot use winget's `msstore` source, and a Store app is
installed for one user. The runner therefore installs it for the **signed-in user**: the owner of the
open desktops (`explorer.exe`; local, domain and Entra ID accounts only). With several people signed in
it is the one at the console; if none of them is, nobody is picked (`several people are signed in`). With
nobody to install for, the IDs are listed under `not available on windows (<reason>):` and are no failure.
- **Already present** means `Get-AppxPackage -User <SID>` lists the exact package family of the map.
- winget runs **as that user, not elevated** (`LogonType Interactive`, `RunLevel Limited`), in their
  session, through a Scheduled Task `RemoteHound Store install <random>` (no trigger, started once,
  deleted afterwards. One left by a run that was killed is deleted, and its `cmd.exe` and `winget.exe`,
  found by these exact arguments, are stopped: when the run is ended at its time limit, at the next
  `flush` that recovers it and at the end of the next Store install. The uninstaller deletes the task. A
  download the Store itself has already started may still finish):
  `%WINDIR%\System32\cmd.exe /d /s /c ""%LOCALAPPDATA%\Microsoft\WindowsApps\winget.exe" install --id <Store ID> --exact --source msstore --silent --accept-package-agreements --accept-source-agreements --disable-interactivity"`.
  The Store ID comes from the runner's own map; nothing from the server is in the command. A console
  window is visible to the user while it runs.
- SYSTEM opens no file the user can write. It reads the task's exit code, used only in the failure line
  (the user controls their own `winget.exe`, so it proves nothing), then asks Windows again whether the
  package family is installed for them: only that counts as `installed`. winget missing for
  the user, not started within 60 s or not finished within 20 minutes → `failed`.
- `software.update` does not touch Store apps; the Store updates them.

**Windows package map** (every ID of §12.8; `—` = not available on Windows: listed under
`not available on windows:` and skipped, not a failure). Checked against the community repository
(community.chocolatey.org, 2026-11-30):

| ID | Windows (choco) | | ID | Windows (choco) |
|---|---|---|---|---|
| `chrome` | `googlechrome` | | `nethogs` | — |
| `putty` | `putty` | | `iptraf-ng` | — |
| `sysinternals` | `sysinternals` | | `vnstat` | — |
| `powershell` | `powershell-core` | | `termshark` | — |
| `vscode` | `vscode` | | `ngrep` | — |
| `7zip` | `7zip` | | `tcpflow` | — |
| `notepadplusplus` | `notepadplusplus` | | `socat` | — |
| `winscp` | `winscp` | | `net-tools` | — |
| `wireshark` | `wireshark` | | `conntrack` | — |
| `git` | `git` | | `ethtool` | — |
| `mtr` | — (WinMTR is a GUI, not mtr) | | `ipcalc` | — |
| `traceroute` | — (`tracert` is built in) | | `drill` | — |
| `tcptraceroute` | — | | `lsof` | — |
| `tracepath` | — | | `httpie` | `httpie` |
| `arping` | — | | `swaks` | — |
| `iperf3` | `iperf3` | | `nmap` | `nmap` (includes `ncat`) |
| `speedtest` | `speedtest` (Ookla CLI) | | `tcpdump` | — |
| `iftop` | — | | `dig` | `bind-toolsonly` |
| `nload` | — | | `whois` | `whois` (Sysinternals) |
| `bmon` | — | | `netcat` | — |
| `whatsapp` (standalone, in no bundle) | Microsoft Store `9NKSQGP7F2NH`, family `5319275A.WhatsAppDesktop_cv1g1gvanyjgm` (client v5; checked against the Store's manifest 2026-12-03. Chocolatey's `WhatsApp` package is deprecated and was rejected 2023-07-27; a v4 client lists it as not available) | | | |

A client that does not know an ID (one added to §12.8 later) refuses the run (§12.8).

**Tests** (`client/test/tasks_ps1.ps1`, run by `client/test/run.sh` under pwsh): the runner is
dot-sourced (it runs nothing when dot-sourced) and its Windows-only calls are replaced by stubs — no test
hook exists in the shipped code. Checked there: parameters and set rules, the package map, the state
machine against a stub task login, recovery, the output cap, the timeout killing the tree, the lock, `logs.errors` (parameters,
the summary of stubbed events, no matching events, unreadable logs, the cap and the time limit), the
Chocolatey installer's signature check, the rule for the Chocolatey root's ancestors (against access
rules shaped as `Get-Acl` returns them), case-sensitive task names, the `agent v2` line and control
lines, and `RH_TASKS`. It loads `scan_ps1.ps1`, which covers `security.scan`. `updates_ps1.ps1` covers §12.14.
`parse_ps1.ps1` rejects PowerShell 7-only syntax in every embedded script.

**A newer Windows client.** From v10 the server can deliver one as `client.signed` (§12.14) to a device at
`catalog` whose `update-keys` trusts the signer. A device on v9 or older, at level `off`, with `updates off`, or a
per-user install still gets a newer version only by running the enrollment command again (as Administrator for a
system-wide install); that keeps `tasks.conf` and `services.conf` and replaces the rest.

### 12.10 Catalog groups in the console

The console shows catalog tasks in tabs by purpose (`tab` in the catalog API): **Software**
(`software.install`, `software.update`), **Platform updates** (`os.patch`, `system.restart`,
`client.update`), **Targeted** (per-machine settings and facts: `power.set`, `user.add`,
`system.inventory`, `logs.errors`, `security.posture`) and **Scripts** (`script`). The tab is presentation only; it changes nothing on the
device.

### 12.11 `logs.errors`: the error log, summarized on the device (client v4)

Read-only, like `system.inventory`. Shipped from client version 4 (`RH_CLIENT_VERSION=4`,
`$ClientVersion = '4'`); an older runner would refuse it as an unknown task (§12.5), so the server does
not send it there (`min_client`, §12.5a) and shows the device's client as out of date. The runner still
refuses a task it does not know: it stays the authority. Level `catalog`; macOS, Linux and Windows (§12.9); idempotent; server time limit 600 s (the
runner's ceiling is 1800 s). The device reads its own log and sends back **only a summary it worked out
itself**, never the raw entries.

**Parameter.** `hours`: `1`–`168` (default `24`), how far back to look; leading zeros are dropped (`007` → `7`; the sh runner does this for every integer parameter). Any other parameter is refused.

**Reading** (one reader, its stdin from `/dev/null`, stderr discarded, under a time limit of 300 s: at
the limit it and everything it started get TERM, then KILL 2 s later, and the summary says reading
stopped; what was read by then is summarized; if something it started still holds the pipe open, the
pipe's reader is stopped 5 s after the reader ends). At most the newest **10000** entries are kept (each
line cut at 1024 bytes; C0 control characters other than tab, DEL, C1 controls, U+2028–202E and
U+2066–2069 removed, tabs become spaces); when that many were read, the summary says only the newest
were counted.

| OS | Entries | Source of an entry |
|---|---|---|
| macOS | `/usr/bin/log show --style compact --predicate 'messageType == error OR messageType == fault' --last <hours>h` (the last 10000 lines of its output) | the process name (`proc[pid:tid]` → `proc`); a leading `(library)` and `[subsystem:category]` are dropped from the message |
| Linux, with `journalctl` | `journalctl -q -p err --since -<hours>h -o short-iso --no-pager -n 10000` (priority `err` and worse) | the identifier (`ident[pid]:` → `ident`; `kernel`) |
| Linux, when `journalctl` is missing or fails without output (it says so first) | the last 200000 lines of `/var/log/syslog`, else `/var/log/messages` (the current file only; rotated files are not read) that match `error\|fail\|fatal\|critical\|panic\|segfault\|emerg\|alert` (case-insensitive), kept from `now − hours` on: RFC 3339 timestamps, or traditional `Mon DD HH:MM:SS` ones read as this year (last year if that is in the future) | as for the journal |
| Windows | §12.9 | the event provider |

Lines that do not start with a timestamp of the expected form (headers, the rest of a cut line) are not
entries. Neither source readable (also: `journalctl` failed and there is no syslog file) → `failed: …`
with the reason, exit 1, never an empty summary. No entries → the summary says so, exit 0. Nothing is
written but the run's own work folder (the raw entries kept there while summarizing are deleted at the
end, and when the task is stopped with TERM at its time limit); no log, setting or service is changed.

**Summary** (the run's output, plain text, at most a few KiB; every entry is the timestamp as
`YYYY-MM-DD HH:MM:SS` in the device's local time, its source, and its message):

```
Error log summary: the last 24 hours on this computer (from journalctl -p err).
Entries: 5 (2026-11-30 08:00:01 to 2026-11-30 09:30:00)
[Note: only the newest 10000 entries were read; the counts cover those.]
[Note: reading the log stopped after 300 seconds; the summary covers what was read by then.]

Top sources (entries, source):
      3  kernel
      1  sshd

Most frequent messages (entries, first .. last seen, source: message; numbers, IDs and paths replaced):
      3  2026-11-30 08:00:01 .. 2026-11-30 09:30:00  kernel: usb <n>-<n>: device descriptor read/<n>, error -<n>

Latest 5 entries (oldest first, each cut at 240 characters):
2026-11-30 09:00:00 sshd: error: kex_exchange_identification: Connection closed by remote host
```

- **Top sources**: the 15 sources with the most entries (ties alphabetical).
- **Most frequent messages**: entries grouped by source and message *pattern*, the 15 largest groups,
  each with its first and last timestamp. The pattern replaces, word by word (words split at spaces,
  leading `"'(<[{` allowed): a path (`/…`, `~/…`, `./…`, `../…`, `X:\…`, `\\…`) → `<path>`; a URL
  (`scheme://…`) → `<url>`; `0x…` → `<hex>`; a word of at least 6 characters made only of hex digits and
  `:./_-` with at least one digit (hashes, GUIDs, MAC and IP addresses, times, long numbers) → `<id>`;
  every other run of digits → `<n>`. Patterns are cut at 150 characters.
- **Latest entries**: the newest 20, oldest first, each cut at 240 characters.
- With no entries, only the first line(s) and `No error or fault entries in the last <hours> hours.`

The server stores the output like any task output (redacted with the logger's patterns, at most 256 KiB,
kept for `task_output_retention_days`). Log lines can name people, computers and addresses, so the
catalog marks the task `admin_output`: only admins may run it, and the run's output is shown only to
those who may read logs (admins); others with access to the run see a notice instead.

### 12.12 `client.signed`: a signed client version at level `catalog` (ADR-0013; client v7, macOS and Linux)

Windows (client 10) has its own manifest and checks: §12.14. What follows is for `bootstrap.sh`.

The server only delivers the new version. The device installs it if it is signed with a key the device already
trusts. The server sends the task for the catalog task `client.update` to a device at level `catalog` that reports a
version from 7 on and the ID of the key the version is signed with (`updates=`), while an admin has turned the offer
on. A device at `custom` gets the server's own client as before (§12.6).

**Trusted keys.** `<dir>/update-keys` (600, in the root-only folder): 1 to 4 lines, each the base64 of an RSA
SubjectPublicKeyInfo (500 to 800 characters). A missing file, or any line of another form, means the device trusts
no key. The file is written:
- at a system-wide enrollment, from `RH_UPDATE_KEYS` in the script (replacing the keys of an earlier enrollment; no
  keys in the script removes the file). An unusable list is left out, with a line that says so;
- by `client.update` (level `custom`), only if the file does not exist;
- by `client.signed`, with the `key=` lines of the manifest that passed the checks;
- by root on the device.

Nothing else the server sends changes it.

**The agent line** has `updates=` when the level is `catalog` or `custom`: `off` (`updates off` on the device), `none`
(no usable key), or one ID per trusted key, separated by commas. An ID is the first 12 hex digits of the SHA-256 of
the key's SubjectPublicKeyInfo (DER). Servers that do not know the fact ignore it.

**The payload** of `task-fetch v1` has, next to the fields of §12.4, `manifest_b64`, `signature_rsa_b64`,
`signature_ssh_b64` (each at most 8 KiB decoded) and `script_b64`: the script as gzip, at most 196608 bytes.
`script_sha256` is not used. The script is `client/bootstrap.sh` exactly as signed, with no placeholder filled in.
The manifest is this text, each line ending in one line feed:

```
remotehound-client-update v1
version=<1 to 999999, no leading zero>
kind=release|urgent|build
size=<bytes of the script, at most 1048576>
sha256=<64 hex digits: the script>
key=<base64 SubjectPublicKeyInfo>          (1 to 4 lines)
```

Both signatures are over the manifest's bytes, by the same RSA key: PKCS #1 v1.5 with SHA-256
(`openssl dgst -sha256 -verify`), and an SSH signature with the namespace `remotehound-client`
(`ssh-keygen -Y verify`).

**Checks, in order.** Each failure ends the run as `refused` with the reason, and nothing was changed:
1. Level `catalog` or `custom`, not paused, `updates` not off. Read again right before the task starts (§12.5).
2. The signature, over the manifest as received, with a key in `update-keys`. `openssl` is used if the device has
   it (exit 0 **and** `Verified OK`), else `ssh-keygen` (exit 0 **and** its `Good … signature` line). A failed
   check is final: the other tool is not asked. If neither can check, the output says to install `openssl`.
3. Only now is the manifest read. The text is built again from its values, and must have the same SHA-256 as the
   file, so there is one way to write each manifest.
4. `version` is higher than `RH_CLIENT_VERSION` in `device.conf`.
5. The script is unpacked, at most 1 MiB of it. Its size and SHA-256 are the manifest's. `sh -n` accepts it.
6. The runner starts it as `/bin/sh <script> --signed-update`; nothing from the server is in its arguments or
   environment. It writes the new files into `<dir>/next/` and changes nothing else. They have to include
   `tunnel.sh`, `remotehound-tasks` and `uninstall.sh`, and must be plain files with names like theirs, never a
   configuration or key file. `sh -n` (`bash -n` for a bash script, if there is a bash) accepts each, and the new
   `remotehound-tasks status` exits 0.

**Not started at all** (`refused`, checked before the signature), because the runner could not go back:
- It runs inside the tunnel's own systemd service, so restarting the tunnel would end it.
- It cannot find its own process (`/proc/<pid>/cmdline`, else `ps -p`).
- The tunnel is not running: root stopped it, and an update would start it again. Checked again right before the
  files are replaced, and once more before the tunnel is restarted (then the old files are put back: `failed`).
- A restart of the computer is coming: a scheduled `shutdown`, or a restart task of this boot that is still waiting
  (for at most 2 hours). On a Mac also for 15 minutes after `os.patch` with `restart=if-required`. Runs are one at a time, so the server cannot start a restart task during the update either.

**Replacing.** Everything is prepared in `<dir>/previous/` first: copies of the files that will be replaced, of
`update-keys` and of `device.conf`, and the new `update-keys` and `device.conf` (only `RH_CLIENT_VERSION` differs).
Copies are compared with the originals and flushed to the disk. Then `previous/pending` appears
(`<run-id> <old version> <new version>`). From here on files are only moved: the new ones into place, `tunnel.sh`
after the other scripts, then the keys and `device.conf`. The tunnel is restarted. The key, `known_hosts`,
`tasks.conf`, `knock.conf` and `login.conf` are not touched.

**Going back.** At `ok <device_id>` every watchdog from v7 on writes its version to `<dir>/.connected`. The runner
deletes that file before the restart and waits up to 10 minutes for the new version in it. Then `previous/` is
deleted and the run is `done`. Otherwise the runner goes back and the run is `failed`:
1. It renames `pending` to `undo`. This is final: whoever finds `undo` does the rest, and the new version is no
   longer accepted even if it connects.
2. It moves the old files back, `tunnel.sh` first, deletes the files that were new, and moves `device.conf` back. The
   old `update-keys` come back only if the file is still the one the update wrote, so a change by root stays.
3. It restarts the tunnel, except if root stopped the service meanwhile (systemd, launchd). With systemd this cannot be
   told if the new version was crashing at that moment: then the old one is started. Without a service manager it
   cannot be told at all, so the old watchdog is always started.

The payload's `timeout_seconds` does not apply to this task; the runner uses its own 30 minutes. If the runner itself
is stopped, `run` and `flush` finish the work at the next connect: with `pending`, the new version is kept if it is
the one that connected, else the old one is put back; with `undo`, or a `pending` that cannot be read, the old one is
put back.

**Known limit:** if the runner is stopped (power loss) in these minutes **and** the new version cannot connect,
nothing puts the old one back. Enroll the device again, or move the files back from `previous/` as root.

Enrollment and `uninstall.sh` first run `remotehound-tasks _stop-update`. It creates `<dir>/.installing`, and while that
file exists (at most 10 minutes, and not after a restart of the computer) no runner starts a run or settles an update. It then ends the runner that has the
lock, also one that is still waiting for the server's answer. Only a runner in the middle of another task goes on
with that task. Enrollment deletes `previous/`, `next/` and, when its files are written, `.installing`; `uninstall.sh`
deletes the folder. A `task-fetch` has 5 minutes in all, and a runner fetches nothing more once the tunnel is stopped, so the
server cannot keep one waiting and use it later. Enrollment does this only after the server took the new key: if that
fails, the runner that may bring the device back is still there.

A future client version has to keep the argument `--signed-update`, the command `_stop-update`, the folder `next/`,
the files `.connected` and `.installing`, and the meaning of `previous/`.

### 12.13 `security.posture`: what the machine's own protection knows (ADR-0015; client v10, Windows v6; fixes in v11 / Windows v7)

Read-only, like `system.inventory`. Shipped from client version 10 (`RH_CLIENT_VERSION=10`) on macOS and Linux and
`$ClientVersion = '6'` on Windows (§12.9); an older runner would refuse it as an unknown task (§12.5), so the server
does not send it there (`min_client`, §12.5a). Level `catalog`;
no parameters (any parameter is refused); idempotent; server time limit 300 s. It **never** scans, updates signatures
(`freshclam`, `Update-MpSignature`, `xprotect update`, `rkhunter --update`), starts a service or changes a setting.

**Probes.** Each runs with stdin from `/dev/null` under its own time limit (15 s; 90 s for the macOS `log show`,
60 s for the journal, 30 s for each Windows cmdlet); at most 64 KiB of a probe's output is read. A probe that fails
or times out leaves its facts out and is named in `errors` (`<name>` or `<name>_timeout`). A probe's failure
is never read as a negative answer (client v11, Windows v7): `journalctl` exiting non-zero is `clamd_journal`;
ClamAV present with no detection source read in full (no trusted log file, the journal unread) is
`clamd_no_log`, and then `threats` and `threats_total` are left out; `systemctl is-active` or `firewall-cmd
--state` printing no known state is `clamd` or `firewall`, not `off`. The server counts a report whose threat
probe failed (`defender`, `threats`, `clamd_log`, `clamd_journal`, `clamd_no_log`, with any suffix) as
*incomplete*, never as "no threats".

| OS | Source | Keys |
|---|---|---|
| macOS | `xprotect version` (macOS 15+: version and install time); else `defaults read …/XProtect.bundle/Contents/Info CFBundleShortVersionString` and the `Info.plist` file time | `av_product` `XProtect`, `av_state` (`on` if the bundle exists, else `absent`), `xprotect_version`, `av_sig_age_hours` |
| macOS | `log show --last 7d --style compact --predicate 'processImagePath BEGINSWITH "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS/XProtectRemediator"'`, the newest entry (shown only: anyone can start those programs) | `xpr_last_run_hours` |
| macOS | `spctl --status`, `csrutil status` (`unknown (Custom Configuration)` counts as off), `fdesetup status`, `socketfilterfw --getglobalstate` | `gatekeeper`, `sip`, `encryption`, `firewall` |
| Linux | `/var/lib/clamav/daily.cld` or `daily.cvd` (the newer): file time, and the version from its header (`ClamAV-VDB:<date>:<version>:…`); `clamscan`, `clamd` or `clamdscan` on the PATH also mean ClamAV is there | `av_product` `ClamAV`, `av_sig_age_hours`, `av_sig_version` |
| Linux | `systemctl is-active clamav-daemon.service clamd@scan.service` (any `active` = on; only `inactive`, `failed`, `unknown`, `activating`, `deactivating`, `reloading` = off; nothing = the probe failed) | `clamd` |
| Linux | `FOUND` lines of clamd's own log files (`/var/log/clamav/clamav.log`, `/var/log/clamav/clamd.log`, `/var/log/clamd.scan`; the last 32 MiB of each, NUL bytes removed; clamd's local `LogTime` times are read by awk, and since clamd appends in order a line's time never goes below the one before it, so a file name holding a newline and an old date cannot date its own detection out of the window; a time more than 5 minutes ahead is not taken (that line counts as one without a time); a line without a time takes the last time seen if it is inside the window; `LogTime` is read from clamd's own config (`/etc/clamav/clamd.conf`, `/etc/clamd.d/scan.conf`, trusted as the logs are; absent means off) and, without one, a log where a line without a time comes before any timed line (the first line aside) is taken to have it off; with `LogTime` off no time in the log is taken at all and its detections count, without `last_unix`, while the file is recent; a file longer than what is read, cut at a time inside the window, names `clamd_log_capped`) and of `journalctl -a -q -o short-unix --since -14d _SYSTEMD_UNIT=clamav-daemon.service _SYSTEMD_UNIT=clamd@scan.service _UID=0 [_UID=<clamav>] [_UID=<clamscan>]` (picked out as it is read, so no line cap applies before; a message split by a newline keeps its entry's time, and only an unindented line starting with the time is a new entry; the newest 2000, more names `clamd_journal_capped` in `errors`). The ClamAV accounts come from `/etc/passwd` and `/etc/group` only | `window_days` 14, `threats` (source `clamav`, state `unknown`), `threats_total` |
| Linux | `/var/log/rkhunter.log` (file time, lines with `Warning:`), `/var/log/chkrootkit/log.today` (file time, lines with `INFECTED`) | `rkhunter_age_hours`, `rkhunter_warnings`, `chkrootkit_age_hours`, `chkrootkit_infected` |
| Linux | `/etc/ld.so.preload` (a line that is not blank or a comment = `on`); `getenforce`, else `/sys/kernel/security/apparmor/profiles` (any `(enforce)` = `enforcing`, else any `(complain)` = `permissive`, else `off`), else `/sys/module/apparmor/parameters/enabled` = `N` (`off`); `findmnt` / `lsblk`, `ufw` / `firewall-cmd` as in §12.7 | `ld_preload`, `mac_enforce`, `encryption`, `firewall` |
| Windows | `Get-MpComputerStatus`: `AMRunningMode` containing `Passive` = `passive`; `AntivirusEnabled` (and the service) = `on`; else `off`; the module missing = `absent` | `av_product` `Microsoft Defender`, `av_state`; only when `on`: `av_realtime`, `av_tamper`, `av_sig_version`, `av_sig_age_hours`, `quick_scan_age_hours`, `full_scan_age_hours` (a time before 2000 = never, left out) |
| Windows | `Get-CimInstance root/SecurityCenter2 AntiVirusProduct` (client editions; its absence on Windows Server is not an error): a product other than Defender (its name not starting with `Windows Defender` or `Microsoft Defender`, case-sensitive: Bitdefender is another product) with `(productState >> 12) & 0xF = 1` | when Defender is not `on`: `av_product` = that product's name (allow-listed characters), `av_state` `on` |
| Windows | `Get-MpThreat` (name, `IsActive`, `DidThreatExecute`) joined on `ThreatID` with `Get-MpThreatDetection` (count, the newest of `InitialDetectionTime` / `LastThreatStatusChangeTime`, its `ThreatStatusID`; a detection without a time still gives its status when no dated one came before); `Resources` (file paths) are never read into the output | `window_days` 14, `threats` (source `defender`), `threats_total` |
| Windows | `Get-NetFirewallProfile -PolicyStore ActiveStore` (the profiles as they apply, Group Policy included: on for all, some, none); `Get-BitLockerVolume -MountPoint <system drive>` (`ProtectionStatus` `On`; no BitLocker module on Home editions: left out) | `firewall`, `encryption` |

**Detections.**
- `ThreatStatusID` maps to `state`: 1 → `active`; 2, 3, 4, 6 → `remediated`; 5 → `allowed`; 102, 103, 104, 105,
  107 → `failed`; anything else → `unknown`; `IsActive` → `active` whatever the status.
- A Defender threat is listed when it is `active`, `failed` or `allowed`, or its newest detection is within the
  14-day window. A ClamAV detection is listed when its time is within the window (rules for clamd's log times above). A clamd log line without a time (`LogTime no`) counts, without `last_unix`, only while its file changed
  within the window.
- One entry per name: `count` is the number of detections (a log line and a journal entry with the same time and
  name count once), and `last_unix` is the newest. Defender sorts `active` / `failed` / `allowed` first, then
  `remediated` that ran, then the rest, each newest first. ClamAV sorts newest first. At most 20 are listed, and
  `threats_total` counts all of them.
- A name must match `^[A-Za-z0-9 ._:/!()+-]{1,96}$` with at most one `/`, not first; anything else (a path, a forged
  value with quotes, an unusual third-party name) is counted as `unrecognised-name` with its state, so it is never
  sent and never silently dropped.

**RemoteHound's own scan tools** (Windows client 13). Defender may take Hayabusa of §12.15 for malware.
`security.posture` and `security.scan` leave such a detection out, by one shared test (`Test-RhOwnFiles`). All of this must
hold, else the detection is reported as any other:
- It names at least one resource, and each is `file:_` and exactly the full path of one of the pinned files of this version
  (any letter case). The text is compared as it is and never normalized: Windows drops a trailing dot, so
  `RemoteHound.\tools\` would otherwise pass for `RemoteHound\tools\`.
- The threat's own `Resources` in `Get-MpThreat` pass the same test. A threat that is active and names none is always reported.
- `<dir>`, `<dir>\tools` and the tool's folder exist, are no links, and only SYSTEM and Administrators can change them,
  checked at that moment.

A threat with other detections too is listed with those alone: its count, time and `ThreatStatusID` come from them. The run
prints the number of detections left out (`Defender detections left out because they are only in RemoteHound's own scan
tools: <n>`), without names or paths; the report line has no key for it.

**Trusted sources only.** Any local user can write to the journal (`logger`) and the unified log under any name,
and could name a file so that it looks like a detection.
- clamd log files count only if they are regular files (not links) owned by root, `clamav` or `clamscan`, not
  writable by others, writable by their group only if that group is root's or ClamAV's, and in a folder owned by
  one of those accounts that others cannot write (and its group only if trusted, or `syslog`, for Ubuntu's `/var/log`); otherwise they are skipped and `clamd_log` is named in `errors`.
- Journal entries are matched on `_SYSTEMD_UNIT` and `_UID`, which journald sets, never on message text.
- On macOS only entries whose process image path is inside `XProtect.app` count, and only for the time of the last
  run: XProtect Remediator's reports are redacted in the log (`<private>`), so a Mac reports protection status
  only and never a threat.
- Accepted residuals: a local user who makes clamd log a detection (EICAR, or a file name clamd writes into its log
  line by line) can put that one device at risk (THREAT_MODEL S10, D5); it never clears anything. One who makes clamd
  log more than 32 MiB (or the journal more than 2000 detections) within a check interval can push an older one out
  of what is read; the run then names the cap in `errors`, and a finding an earlier run recorded stays. On Windows a Defender cmdlet stuck in a
  native call cannot be interrupted: the runner moves on after 30 s and leaves that runspace behind.
- Times are parsed with `date -j -f` on macOS, never `date -d` (before macOS 12, BSD `date -d` sets the kernel's DST
  value); GNU `date -d` elsewhere.

**Privacy.** Only product names, on/off states, versions, ages, counts, signature names, their state and time leave
the computer. Never file paths (Defender's `Resources`, the path before ClamAV's `FOUND`), user names, process
names, hashes (ClamAV's `(<md5>:<size>)` suffix is cut) or raw log lines. Log text read during the run stays in
the run's work folder and is deleted at the end, even when the run is stopped at its time limit.

**The result line.** The output ends with a few human-readable lines and **exactly one** line:

```
RH-POSTURE-V1 <run-id> {"v":1,...}
```

`<run-id>` is the run's own ID from `task-fetch`. One flat JSON object plus the `threats` list of flat objects,
only the keys above, at most 8000 bytes (else `{"v":1,"errors":"too_large"}`). A key that is absent means unknown,
never "fine": a Linux machine without ClamAV sends no `threats` at all. The server (`internal/posture`) validates
every value again. It ignores marker lines with another run ID or none, so text a probe echoed (a log line someone
wrote earlier cannot know the ID of a later run) cannot pass for the report. It refuses the output when two lines
carry this run's ID, and when the line is missing, over 8 KiB, not one JSON object, has more than 64 keys, nests
anywhere but `threats`, or is not version 1.

**Tests.** `client/test/posture.sh` runs the task under every shell with stub commands and fixture files, including
hanging and failing probes, forged and old detections, a log others can write, paths in the input, and 600
detections. `client/test/tasks_ps1.ps1` runs the Windows query wrapper with a real time limit, plus canned
Defender, Security Center, firewall and BitLocker answers. Test-mode overrides (only with `RH_TEST_MODE=1`):
`RH_TEST_POSTURE_ROOT` (a fake `/`), `RH_TEST_TRUSTED_UID`, `RH_TEST_XPROTECT`, `RH_TEST_SYSTEMCTL`,
`RH_TEST_GETENFORCE`, `RH_TEST_JOURNALCTL`, `RH_TEST_LOG_SHOW`, `RH_TEST_SOCKETFILTERFW`, `RH_TEST_PROBE_TIMEOUT`.

### 12.14 `client.signed` on Windows: a signed Windows client version (ADR-0024; Windows client 10)

The same contract as §12.12, with what differs on Windows. The device decides: the server only delivers a version,
and the device installs it only if its manifest is signed with a key the device already trusts. The server sends
`client.signed` to a Windows device at level `catalog` that reports a version from 10 on, `updates=` with the ID of
the key the Windows version is signed with, and a Windows version higher than its own, while an admin has turned the
offer on. macOS and Linux devices get the macOS/Linux version as before; neither ever gets the other's.

**Trusted keys.** `%ProgramData%\RemoteHound\update-keys`: the form of §12.12 (1 to 4 lines, each the base64 of an RSA
SubjectPublicKeyInfo, 500 to 800 characters). It inherits the folder's protected DACL (SYSTEM + Administrators). A
file that is missing, has any line of another form, is a link, or is owned by or writable for any other account means
the device trusts no key. It is written:
- at an Administrator enrollment, from `$UpdateKeys` (`__RH_UPDATE_KEYS__`) in the script, replacing the keys of an
  earlier enrollment (no keys in the script removes the file; an unusable list is left out, with a line that says so);
- by `client.signed`, with the `key=` lines of the manifest that passed the checks;
- by an Administrator on the device.

Nothing else the server sends changes it, and neither it nor any manifest changes the task level.

**`updates on|off`** (Administrator or SYSTEM): `RH_UPDATES` in `tasks.conf`. Missing (a client 9 `tasks.conf`) is
`on`, any value other than `on` is `off`; re-enrollment keeps it. The tunnel reconnects, so the server sees it.

**The agent line** ends with `updates=` at level `catalog` only: `off`, `none` (no usable key), or one ID per trusted
key, as in §12.12. A value that is not one of these is left out.

**The payload** of `task-fetch v1`, next to the fields of §12.4: `manifest_b64`, `signature_rsa_b64` (each at most
10924 base64 characters) and `script_b64` (the script as gzip, at most 196608 bytes). There is no SSH signature.
The runner takes each from the answer's text exactly once (base64 characters only), before the text is blanked and
parsed, and writes them to the run folder as `manifest`, `manifest.rsa` and `script.gz` only once the task is known
to be `client.signed` and consent passed. A field that is missing, given twice or not base64 → `refused` ("the update
is incomplete"). The script is `client/bootstrap.ps1` exactly as signed, with no placeholder filled in. The manifest:

```
remotehound-client-update-windows v1
version=<1 to 999999, no leading zero: the Windows client version>
kind=release|urgent|build
size=<bytes of the script, at most 1048576>
sha256=<64 hex digits: the script>
key=<base64 SubjectPublicKeyInfo>          (1 to 4 lines)
```

It is signed by the same RSA key as the macOS/Linux manifest, PKCS #1 v1.5 with SHA-256 over its bytes, and carried
in the same signed file as a second part (`windows` in `client/signed/client.json`; ADR-0024), so a server or device
that knows only §12.12 finds its own manifest unchanged.

**Not started at all** (`refused`, before the signature), because the runner could not go back:
- An update is still pending or being undone (`previous\pending` or `previous\undo`).
- The runner is part of the tunnel's Scheduled Task (a `tunnel.ps1` among its parent processes: the WMI start
  failed and the watchdog started it itself), so stopping the task would end it. A process list that cannot be read
  counts as part of it.
- The Scheduled Task `RemoteHound Tunnel` is missing or not `Running`: someone stopped or turned it off, and an update
  would start it again.
- A restart is coming: a `system.restart` run of this boot that is still `reboot_pending` (for at most 2 hours; a
  boot ID that cannot be read on either side counts as this boot).

**Checks, in order.** Each failure ends the run as `refused` with the reason (`refused: <why>. Nothing was changed.`):
1. Level `catalog`, not paused, `updates` on; read again right before the task starts (§12.5).
2. The signature, over the manifest's bytes as received, with a key in `update-keys`. The key is parsed on the device
   (DER: `rsaEncryption` with NULL parameters, a modulus of 3072 to 4096 bits, exponent 65537, nothing after it),
   because .NET Framework 4.x cannot import a SubjectPublicKeyInfo. The signature must be as long as the modulus.
   It is checked with .NET's `RSA.VerifyHash(…, SHA256, Pkcs1)` where that exists (PowerShell 7, .NET Framework 4.6
   and later), else with `RSACryptoServiceProvider` (PROV_RSA_AES) and the SHA-256 OID; the second is tried only
   if the first could not check at all. A check that says no is final.
3. Only now is the manifest read: plain ASCII, the first line exactly the header above (another one: "a format this
   client does not know"), every line in its fixed form and order, 1 to 4 distinct keys, each one a key step 2
   accepts. The text built again from the values must be the same bytes.
4. `version` is higher than `RH_CLIENT_VERSION` in `device.conf`.
5. The script is unpacked (at most 1 MiB is read). Its size and SHA-256 are the manifest's; it is plain ASCII (tab,
   LF, CR, 0x20–0x7E); its one `$ClientVersion = '<n>'` line names the manifest's version; it contains no
   `using assembly` or `using module` (case-insensitive, anywhere: Windows PowerShell loads what they name while it
   parses); the PowerShell parser (`System.Management.Automation.Language.Parser.ParseInput`) reports no error.
6. **Nothing of the script runs.** Its top-level `$RhUpdateFiles = @{ <here-string variable> = '<file name>'; … }`
   is read from the syntax tree as constants (`SafeGetValue`: anything that is not a constant is refused). Names
   match `^[a-z][a-z-]{0,40}\.ps1$`, are distinct, at most 8, and include `tunnel.ps1`, `remotehound-tasks.ps1` and
   `uninstall.ps1`. Each named variable must be assigned exactly once in the whole script (names compared without
   case, scope prefixes ignored), at the top level, with a single-quoted here-string, which the parser must accept; its text is written to `next\<file name>` (a new folder with the
   protected DACL). The new `remotehound-tasks.ps1 status`, run from `next\`, must exit 0 within 60 s.

**Replacing** (as §12.12). `previous\` (protected DACL) gets copies of every file that will be replaced (in
`files\`), the list of files that are new (`added`), copies of `update-keys` and `device.conf`, the manifest's keys
(`new-keys`, `switch-keys`), the new `device.conf` (`switch-conf`: only `RH_CLIENT_VERSION` differs) and a copy of the
runner doing the update (`previous\remotehound-tasks.ps1`, the update guard below). Each copy, and every file in
`next\`, is flushed to the disk (`FileStream.Flush(true)`); the copies are compared by SHA-256. Then `previous\pending`
(`<run-id> <old version> <new version>`) appears. The hold (`.installing`, below) and the Scheduled Task are checked
again, and the update guard is registered (if it cannot be, the update is refused and `previous\` deleted);
then `.connected` is deleted and files are only moved (`File.Replace`, or a move where there is none): the
new scripts, `tunnel.ps1` last, then `update-keys` and `device.conf`. If the task was turned off meanwhile
(`Disabled`), the old files go back and the tunnel is not started (`failed`). Otherwise the Scheduled Task is
stopped, any `tunnel.ps1` PowerShell and the tunnel's `ssh.exe` (`agent v` with the device key) still running are
ended, and the task is started. The key, `known_hosts`, `ssh_config`, `tasks.conf`, `knock.conf` and
`services.conf` are not touched.

**Going back.** At `ok <device_id>` every Windows watchdog from v10 writes its version to `.connected` (temp file
+ `ReplaceFile`). The runner waits up to 10 minutes for the new version in it; then `previous\` is deleted and the
run is `done`. Otherwise (or if `previous\pending` disappeared) it renames `pending` to `undo` (final), moves the old
files back (`tunnel.ps1` first, then `remotehound-tasks.ps1`, then the rest), deletes the files that were new, moves
`update-keys` back only if it is still the list the update wrote, moves `device.conf` back, and restarts the task,
unless it was turned off meanwhile. The run is `failed`. Going back is tried 3 times, 5 s apart, before it counts as
not complete (a file held open for a moment); the guard tries again after that. The task's time limit is the runner's own (2 × 10 minutes
+ 10 minutes), whatever `timeout_seconds` says.

**A runner that was stopped** (crash, power loss): `run` and `flush` settle the update before anything else, with
the lock: with `pending`, the new version is kept if it is installed and is the one in `.connected`, else the old one
is put back; with `undo`, or a `pending` that cannot be read, the old one is put back; an update whose process is
still alive in this boot is left alone. The run, if still `running`, is finished `done` or `failed`.

**The update guard.** A stopped runner and a new version that cannot connect would otherwise leave nothing to start a
runner (the watchdog starts one only at `ok` or a `task` line), and on Windows a restart in those minutes is common
(Windows Update). So before the switch the runner registers the Scheduled Task `RemoteHound Update Guard` (SYSTEM,
highest, at startup after 2 minutes and every 15 minutes, one instance, 30-minute limit), whose only action is
`powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File
"<install folder>\previous\remotehound-tasks.ps1" _guard`: the old runner, from the protected `previous\`. A task of that
name that is already there (anyone may create one) is deleted first, not updated, and the new one is read back (SYSTEM,
exactly that action); otherwise the update is refused. That copy runs only `_guard` (any other command exits 2; the
folder name is compared without case) and works on the install folder above it. `_guard`: with no
`pending` or `undo` it removes the task and ends; while the runner that started the update is alive in this boot it
ends (alive: its PID and start time match; only two readable boot IDs that differ say otherwise); else it waits up to
10 minutes for the new version in `.connected` (a computer still offline then goes back to the old version, as after
any failed connect), takes the lock (up to 5 minutes), and
settles the update as `run` and `flush` do (not while `.installing` holds). The task is removed (and `.guard`, which
says it is registered, and is deleted only once the task is gone) whenever the update is settled, by whoever settles
it; a `run` or `flush` that finds `.guard` without `previous\` removes it too. An undo that is not complete leaves the task, so it is tried again.

**Enrollment** (Administrator) first runs the installed `remotehound-tasks.ps1 _stop-update`, after checking the folder
and that file once more (client 13; the whole folder was checked before the key was made): owned by SYSTEM or
Administrators, no link, no entry for any other account; otherwise the install stops and the file is not run. It writes
`.installing` (the boot ID); while it is there (at most 10 minutes, and not after a restart; a boot ID that cannot be read still holds) `run` and `flush` do
nothing after taking the lock, and an update that finds it before the switch is refused. It ends the runner holding
the lock unless that one is in another task, and the process of a `client.signed` run (the lock's, or the one
`pending` names). A client 9 runner does not know the command (it exits with its usage line). Enrollment
then removes the guard task and deletes `previous\`, `next\`, `.connected` and `.guard`, writes its files and deletes
`.installing`; `_stop-update` also removes the guard task, ends a running guard, and removes the task again after it
stopped the runners (one may have registered it meanwhile). `uninstall.ps1` ends every runner and guard process first,
then removes the tunnel and guard tasks (up to 3 times, ending processes again), and keeps the folder, says so and
exits 1 while either task may still be there: each runs a file in it (as SYSTEM on an Administrator install), and once
the folder is gone anyone could create that path. Only "not found" counts as gone: a query that fails, or no
ScheduledTasks module on an Administrator install, counts as there. The runner uses the same rule before it deletes
`.guard` or registers the guard, and compares the read-back principal by SID (its name is localized).

A future Windows client has to keep `$RhUpdateFiles` and the here-strings it names, the commands `_stop-update` and
`_guard`, the guard task's name, the folders `next\` and `previous\` and what is in them, and the files `.connected`,
`.installing` and `.guard`; and it must remove the guard task when it settles an update.

**Tests** (`client/test/updates_ps1.ps1`, run by `client/test/run.sh` under pwsh, with keys and signatures made in
.NET): every refusal above (a bad signature, an unknown key, a changed manifest byte, older and equal versions, the
wrong size and SHA-256, a script or a new runner that does not parse, a runner that does not start, the file table,
a key change signed by an untrusted key, the macOS/Linux manifest, malformed manifests, no or unusable
`update-keys`, a stopped task, the Scheduled Task parent, a coming restart, a pending update, the hold), `updates
off`, the install, key rotation, the rollback when the new version never connects, the task turned off halfway, a
switch that fails halfway, `pending` / `undo` recovery after a cut-off update, durable `next\` files, and the
update guard (registered before the switch with the old runner, removed when settled, refusing when it cannot be
registered; after a restart it puts the old version back or keeps a connected new one, leaves a live runner and an
enrollment alone, retries an undo, and its copy runs only `_guard` on the folder above). Not tested here: the Scheduled
Task, WMI and ACL calls (stubbed), Windows PowerShell 5.1 and the `RSACryptoServiceProvider` path.

### 12.15 `security.scan`: a security scan at level 1, 2 or 3 (ADR-0025; client v18, Windows v13)

Catalog level; idempotent; recurring; the output is for admins only. Every part has its own time budget inside the
run's limit, so the report is always printed. A part that fails is named in its coverage line; the run is still `done`.
It is `failed` only when no report could be made.

**Parameters** (strings; the runner's schema is the authority):

| Name | Values | Default |
|---|---|---|
| `level` | `1`, `2`, `3` | `1` |
| `tools` | a §12.8 set of approved tool IDs: `clamav`, `lynis`, `yara`, `trivy`, `hayabusa` | none: no approved tool is used or installed |

The server always sends `tools` cut to what Settings allows and what exists for the device's OS (left out when nothing is left). An ID the runner does not
know refuses the run. A known tool that does not apply to this OS or level is ignored. Time limits (`timeout_seconds`, and the
runner's own ceiling for this task): level 1 900 s, level 2 3600 s, level 3 10800 s.

**Report.** Lines in the run's output, each `RH-SCAN-V1 <run-id> <one flat JSON object>`, at most 1024 bytes, printable
ASCII (a byte outside 0x20–0x7e in a value becomes `?`). Everything else in the output is progress text for people; it
never contains raw tool or log output. Lines with another run ID are ignored. In this order:

| `t` | Fields | How many |
|---|---|---|
| `head` | `v` = 1, `level`, `window_days`, `started_unix`, `baseline` = `new` or `known`, `tools` = `id=version,…` (used in this run) | exactly 1, first |
| `cover` | `a` area, `s` = `ok`, `partial`, `unavailable` or `skipped`, `r` reason `^[a-z0-9_]{1,40}$` (left out for `ok`) | one per area of the level |
| `f` | `id` check ID, `sub` subject (at most 200 bytes), and optionally `n` count (1–1000000), `last_unix`, `sev` (only where the table says *tool*) | at most 200 |
| `end` | `f` = number of `f` lines, `capped` = true when findings were left out, `lynis_index` 0–100, `files` scanned | exactly 1, last |

`vuln.package` and `harden.lynis` list at most 40 items each, the most severe first. Many healthy computers have more, so leaving
out the rest does not set `capped`: the area (`vuln`, `harden`) is `partial` / `top_only`, a note (below). How many there were in
all may be said in the progress text, as a number only; there is no field for it.

Of what is left, a report holds at most 200 findings: at most 40 of `evt.rule`, the most severe first, and at most 60 of any other
check (on Windows, `malware.detected` has no limit of its own). When more than 200 are left, every client chooses as "Report limits" below say. Whenever one of these
limits leaves a finding out, `capped` is true and its area is `partial` / `too_many`, also in `vuln` and `harden`, where it
replaces `top_only`.

**What the server does with it.** It refuses the whole report when the first line is not a valid `head`, there are two, a
line follows `end`, or `level` is not the run's. Anything else it does not accept (an unknown ID, a check of another
OS, a bad field, a longer line) is dropped and named, and the report shows as incomplete; so it does without an `end`, with
another number of `f` lines than `end` says, or with an area missing. The same ID and subject twice count as one. For
`malware.detected` from ClamAV, `last_unix` is shown but not used to tell detections apart: it is the time of the scan, and
each scan would undo an admin's Clear.

**A scan that is stopped (Windows).** The client keeps the report so far in the run's folder: before and after each part, and
in `persist` before each person. If the scan is stopped before it has printed a whole report, the runner adds the kept one to the
output. It is a complete report with one `head` and an `end`: the area being looked at is at least `partial` / `timeout`, and the ones
not reached are `skipped` / `timeout`. What was found since it was last kept is not in it. After an interrupted scan that ran
again, only the last report is sent. Steps in a person's own folders each have a time limit (10 s to check a path, 20 s to list a
folder); after three that hang, the rest of that person's steps are given up as `timeout`, and the next person is looked at.

A report counts whatever the run ended as (`done`, `failed`, `timed_out`, `interrupted`), and confirmed malware in it goes to
the posture policy; unless the run is `done`, it shows as incomplete. A finding stands until a later report looked for
it again: one of a finished run that arrived whole, with the finding's area `ok` (or limited by a reason that cannot hide it, below) and, for `malware`, of the same or a higher
level. A report with `capped` true is never complete, whatever its `cover` lines say; in it, a check with 40 findings or more, `malware`, and a report of 200 findings settle nothing. Findings
beyond 64 KiB as stored are left out, the least severe first; the area is then `partial` / `too_many`. The reason and
time of a report refused as a whole are shown until the next one is accepted. A finding not looked for again for 30 days stops
counting, except `malware.*`.

A `partial` area with one of these reasons leaves only the named checks open; its others are settled as in an `ok` area. Any
other reason (`timeout`, `failed`, `unreadable`, `too_many`, `list_full`, an unknown one) limits the whole area.

| Area | Reason | Checks it can hide |
|---|---|---|
| `persist` | `user_signed_out` | `persist.new_startup`, `persist.new_extension`, `persist.unsigned_startup`, `persist.temp_path`, `persist.new_root_cert` |
| `signin` | `audit_off` | `signin.failed_burst`, `signin.success_after_failures`, `signin.new_source`, `signin.admin_remote` |
| `signin` | `audit_unknown` | `signin.failed_burst`, `signin.success_after_failures`, `signin.new_source`, `signin.admin_remote` |
| `config` | `odd_mount` | `config.setuid_unusual` |

**Notes.** Some reasons are normal and lasting on a healthy device, in the area where they belong:

| Area | State | Reason that is a note there |
|---|---|---|
| `persist` | `partial` | `user_signed_out` |
| `malware` | `partial` | `cloud_files`, `large_files`, `mounts_skipped` |
| `yara` | `partial` | `cloud_files`, `large_files`, `mounts_skipped` |
| `events` | `partial` | `log_short` |
| `vuln` | `partial` | `top_only` |
| `vuln` | `skipped` | `unsupported_os` |
| `harden` | `partial` | `top_only` |

`vuln` `skipped` / `unsupported_os` means that Trivy has no data for this system (Fedora, for example), so the area can never be checked
there. The client sends it only when the system itself says so: the `ID` in its os-release (and for CentOS Stream
its `NAME`) is not one Trivy supports. `partial` / `unsupported_os` is a real gap: Trivy supports the system but has no current data for this
release, so newer vulnerabilities are missing. `skipped` is never
worked out from a Trivy run that failed or listed no packages; that is `unavailable` / `failed`, a real gap, like a tool that could not be
downloaded. The card says that known vulnerabilities were not checked; it settles nothing in `vuln`.

An area with its note is shown with the reason but does not make the scan incomplete. The list is the server's.
The same reason in another area, or with another state, is a gap like any other. A note still settles nothing it could hide: in `malware` and `yara`, findings
stay until an admin clears the device's posture (§12.13), which lets go of those seen before; in `events`, `evt.rule` findings stay until a full check or 30 days have passed; so do
`vuln.package` and `harden.lynis` with `top_only`, because an item that is no longer listed may only have been pushed out by worse ones.
In `signin`, `log_short` is a real gap: a log that wrapped can have lost the event that says a log was cleared (`signin.log_cleared`).

**Which reason is sent.** An area has one `cover` line with one reason, so the client sends the most serious: `unavailable` and
`skipped` before `partial`; then a reason that is no note and limits the whole area; then one of the table that is no note; then
a note that limits the whole area; `user_signed_out` last. When a reason of the table that is no note meets a note of another
kind, neither says enough and the client sends `several`. **A client must let a real gap win over a note, whichever came
first:** the server sees one reason only and cannot tell that a note stands in for a `timeout` or `failed`.

`no_failures` is not in the table: `last` alone also misses sign-ins without a terminal, and `sudo`.

The output the server stores, whatever the run's status, has one line in place of the report: `Report: <n> lines, removed
from this output.` Every line that holds `RH-SCAN-V1` is removed, and so is the first line of an output as long as
the limit, which may be the rest of one. Progress text is stored, so it must name no subject.

**Areas.** Level 1: `signin`, `account`, `persist`, `config`. Level 2 adds `malware`, and `harden` (macOS, Linux). Level 3
adds `yara` (macOS, Linux), `vuln` (Linux) and `events` (Windows). An area the OS does not have gets no `cover` line. Common reasons: `not_allowed` (the tool is not in `tools`), `download_failed`,
`verify_failed`, `unsupported_arch`, `no_space`, `timeout`, `no_log`, `unreadable`, `not_installed`, `failed`, `too_many`, `list_full`,
`log_short`, `log_capped`, `linked` (a link was not followed), `cloud_files` (files that are only in a cloud folder), `large_files` (files over
the size limit), `mounts_skipped` (network and similar drives), `top_only` (only the most serious items are listed).

**Checks.** Severity is the server's. *tool* = the device sends `sev` (`info`, `low`, `medium`, `high`, `critical`), mapped from the tool.

| ID | Subject | OS | Severity |
|---|---|---|---|
| `malware.detected` | `<clamav\|defender>\|<signature name>\|<state>` (names and states as §12.13) | all | critical |
| `malware.yara` | `<rule name> in <path>` | macOS, Linux | high |
| `signin.failed_burst` | source address, or `local` (10 or more failures in the window) | all | medium |
| `signin.success_after_failures` | `<user> from <address>` (success within an hour after 10 or more failures from that address) | all | high |
| `signin.new_source` | `<user> from <address>` (remote, not seen before) | all | low |
| `signin.admin_remote` | `<user> from <address>` (root, or the built-in Administrator, signed in remotely) | all | medium |
| `signin.log_cleared` | log name | all | high |
| `account.uid0` | user other than root with UID 0 | macOS, Linux | critical |
| `account.empty_password` | user | Linux (on Windows only a sign-in attempt would tell, so it is not checked) | critical |
| `account.new_admin` | user | all | high |
| `account.new_user` | user | all | low |
| `account.guest_enabled` | `guest` | macOS, Windows | medium |
| `persist.new_ssh_key` | `<user>: <key type> <SHA256 fingerprint>` | all | high |
| `persist.new_startup` | path or name (launchd item, login item, Run key, Startup folder) | all | medium |
| `persist.new_task` | name (cron, systemd timer, scheduled task) | all | medium |
| `persist.new_service` | name | Linux, Windows | medium |
| `persist.new_extension` | `<browser>: <extension id>` | all | low |
| `persist.new_root_cert` | certificate subject CN | all | high |
| `persist.new_profile` | configuration profile identifier | macOS | medium |
| `persist.temp_path` | path of a startup item, task or service that runs from a temporary or world-writable folder | all | high |
| `persist.unsigned_startup` | path of a startup program without a valid signature | macOS, Windows | medium |
| `persist.wmi_consumer` | WMI event consumer name | Windows | high |
| `persist.image_hijack` | program with a debugger set (IFEO), or changed Winlogon value | Windows | high |
| `persist.ld_preload` | `/etc/ld.so.preload` | Linux | high |
| `config.firewall_off` | `firewall`, or the profile | all | medium |
| `config.disk_unencrypted` | volume | all | medium |
| `config.auto_updates_off` | `updates` | all | medium |
| `config.reboot_required` | `restart` | Linux, Windows | low |
| `config.av_off` | product | Windows | high |
| `config.av_exclusion` | the excluded path, extension or process | Windows | medium |
| `config.gatekeeper_off`, `config.sip_off` | the setting | macOS | high |
| `config.auto_login` | user | all | medium |
| `config.ssh_root_login`, `config.ssh_password_login` | value from `sshd -T` | macOS, Linux | medium, low |
| `config.ssh_empty_passwords` | value | macOS, Linux | critical |
| `config.sudo_nopasswd` | user or group | macOS, Linux | medium |
| `config.writable_root_file` | path of a cron, systemd, launchd or sudoers file others can write | macOS, Linux | critical |
| `config.setuid_unusual` | path | Linux | medium |
| `config.wide_listener` | `<protocol>/<port> <program>` listening on all addresses | all | low |
| `config.cleartext_service` | `telnet`, `ftp`, `rsh`, `tftp`, `vnc` without encryption | all | high |
| `config.docker_exposed` | `<container>: privileged`, `<container>: docker.sock`, or a Docker API on TCP | Linux | high |
| `config.smb1`, `config.rdp_no_nla`, `config.uac_off`, `config.lsa_unprotected` | the setting | Windows | high, high, high, low |
| `vuln.package` | `<package> <installed version>: <CVE>` (a fix exists) | Linux | *tool* |
| `harden.lynis` | `<test ID> <Lynis text>` | macOS, Linux | *tool* (warning → medium, suggestion → info) |
| `evt.rule` | rule title | Windows | *tool* |

**Baseline.** `<dir>/scan/seen` (root-only), one line for each item:
`<first seen unix> <kind> <SHA-256 of the item's identity> <last seen unix>`, separated by single spaces. First seen 0 = part
of the baseline. For a file-based item the identity includes a hash of its contents, so a changed item is new; for an SSH key
it includes the key's options. A `new` check fires while an item was first seen in the last 14 days. Items not seen for 90
days are dropped. An unreadable or untrusted file starts a new baseline (`baseline` = `new`). The list stays on the device and
is only read by the client that wrote it.
- **Marker.** Each kind has a line with 64 zeros as its hash (Unix: kind `base.<kind>`), written when the kind was read to its
  end or to its item limit, not after a timeout or a read error. Without it, what is found of the kind is taken as its
  baseline and is no finding. A kind read per person is one kind for each person: Windows `<kind>.<first 12 hex digits of the
  SHA-256 of the SID>`, Unix `<kind>.<uid>`.
- **People** (Unix). The first scan that can read the list of accounts writes the marker `base.people`, whether or not each person's
  files could be read. From the next scan on, everything of a person (keys, units, startup items, extensions, crontabs) whose kind has no marker yet is
  new: the account came later, or its files could not be read before. Until they can be read the area stays `partial`.
- **Accounts that come later** (Windows). The first scan that can read Windows' profile list (local, domain and Entra
  accounts) writes the marker `people`, whether or not each person's files could be read. From the next scan on, an SSH key or a
  Startup folder file of an account (by SID) without its own marker for that kind is new: the account came later, or its files could not be read
  before. A list without `people` gets it at the next scan, and that scan judges as before. **Known limit:** the Run entries,
  root certificates and browser extensions an account has when they are first read are its baseline and are not reported as new.
  Windows cannot read them all for a person who is signed out, and a fresh account has some of its own.
- **Room.** At most 5000 items, markers not counted, in quotas, so that nobody can fill the list for others. Windows: `task`
  and `service` 700, `source` 600, `user` 500, `admin`, `run`, `startup`, `root_cert` and `ssh_key` 100 each; for each person
  and kind 150, and 2000 for all people together. Unix: `service` 900, `source` 500, `startup` 350, `cron` and `user` 300, `timer` and `cert` 200,
  `admin` and `loginitem` 100, `profile` 50; people 2000 together: `key.<uid>` 300, `home.<uid>` 150, `spool` 200.
- **Full.** At its quota a kind first drops its own items that this scan did not see, the longest unseen first. An item
  that still does not fit is a finding all the same when its kind has its marker, in every scan until it fits, and the
  area is `partial` / `list_full`.
- **Order.** What belongs to the whole computer is read before what belongs to people; each person gets an equal part of the time
  left; what was read before a limit or a timeout is still judged.
On Linux, the units, cron files and init scripts that came with ClamAV when a scan installed it are added as part of the baseline
(first seen 0); files outside the packages' unit folder only when a package owns them.

**The client's own events** (Windows). Windows logs the text of a PowerShell script when it starts, and event rules take parts
of the client's own runner for an attack. The runner notes each of its processes in `<dir>\tasks\own` (SYSTEM and
Administrators only; `<pid> <start> <end>`, UTC ticks), and only when it runs as SYSTEM with `-NoProfile -File <runner>`. An
event rule match is left out only when its event is 4104 of `Microsoft-Windows-PowerShell/Operational` and that event, looked up
by its record number, has the process ID of such a process and a time between its start and its end. Text, path and title are
never looked at. What is not proven (no record, no end and no longer running, a failed query, more than 300 matches) is
reported, and so is every other event. The run prints the number left out. The installer pasted into an Administrator's own
PowerShell cannot be proven, and may be reported for seven days as `PowerShell Set-Acl On Windows Folder - PsScript`.

**Reading Windows without the generated modules** (Windows, also for §12.13). What §12.13 and this section name by its cmdlet
(`Get-Mp*`, `Get-NetFirewallProfile`, `Get-BitLockerVolume`, `Get-ScheduledTask`, `Get-NetTCPConnection`, `Get-NetUDPEndpoint`,
`Get-SmbServerConfiguration`) is read from the class behind it, because loading those modules fills the PowerShell log. The cmdlet is used
when the class cannot be read, is empty where it never is, or gives an unexpected value. The facts, the findings and the
gaps are the same. Only `Start-MpScan` (levels 2 and 3) is always the cmdlet.

**Approved tools.** ID, version, URL, size and SHA-256 per OS and architecture are constants in the client; no part of them
comes from the server. HTTPS only, redirects to HTTPS only; size and hash checked before unpacking; unpacked into
`<dir>/tools/<id>-<version>/` (root-only). The unpacked files are checked before every start: on Windows against constants in
the client too (size and SHA-256 of each file); on macOS and Linux against one hash over the whole folder, recorded when the
checked download was unpacked and bound to that download's constant and to a number for the way it is unpacked, so that a client that
unpacks it in another way installs it again.
An older version's folder is deleted once the new one works. Tools run at low CPU and disk priority, with a private
temporary folder, without the environment of any user. RemoteHound removes no file a tool flags.

**macOS and Linux** (client 18, in `remotehound-tasks`). `window_days` is 7, as on Windows. More coverage reasons: `no_curl`,
`no_memory`, `no_signatures`, `old_signatures`, `unsupported_os`, `untrusted_log`, `odd_mount`, `no_failures`
(only `last` could be read, which has no failed sign-ins). **Nothing an ordinary user can do may hide a detection or new access while the
area is `ok`:** every cut, skip and limit is a gap.
- **Time.** Each area runs as its own process: sign-ins 420 s, accounts 120 s, startup 300 s, settings 300 s, Lynis 900 s, Trivy
  1800 s, YARA-X 3000 s, and last ClamAV, with all the time that is left. An area that is stopped is `partial` / `timeout`, with what
  it had found. When the run itself is stopped (TERM), the report is still printed. A package manager is started only with 10 minutes
  or more left (else `unavailable` / `timeout`).
- **Report limits.** As on Windows: `malware.detected` first (at most 60 here). Then each area has room for its 20 most severe
  findings (at most 10 of one person); the rest goes to the most severe of all areas, this computer's before a person's, and at most 40 of
  one person while others still have some. Of `malware.yara`, each scanned place has its turn. An area that loses
  findings to the 60 of a check or the 200 of a report is `partial` / `too_many`. `vuln` and `harden` with more than 40 items are
  `partial` / `top_only` when nothing else is wrong there.
- **Sign-ins.** macOS: `log show`, by the process image of Apple's own `sshd`, `sudo` and `screensharingd`. Linux: the journal by
  `_UID=0` and `_COMM`, and `sudo` and `su` by `_EXE`, which journald sets; without sign-ins there, `auth.log` or `secure` and the one
  before it, only when they pass the file rules of §12.13 (`untrusted_log`), the last 128 MiB of each (`log_capped`). On Linux, a log that
  starts inside the window is `log_short`; on macOS this cannot be told. Then `last`. For a name that is no account the address is the one after the last
  ` from `, so the name cannot bring its own; for an account the one after the first, so the ID of a certificate cannot; where both
  are possible it is `unrecognised-address`. Only what `sudo` ran counts for `signin.log_cleared`, not what it refused. Anyone can write to syslog, so a line in a syslog *file* can be forged; that can only
  add a finding.
- **Startup.** First the system's: cron, systemd units and timers, init scripts, autostart and `profile.d`, LaunchDaemons and
  LaunchAgents, login hooks (also root's own; named by their program, never with arguments), `/etc/periodic`, profiles, added root
  certificates; then crontabs, at jobs, login items and the agents an app registers from inside itself; then each person's:
  `authorized_keys`, units (also in `/run/user/<uid>`), autostart, `environment.d` and LaunchAgents, extensions of Chromium
  browsers and Firefox. Units are `.service`, `.timer`, `.socket` and drop-ins, and the generators. Everything is noted first, with half of the time for
  people: each account with a home may take an equal part or an eighth of what is left, whichever is more (a Mac has some 50 such accounts of its
  own, so an equal part is a second or two); then the programs are checked, the system's first, then root's, then each person's (at most 500) in an equal share. One
  file of a person has 30 s, one folder 10 s. A folder that is there and cannot be listed (a network home, a mount of a user's) is `unreadable`.
  When this area is not complete, the text before the report names each step and the reason, in fixed words: `Not complete: login items (unreadable).`
  A person is only "a person" there. In the same way `yara` and `malware` say how many folders `find` could not read, and `yara` whether `yr`
  ended with an error, without names. A folder removed while `find` looks is no gap.
  A Mac's `find` can give up on folders beside one that is moved while it is in it, and says that they do not exist. So each path it names
  is looked up again: when one is there, or `find` speaks of its own walk (`fts_read`), the look is repeated, at most twice. Then it is a gap
  (`unreadable`; ClamAV: `failed`), the text says that folders were moved, and ClamAV is not given that place. An app is not given to `codesign` then.
  Keys are read where `sshd -T` and `sshd_config` say, its `Match` blocks too, also for accounts without a home. The keys of
  `TrustedUserCAKeys` are `persist.new_ssh_key` with the user `any user (certificate authority)`; `AuthorizedKeysCommand` is a
  `persist.new_startup`. At most 200 crontabs and at jobs, 300 keys a file and 150 other items a person. `authorized_keys` is read as
  sshd reads it, its first MiB; a line that is neither comment nor key is `unreadable`. The hash of a file is of its size and
  first 16 MiB. A unit in the packages' own folder is identified by its name only, or every update would make it new.
  `persist.temp_path` follows links, `..` and `//`, and is also reported when others can write the program or a folder above it, or, for
  what runs as root, when one of these is not root's (on macOS not in `/Applications`, `/usr/local` and `/opt`). It looks at the program, at what `sh`,
  an interpreter, `env`, `sudo`, `su`, `timeout` and the like start or read (`sh </tmp/x`), and at `SHELL=` and `BASH_ENV=` in a crontab. On macOS names are compared without
  case, and `/System/Volumes/Data` is `/`. A launchd item over 1 MiB is `too_many`,
  and so are a program's path of 4096 bytes or more and more than 500 programs of one item or one person.
  **Known limits:** shell start files (`.profile`, `.bashrc`, `.zshrc`, `/etc/profile`, `/etc/zshrc` and so on) are not looked at, but for
  `/etc/profile.d`: people change them all the time. Nor are programs a script starts, a relative name after `cd`, files that `sshd_config`
  includes from elsewhere (but `sshd -T` shows what they set for everybody), and new macOS accounts with `_` and an ID under 500, which macOS updates add.
  `persist.unsigned_startup` wants Apple's signature or a Developer ID; an ad hoc one does not count.
- **Settings.** The `config.ssh_*` checks also count what a `Match` block of `sshd_config` allows. `config.wide_listener` covers TCP. `config.firewall_off` is not reported when nftables or iptables turn unasked
  connections away. `config.setuid_unusual` leaves out well-known programs and files a package owns; root's own come first, then at most 500
  others of a file system. `/` on something that is
  not a block device is `partial` / `unreadable`.
- **ClamAV.** Linux: the distribution's packages; macOS 14 and newer: the official package, unpacked into `tools/` and not installed. Its
  programs look for their libraries in `/usr/local/clamav/lib`, which others may be able to create, so that path is changed to
  a relative one and the files are signed again (ad hoc).
  OpenSSL's folders are compiled in as `/tmp/tmp_mussels_output/...`, where anybody could put settings that make root load a library. These
  paths, and the other ones in `/usr/local/clamav`, are changed to names in `/System` that do not exist and that nobody can make. A package that still holds such a path after that, or
  OpenSSL folders outside `/System`, is not used (`failed`). Besides,
  each ClamAV program is started with `OPENSSL_CONF` and `CTLOG_FILE` as `/dev/null`, `OPENSSL_MODULES`, `OPENSSL_ENGINES` and `SSL_CERT_DIR`
  as `/var/empty`, and `SSL_CERT_FILE` as `/etc/ssl/cert.pem`. Its certificates, which signatures are checked with, are given as
  `--cvdcertsdir` and as `CVD_CERTS_DIR`: `freshclam` tests a new database in a process that knows only the variable, and would
  else take them from `/usr/local/clamav`. Options: no `--remove` or `--move`, no PUA, no heuristics; 100 MiB a file.
  Level 2: downloads, desktops, temporary and startup folders; level 3: on Linux every local file system, on macOS
  `/Applications`, `/Library`, `/usr/local`, `/opt`, `/private` and, last, `/Users`. Level 3 begins with the places of level 2, so that a scan
  that is cut short has seen the likely ones. They are scanned again inside the others; such a detection counts once, in `files` both count. What went over a limit (100 MiB a file, 400 MiB of an archive,
  ClamAV's own limits for archives) is `large_files`.
  The system's own signatures when they are at most 3 days old, else `freshclam` into `<dir>/scan/clamav`. `last_unix` is the time of the scan.
- **Lynis**: with `--usecwd --plugindir ./plugins`, or it would run its own scripts from `/usr/local` first, which is a person's on some
  Macs; without the tests that start a program in `/usr/local` or `/opt`, or take a name or a configuration from there (PKGS-7332, PKGS-7334, PKGS-7348,
  PKGS-7378, PKGS-7382, DBS-1828, FINT-4315, NAME-4206); no plugins, its text cut to the subject's length. **Trivy**: packages of the system with a fix (`--pkg-types os`); its
  database (3 GiB free needed) is deleted after each run; a system it does not support (by the `ID` in os-release; CentOS Stream and
  derivatives with an ID of their own count as not supported) is `skipped` / `unsupported_os`, without a download. A release of a
  supported system that Trivy has no current data for (unknown to it, or past its end date) is `partial` / `unsupported_os`, a gap;
  what it did find is kept.
- **YARA-X**: temporary and startup folders, programs and `/etc`, then homes, files up to 50 MiB (`large_files`), at most 1000 matches a
  folder and 5000 a run. At most 3 rules of one file are listed, and every file has its first rule before any has its second, so that one
  file cannot fill the list. A rule left out of a file that is listed is no cut; a file left out is (`too_many`). The text says how many files and rules matched. The rules are compiled when they are installed and **only the compiled form is kept**: ClamAV takes the
  source for a web shell.
- **Folders left out** of both: network and FUSE mounts (`mounts_skipped`, also for other disks that ClamAV does not enter; only lxcfs at
  `/var/lib/lxcfs` is left out without a word, since anybody can name a FUSE mount). macOS: `mount` prints names as they are, so a mount whose name holds a newline can forge a line. A path is therefore left out
  only when `df` says that this very path is a mount point and not a local one (10 s limit). Otherwise it is scanned as usual and the
  area is `partial` / `odd_mount`, a real gap; so are names with control characters. Linux: `/proc/mounts` is the kernel's and writes such
  characters as `\012`; only `\040` is decoded, after the line was split, and any other is `odd_mount`. A linked folder in a home is `linked`.
- **Files that are only in the cloud** (macOS, every level). The system marks them as `dataless`. Reading such a file, or listing such a
  folder, downloads it, so no part of the scan does either, wherever they are: iCloud also keeps Desktop and Documents there.
  `find` checks the mark before it enters a folder. Files beside them that are on this disk are scanned.
  - ClamAV: one look through each place. The folders with dataless items (one directly in a home or in its `Library`; the whole place when
    there are over 200) stay out, and their files that are on this disk are on the list (`--file-list`). All others are on it as whole folders.
  - YARA-X: always a list (`--scan-list`) on a Mac, since `yr` follows a link to a file and that may be a dataless one. Links are not
    followed. Its look for files over 50 MiB goes by the mark too.
  - Startup items, their programs (with the app around one, which `codesign` reads), keys, browser extensions and settings: each
    folder and link on the way is checked first, from the top. Lynis lists `/Users` itself only, and no home.
  - `cloud_files` is sent only when a dataless item was really seen, for `malware` and `yara`. In `persist` and `config` it is `unreadable`, a real gap.
  - Limits, all real gaps: 900 s for each look (`timeout`; a place ClamAV's look did not finish is not scanned as a whole: its files that can
    still be listed are, and so are the places inside it whose own look finished; ClamAV's looks
    together take at most half of its time), 1 GiB for the lists of ClamAV
    together and for each list of YARA-X (`too_many`; about 7 million files; dataless items do not count), less than 2 GiB free (`no_space`), a place for
    YARA-X that is itself inside a network mount (`unreadable`: nothing in it is local; a mount further down is the note `mounts_skipped`), a path with a control character or over 1000 bytes (`unreadable`; empty files are not
    listed), a folder that cannot be read, also because of macOS privacy protection (`unreadable`).
  - A macOS whose `find` does not know the mark: what is in `Library/CloudStorage` and `Library/Mobile Documents` of a home in `/Users`
    (not `/Users/Shared`, where anybody can make a folder of that name; a home elsewhere is not covered) stays out as `unreadable`, never as the note, and everything else is scanned. Before macOS 14 iCloud had small `.icloud` files in place of what is not here.
  - A file that goes to the cloud between the look and the scan is downloaded again.
- **Own tools.** ClamAV and YARA-X leave out exactly `<dir>/tools`, `<dir>/scan` and the work folder of this scan (its lists hold names anybody can
  choose), each only while it is a folder, no link, and only root
  can change it and `<dir>`. Everything else of `<dir>` is scanned. A scan first removes the work
  folder that a killed run left.
  `security.posture` has **no** such exception here, unlike on Windows: clamd writes a newline in a file name into its
  log as it is, so a folder anyone can make in `/tmp` gives a line that names a file in `<dir>/tools`, and the exception would hide that
  detection. No file that stays in `<dir>` was taken for malware when this was written. If one is later, by a scan the owner
  set up, the detection is reported.
- **Tools** need `curl`. Low priority: `nice`, with `ionice` or `taskpolicy`.

| Tool | Version | x86_64: size, SHA-256 | arm64: size, SHA-256 |
|---|---|---|---|
| ClamAV, macOS | 1.5.5 (2026-11-18) | 153556707, `b69eecbfc4eba394d7ee44b07abe9d0215801c14819465876b6e5c739205fb51` | the same |
| Lynis | 3.1.7 (2026-06-25) | 355590, `b5314a07fd85fa3ffc7da57b508f0108ec3280d84e4af823f805d95cbbc2428c` | the same |
| YARA-X, Linux | 1.25.0 (2026-11-26) | 10443569, `d41f47bf8f22fd68c70ca4d72c1d26276a81b247b23afb48acc19944ac2a3cd8` | 9356743, `06d73202cfccaa842c883083988812fe1e484241f563f41a2c0bfcd2d33a51c4` |
| YARA-X, macOS | 1.25.0 (2026-11-26) | 9550659, `a18674b2412a332a86fd3821a63a99f067d84ecb73d39a4d7965d9b6d86d8b08` | 8515264, `67d44ab94d746a1f493315764a60b1c17f5aeb2bd0bc2ad7848545a572a3f099` |
| YARA Forge core | 20261213 | 1738534, `798f55f48546b5ee37d05b5b848ac875260d4aabb245b4b1f02976df52f337a2` | the same |
| Trivy, Linux | 0.77.0 (2026-12-01) | 53080331, `c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6` | 47708446, `fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595` |

**Tests.** `client/test/scan.sh` runs the task under every shell with stub commands, stub tools and a fake root. Test-mode overrides
(only with `RH_TEST_MODE=1`): `RH_TEST_SCAN_ROOT` (a fake `/`), `RH_TEST_SCAN_TABLE` (size and hash of the stub downloads),
`RH_TEST_SCAN_PART` (seconds for each area), and those of §12.13.

**Windows** (client 13, in `remotehound-tasks.ps1`). More coverage reasons: `audit_off`, `audit_unknown`, `user_signed_out`,
`av_passive`, `av_off`. `log_short` in `signin`: the Security or the System log goes back less than 6 days.
System counts because its event 104 says that another log was cleared (1102 in Security for Security itself). The `end` line has no `files`.
- **Sign-ins**, window 7 days. Events 4625, 4624 (types 3 and 10) and 1102 of Security, 104 of System, 21 and 25 of
  TerminalServices-LocalSessionManager, at most 50000 each, by the position of their data, never by message text. Only
  people's accounts (SIDs `S-1-5-21-…`, `S-1-12-1-…`). Whether failures are recorded at all is read from `auditpol /backup`, whose
  last column is a number. No Security log is `unavailable`; failures not recorded is `partial`.
- **Startup.** Run keys, Startup folders, tasks, services, root certificates (not Windows' own AuthRoot list),
  `authorized_keys`, extensions of Chrome, Edge, Brave, Chromium and Firefox. The registry of a person who is signed out is
  not loaded: that is `partial` (`user_signed_out`), unless the load and unload times in Windows' profile list, which only an
  administrator can change, are both older than 30 days. A missing `NTUSER.DAT` is `unreadable`. `NTUSER.MAN`, which replaces a person's
  registry, is a `persist.new_startup` in every scan. The Startup folders are the usual ones and those that `User Shell Folders` and
  `Shell Folders` name (`Startup` and `Common Startup`, for this computer and for each loaded registry), with that person's variables, never SYSTEM's. A moved
  one is an item; a network path or an unknown variable is not opened and is `unreadable` too. A Run value that is listed but cannot be
  read by its name (a null character in it) is a `persist.new_startup` in every scan, and `unreadable`. Values are read by type, with
  limits on size, number and time. A task in Windows' own list (`TaskCache`) that is not shown to SYSTEM is an item, and `unreadable`.
  One step that fails ends none of the others. Network paths and links are never followed. Files that startup items name are read for their signature only. Every link, cloud file, and limit on items
  or bytes is a gap with its reason; so is a line of `authorized_keys` that is no comment and gives no key (`unreadable`). A Run value, task or service is identified by its command, not by the program's contents, or every
  update would make it new.
- **Report limits.** At most 200 findings, 60 of a check and 40 of `evt.rule`. `malware.detected` comes first and has no limit of its own. Then
  each area has room for its 20 most severe findings (at most 10 of one person); the rest goes to the most severe of
  all areas, this computer's before a person's, and at most 40 of one person while others still have some.
- **Settings.** `config.wide_listener` covers TCP ports up to 49151. `config.auto_updates_off` is the policy or a disabled
  service.
- **Malware.** `Start-MpScan`: QuickScan at level 2 (at most 40 minutes), FullScan at level 3 (at most 90); then the
  detections as in §12.13. A scan that outlives its time is `partial` / `timeout`; Defender may still finish it. Defender
  absent, passive or off is `unavailable`, and no scan is started. A detection only in files of `tools\` is left out,
  and the number printed, by the rule and the function of §12.13.
- **No YARA** (ADR-0025): Defender takes the rules file for a trojan and deletes it. The client knows the ID `yara` and ignores it,
  as it does `clamav`, `lynis` and `trivy`; there is no area `yara`, so no `cover` line for it.
- **Events** (at most 25 minutes; runs first at level 3, its `cover` line stays last): Hayabusa on the live logs, window 7 days, rules from `high` up. Its `emergency` is sent
  as `critical`. Before it runs, the age of the oldest record is read of Security, System, Application, `Windows PowerShell` and
  `Microsoft-Windows-PowerShell/Operational`, and of the Defender, Sysmon and PowerShell 7 logs where they exist. Less than 6 days, or
  empty where a log never is, is `log_short`; turned off, or missing where every Windows has it, is `no_log`, a real gap. The progress
  text names the shortest log and how many days it goes back; the report does not. Known limits: the age of other logs that a few
  rules read (CodeIntegrity, BITS, DNS client and so on) is not checked; and a log that was made smaller or flooded, which an
  ordinary user can probably do to the PowerShell log, leaves no event 104, so `log_short` is then the only trace. That is why the
  note is always shown and settles no `evt.rule` finding.
- **Tools.** The hash of every unpacked file is a constant too, not recorded at unpacking: size and SHA-256 of each, the
  folder's permissions, and that nothing else is in it, are checked before every start. Only the named files are taken out
  of an archive. CPU priority is Idle; the disk priority is left as it is. RemoteHound never adds an antivirus exclusion: a
  tool the antivirus blocks is `failed`. An area whose tool could not be used is `skipped` with the reason.

| Tool | Version | x64: size, SHA-256 | arm64: size, SHA-256 |
|---|---|---|---|
| Hayabusa, live-response package | 4.5.1 (2026-12-02; 4.5.2 changed its license from AGPL-3.0 to RPL-1.5) | 7689948, `061f1836b85c0d0fea5e6b86256d3eb002857cd057b746b3aade9cf05accd6d3` | 7323197, `1bdf5ac9db106588ded60ce7d2654a01946acbbbc3a3d323d342026502a39577` |

## 13. SSH sign-in with certificates (ADR-0012)

Client v6 (`remotehound-login`, written next to `tunnel.sh`) and the server from the same release.

macOS and Linux, **system-scope script installs only** (`ssh-r`, root). Off by default. Root on the device
turns it on for one account. The server can never turn it on or choose the account: no control line for it
exists. The console can only limit who uses it, or turn it off.

Root turns it on and off:
- at enrollment: `… | sudo sh -s -- --ssh-login=ada`. A name that is malformed, unknown, `root` or has UID 0
  stops the script before anything changes. Without root, or with a provisioning code (§1b), it warns and
  stays off. It is turned on after "Connected"; a failure there leaves the enrollment working.
- later: `sudo sh "<dir>/remotehound-login" enable <account> | disable | status`

`enable`, before it asks the server for anything:
1. The account exists, is not UID 0, and the name is its own (not an alias).
2. For that account and both loopback addresses, `sshd -T -C user=…,host=localhost,addr=…` shows:
   `PubkeyAuthentication` on, a key alone is enough (`AuthenticationMethods`), `AuthorizedKeysFile` includes
   the account's `.ssh/authorized_keys`, ed25519 certificates are accepted, and `AllowUsers`, `DenyUsers`, `AllowGroups` and `DenyGroups` let the
   account in. OpenSSH is 7.2 or newer. On a
   Mac, Remote Login allows the account. If not, it stops with the reason. It never edits `sshd_config`. It
   may create an empty `/run/sshd`, which `sshd -T` needs and sshd makes itself when it starts.
3. As the account: its file can be written and, with `StrictModes`, other accounts cannot change the home,
   `.ssh` or the file.
4. A line it made earlier for another account or device ID is removed.

### 13.1 The setup login: `login-ca v1`

The client opens its own SSH connection with the device key, the pinned host key and the options of §4 (no
`-R`), username `<device_id>+login`. It is never registered as the device's tunnel, so it never replaces
the live one, and it does not need a live one. It is refused unless the device is an active `ssh-r`
device. One at a time per device, at most 5 a minute, closed after 30 s. Allowed: one session channel
running ONE command; every global request, other channel, shell, pty, env, subsystem and any other command
is refused (the session ends).

| Command | Answer |
|---|---|
| `login-ca v1 enable <account>` | a new CA key pair for this device, replacing any earlier one; stdout is its public key, one line: `ssh-ed25519 <base64>`, no options, no comment |
| `login-ca v1 disable` | the CA key pair is deleted; stdout `ok`, also when there was none |

- `<account>` matches `^[A-Za-z_][A-Za-z0-9._-]{0,31}$`. The server refuses `root` in any case; the device
  must refuse every account with UID 0.
- A refusal prints `RemoteHound: <reason>` on stderr and exits 1. A server without this feature refuses the
  login itself: the client says the server does not support it.
- The setting for who may use it (admins by default) is kept when `enable` runs again for the same account.
- The client accepts the answer only if it is exactly one line that parses as one `ssh-ed25519` key:
  `^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-P][A-Za-z0-9+/]{42}$` (the fixed header, then 32 bytes).
- If the line cannot be written afterwards, the client runs `disable`, so the server drops the new key.
- When `enable` fails after it asked the server, an earlier line of ours is removed too: "not on" then also
  holds against a server that kept the old key.
- The client gives up on this login after 20 s and limits the size of what it accepts. `enable`, `disable` and
  removal run one at a time (`.login_lock`); `disable` and removal go ahead without the lock after about 130 s.
  A lock whose PID is gone is taken over as the runner's is (§12.5, `.login_lock.claim.<PID>`), by exactly one
  (client v16; before, each that found it stale deleted it and made its own, so a second could delete the
  first one's new lock and both held it).

### 13.2 What the device writes

One line in the account's own `~/.ssh/authorized_keys`, written as that account:

```
cert-authority,restrict,pty,from="127.0.0.1,::1",principals="<device_id>" ssh-ed25519 <base64> remotehound:<device_id>
```

The client builds everything except the key itself. Everything that touches the home folder runs **as the
account** (`runuser`, else `su`; `sudo -u` on a Mac), never as root, so a link planted there cannot redirect
a root write. That process gets none of root's environment, so the account cannot read secrets from it. After
20 s root stops waiting and kills it (a process the account hid may live on, as that account), so the account
cannot hold root up. The file is replaced by rename (a linked `authorized_keys` is replaced where it points),
and only after it was read without an error and the copy was compared, so neither a full disk nor a file that
cannot be read loses keys. Only lines that end in
`remotehound:<device_id>` or name `principals="<device_id>"` are changed.

`disable`, `uninstall.sh`, a `revoked` answer and enrolling again as another device remove that line, and no
other. `disable` removes it first and then tells the server; it succeeds without the server and with a damaged
`device.conf`. If the line cannot be removed, each of them says so and names the line. That includes a file or
folder that cannot be read, a linked `authorized_keys` whose target is away, and an account that cannot be looked up while its home is still there (a directory server
that is away).

`login.conf` (KEY=VALUE, 600): `RH_LOGIN_ACCOUNT`, `RH_LOGIN_HOME`, `RH_LOGIN_DEVICE` (the device ID in the line) and
`RH_LOGIN_READY` (`1`: the line for the server's current key is in place). `client.update` keeps it.

### 13.3 The agent line: `login=`

After writing the line the client reconnects the tunnel with one more fact: `agent v2 … login=<account>`.
It is sent only with `RH_LOGIN_READY=1`, for this device ID, by a root install, and after checking at each
connect that a line of ours is still in the file. The fact says "the line for the **current** CA is in
place", so the client sets `RH_LOGIN_READY=0` **before** it runs `login-ca v1 enable`, and `1` only after the
new line is written. Otherwise a lost answer would leave the server signing with a CA the device does
not know. The server reads the fact from `agent v2` only, ignores a malformed name or `root`, forgets it
when a CA is made or deleted, and signs certificates only while the device is online and its last agent line
named the account the CA was made for.
Servers before this feature ignore the fact.

### 13.4 The certificate

Made for each connection, after the person confirmed with a passkey: an ed25519 user certificate, principal
= the device ID, key ID `rh:<user ID>:<connection ID>`, extension `permit-pty` only, valid from 5 minutes
ago until 2 minutes after the connect token expires (3 minutes by default). The device's sshd checks it
when the person signs in, and logs the key ID and serial. A clock more than that far off refuses it.

## 14. More services, added on the device (ADR-0020 phase 1; web pages in phase 2; public links in phase 4)

Client v13 (`remotehound-services`, written next to `tunnel.sh`) and the server from the same release. A server
before it refuses an agent line longer than 1024 bytes, so a v13 client needs this server; the server offers v13
only once it understands it. Client v14 adds the kinds `http` and `https` (web pages, ADR-0020 phase 2); a server
that does not know them drops those entries (§14.2), so a v14 client works with it but offers no web pages, and
the server offers v14 only once it understands them. Client v15 adds root's consent to public links (§14.1a);
a server before it drops an entry ending in `:public` (§14.2), and so removes that service (§14.3), so the
server offers v15 only once it understands `:public`.

macOS and Linux, **system-scope script installs only** (`ssh-r`, root), and Windows from client 8, **Administrator
(system-wide) installs only** (§14.4). A device keeps the SSH, RDP and VNC
services of §2 exactly as before (identities 22, 3389, 5900, target `localhost`). This section adds up to **16
more**, each with its own **identity port** in **10000–10999** and a target the device chooses: the device
itself or a machine on its own network. The server never chooses or changes a target; it only approves or
refuses what root on the device added.

### 14.1 `remotehound-services` (root)

```
sudo sh "<dir>/remotehound-services" add <ssh|rdp|vnc|http|https> <host>:<port> [--public]
sudo sh "<dir>/remotehound-services" public <identity> on|off
sudo sh "<dir>/remotehound-services" remove <identity>
sudo sh "<dir>/remotehound-services" list
```
- Only root, only a system-scope install (the install folder is `/etc/remotehound` or
  `/Library/Application Support/RemoteHound`; the script is written only there). Anything else stops with the reason and
  changes nothing.
- `<host>` is one of:
  - `localhost`, or an IPv4 address in `127.0.0.0/8` (written as `localhost`);
  - an IPv4 address in `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` or `169.254.0.0/16`;
  - a host name, `^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`, at
    most 63 characters in all, that resolves on the device (`getent ahostsv4` on Linux, `dscacheutil -q host -a
    name` on macOS) **only** to addresses of the two lines above. A name that does not resolve, or resolves to any
    other address, is refused.
  IPv6 targets are not offered in this version. `<port>` is 1–65535.
- `<kind>` is `ssh`, `rdp` or `vnc` (client v13 and later) or `http` or `https` (web pages, client v14 and
  later). The services of §2 stay `ssh|rdp|vnc`.
- **Web pages never reach `169.254.0.0/16`** (link-local, where cloud metadata answers at `169.254.169.254`):
  for `http` and `https`, `add` refuses such an address and a name that resolves to any such address ("web pages
  cannot be reached at 169.254.x (link-local addresses include cloud metadata)"). `ssh`, `rdp` and `vnc` keep
  accepting `169.254.x`.
- `add` refuses a second entry with the same kind, host and port, and a 17th entry. It takes the lowest identity
  from 10000 that the file does not use, appends the line, and prints the identity and "waiting for approval in
  the console".
- `remove` takes an identity from the file; an unknown one stops with the reason.
- `list` prints the file (identity, kind, target, and "(public links allowed)" after a web page root allowed them
  for, §14.1a). It does not need root itself, but the file is root's, so without root it says to run it with `sudo`.
- `add`, `remove` and a `public` that changes something then make the tunnel reconnect (as `remotehound-login` does: the watchdog's `ssh` child is
  stopped and the watchdog connects again), so the server sees the change within seconds.
- Changes run one at a time (`.services_lock`, created with `set -C`); a lock whose PID is gone is taken over by
  exactly one, as the runner's is (§12.5, `.services_lock.claim.<PID>`; client v16).

`services.conf` (600, root, in the install folder): one entry per line, `<identity> <kind> <host> <port>`, for
example `10000 rdp 192.168.1.20 3389`, then (client v15) one line `public <identity>` for each web page root
allowed public links for (§14.1a). A loopback target is always written `localhost`. The watchdog re-reads
and re-checks it at every connect and skips (and logs) any line that is not valid by the rules above (a
`127.x` address in the file is not), a second line for the same identity and any line after the 16th. A name
is resolved again at every connect, by the same rule as `add`, and `-R` gets its first IPv4 address, never the
name, so `ssh` connects only to an address that was checked (never an IPv6 or a later answer). A name that does
not resolve to the device's network at that moment is still reported in `svc=` (its service and saved logins
stay) but gets no `-R`, and the watchdog logs it. For `http` and `https` the same holds for a `169.254.x`
address in the file and for a name that resolves to any `169.254.x` address at that moment: reported in `svc=`,
no `-R`, logged. A `public <identity>` line is not an entry (it does not count toward the 16); one with another
shape is skipped and logged like any line that is not valid, and one that names an `ssh`, `rdp` or `vnc` entry is
ignored and logged. `client.update`,
`client.signed` and a reinstall in place (§10a) keep it. Enrolling again starts without it. `uninstall.sh`
removes it.

### 14.1a Public links: the device's consent (client v15; ADR-0020 §5)

A public link lets anyone with the link open one web page without signing in to RemoteHound. Two consents are
needed: an admin turns public links on in the server's Settings, and **root on the device** marks the service as
allowed. The second is the device's alone: it lives only in `services.conf`, and the server, the console and the
agent line's replies can never set or change it.

- `add http|https <host>:<port> --public` adds the service with consent. `--public` may come anywhere after
  `add` (also after the target), at most once. For `ssh`, `rdp` and `vnc` it is refused ("public links are only
  for web pages (http, https), not rdp: add it without --public", exit 1) and nothing is written.
- `public <identity> on|off` gives or withdraws consent for an existing `http` or `https` service. Its kind,
  target and identity do not change, nor does its approval. An unknown identity, or one of kind `ssh`, `rdp` or
  `vnc`, is refused (exit 1) and nothing is written. `on` for a service that already allows them, or `off` for
  one that does not, says so and changes nothing (no reconnect). Anything other than `on` or `off` is a usage
  error (exit 2).
- `remove` also drops the service's `public` line, so a later service given the same identity starts without
  consent.
- In `services.conf` the consent is a line `public <identity>` after the entries, for example:
  ```
  10000 https localhost 8443
  10001 http 192.168.1.40 80
  public 10000
  ```
  A file without such lines (written by v13 or v14) reads as nothing public. Every change rewrites the file and
  keeps only the `public` lines that name an `http` or `https` entry, once each.
- **Withdrawing consent** (`public <identity> off`, `remove`, or editing the line out) takes effect at the
  reconnect that follows: the entry is reported without `:public` (§14.2), and the server then ends **every**
  public link of that service at once.
- **Going back to v13 or v14** (a signed update that is rolled back, §12.12, or an older client installed over
  it): the older watchdog skips each `public` line and logs it as not valid ("skipped a line that is not valid
  (public 10000)") at every connect; the entries themselves are read as before. It reports the service without
  `:public`, so the server ends its public links. The older `remotehound-services` ignores the lines too, and
  its next `add` or `remove` rewrites the file without them: consent is then gone for every service. If the
  file is not changed meanwhile, a later v15 reports `:public` again; links that ended stay ended.

### 14.2 The tunnel and the agent line: `svc=`

For each valid entry the watchdog adds `-R <identity>:<address>:<port>` to the §4 command, after the §2 forwards
(`<address>` is `localhost`, the IPv4 address, or the address a name resolved to just now, §14.1),
and the `agent v2` line gets one more fact, **always** sent by a v13 or later root install:

```
svc=<identity>:<kind>:<host>:<port>[:public][,<identity>:<kind>:<host>:<port>[:public]…]
                         e.g. svc=10000:rdp:192.168.1.20:3389,10001:https:nas.lan:443:public
svc=none                 (no entries)
```

The optional fifth field `:public` (client v15) is sent only on an `http` or `https` entry whose service root
allowed public links (§14.1a); nothing else on the agent line changes, and `-R` never carries it.

The server reads it from `agent v2` only, from active `ssh-r` system-scope macOS, Linux and Windows devices only
(a user-scope install's `svc=` is ignored and its `-R` for an identity refused), checks every entry by
the same rules (identity 10000–10999, at most 16, kind `ssh|rdp|vnc|http|https`, the host shape above, port
1–65535, no identity twice, and no `169.254.x` address for `http` or `https`), drops any entry that fails and keeps the rest. A missing `svc=` (an older client, a user-scope
install) changes nothing. A fifth field is accepted only as `public`: on an `http` or `https` entry it records
the device's consent to public links; on an `ssh`, `rdp` or `vnc` entry it is ignored (the entry is kept, without
consent). An entry with any other fifth field, or more than five, is dropped. An entry without `:public` has no
consent, whatever it had before: the server then ends every public link of that service at once.

The sh watchdog's agent line stays under the server's 2048 bytes by construction: 16 entries of at most
`10000:https:<63 characters>:65535:public` are about 1.5 KB with the other facts. The Windows line has fewer facts
and the same entries.

### 14.3 What the server does with it

- An entry the server does not have becomes a service **waiting for approval**: nothing is reachable through it.
- A person with `device.update` in the device's group **approves** or **refuses** it in the console. A target
  that is not `localhost` needs a passkey confirmation, whatever the step-up policy (ADR-0020).
- An approved entry whose kind, host or port changes goes back to waiting, and its listener is closed.
- An entry missing from `svc=` is removed on the server (approved, waiting or refused).
- A refused entry stays refused while the device keeps reporting it, and is not offered again.
- `-R` for an identity in 10000–10999 is **answered with success** whether or not that service is approved, so
  `ExitOnForwardFailure=yes` does not take the tunnel down while a service waits. The server binds a listener
  only for an approved service; for any other, nothing listens and no connection can reach the target. At most
  16 such forwards per connection; the 17th is refused. A connection's added forwards are held, approved or
  not, until its own `svc=` has been applied: a target root changed while the device was offline becomes a new,
  waiting service first, so the old approval never reaches it.
- On approval the server binds the listener for the forward the device already asked for, on the live
  connection: no `reconnect`, so sessions open on the device's other services go on. Refusing or removing an
  approved service closes its listener and the connections through it.

### 14.4 Windows: `remotehound-services.ps1` (client 8; ADR-0021 5e)

The same commands, rules and file as §14.1 and §14.1a, for **Administrator (system-wide) installs only**: the
bootstrap writes `remotehound-services.ps1` next to `remotehound-tasks.ps1` in `%ProgramData%\RemoteHound\` only
when it runs as Administrator. A per-user install gets none and its watchdog reports no `svc=`, like a user-scope
install on macOS/Linux. From an Administrator PowerShell:

```
powershell -ExecutionPolicy Bypass -File "C:\ProgramData\RemoteHound\remotehound-services.ps1" add <ssh|rdp|vnc|http|https> <host>:<port> [--public]
powershell -ExecutionPolicy Bypass -File "C:\ProgramData\RemoteHound\remotehound-services.ps1" public <identity> on|off
powershell -ExecutionPolicy Bypass -File "C:\ProgramData\RemoteHound\remotehound-services.ps1" remove <identity>
powershell -ExecutionPolicy Bypass -File "C:\ProgramData\RemoteHound\remotehound-services.ps1" list
```

- **Who:** an Administrator (or SYSTEM) in the system install folder; anything else stops with the reason, exit 1,
  and changes nothing. Usage errors exit 2. The messages are those of §14.1, with "run this from an Administrator
  PowerShell" for "run this as root".
- **Targets, kinds, limits and identities** are exactly §14.1's: `localhost` (a `127.x` address is written
  `localhost`), `10/8`, `172.16/12`, `192.168/16`, `169.254/16` (never for `http`/`https`), or a host name of the
  same shape (at most 63 characters, no label starting `0x`) that resolves on the device only to such addresses.
  Names are resolved with `Resolve-DnsName -Type A -DnsOnly`: A records from DNS and the hosts file only, never
  LLMNR, NetBIOS or mDNS (which any machine on the local network can answer), so a single-label or `.local` name
  that only those know does not resolve on Windows. The IPv4 answers are sorted as text, at most 32. Dotted quads only: leading zeros, fewer than four parts and plain
  numbers are refused. At most 16 entries, identities from 10000, a duplicate kind/host/port refused.
- **`services.conf`** has §14.1's format byte for byte (`<identity> <kind> <host> <port>` lines, then
  `public <identity>` lines, LF line ends, UTF-8 without BOM). Every change writes a new file in the folder, gives it
  a protected DACL (owner Administrators, full control for SYSTEM and Administrators only, nothing inherited) and
  puts it in place with `File.Replace`, so the watchdog never finds it missing. A file held open with
  `FileShare.None` (`.services_lock`) keeps two commands from taking the same identity. `add`, `remove` and a
  `public` that changes something then stop the tunnel's `ssh.exe` (found by the device key and ` agent v` on its
  command line, as `remotehound-tasks.ps1` does); the watchdog connects again within seconds.
- **The ACL check:** the command and the watchdog use `services.conf` only if it and the install folder are owned
  by SYSTEM or Administrators, are no junction or symbolic link, and give no other SID a write-type right
  (WriteData, AppendData, WriteEA, DeleteChild, WriteAttributes, Delete, WRITE_DAC, WRITE_OWNER, GENERIC_ALL,
  GENERIC_WRITE; the mask `remotehound-tasks.ps1` uses). Otherwise the command refuses (exit 1) and the watchdog
  logs a warning and reports **no `svc=` and no extra `-R`** at all (not `svc=none`, which would remove the
  services on the server), until an Administrator deletes the file and adds the services again. The same holds
  for a `services.conf` that is there but cannot be read at that moment (the sh watchdog reports `svc=none` then;
  on Windows another process holding the file is more likely). Only a missing file is `svc=none`.
- **The watchdog** (`tunnel.ps1`, running as SYSTEM) does what §14.1 and §14.2 say the sh watchdog does, at every
  connect: re-checks every line, skips and logs one that is not valid, a second line for an identity and any line
  after the 16th, resolves names again and passes `-R <identity>:<address>:<port>` with the checked IPv4 address
  after the §2 forwards, and adds `svc=…` (or `svc=none`) as the last fact of the `agent v2` line, after `tasks=`.
  The same `services.conf` and the same name answers give the same `svc=` and `-R` as the sh watchdog
  (`client/test/run.sh` compares them).
- **Enrolling again keeps `services.conf`** (unlike macOS and Linux, where only a reinstall in place keeps it),
  as it keeps `tasks.conf`: Windows has no update mode (§12.9), so a newer client comes from running the install
  command again, a new enrollment, and dropping the file would lose every service at each update. The new device
  entry reports them with `svc=` and each waits for approval again. `uninstall.ps1` deletes the folder and with it
  the command and the file.
- Windows OpenSSH's `ssh.exe` sends `-R` as on other systems. RemoteHound supports it on Windows 10 1809 and later,
  Windows 11, and Server 2019 and later (ADR-0021, decision 3).
