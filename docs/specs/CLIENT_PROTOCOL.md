# Client protocol (bootstrap scripts ⇄ server)

Version: **v1**. The bootstrap scripts in `client/` and `internal/enroll` + `internal/tunnel` implement
this. Changing anything here is a breaking change for every enrolled device: bump the version and keep
v1 working (API-2).

## 1. Script delivery

- `GET /e/{code}` → the server reads `client/bootstrap.sh` or `client/bootstrap.ps1` (embedded), and
  replaces exactly four placeholders, each inside a single-quoted sh / PowerShell literal:
  - `__RH_BASE_URL__` → the public base URL from settings, e.g. `https://rh.example.com` (no trailing slash),
    re-checked at render against `^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$` (https
    outside development). If the stored value fails, the server sends a tiny script that says the
    server's public address is not set up correctly and exits 1 — it never substitutes it.
  - `__RH_CODE__` → the code (already validated against `^[a-hjkmnp-z2-9]{6}$`)
  - `__RH_SEEN_IP__` → the address that requested the script, as the server sees it (the same client
    address the rest of the API uses: `X-Forwarded-For` is honoured only from `RH_TRUSTED_PROXIES`,
    rightmost untrusted hop). It must parse as an IP address (`net/netip`) and is written in canonical
    form, IPv4-mapped addresses unmapped and any IPv6 zone dropped, so only `[0-9a-f.:]` can appear;
    anything else becomes `''`. Diagnostics only (§1a): the script checks it again
    (`^([0-9]{1,3}(\.[0-9]{1,3}){3}|[0-9a-fA-F:.]{2,45})$`) and never uses it in a command.
  - `__RH_SSH_ADDR__` → `<ssh_public_host>:<ssh_public_port>` from settings if the host passes the
    hostname allow-list and the port is 1–65535, else `''`. Diagnostics only (the tunnel uses the
    redeem answer's `ssh_host` / `ssh_port`).
  A script older than these placeholders simply has none; the install script of §10 leaves the two
  diagnostics placeholders unfilled, and the script treats an unfilled or invalid value as "not known".
- PowerShell is chosen when the User-Agent contains `PowerShell` (Windows PowerShell 5.1 and pwsh both
  send it), or the path ends `.ps1`. Otherwise sh.
- A code that cannot be used → a tiny script that prints one line saying why and what to do, then the
  diagnostics block (§1a; computer name and OS read locally, public IP, server, SSH tunnel), and exits 1
  (PowerShell: sets `$LASTEXITCODE` 1, never `exit`). The code is **not** consumed by this GET. The line:
  unknown or revoked → `RemoteHound: checking the code failed: this code is not valid or has expired
  (…). Fix: …`; used → `… this code was already used. Fix: …`; expired → `… this code has expired.
  Fix: …` (`POST /api/v1/enroll` tells these apart already: 404 / 410 / 410).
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
    Client:      RemoteHound script v1, OpenSSH_9.6p1   (protocol version, first word of `ssh -V`)
    Install:     system-wide (running as root)     (or: this user only (not root; …))
```
A value not known yet reads `not known` / `not checked yet`. Every failure is **one line**:
`✗ Step <n> of 6 (<stage>) failed: <why>. Fix: <what to do>` (before stage 1: `✗ Could not start:
…`), followed by the block. Exit status (sh; PowerShell sets `$LASTEXITCODE`): `0` connected, `1`
error (nothing changed on a failed enrolment), `2` registered but the tunnel is not up (the watchdog
keeps retrying; §7), `3` (macOS only) connected, but Screen Sharing and Remote Login are both off, so
nothing can be reached (§7).

## 2. Redeem

`POST {base}/api/v1/enroll` with JSON (see `api/openapi.yaml` → `EnrollRequest`):
```json
{"code":"k7q2mx","public_key":"ssh-ed25519 AAAA... rh","hostname":"laptop1","os":"macos",
 "os_version":"15.1","services":[{"kind":"ssh","remote_port":22},{"kind":"vnc","remote_port":5900}],
 "client_version":"1","install_scope":"user","install_user":"alice"}
```
`install_scope` is `system` (installed as root / Administrator: starts at boot) or `user` (one account's
logins only); `install_user` names that account and is sent only with `user`. Both are optional: an
older script omits them and the device shows the install type as not reported. Other values are dropped.
Response `201 {"data": EnrollResult}`:
```json
{"device_id":"dev_8f3k…","device_name":"laptop1","ssh_host":"rh.example.com","ssh_port":2222,
 "known_hosts_line":"[rh.example.com]:2222 ssh-ed25519 AAAA…",
 "forwards":["22:localhost:22","5900:localhost:5900"],"fingerprint":"SHA256:…","client_ip":"203.0.113.7"}
```
`client_ip` is the address this request came from, by the same rule and in the same form as
`__RH_SEEN_IP__` (§1), or `""`. Scripts show it in the diagnostics block (and say so if it differs from
the address that fetched the script); a value that is not an IP literal is ignored. Older servers omit it.
Errors are problem+json with `code`: `ENROLL_CODE_INVALID` (404), `ENROLL_CODE_USED` (410),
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
`uninstall.sh`|`uninstall.ps1`.

## 4. The tunnel connection

```
<recent log> | ssh -T -i <dir>/id_ed25519 \
  -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=<dir>/known_hosts \
  -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -o ConnectTimeout=15 \
  -p <RH_SSH_PORT> -R 22:localhost:22 -R 3389:localhost:3389 … \
  <RH_DEVICE_ID>@<RH_SSH_HOST> agent v1 os=<os> ver=<client_version> host=<hostname> services=<kind:port,…> \
  [model=<hw.model> user=<console user> osver=<macOS version>]          ← macOS only
```
- Username = device id. Auth = public key only.
- Mac facts (optional, each left out when empty): `model` = `sysctl -n hw.model` (e.g. `MacBookPro11,1`),
  `user` = `stat -f%Su /dev/console` (`root` at the login window; `^[A-Za-z_][A-Za-z0-9._-]{0,31}$`),
  `osver` = `sw_vers -productVersion` (`^[0-9]{1,3}(\.[0-9]{1,3}){0,3}$`). Device-reported, shown as such.
  Unknown keys are ignored, so older servers accept them.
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
    it writes `revoked` into `<dir>/state` and the supervisor sees it and stays down.
- The requested remote bind port is the **service identity**, not the server port. The server binds its
  own internal port. Allowed: the ports in the device's `services`. Anything else is refused (and with
  `ExitOnForwardFailure=yes` ssh exits — the watchdog logs it and retries with backoff).
- Exec of anything other than `agent v1 …`, shell, pty, X11, agent forwarding and `direct-tcpip`
  (local forwards) are rejected. (Typed tunnels use `hello v1` instead: §9.)

## 5. Watchdog behaviour (self-healing)

```
backoff = 2
loop:
  if state file says revoked: exit 0
  start = now
  run the ssh command above (blocking)
  rc = exit code; log "ssh exited rc=<rc>"
  if tunnel.log's last control line is "revoked": write state=revoked; exit 0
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
recognised, it stops waiting; after 60 s it stops anyway. It prints the last 6 log lines, that the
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

`uninstall.sh|ps1` in the directory: stop + remove the supervisor entry, delete the directory. It does
not disable sshd/RDP (the person may rely on them) but says so.

## 9. Script-free enrolment over SSH (ADR-0005)

No script is downloaded or run: the person types one command that uses the system's own OpenSSH client
(Windows 10 1809+ / 11 / Server 2019+, macOS, Linux). The enrolment code is the SSH username.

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

For an `ssh-manual` device on macOS or Linux, the hello text after enrolment and the device page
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
typed key's file name); `RH_CODE` stays a placeholder. Stages: 1 as usual; 2 makes a **fresh** key in
the install folder (ed25519, or 3072-bit RSA in PEM where ssh-keygen has no ed25519) and finds the typed key in
`~/.remotehound/<host>-<port>/` of the user who ran the typed command (under sudo, `$SUDO_USER`'s home);
3 takes the registration from the script (validated like a stage 3 answer; no HTTP); 4 as usual; 5 first
logs in once more as `<device_id>+install` **with the typed key** and runs `rekey v1 <new public key>` —
anything but `ok` stops the install with nothing installed — then moves the new key into place at once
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
