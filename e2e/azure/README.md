# Azure end-to-end suite — the release gate

`run.sh` tests RemoteHound on real machines, unattended, and is the **required gate before
any version is tagged** ([docs/RELEASE.md](../../docs/RELEASE.md)). It builds the bundle
from this checkout's `HEAD` on an Azure VM with the rh-firewall helper, enrolls Windows
Server 2019, Windows 11 and Ubuntu clients and **this Mac**, with the install scripts and
the script-free ssh commands ([ADR-0005](../../docs/adr/0005-scriptless-enrolment.md)), and
checks the result through the API, Guacamole and a browser. It creates **one** resource
group and deletes it at the end, also when a step fails or you press Ctrl+C, and it always
removes the Mac's test enrollment.

```bash
az login                      # once
cd e2e && npm ci && cd ..     # once, for the browser stage (uses your installed Chrome)
e2e/azure/run.sh
```

Exit code 0 means every check passed. Results are in `e2e/azure/out/<run id>/`:
`summary.txt` (PASS / FAIL / NOT RUN per stage and OS), `results.txt` (every check),
screenshots, and each device's output.

## What it covers

| Machine | OpenSSH | Checks |
|---|---|---|
| Ubuntu 22.04 | 8.9 | Install code with a key, reconnect command, SSH probe, Guacamole SSH token, browser session; **script install** (`curl … \| sudo sh`) with the **Diagnostics block** showing its VNet address; a wrong-machine code fails at "Step 3 of 6" with the block and is not used up; **firewall**: its auto-knock credential is deleted first (so it behaves like a device without one), then it is listed as would-be-blocked in monitor mode, and in enforce mode its new connection is dropped (counter rises), an allowlist entry lets it in, removing the entry blocks the next reconnect, and the **bash knock one-liner** opens it again within seconds |
| Ubuntu 18.04 | 7.6 | Install code + reconnect; one-time code, session end, code used up, second session not flagged as a duplicate; in enforce mode: cannot reach the server's protected SSH port, a **script install** whose knock packets are dropped (iptables) fails at "Step 6 of 6 … timed out or blocked" (exit 2) with the block; then a script install with nothing allowlisted comes online by **auto-knock** (its watchdog knocks with the device's own credential) |
| Windows 11 (25H2 Pro) | 9.5 (built in) | **Provisioning code** with the commands from [the guide](../../docs/user/provisioning.md), as SYSTEM: the code is encrypted to a one-time key, the device comes online, and with all script text and command parameters logged the code is in no PowerShell event log; **script install** (`irm … \| iex` as administrator) with the Diagnostics block, RDP probe, Guacamole RDP token, **browser session**; a wrong-machine code fails at "Step 3 of 6"; the typed ssh command + reconnect; **device tasks** (installed with `RH_TASKS=catalog`): `software.install admin-tools` through Chocolatey (which the runner installs), the same again finds everything present, `software.update`, a typed install and a custom script refused by the server (`not_eligible`), `logs.errors` summarizes the last 2 hours of event-log errors, `system.restart` reboots it and the watchdog comes back; **firewall** (its auto-knock credential deleted first): would-be-blocked in monitor mode, dropped in enforce mode, the **PowerShell knock one-liner** opens it |
| Windows Server 2019 | 9.5 (built in) | Install code + reconnect; one-time code, RDP probe, Guacamole RDP token, browser session (from an **allowlisted** address while the firewall enforces) |
| Windows Server 2019 | 7.7 (Microsoft's portable zip, checksum pinned) | Install code + reconnect; one-time code |
| Windows Server 2019 | – | A code for another OS is refused in the person's window and not used up; the cmd line pasted into PowerShell runs nothing |
| **This Mac** | yours | `curl … \| sh` with a used code and with a wrong-machine code: one failure line + Diagnostics block showing **your public IP**; the typed ssh command (user scope): tunnel online, SSH probe, the **knock one-liner** opens your address; the script install (user scope) and its uninstall when the Mac has no other RemoteHound install |
| Server (Ubuntu 24.04) | – | Bundle + rh-firewall (`tunnel=tcp/2222;admin-ssh=tcp/22`, knock UDP 40000–40063) through Docker's DNAT on a real host; monitor → enforce with the allowlist carried over; the suite's own SSH stays reachable (break-glass list = your address); a **container connecting out to a protected port** on another VM is not filtered; the UI is not reachable from outside; **e-mail notifications** (mailpit over STARTTLS with a certificate from the run's test CA — RemoteHound never sends in clear text) for a new device and a knock opening — only when the build has `RH_SMTP_HOST`, otherwise the stage prints "notifications: not in this build" |

Every device check compares the server's view (transport, OS, hostname, ssh client
version, online) with what the person's terminal showed, including the connection code.
The browser stage opens the device pages, runs **Diagnostics → Run probe**, clicks
**Connect RDP** (Windows Server 2019 and Windows 11) and **Connect SSH** until Guacamole
draws a picture, checks the "session has ended" banner, and runs the whole walkthrough
suite (`e2e/walk/`).

Windows commands run as the ordinary admin user with a real profile, over WinRM from the
server VM (`winrm_hold.py`), which keeps the session open the way a person leaves the
window open: the typed lines in `cmd.exe`, the install script in PowerShell (WinRM gives
the admin its elevated token, like "Run as administrator"). Knock one-liners run as pasted:
bash as the normal Linux user, PowerShell through run-command. Linux commands run as a
normal user in bash. After a knock or an allowlist change the suite restarts the client's
tunnel service, so the check does not wait out the watchdog's back-off (up to 5 minutes).

## The macOS leg (this Mac)

- **User scope only.** Nothing is installed system-wide and nothing needs sudo. The typed
  ssh command writes only `~/.remotehound/<server IP>-2222/`; the suite trusts its test
  certificate per command (`CURL_CA_BUNDLE`), never in the keychain.
- **Never touches another install.** The failing script runs with a throwaway `HOME`. The
  script install stage runs only when this Mac has no RemoteHound user install
  (`~/Library/LaunchAgents/net.remotehound.tunnel.plist`, its folder, or a loaded agent);
  otherwise it is NOT RUN with the reason printed, because the user-scope install has one
  slot per user and would replace the existing one. Your ssh config and `known_hosts` are
  read by ssh as usual, never written.
- **Always cleaned up**, also on failure or Ctrl+C (the exit trap): the typed session is
  ended and its folder (and `~/.remotehound`, if the run created it) removed; a script
  install is removed with its own `uninstall.sh` (launchd agent + folder), then checked.
- **Network:** the server's NSG passes 2222/tcp, the enrollment listener (8445/tcp) and the
  knock range (UDP 40000–40063) from your public IP only. Your network must allow those
  outbound.
- **Privacy:** before the run ends, the results' text files have this Mac's hostname,
  account name, home folder and your public IP replaced, so the folder can be attached to a
  release.

## Safety

- The UI is never exposed: the bundle's Caddy serves the UI on the server's loopback and
  the suite reaches it through an SSH tunnel. That matters, because the bundle runs the
  TEST-ONLY e2e overlay, which signs every UI request in as admin.
- Devices enroll with scripts through a separate **enrollment-only** listener (8445,
  `Caddyfile.azure`): `/e/*` and `/api/v1/enroll*`, no identity headers (any a client sends
  are removed), everything else 404, a certificate from a CA made for this run.
- Firewall: SSH to the server from your public IP only; 2222, 8445 and the knock range from
  the VNet and your IP only; the client VMs accept no traffic from outside the VNet. The
  suite enforces rh-firewall on the throwaway server (`compose.azure.yml`), which the
  shared test bundle never does, with your address on the break-glass list.
- Keys, passwords, knock commands and the test CA are generated per run in a temporary
  folder, never printed, and deleted at exit. Knock secrets never reach the results.

## Cost and time

Five VMs (three B2s, two B2ms) for under an hour (43–51 minutes measured; Windows 11 alone takes
up to 17 minutes to provision; the device-tasks stage adds about 15–30 minutes, mostly Chocolatey
installing admin-tools). If Azure fails to provision a VM (`OSProvisioningTimedOut`), the suite
deletes it and creates it once more: well under USD 1 of VM time per run, plus a few cents of disk
and IP time. Most of the rest is building the bundle's images on the server
and Windows' run-command round trips.

## Options

| Variable | Default | |
|---|---|---|
| `RH_E2E_LOCATION` | `westus2` | Azure region (needs the Windows 11 image and 10 B-series vCPUs) |
| `RH_E2E_CALLER_IP` | looked up | Your public IPv4, for the server's SSH, tunnel, enrollment and knock rules |
| `RH_E2E_PORT` | `9443` | Local tunnel port for the UI (`+1` is the operator view) |
| `RH_E2E_BROWSER` | `1` | `0` leaves out the browser stage (not a release gate) |
| `RH_E2E_MAC` | `1` | `0` leaves out the macOS leg (not a release gate) |
| `RH_E2E_KEEP` | `0` | `1` keeps the resource group and the work folder to debug; delete them with `az group delete -n <name>` and `rm -rf <folder>` |
| `RH_E2E_OUT` | `e2e/azure/out/<run id>` | Results folder |

## Not covered

A person typing into an interactive Windows console or Terminal (the lines run through
`cmd.exe /c` and `powershell -File`, which parse them the same way), Windows 10, macOS
versions other than the one running the suite, device tasks on macOS and Linux (unit and
`client/test` only), Macs older than OS X 10.11 (see
`client/test` and the older-Mac notes), a real identity provider, IPv6, rh-firewall's
boot-time table across a reboot, and EDR products.
