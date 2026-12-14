#!/usr/bin/env bash
# RemoteHound's full end-to-end release gate (docs/RELEASE.md): the bundle built
# from this checkout's HEAD on an Azure VM with the rh-firewall helper, checked
# from real Windows Server 2019, Windows 11, Ubuntu 22.04 / 18.04 clients and
# from THIS Mac, through the API, Guacamole and a browser. Covers script and
# script-free enrollment, the Diagnostics block, the host firewall in monitor
# and enforce mode, knocking from bash and PowerShell, and (when the build has
# it) e-mail notifications. Creates ONE resource group and always deletes it
# at the end; the Mac's own test enrollment is always removed too
# (RH_E2E_KEEP=1 keeps the resource group for debugging). See e2e/azure/README.md.
#
#   e2e/azure/run.sh            # needs: az (logged in), ssh, python3, git, openssl, curl; Chrome + e2e deps for the browser stage
#
# Options (environment):
#   RH_E2E_LOCATION   Azure region (default westus2)
#   RH_E2E_CALLER_IP  your public IP for the firewall rules (default: looked up)
#   RH_E2E_PORT       local tunnel port for the UI (default 9443; 9444 is used for the operator view)
#   RH_E2E_BROWSER    0 leaves out the browser stage
#   RH_E2E_MAC        0 leaves out the macOS leg (then the run is not a release gate)
#   RH_E2E_KEEP       1 keeps the resource group and the work folder (its SSH key), to debug; delete both yourself
#   RH_E2E_OUT        where results and screenshots go (default e2e/azure/out/<run id>)
#
# @kind:e2e
# @feature:enroll @feature:devices @feature:sessions @feature:firewall @feature:knock @feature:diagnostics @feature:notifications
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../.." && pwd)
RUN_ID="rh-e2e-$(date -u +%Y%m%d-%H%M%S)"
RG="$RUN_ID"
LOCATION="${RH_E2E_LOCATION:-westus2}"
PORT="${RH_E2E_PORT:-9443}"
OPORT=$((PORT + 1))
URL="https://localhost:$PORT"
OUT="${RH_E2E_OUT:-$HERE/out/$RUN_ID}"
WORK=$(mktemp -d)                      # keys, passwords, knock commands, the test CA: never printed, deleted at exit
SERVER_IP=10.42.0.10                   # fixed private address the VMs dial
ENROL_PORT=8445                        # enrolment-only HTTPS listener (Caddyfile.azure)
KNOCK_FIRST=40000; KNOCK_LAST=40063    # must match RH_FIREWALL_KNOCK_PORTS in compose.azure.yml
# Windows 11 desktop: `az vm image list --publisher MicrosoftWindowsDesktop --offer windows-11 --all`
# listed win11-23h2 … win11-26h2 in westus2 on 2026-11-29; 25h2 Pro is the current general release.
WIN11_IMAGE=MicrosoftWindowsDesktop:windows-11:win11-25h2-pro:latest
GUACD_IMAGE=guacamole/guacd:1.6.0@sha256:8974eaa9ba32f713daf311e7cc8cd7e4cdfba1edea39eed75524e78ef4b08f4f  # has nc (container egress check)
MAILPIT_API=http://172.29.0.25:8025    # compose.azure.yml; read from the server only
OSSH77_URL=https://github.com/PowerShell/Win32-OpenSSH/releases/download/v7.7.2.0p1-Beta/OpenSSH-Win64.zip
OSSH77_SHA256=8631f00013116388362cb06f3e6fd2c44c8e57d8f857033111f98feb34fa5bce
PYWINRM=pywinrm==0.5.0
mkdir -p "$OUT"
FAILS=0
TUNNEL_PID=""
STAGE="setup"
T0=$(date +%s)

log() { printf '\n== %s\n' "$*"; }
rh() { python3 -I "$HERE/rh_e2e.py" "$URL" "$@"; }
jget() { python3 -I "$HERE/rh_e2e.py" - jget "$@" 2>/dev/null || true; }   # reads a local JSON file; "" if missing (the next check fails, the run goes on)
# stage <OS / name>: every check after it is counted under that stage in stages.tsv.
stage() { STAGE="$1"; log "[$1] ${2:-}"; printf '\n== [%s] %s\n' "$1" "${2:-}" >> "$OUT/results.txt"; }
record() { printf '%s\t%s\n' "$STAGE" "$1" >> "$OUT/stages.tsv"; }
# t <cmd…>: run a check, keep its PASS/FAIL lines, count failures, never abort.
t() { if "$@" 2>&1 | tee -a "$OUT/results.txt"; then record PASS; else FAILS=$((FAILS + 1)); record FAIL; fi; }
tfail() { echo "FAIL $*" | tee -a "$OUT/results.txt"; FAILS=$((FAILS + 1)); record FAIL; }
tpass() { echo "PASS $*" | tee -a "$OUT/results.txt"; record PASS; }
# tnotrun <reason>: a stage whose condition is not met; the runner decides, and prints why.
tnotrun() { echo "NOT RUN $*" | tee -a "$OUT/results.txt"; record "NOT RUN"; }

# ---- the Mac's own test enrollment: always removed --------------------------------
MAC_DIR=""; MAC_RH_HOME_CREATED=0; MAC_SCRIPT_INSTALLED=0; MAC_LABEL=net.remotehound.tunnel
MAC_APP_DIR="$HOME/Library/Application Support/RemoteHound"
MAC_PLIST="$HOME/Library/LaunchAgents/$MAC_LABEL.plist"
mac_cleanup() {
  if [ -n "$MAC_DIR" ]; then
    # Only the typed ssh this run started: it names this run's per-server folder (as ~/… or in full).
    pkill -f "remotehound/$SRV_PUB-2222/" 2>/dev/null || true
    rm -rf "$MAC_DIR"
    [ "$MAC_RH_HOME_CREATED" = 1 ] && rmdir "$HOME/.remotehound" 2>/dev/null || true
  fi
  if [ "$MAC_SCRIPT_INSTALLED" = 1 ]; then
    # Set only when the preflight proved there was no other install here.
    if [ -f "$MAC_APP_DIR/uninstall.sh" ]; then sh "$MAC_APP_DIR/uninstall.sh" >/dev/null 2>&1 || true; fi
    launchctl bootout "gui/$(id -u)/$MAC_LABEL" >/dev/null 2>&1 || true
    rm -f "$MAC_PLIST"; rm -rf "$MAC_APP_DIR"
  fi
}
# Results may be attached to a release: no hostname, account or home address of this Mac.
redact() {
  [ -d "$OUT" ] || return 0
  RH_R_HOST=$(hostname) RH_R_SHORT=$(hostname -s) RH_R_HOME="$HOME" RH_R_USER=$(id -un) RH_R_IP="${CALLER_IP:-0.0.0.0.0}" \
    find "$OUT" -type f \( -name '*.txt' -o -name '*.out' -o -name '*.json' -o -name '*.log' -o -name '*.tsv' -o -name '*.md' \) \
    -exec perl -pi -e 's/\Q$ENV{RH_R_HOST}\E/this-mac/g; s/\Q$ENV{RH_R_SHORT}\E/this-mac/g; s/\Q$ENV{RH_R_HOME}\E/~/g; s/\b\Q$ENV{RH_R_USER}\E\b/mac-user/g; s/\Q$ENV{RH_R_IP}\E/<caller-ip>/g; s/\b[0-9a-f]{64}\b/<hex64>/g' {} +
}

cleanup() {
  local rc=$?
  set +e
  if [ -n "$TUNNEL_PID" ]; then touch "$WORK/tunnel.stop"; pkill -P "$TUNNEL_PID" 2>/dev/null; kill "$TUNNEL_PID" 2>/dev/null; fi
  mac_cleanup
  if [ "${RH_E2E_KEEP:-0}" = 1 ]; then
    echo "RH_E2E_KEEP=1: resource group $RG and work folder $WORK kept. Delete them: az group delete -n $RG --yes; rm -rf $WORK"
  elif az group exists -n "$RG" 2>/dev/null | grep -q true; then
    echo "Deleting resource group $RG (in the background)…"
    az group delete -n "$RG" --yes --no-wait || echo "WARNING: could not delete $RG — delete it by hand"
  fi
  redact
  [ "${RH_E2E_KEEP:-0}" = 1 ] || rm -rf "$WORK"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT TERM

for tool in az ssh scp python3 git curl openssl perl; do command -v "$tool" >/dev/null || { echo "missing: $tool"; exit 2; }; done
az account show >/dev/null || { echo "az is not logged in (az login)"; exit 2; }
CALLER_IP="${RH_E2E_CALLER_IP:-$(curl -fsS https://api.ipify.org)}"
echo "$CALLER_IP" | grep -Eq '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' || { echo "could not determine your public IPv4 (set RH_E2E_CALLER_IP)"; exit 2; }
MAC_LEG=0; [ "$(uname -s)" = Darwin ] && [ "${RH_E2E_MAC:-1}" != 0 ] && MAC_LEG=1

# ---- infrastructure ---------------------------------------------------------------
log "Resource group $RG in $LOCATION (tests run from your public address)"
umask 077
ssh-keygen -q -t ed25519 -N '' -C rh-e2e -f "$WORK/key"
printf 'Rh%s!9' "$(openssl rand -hex 10)" > "$WORK/winpass"
openssl rand -hex 10 > "$WORK/linpass"
az group create -n "$RG" -l "$LOCATION" --tags purpose=remotehound-e2e created-by=e2e/azure/run.sh -o none
az network vnet create -g "$RG" -n vnet --address-prefix 10.42.0.0/16 --subnet-name default --subnet-prefix 10.42.0.0/24 -o none
az network nsg create -g "$RG" -n nsg-server -o none
az network nsg create -g "$RG" -n nsg-clients -o none   # no inbound rules (Azure's default still passes VNet traffic)
nsg_rule() { # nsg_rule <name> <priority> <proto> <ports> <sources…>
  local n=$1 p=$2 proto=$3 ports=$4; shift 4
  az network nsg rule create -g "$RG" --nsg-name nsg-server -n "$n" --priority "$p" --access Allow --protocol "$proto" \
    --direction Inbound --source-address-prefixes "$@" --destination-port-ranges "$ports" -o none
}
nsg_rule admin-ssh 100 Tcp 22 "$CALLER_IP"
nsg_rule rh-tunnel 110 Tcp 2222 10.42.0.0/16 "$CALLER_IP"
nsg_rule rh-enrol 120 Tcp "$ENROL_PORT" 10.42.0.0/16 "$CALLER_IP"
nsg_rule rh-knock 130 Udp "$KNOCK_FIRST-$KNOCK_LAST" 10.42.0.0/16 "$CALLER_IP"

vm() { # vm <name> <image> <size> <nsg> [extra…]
  local n=$1 img=$2 size=$3 nsg=$4; shift 4
  az vm create -g "$RG" -n "$n" --image "$img" --size "$size" --admin-username rhadmin --vnet-name vnet --subnet default \
    --nsg "$nsg" --public-ip-sku Standard --no-wait -o none --only-show-errors "$@"
}
create_vm() { # create_vm <name>: one place per VM, so a failed one can be made again
  case $1 in
    rh-server) vm rh-server Canonical:ubuntu-24_04-lts:server:latest Standard_B2ms nsg-server --ssh-key-values "$WORK/key.pub" --private-ip-address "$SERVER_IP" ;;
    rh-win2019) vm rh-win2019 MicrosoftWindowsServer:WindowsServer:2019-datacenter-gensecond:latest Standard_B2s nsg-clients \
      --computer-name RHWIN2019 --admin-password "$(cat "$WORK/winpass")" ;;
    rh-win11) vm rh-win11 "$WIN11_IMAGE" Standard_B2ms nsg-clients --computer-name RHWIN11 --admin-password "$(cat "$WORK/winpass")" ;;
    rh-u2204) vm rh-u2204 Canonical:0001-com-ubuntu-server-jammy:22_04-lts-gen2:latest Standard_B2s nsg-clients --ssh-key-values "$WORK/key.pub" ;;
    rh-u1804) vm rh-u1804 Canonical:UbuntuServer:18.04-LTS:latest Standard_B2s nsg-clients --ssh-key-values "$WORK/key.pub" ;;
  esac
}
VMS="rh-server rh-win2019 rh-win11 rh-u2204 rh-u1804"
log "Creating VMs (server, Windows Server 2019, Windows 11, Ubuntu 22.04, Ubuntu 18.04)"
for n in $VMS; do create_vm "$n"; done
# Azure sometimes gives up on a Windows image (OSProvisioningTimedOut, seen 2026-12-01 on
# Windows 11): the VM exists but run-command never works. Make such a VM once more, then give up.
vm_state() { az vm show -g "$RG" -n "$1" --query provisioningState -o tsv 2>/dev/null || echo Missing; }
for n in $VMS; do
  az vm wait -g "$RG" -n "$n" --created --timeout 1200 || true
  if [ "$(vm_state "$n")" != Succeeded ]; then
    log "$n did not provision ($(vm_state "$n")); deleting it and creating it once more"
    az vm delete -g "$RG" -n "$n" --yes -o none
    create_vm "$n"
    az vm wait -g "$RG" -n "$n" --created --timeout 1200 || true
    [ "$(vm_state "$n")" = Succeeded ] || { echo "$n did not provision twice; see the portal for $RG" >&2; exit 1; }
  fi
done
ip_of() { az vm show -g "$RG" -n "$1" -d --query privateIps -o tsv; }
WIN_IP=$(ip_of rh-win2019); W11_IP=$(ip_of rh-win11); U22_IP=$(ip_of rh-u2204); U18_IP=$(ip_of rh-u1804)
SRV_PUB=$(az vm show -g "$RG" -n rh-server -d --query publicIps -o tsv)
echo "server $SERVER_IP / $SRV_PUB; Windows 2019 $WIN_IP; Windows 11 $W11_IP; Ubuntu 22.04 $U22_IP; Ubuntu 18.04 $U18_IP"
cat > "$WORK/ssh_config" <<EOF
Host rhs
  HostName $SRV_PUB
  User rhadmin
  IdentityFile $WORK/key
  IdentitiesOnly yes
  UserKnownHostsFile $WORK/known_hosts
  StrictHostKeyChecking accept-new
  ServerAliveInterval 30
EOF
srv() { ssh -F "$WORK/ssh_config" rhs "$@"; }
until srv true 2>/dev/null; do sleep 5; done

# A throwaway CA for the enrollment listener (the server's private and public IP).
# The VMs trust it system-wide (they are deleted); this Mac only per command (CURL_CA_BUNDLE).
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=RemoteHound e2e test CA $RUN_ID" \
  -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign \
  -keyout "$WORK/ca.key" -out "$WORK/ca.pem" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj "/CN=$SERVER_IP" -keyout "$WORK/enrol-key.pem" -out "$WORK/enrol.csr" 2>/dev/null
printf 'subjectAltName=IP:%s,IP:%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' \
  "$SERVER_IP" "$SRV_PUB" > "$WORK/enrol.ext"
openssl x509 -req -in "$WORK/enrol.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" -CAcreateserial -days 2 \
  -extfile "$WORK/enrol.ext" -out "$WORK/enrol-cert.pem" 2>/dev/null
# mailpit's STARTTLS certificate (name "mailpit"): RemoteHound sends only over
# verified TLS, so the notifications stage needs a sink it can verify.
openssl req -newkey rsa:2048 -nodes -subj "/CN=mailpit" -keyout "$WORK/mail-key.pem" -out "$WORK/mail.csr" 2>/dev/null
printf 'subjectAltName=DNS:mailpit\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > "$WORK/mail.ext"
openssl x509 -req -in "$WORK/mail.csr" -CA "$WORK/ca.pem" -CAkey "$WORK/ca.key" -CAcreateserial -days 2 \
  -extfile "$WORK/mail.ext" -out "$WORK/mail-cert.pem" 2>/dev/null

# ---- the bundle on the server ------------------------------------------------------
stage "Server / bundle" "Deploying the bundle from $(git -C "$REPO" rev-parse --short HEAD) with rh-firewall (monitor)"
git -C "$REPO" archive --format=tar.gz -o "$WORK/src.tgz" HEAD
cat > "$WORK/dc.sh" <<'EOF'
#!/bin/sh
# docker compose for the e2e bundle; RH_E2E_MODE=enforce recreates the helper enforcing.
set -e
cd ~/rh/deploy
exec sudo env $(cat ~/rh-e2e.vars) RH_FIREWALL_MODE="${RH_E2E_MODE:-monitor}" docker compose \
  -f compose.yml -f test/compose.e2e.yml -f test/compose.azure.yml --env-file test/e2e.env "$@"
EOF
scp -q -F "$WORK/ssh_config" "$WORK/src.tgz" "$WORK/winpass" "$HERE/winrm_hold.py" "$WORK/dc.sh" \
  "$WORK/enrol-cert.pem" "$WORK/enrol-key.pem" "$WORK/mail-cert.pem" "$WORK/mail-key.pem" "$WORK/ca.pem" rhs:/home/rhadmin/
srv "set -e; chmod 600 ~/winpass; mkdir -p ~/rh && tar -xzf ~/src.tgz -C ~/rh
  sudo apt-get -qq update >/dev/null
  sudo DEBIAN_FRONTEND=noninteractive apt-get -qq install -y docker.io docker-compose-v2 python3-venv >/dev/null
  python3 -m venv ~/wr && ~/wr/bin/pip -q install '$PYWINRM'
  if sudo ufw status | grep -q 'Status: active'; then
    sudo ufw allow 2222/tcp; sudo ufw allow $ENROL_PORT/tcp; sudo ufw allow $KNOCK_FIRST:$KNOCK_LAST/udp
  fi
  cd ~/rh/deploy; umask 077
  printf 'RH_DOMAIN=localhost\nRH_PUBLIC_URL=$URL\nRH_AUTH_MODE=proxy\nRH_SECRET_KEY=%s\nRH_GUAC_JSON_SECRET=%s\n' \"\$(openssl rand -hex 32)\" \"\$(openssl rand -hex 16)\" > test/e2e.env
  cp ~/rh/e2e/azure/compose.azure.yml ~/rh/e2e/azure/Caddyfile.azure test/
  mkdir -p test/enrol-tls && mv ~/enrol-cert.pem test/enrol-tls/cert.pem && mv ~/enrol-key.pem test/enrol-tls/key.pem
  mkdir -p test/mail-tls && mv ~/mail-cert.pem test/mail-tls/cert.pem && mv ~/mail-key.pem test/mail-tls/key.pem && mv ~/ca.pem test/mail-tls/ca.pem
  chmod 755 test test/enrol-tls test/mail-tls; chmod 644 test/Caddyfile.azure test/compose.azure.yml test/enrol-tls/cert.pem test/enrol-tls/key.pem test/mail-tls/*.pem
  printf 'DOCKER_GID=%s\nRH_E2E_URL=%s\nRH_E2E_ALWAYS_ALLOW=%s/32\n' \"\$(stat -c %g /var/run/docker.sock)\" '$URL' '$CALLER_IP' > ~/rh-e2e.vars
  sh ~/dc.sh up -d --build >/tmp/compose.log 2>&1 || { tail -40 /tmp/compose.log; exit 1; }
  until sudo docker logs remotehound-guacamole-1 2>&1 | grep -q 'Server startup in'; do sleep 3; done"
# The UI tunnel reconnects by itself: a dropped home connection must not end a one-hour run.
( while [ ! -e "$WORK/tunnel.stop" ]; do
    ssh -F "$WORK/ssh_config" -N -o ExitOnForwardFailure=yes -o ServerAliveCountMax=3 -L "$PORT:127.0.0.1:8443" -L "$OPORT:127.0.0.1:8444" rhs
    sleep 2
  done ) &
TUNNEL_PID=$!
until curl -sk -o /dev/null -w '%{http_code}' "$URL/healthz" | grep -q 200; do sleep 2; done

t rh setup "$SERVER_IP"
t rh integration
t rh fw-mode monitor 180
code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$WORK/ca.pem" "https://$SRV_PUB:$ENROL_PORT/api/v1/me" || true)
[ "$code" = 404 ] && tpass "enrollment listener answers only enrollment paths (/api/v1/me -> 404)" || tfail "enrollment listener: /api/v1/me -> $code"
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 8 -k "https://$SRV_PUB/" || true)
[ "$code" = 000 ] && tpass "admin UI not reachable from outside (443 closed)" || tfail "admin UI answered from outside: $code"
# From here on, new codes point at the enrollment listener (the VNet address).
t rh settings "https://$SERVER_IP:$ENROL_PORT" "$SERVER_IP"

# ---- Linux clients (run-command runs as root; the commands run as rhadmin) ---------
linux_cmd() { jget "$1" ssh.unix; }
enr_id() { jget "$1" id; }
# lin_run <vm> <command_file> <out_file>: run one typed command as rhadmin, detached, like a terminal left open.
lin_run() {
  { echo "pkill -u rhadmin -f 'hello v1'; sleep 1"
    echo "id rhdemo >/dev/null 2>&1 || { useradd -m -s /bin/bash rhdemo; echo 'rhdemo:$(cat "$WORK/linpass")' | chpasswd; }"
    echo "printf 'PasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/10-rhdemo.conf; rm -f /etc/ssh/sshd_config.d/60-cloudimg-settings.conf; systemctl reload ssh || systemctl reload sshd"
    echo "cat > /tmp/rh-case.sh <<'RH_E2E_INNER'"; cat "$2"; echo "RH_E2E_INNER"
    echo 'echo "client: $(ssh -V 2>&1)"'
    echo 'sudo -u rhadmin -H setsid nohup bash /tmp/rh-case.sh </dev/null >/tmp/rh-case.log 2>&1 &'
    echo 'sleep 10; cat /tmp/rh-case.log'; } > "$WORK/lin.sh"
  az vm run-command invoke -g "$RG" -n "$1" --command-id RunShellScript --scripts @"$WORK/lin.sh" --query "value[0].message" -o tsv > "$3"
}
# lin_exec <vm> <command_file> <out_file>: run one pasted line as rhadmin in bash and wait for it
# (run-command keeps ~4 KB of output: long output is cut in the middle, both ends kept).
lin_exec() {
  { echo "cat > /tmp/rh-x.sh <<'RH_E2E_INNER'"; cat "$2"; echo "RH_E2E_INNER"
    echo 'cd /tmp; sudo -u rhadmin -H bash /tmp/rh-x.sh </dev/null >/tmp/rh-x.log 2>&1; echo "exit status: $?" >>/tmp/rh-x.log; rm -f /tmp/rh-x.sh'
    echo 'if [ "$(wc -c </tmp/rh-x.log)" -le 3600 ]; then cat /tmp/rh-x.log; else head -c 1700 /tmp/rh-x.log; printf "\n[...]\n"; tail -c 1800 /tmp/rh-x.log; fi'; } > "$WORK/linx.sh"
  az vm run-command invoke -g "$RG" -n "$1" --command-id RunShellScript --scripts @"$WORK/linx.sh" --query "value[0].message" -o tsv > "$3"
}
lin_root() { # lin_root <vm> <shell text> [out_file]: as root, wait, keep the output
  printf '%s\n' "$2" > "$WORK/root.sh"
  az vm run-command invoke -g "$RG" -n "$1" --command-id RunShellScript --scripts @"$WORK/root.sh" --query "value[0].message" -o tsv > "${3:-$WORK/root.out}"
}
lin_stop() { lin_root "$1" "pkill -u rhadmin -f 'hello v1'; true"; }
reconnect_line() { grep -A1 'To reconnect later' "$1" | tail -1 | sed 's/^ *//'; }

# lin_persistent <vm> <label> <client substring> → sets DEV
lin_persistent() {
  local vmn=$1 label=$2 client=$3
  t rh code persistent "$label" linux "$OUT/$vmn-per.json"
  linux_cmd "$OUT/$vmn-per.json" > "$WORK/cmd"
  lin_run "$vmn" "$WORK/cmd" "$OUT/$vmn-per.out"
  local enr; enr=$(enr_id "$OUT/$vmn-per.json")
  DEV=$(rh wait-used "$enr" 90) || { tfail "$label: device not enrolled"; cat "$OUT/$vmn-per.out"; return; }
  t rh device "$DEV" --transport ssh-manual --os linux --online true --client-contains "$client" --code-shown "$OUT/$vmn-per.out"
  reconnect_line "$OUT/$vmn-per.out" > "$WORK/recon"
  [ -s "$WORK/recon" ] && tpass "$label: reconnect command printed" || tfail "$label: no reconnect command"
  lin_stop "$vmn"; t rh wait-online "$DEV" false 60
  lin_run "$vmn" "$WORK/recon" "$OUT/$vmn-recon.out"
  t rh wait-online "$DEV" true 60
  t rh device "$DEV" --transport ssh-manual --online true --code-shown "$OUT/$vmn-recon.out"
}

stage "Linux / typed ssh" "Ubuntu 22.04 and 18.04: install code with a key, reconnect, probe, Guacamole"
lin_persistent rh-u2204 "Ubuntu 22.04" "OpenSSH_8"
LIVE_SSH=$DEV
t rh svc "$LIVE_SSH" ssh 22 rhdemo "$WORK/linpass"
t rh probe "$LIVE_SSH" ssh ok
t rh guac "$LIVE_SSH" ssh
lin_persistent rh-u1804 "Ubuntu 18.04" "OpenSSH_7.6"

stage "Linux / one-time" "Ubuntu 18.04: one-time code, end it, and a second session on the same machine"
t rh code attended "Ubuntu 18.04 one-time" linux "$OUT/u1804-att.json"
linux_cmd "$OUT/u1804-att.json" > "$WORK/cmd"
lin_run rh-u1804 "$WORK/cmd" "$OUT/u1804-att.out"
ENR=$(enr_id "$OUT/u1804-att.json")
ENDED=$(rh wait-used "$ENR" 90) || tfail "one-time Ubuntu device not enrolled"
t rh device "$ENDED" --transport ssh-attended --os linux --online true --code-shown "$OUT/u1804-att.out"
lin_stop rh-u1804; t rh wait-online "$ENDED" false 60
t rh enr-state "$ENR" used
t rh code attended "Ubuntu 18.04 one-time" linux "$OUT/u1804-att2.json"
linux_cmd "$OUT/u1804-att2.json" > "$WORK/cmd"
lin_run rh-u1804 "$WORK/cmd" "$OUT/u1804-att2.out"
ENR2=$(enr_id "$OUT/u1804-att2.json")
SECOND=$(rh wait-used "$ENR2" 90) || tfail "second one-time session not enrolled"
t rh no-dup-with "$SECOND" "$ENDED"
lin_stop rh-u1804

stage "Linux / script + diagnostics" "Ubuntu 22.04: curl … | sudo sh, Diagnostics block, a wrong-machine code"
CA_PEM=$(cat "$WORK/ca.pem")
for v in rh-u2204 rh-u1804; do
  lin_root "$v" "cat > /usr/local/share/ca-certificates/rh-e2e-test-ca.crt <<'EOF'
$CA_PEM
EOF
update-ca-certificates >/dev/null 2>&1 && echo ca-trusted" "$WORK/ca-$v.out"
  grep -q ca-trusted "$WORK/ca-$v.out" && tpass "$v trusts the run's test CA" || tfail "$v: test CA not installed"
done
t rh code persistent "Ubuntu 22.04 script" linux "$OUT/u2204-script.json"
jget "$OUT/u2204-script.json" command_unix_system > "$WORK/cmd"
lin_exec rh-u2204 "$WORK/cmd" "$OUT/u2204-script.out"
U22S=$(rh wait-used "$(enr_id "$OUT/u2204-script.json")" 60) || tfail "Ubuntu 22.04 script install: device not enrolled"
grep -q 'exit status: 0' "$OUT/u2204-script.out" && tpass "Ubuntu 22.04 script install exits 0 (Connected)" || tfail "Ubuntu 22.04 script install: see $OUT/u2204-script.out"
t rh diag "$OUT/u2204-script.out" "$U22_IP" "Ubuntu 22.04 script install"
t rh wait-online "$U22S" true 60
t rh code persistent "Ubuntu 22.04 wrong type" windows "$OUT/u2204-wrong.json"
jget "$OUT/u2204-wrong.json" command_unix_system > "$WORK/cmd"
lin_exec rh-u2204 "$WORK/cmd" "$OUT/u2204-wrong.out"
grep -q 'exit status: 1' "$OUT/u2204-wrong.out" && tpass "wrong-machine code: script exits 1" || tfail "wrong-machine code: exit status (see $OUT/u2204-wrong.out)"
t rh failline "$OUT/u2204-wrong.out" "Ubuntu 22.04 wrong machine type" 3
t rh diag "$OUT/u2204-wrong.out" "$U22_IP" "Ubuntu 22.04 failure"
t rh enr-state "$(enr_id "$OUT/u2204-wrong.json")" open

# ---- Windows (cmd.exe / PowerShell as the real user, over WinRM from the server) ---
win_cmd() { jget "$1" ssh.windows; }
WVM=rh-win2019; WVM_IP=$WIN_IP; WHOST=RHWIN2019    # the Windows machine the helpers below act on
win_put() { # win_put <windows path> <file>: write the file's text there (ASCII)
  { echo "Set-Content -Path '$1' -Encoding Ascii -Value @'"; cat "$2"; echo "'@"; } > "$WORK/place.ps1"
  az vm run-command invoke -g "$RG" -n "$WVM" --command-id RunPowerShellScript --scripts @"$WORK/place.ps1" -o none
}
win_place() { win_put 'C:\rh\test.cmd' "$1"; }   # one line for cmd.exe
win_ps() { # win_ps <ps file> [out]: as SYSTEM (run-command), wait, keep the output and the errors
  az vm run-command invoke -g "$RG" -n "$WVM" --command-id RunPowerShellScript --scripts @"$1" --query "value[].message" -o tsv > "${2:-$WORK/ps.out}" 2>&1
}
win_start() { srv "rm -f ~/win-out.txt; (setsid nohup ~/wr/bin/python ~/winrm_hold.py $WVM_IP rhadmin ~/winpass ~/win-out.txt /tmp/rh-stop > ~/hold.log 2>&1 < /dev/null &)"; }
win_stop() { srv "touch /tmp/rh-stop"; sleep 4; }
win_wait_out() { # win_wait_out <pattern> <out_file> [tries]
  local i; for i in $(seq 1 "${3:-40}"); do srv "cat ~/win-out.txt 2>/dev/null" > "$2" || true; grep -Eq "$1" "$2" && return 0; sleep 3; done; return 1
}
win_setup() { # win_setup <extra ps file|-> : WinRM for the session holder, the test CA, OpenSSH version
  { echo "Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null"
    echo "New-Item -ItemType Directory -Force C:\\rh | Out-Null"
    echo "Set-Content -Path C:\\rh\\rh-e2e-ca.cer -Encoding Ascii -Value @'"; cat "$WORK/ca.pem"; echo "'@"
    echo "Import-Certificate -FilePath C:\\rh\\rh-e2e-ca.cer -CertStoreLocation Cert:\\LocalMachine\\Root | Out-Null"
    echo "if (Get-ChildItem Cert:\\LocalMachine\\Root | Where-Object Subject -like '*RemoteHound e2e test CA*') { 'ca-trusted' }"
    if [ "$1" != - ]; then cat "$1"; fi
    echo "icacls.exe C:\\rh /grant 'Users:(OI)(CI)RX' /T | Out-Null"
    echo "'builtin: ' + (cmd /c 'C:\\Windows\\System32\\OpenSSH\\ssh.exe -V 2>&1')"
    echo "'windows: ' + [Environment]::OSVersion.Version + ' ' + (Get-CimInstance Win32_OperatingSystem).Caption"; } > "$WORK/win-setup.ps1"
  win_ps "$WORK/win-setup.ps1" "$OUT/$WVM-setup.out"
  cat "$OUT/$WVM-setup.out"
  grep -q ca-trusted "$OUT/$WVM-setup.out" && tpass "$WVM trusts the run's test CA" || tfail "$WVM: test CA not imported"
}
PATH77='set "PATH=C:\rh\ossh77\OpenSSH-Win64;%PATH%" & '

# win_case <label> <mode> <prefix> <client substring> → sets DEV
win_case() {
  local label=$1 mode=$2 prefix=$3 client=$4 tag; tag=$(echo "$label" | tr -c 'A-Za-z0-9\n' '-')
  log "$label"
  t rh code "$mode" "$label" windows "$OUT/$tag.json"
  { printf '%s' "$prefix"; win_cmd "$OUT/$tag.json"; } > "$WORK/cmd"
  win_place "$WORK/cmd"; win_start
  local enr; enr=$(enr_id "$OUT/$tag.json")
  DEV=$(rh wait-used "$enr" 120) || { tfail "$label: device not enrolled"; srv "cat ~/win-out.txt ~/hold.log" || true; return; }
  win_wait_out 'Keep this window open' "$OUT/$tag.out" || tfail "$label: no status lines in the window"
  t rh device "$DEV" --transport "ssh-$([ "$mode" = attended ] && echo attended || echo manual)" --os windows --online true \
    --client-contains "$client" --hostname "$WHOST" --code-shown "$OUT/$tag.out"
  if [ "$mode" = persistent ]; then
    { printf '%s' "$prefix"; reconnect_line "$OUT/$tag.out"; } > "$WORK/recon"
    win_stop; t rh wait-online "$DEV" false 60
    win_place "$WORK/recon"; win_start
    t rh wait-online "$DEV" true 90
    win_wait_out 'Keep this window open' "$OUT/$tag-recon.out" || true
    t rh device "$DEV" --online true --code-shown "$OUT/$tag-recon.out"
  fi
}
# win_script <label> <code json> <out> : the person's `irm … | iex` in an administrator PowerShell
# (WinRM as the admin user is elevated, like "Run as administrator"), until it finishes.
win_script() { # [4th arg: a line the person types first, e.g. $env:RH_TASKS = 'catalog']
  # The pasted line, then the harness's own line: report $LASTEXITCODE as the process exit code.
  { [ -z "${4:-}" ] || echo "$4"; jget "$2" command_windows; echo 'exit $global:LASTEXITCODE'; } > "$WORK/enrol.ps1"
  win_put 'C:\rh\enrol.ps1' "$WORK/enrol.ps1"
  # Two lines: cmd expands %ERRORLEVEL% per line, so it must be read after PowerShell has run.
  printf '%s\n' 'powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\rh\enrol.ps1' 'echo exit status: %ERRORLEVEL%' > "$WORK/cmd"
  win_place "$WORK/cmd"; win_start
  win_wait_out 'exit status: ' "$3" 60 || tfail "$1: the script did not finish within 3 minutes"
  win_stop; srv "cat ~/win-out.txt" > "$3" || true
}

stage "Windows Server 2019 / typed ssh" "WinRM for the session holder, portable OpenSSH 7.7 (checksum pinned)"
cat > "$WORK/win77.ps1" <<EOF
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Invoke-WebRequest -UseBasicParsing -Uri '$OSSH77_URL' -OutFile C:\\rh\\ossh77.zip
if ((Get-FileHash C:\\rh\\ossh77.zip -Algorithm SHA256).Hash -ne '$OSSH77_SHA256') { 'CHECKSUM MISMATCH'; exit 1 }
Expand-Archive -Force C:\\rh\\ossh77.zip C:\\rh\\ossh77
'portable: ' + (cmd /c 'C:\\rh\\ossh77\\OpenSSH-Win64\\ssh.exe -V 2>&1')
EOF
win_setup "$WORK/win77.ps1"
grep -q 'CHECKSUM MISMATCH' "$OUT/$WVM-setup.out" && tfail "portable OpenSSH checksum" || tpass "portable OpenSSH 7.7 checksum matches"
win_case "Windows 2019 OpenSSH 9.5 install" persistent "" "for_Windows_9"; win_stop
win_case "Windows 2019 OpenSSH 7.7 install" persistent "$PATH77" "for_Windows_7.7"; win_stop
win_case "Windows 2019 OpenSSH 7.7 one-time" attended "$PATH77" "for_Windows_7.7"; win_stop

log "Windows: a code for another OS is refused and not used up"
t rh code attended "wrong machine" linux "$OUT/wrong-os.json"
win_cmd "$OUT/wrong-os.json" > "$WORK/cmd"; win_place "$WORK/cmd"; win_start
win_wait_out 'could not connect' "$OUT/wrong-os.out" && tpass "wrong OS refused in the person's window" || tfail "wrong OS: no refusal shown"
win_stop
t rh enr-state "$(enr_id "$OUT/wrong-os.json")" open
t rh audit-has enrollment.redeem failure

log "Windows: the cmd line pasted into PowerShell runs nothing"
{ echo "Set-Content -Path C:\\rh\\pasted.ps1 -Encoding Ascii -Value @'"; win_cmd "$OUT/wrong-os.json"; echo "'@"
  echo "powershell.exe -NoProfile -File C:\\rh\\pasted.ps1 2>&1 | Out-String"; } > "$WORK/ps.ps1"
az vm run-command invoke -g "$RG" -n rh-win2019 --command-id RunPowerShellScript --scripts @"$WORK/ps.ps1" --query "value[].message" -o tsv > "$OUT/powershell.out" 2>&1 || true
grep -q 'ampersand (&) character is not allowed' "$OUT/powershell.out" && tpass "PowerShell refuses the cmd line (documented message)" || tfail "PowerShell message changed: see $OUT/powershell.out"

# ---- Windows 11 desktop ------------------------------------------------------------
WVM=rh-win11; WVM_IP=$W11_IP; WHOST=RHWIN11
stage "Windows 11 / provisioning code" "The guide's commands as SYSTEM (code encrypted to a one-time key); the code is in no PowerShell log"
win_setup -
# Every script block and every command's parameters are logged on this VM, so a code in either is found for certain.
GUIDE="$REPO/docs/user/provisioning.md"
{ echo "New-Item -Force HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging | Out-Null"
  echo "Set-ItemProperty HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging EnableScriptBlockLogging 1 -Type DWord"
  echo "New-Item -Force HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging\\ModuleNames | Out-Null"
  echo "Set-ItemProperty HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging EnableModuleLogging 1 -Type DWord"
  echo "Set-ItemProperty HKLM:\\SOFTWARE\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging\\ModuleNames '*' '*'"; } > "$WORK/w11-sbl.ps1"
win_ps "$WORK/w11-sbl.ps1"
t rh prov-code "Windows 11 build" windows "$WORK/w11-prov.json"
rh guide "$GUIDE" "Runs on the machine: makes a key" > "$WORK/rh-key.ps1"
win_ps "$WORK/rh-key.ps1" "$WORK/w11-key.out"
read -r _ THUMB CERT < <(tr -d '\r' < "$WORK/w11-key.out" | grep -E '^CERT [0-9A-F]{40} ') || true
{ echo "-----BEGIN CERTIFICATE-----"; printf '%s\n' "${CERT:-}" | fold -w 64; echo "-----END CERTIFICATE-----"; } > "$WORK/w11-key.pem"
ENC=$(jget "$WORK/w11-prov.json" code | tr -d '\r\n' | openssl pkeyutl -encrypt -certin -inkey "$WORK/w11-key.pem" \
  -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 | openssl base64 -A) || true
[ "${#ENC}" = 344 ] && tpass "Windows 11: one-time key made, code encrypted to it" || tfail "Windows 11: no one-time key, or the code could not be encrypted"
{ rh guide "$GUIDE" "Runs on the machine: decrypts the code" | sed -e "s#<thumbprint>#${THUMB:-}#" -e "s#<encrypted>#$ENC#"
  # The lines that run on the machine, with the command this server shows in place of the example one.
  rh guide "$GUIDE" "with the code already in RH_PROVISION_CODE" | grep -v '^irm ' | sed '/^\$rc = /,$d'
  jget "$WORK/w11-prov.json" command_unattended
  rh guide "$GUIDE" "with the code already in RH_PROVISION_CODE" | sed -n '/^\$rc = /,$p'
  } > "$WORK/w11-prov.ps1"
win_ps "$WORK/w11-prov.ps1" "$OUT/w11-prov.out"
grep -q 'this machine is enrolled (exit 0)' "$OUT/w11-prov.out" && tpass "Windows 11 provisioning install exits 0 (Connected)" || tfail "Windows 11 provisioning install: see $OUT/w11-prov.out"
W11P=$(rh prov-device "$WORK/w11-prov.json") || tfail "Windows 11 provisioning install: device not enrolled"
t rh wait-online "$W11P" true 90
t rh device "$W11P" --os windows --hostname RHWIN11
# The pattern is split so that this check's own logged text cannot match. "bootstrap" proves the served script was logged.
cat > "$WORK/w11-leak.ps1" <<'PS'
$code = 'rhp' + '_[a-hjkmnp-z2-9]{32}|114, 104, ' + '112, 95'   # as text, or as a list of bytes
$boot = 'function Invoke-Remote' + 'HoundEnrol'; $rest = 'ParameterBinding\(Invoke-Rest' + 'Method\)'
foreach ($log in 'Windows PowerShell', 'Microsoft-Windows-PowerShell/Operational') {
  $e = @(Get-WinEvent -LogName $log -ErrorAction SilentlyContinue | ForEach-Object { $_.Message })
  '{0}: events={1} code={2} bootstrap={3} requests={4}' -f $log, $e.Count, @($e -match $code).Count, @($e -match $boot).Count, @($e -match $rest).Count
}
'one-time keys left={0}' -f @(Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.Subject -eq 'CN=rh-enrol' }).Count
PS
win_ps "$WORK/w11-leak.ps1" "$OUT/w11-leak.out"
[ "$(grep -Ec '^(Windows PowerShell|Microsoft-Windows-PowerShell/Operational): events=[1-9][0-9]* code=0 ' "$OUT/w11-leak.out")" = 2 ] \
  && tpass "Windows 11: the provisioning code is in no PowerShell event log" || tfail "Windows 11: provisioning code in an event log (see $OUT/w11-leak.out)"
grep -Eq '^Microsoft-Windows-PowerShell/Operational: .* bootstrap=[1-9][0-9]* requests=[1-9]' "$OUT/w11-leak.out" \
  && tpass "Windows 11: the served script and its requests were logged (so the check above means something)" || tfail "Windows 11: the served script or its requests are not in the log (see $OUT/w11-leak.out)"
grep -q '^one-time keys left=0' "$OUT/w11-leak.out" && tpass "Windows 11: the one-time certificate is deleted" || tfail "Windows 11: a one-time certificate is left"
# Logging off again: it records about a thousand events a minute while Chocolatey runs, and the Tasks stage then times out.
cat > "$WORK/w11-log-off.ps1" <<'PS'
$p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell'
Remove-Item "$p\ScriptBlockLogging", "$p\ModuleLogging" -Recurse -Force
'logging policies left={0}' -f @(Get-ChildItem $p -ErrorAction SilentlyContinue).Count
PS
win_ps "$WORK/w11-log-off.ps1" "$OUT/w11-log-off.out"
grep -q '^logging policies left=0' "$OUT/w11-log-off.out" && tpass "Windows 11: the extra logging is off again" || tfail "Windows 11: the extra logging is still on (see $OUT/w11-log-off.out)"
t rh prov-revoke "$WORK/w11-prov.json"
t rh device-delete "$W11P"   # the next stage installs over it with a one-time code

stage "Windows 11 / script + diagnostics" "irm … | iex as administrator, Diagnostics block, RDP probe, a wrong-machine code"
t rh code persistent "Windows 11 script" windows "$OUT/w11-script.json"
win_script "Windows 11 script install" "$OUT/w11-script.json" "$OUT/w11-script.out" "\$env:RH_TASKS = 'catalog'"   # device tasks on (Tasks stage)
W11S=$(rh wait-used "$(enr_id "$OUT/w11-script.json")" 30) || tfail "Windows 11 script install: device not enrolled"
grep -q 'exit status: 0' "$OUT/w11-script.out" && tpass "Windows 11 script install exits 0 (Connected)" || tfail "Windows 11 script install: see $OUT/w11-script.out"
t rh diag "$OUT/w11-script.out" "$W11_IP" "Windows 11 script install"
t rh wait-online "$W11S" true 90
t rh device "$W11S" --os windows --online true --hostname RHWIN11
t rh svc "$W11S" rdp 3389 rhadmin "$WORK/winpass"
t rh probe "$W11S" rdp ok
t rh guac "$W11S" rdp
t rh code persistent "Windows 11 wrong type" linux "$OUT/w11-wrong.json"
win_script "Windows 11 wrong machine type" "$OUT/w11-wrong.json" "$OUT/w11-wrong.out"
grep -q 'exit status: 1' "$OUT/w11-wrong.out" && tpass "Windows 11 wrong-machine code: exit status 1" || tfail "Windows 11 wrong-machine code: exit status (see $OUT/w11-wrong.out)"
t rh failline "$OUT/w11-wrong.out" "Windows 11 wrong machine type" 3
t rh diag "$OUT/w11-wrong.out" "$W11_IP" "Windows 11 failure"
t rh enr-state "$(enr_id "$OUT/w11-wrong.json")" open

stage "Windows 11 / typed ssh" "The typed ssh command in cmd.exe, then its reconnect command"
win_case "Windows 11 OpenSSH install" persistent "" "for_Windows_9"; win_stop
W11T=$DEV

# ---- device tasks (CLIENT_PROTOCOL §12.8, §12.9) on the Windows 11 script install --------------
# Installed with RH_TASKS=catalog as Administrator: the runner installs Chocolatey itself, then
# admin-tools; the second run must find everything present. A typed install and a custom script
# are refused by the server (not_eligible). system.restart reboots the VM; the watchdog comes back.
stage "Tasks / Windows" "catalog install: software.install admin-tools twice, software.update, refusals, logs.errors, system.restart"
grep -q 'Device tasks: catalog' "$OUT/w11-script.out" && tpass "Windows 11 install says Device tasks: catalog" || tfail "Windows 11 install: no 'Device tasks: catalog' line (see $OUT/w11-script.out)"
t rh device "$W11S" --tasks catalog
t rh task-run software.install "$W11S" '{"bundles":"admin-tools"}' "$OUT/task-install1"
t rh task-wait "$OUT/task-install1" done 3000 --has '^installed:'
t rh task-run software.install "$W11S" '{"bundles":"admin-tools"}' "$OUT/task-install2"
t rh task-wait "$OUT/task-install2" done 900 --has '^already present:' --lacks '^installed:'
t rh task-run software.update "$W11S" '{}' "$OUT/task-update"
t rh task-wait "$OUT/task-update" done 1800
t rh task-run software.install "$W11T" '{"packages":"7zip"}' "$OUT/task-typed"
t rh task-wait "$OUT/task-typed" not_eligible 30
printf '#!/bin/sh\n# remotehound: idempotent\necho e2e\n' > "$WORK/e2e-script.sh"
t rh task-script "e2e custom $RUN_ID" "$WORK/e2e-script.sh" "$WORK/script-id"
t rh task-run script "$W11S" '{}' "$OUT/task-script" "$(cat "$WORK/script-id" 2>/dev/null)"
t rh task-wait "$OUT/task-script" not_eligible 30
t rh task-run logs.errors "$W11S" '{"hours":"2"}' "$OUT/task-logs"
t rh task-wait "$OUT/task-logs" done 600 --has '^Error log summary: the last 2 hours' --lacks '^failed:'
t rh task-run system.restart "$W11S" '{"delay_minutes":"1","force":"true"}' "$OUT/task-restart"
t rh wait-online "$W11S" false 300
t rh task-wait "$OUT/task-restart" done 900
t rh wait-online "$W11S" true 300
t rh audit-has task.create success

# ---- this Mac (user scope only; always removed) -------------------------------------
mac_leg() {
  stage "macOS / preflight" "This Mac, user scope only: nothing system-wide, no other install or ssh config touched"
  MAC_DIR="$HOME/.remotehound/$SRV_PUB-2222"
  [ -d "$HOME/.remotehound" ] || MAC_RH_HOME_CREATED=1
  if [ -e "$MAC_DIR" ]; then tfail "macOS: $MAC_DIR exists already; leaving it alone"; MAC_DIR=""; return; fi
  OTHER_INSTALL=""
  if [ -e "$MAC_PLIST" ] || [ -d "$MAC_APP_DIR" ] || launchctl print "gui/$(id -u)/$MAC_LABEL" >/dev/null 2>&1; then OTHER_INSTALL=1; fi
  tpass "macOS: per-server folder for this run is free"
  t rh settings "https://$SRV_PUB:$ENROL_PORT" "$SRV_PUB"   # the Mac dials the server's public address

  stage "macOS / diagnostics" "curl … | sh: a used code and a wrong-machine code (Diagnostics with your public IP)"
  local used; used=$(jget "$OUT/u2204-script.json" code)
  ( export CURL_CA_BUNDLE="$WORK/ca.pem"; sh -c "curl -fsSL https://$SRV_PUB:$ENROL_PORT/e/$used | sh" ) > "$OUT/mac-used.out" 2>&1 \
    && tfail "macOS used code: exit status 0" || true
  grep -q 'this code was already used' "$OUT/mac-used.out" && tpass "macOS used code: one line says the code was already used" \
    || tfail "macOS used code: no 'already used' line (see $OUT/mac-used.out)"
  t rh diag "$OUT/mac-used.out" "$CALLER_IP" "macOS used code"
  t rh code persistent "Ada's Mac wrong type" windows "$OUT/mac-wrong.json"
  jget "$OUT/mac-wrong.json" command_unix > "$WORK/maccmd"
  # A throwaway HOME: a failing script still makes its key folder, and this Mac may hold a real install.
  mkdir -p "$WORK/mac-home"
  ( export CURL_CA_BUNDLE="$WORK/ca.pem" HOME="$WORK/mac-home"; sh -c "$(cat "$WORK/maccmd")" ) > "$OUT/mac-wrong.out" 2>&1 \
    && tfail "macOS wrong-machine code: exit status 0" || true
  t rh failline "$OUT/mac-wrong.out" "macOS wrong machine type" 3
  t rh diag "$OUT/mac-wrong.out" "$CALLER_IP" "macOS failure"
  t rh enr-state "$(enr_id "$OUT/mac-wrong.json")" open
  [ -e "$WORK/mac-home/Library/LaunchAgents/$MAC_LABEL.plist" ] && tfail "macOS failure left a launchd agent" || tpass "macOS failure installed nothing"

  stage "macOS / script install" "curl … | sh (user scope), then its uninstall"
  if [ -n "$OTHER_INSTALL" ]; then
    tnotrun "macOS script install: this Mac already has a RemoteHound user install ($MAC_LABEL); the script would replace it, so this stage does not run here (run the gate on a Mac without one)"
  else
    t rh code persistent "Ada's Mac script" macos "$OUT/mac-script.json"
    jget "$OUT/mac-script.json" command_unix > "$WORK/maccmd"
    MAC_SCRIPT_INSTALLED=1
    ( export CURL_CA_BUNDLE="$WORK/ca.pem"; sh -c "$(cat "$WORK/maccmd")"; echo "exit status: $?" ) > "$OUT/mac-script.out" 2>&1 || true
    MACS=$(rh wait-used "$(enr_id "$OUT/mac-script.json")" 30) || tfail "macOS script install: device not enrolled"
    grep -Eq 'exit status: (0|3)' "$OUT/mac-script.out" && tpass "macOS script install connected" || tfail "macOS script install: see $OUT/mac-script.out"
    t rh diag "$OUT/mac-script.out" "$CALLER_IP" "macOS script install"
    t rh wait-online "$MACS" true 60
    sh "$MAC_APP_DIR/uninstall.sh" > "$OUT/mac-uninstall.out" 2>&1 || true
    # launchctl bootout returns while the agent is still exiting (launchd shows it "SIGTERMed" for about 0.1 s,
    # seen in gate rh-e2e-20261205-050351): give it 10 s to go before calling anything left behind.
    mac_left=""
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      mac_left=""
      [ -e "$MAC_PLIST" ] && mac_left="$mac_left plist"
      [ -d "$MAC_APP_DIR" ] && mac_left="$mac_left folder"
      launchctl print "gui/$(id -u)/$MAC_LABEL" >/dev/null 2>&1 && mac_left="$mac_left launchd-job"
      [ -z "$mac_left" ] && break
      sleep 1
    done
    if [ -z "$mac_left" ]; then
      tpass "macOS uninstall.sh removed the launchd agent and its folder"; MAC_SCRIPT_INSTALLED=0
    else tfail "macOS uninstall.sh left something behind after 10 s:$mac_left (the cleanup removes it)"; fi
    t rh wait-online "$MACS" false 60
  fi

  stage "macOS / typed ssh + knock" "Typed ssh in ~/.remotehound/<server>-2222: tunnel online, SSH probe, knock one-liner"
  t rh code persistent "Ada's Mac" macos "$OUT/mac-typed.json"
  linux_cmd "$OUT/mac-typed.json" > "$WORK/maccmd"
  ( cd "$WORK" && nohup sh -c "$(cat "$WORK/maccmd")" > "$OUT/mac-typed.out" 2>&1 < /dev/null & )
  MACT=$(rh wait-used "$(enr_id "$OUT/mac-typed.json")" 60) || { tfail "macOS typed ssh: device not enrolled"; cat "$OUT/mac-typed.out"; return; }
  sleep 3
  t rh device "$MACT" --transport ssh-manual --os macos --online true --code-shown "$OUT/mac-typed.out"
  local want=fail; if nc -z -G 3 localhost 22 >/dev/null 2>&1; then want=ok; fi     # Remote Login on this Mac?
  t rh probe "$MACT" ssh "$want"
  t rh knock "$MACT" "Ada's Mac knock" "$WORK/mac-knock.json"
  python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))["commands"]["unix"])' "$WORK/mac-knock.json" > "$WORK/knock-unix"
  sh -c "$(cat "$WORK/knock-unix")" > "$OUT/mac-knock.out" 2>&1 && grep -q "knocked $SRV_PUB" "$OUT/mac-knock.out" \
    && tpass "macOS knock one-liner ran (bash + openssl)" || tfail "macOS knock one-liner: see $OUT/mac-knock.out"
  t rh knock-opened "$(jget "$WORK/mac-knock.json" id)" "$CALLER_IP" 20
  t rh fw-blocked tunnel "$CALLER_IP" no 5          # your address is on the break-glass list
  # End the Mac's part: the session, its folder and the device record (the list must not show this Mac later).
  pkill -f "remotehound/$SRV_PUB-2222/" 2>/dev/null || true
  t rh wait-online "$MACT" false 60
  t rh device-delete "$MACT"
  rm -rf "$MAC_DIR"; if [ "$MAC_RH_HOME_CREATED" = 1 ]; then rmdir "$HOME/.remotehound" 2>/dev/null || true; fi
  [ ! -e "$MAC_DIR" ] && tpass "macOS: the typed enrollment's folder is removed" || tfail "macOS: $MAC_DIR left behind"
}
if [ "$MAC_LEG" = 1 ]; then
  mac_leg
  t rh settings "https://$SERVER_IP:$ENROL_PORT" "$SERVER_IP"
else
  stage "macOS / preflight"; tnotrun "macOS leg: not on a Mac, or RH_E2E_MAC=0 (the run is then not a release gate)"
fi

# ---- host firewall on a real Linux host (rh-firewall, Docker DNAT) ------------------
stage "Firewall / monitor" "Monitor mode: clients that are not allowlisted are listed as would-be-blocked"
# Script installs carry their own knock credential (auto-knock, CLIENT_PROTOCOL
# §11) and knock themselves open. These two devices test the allowlist and the
# manual knock commands, so their auto credentials go first (deleting one closes
# its openings; the watchdog's knocks then open nothing), and both reconnect from
# an address that is not open. Auto-knock itself: Ubuntu 18.04 below.
U22_SVC="systemctl restart remotehound-tunnel"
cat > "$WORK/w11-restart.ps1" <<'EOF'
Stop-ScheduledTask -TaskName 'RemoteHound Tunnel' -ErrorAction SilentlyContinue
Get-Process ssh -ErrorAction SilentlyContinue | Stop-Process -Force
Start-Sleep -Seconds 2
Start-ScheduledTask -TaskName 'RemoteHound Tunnel'
'restarted'
EOF
t rh knock-del-auto "$U22S"
t rh knock-del-auto "$W11S"
lin_root rh-u2204 "$U22_SVC"
win_ps "$WORK/w11-restart.ps1"
t rh fw-blocked tunnel "$U22_IP" yes 60
t rh fw-blocked tunnel "$W11_IP" yes 60
t rh fw-allow "$WIN_IP" tunnel "Ada's Windows Server" - "$WORK/entry-win2019"

stage "Firewall / enforce" "Recreate the helper enforcing; the allowlist and break-glass list carry over"
srv "RH_E2E_MODE=enforce sh ~/dc.sh up -d --no-deps --no-build rh-firewall" > "$OUT/enforce.log" 2>&1 || tfail "could not recreate rh-firewall"
t rh fw-mode enforce 120
srv true && tpass "the suite's own SSH still works (caller on the break-glass list; port 22 is protected)" || tfail "suite SSH lost"

stage "Firewall / Linux client" "Ubuntu 22.04 (script install): dropped, allowlisted, removed, knocked open (bash)"
BEFORE=$(rh fw-packets tunnel)
lin_root rh-u2204 "$U22_SVC"                         # the next connection: dropped
t rh wait-online "$U22S" false 30
t rh stays-offline "$U22S" 45
t rh fw-more tunnel "$BEFORE"
t rh fw-allow "$U22_IP" tunnel "Ubuntu 22.04 script" "$U22S" "$WORK/entry-u22"
lin_root rh-u2204 "$U22_SVC"                         # a restart avoids the watchdog's back-off wait
t rh wait-online "$U22S" true 90
t rh fw-del "$(cat "$WORK/entry-u22")"
lin_root rh-u2204 "$U22_SVC"
t rh wait-online "$U22S" false 30
t rh stays-offline "$U22S" 40
t rh knock "$U22S" "Ubuntu 22.04 knock" "$WORK/u22-knock.json"
python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))["commands"]["unix"])' "$WORK/u22-knock.json" > "$WORK/cmd"
lin_exec rh-u2204 "$WORK/cmd" "$OUT/u2204-knock.out"            # pasted into bash as rhadmin
grep -q "knocked $SERVER_IP" "$OUT/u2204-knock.out" && tpass "Ubuntu 22.04 knock one-liner ran (bash + openssl + /dev/udp)" || tfail "Ubuntu knock: see $OUT/u2204-knock.out"
t rh knock-opened "$(jget "$WORK/u22-knock.json" id)" "$U22_IP" 10
lin_root rh-u2204 "$U22_SVC"
t rh wait-online "$U22S" true 90

stage "Firewall / Windows client" "Windows 11 (script install): dropped, knocked open (PowerShell)"
win_ps "$WORK/w11-restart.ps1"
t rh wait-online "$W11S" false 30
t rh stays-offline "$W11S" 45
t rh knock "$W11S" "Windows 11 knock" "$WORK/w11-knock.json"
python3 -I -c 'import json,sys;print(json.load(open(sys.argv[1]))["commands"]["windows"])' "$WORK/w11-knock.json" > "$WORK/w11-knock.ps1"
win_ps "$WORK/w11-knock.ps1" "$OUT/w11-knock.out"               # the one-liner, pasted into PowerShell as is
grep -q "knocked $SERVER_IP" "$OUT/w11-knock.out" && tpass "Windows 11 knock one-liner ran (PowerShell)" || tfail "Windows knock: see $OUT/w11-knock.out"
t rh knock-opened "$(jget "$WORK/w11-knock.json" id)" "$W11_IP" 10
win_ps "$WORK/w11-restart.ps1"
t rh wait-online "$W11S" true 120

stage "Firewall / routed + blocked paths" "Container traffic out through the host is not filtered; direct traffic is"
srv "sudo docker run --rm --network remotehound_edge --entrypoint nc $GUACD_IMAGE -z -w 5 $U18_IP 22" > "$OUT/egress.out" 2>&1 \
  && tpass "a container reaches $U18_IP:22 through the host (protected port, routed: not filtered)" \
  || tfail "container egress to a protected port was blocked: see $OUT/egress.out"
lin_root rh-u1804 "timeout 8 bash -c '</dev/tcp/$SERVER_IP/22' && echo REACHED || echo DROPPED" "$OUT/u1804-direct.out"
grep -q DROPPED "$OUT/u1804-direct.out" && tpass "Ubuntu 18.04 (not allowlisted) cannot reach the server's SSH (22)" || tfail "Ubuntu 18.04 reached a protected port"
# A machine that cannot knock (its knock packets are dropped on the way out,
# as some networks drop UDP): the install registers, the tunnel never comes up,
# and the script says so in one line.
lin_root rh-u1804 "iptables -I OUTPUT -p udp --dport $KNOCK_FIRST:$KNOCK_LAST -j DROP && echo knock-blocked" "$OUT/u1804-udpdrop.out"
grep -q knock-blocked "$OUT/u1804-udpdrop.out" && tpass "Ubuntu 18.04: outgoing knock packets dropped (iptables)" || tfail "Ubuntu 18.04: could not drop knock packets: see $OUT/u1804-udpdrop.out"
t rh code persistent "Ubuntu 18.04 blocked" linux "$OUT/u1804-blocked.json"
jget "$OUT/u1804-blocked.json" command_unix_system > "$WORK/cmd"
lin_exec rh-u1804 "$WORK/cmd" "$OUT/u1804-blocked.out"
grep -q 'exit status: 2' "$OUT/u1804-blocked.out" && tpass "blocked client's script install: exit status 2 (registered, no tunnel)" || tfail "blocked install: exit status (see $OUT/u1804-blocked.out)"
t rh failline "$OUT/u1804-blocked.out" "Ubuntu 18.04 behind the firewall" 6
grep -q 'timed out or blocked' "$OUT/u1804-blocked.out" && tpass "the failure line says the SSH port was timed out or blocked" || tfail "blocked install: no 'timed out or blocked'"
t rh diag "$OUT/u1804-blocked.out" "$U18_IP" "Ubuntu 18.04 blocked install"
lin_root rh-u1804 "iptables -D OUTPUT -p udp --dport $KNOCK_FIRST:$KNOCK_LAST -j DROP; systemctl stop remotehound-tunnel; echo done" "$OUT/u1804-udpallow.out"
# Auto-knock (ADR-0006, CLIENT_PROTOCOL §11): the same machine, not allowlisted,
# installs again while the firewall enforces; its watchdog knocks with the
# device's own credential and the tunnel comes up with nobody running a command.
t rh code persistent "Ubuntu 18.04 auto-knock" linux "$OUT/u1804-autoknock.json"
jget "$OUT/u1804-autoknock.json" command_unix_system > "$WORK/cmd"
lin_exec rh-u1804 "$WORK/cmd" "$OUT/u1804-autoknock.out"
U18A=$(rh wait-used "$(enr_id "$OUT/u1804-autoknock.json")" 30) || tfail "Ubuntu 18.04 auto-knock: device not enrolled"
grep -Eq 'exit status: (0|3)' "$OUT/u1804-autoknock.out" && tpass "Ubuntu 18.04 behind the enforcing firewall: script install connected (auto-knock)" || tfail "auto-knock install: see $OUT/u1804-autoknock.out"
t rh auto-knock-opened "$U18A" "$U18_IP" 60
t rh wait-online "$U18A" true 90
t rh audit-has firewall.knock_open success

# ---- notifications (only when this build sends e-mail) ------------------------------
stage "Notifications / e-mail" "A new device and a knock opening each send an e-mail (mailpit)"
if srv "sudo docker exec remotehound-remotehound-1 /usr/local/bin/remotehound config-doc" 2>/dev/null | grep -q 'RH_SMTP_HOST'; then
  srv "curl -fsS '$MAILPIT_API/api/v1/messages?limit=200'" > "$OUT/mail.json" 2>/dev/null || echo '{}' > "$OUT/mail.json"
  python3 -I - "$OUT/mail.json" <<'EOF' | tee -a "$OUT/results.txt" > "$WORK/mail.res"
import json, sys
msgs = json.load(open(sys.argv[1])).get("messages") or []
text = [(m.get("Subject", "") + " " + m.get("Snippet", "")).lower() for m in msgs]
for what, words in (("new device", ("ubuntu 22.04 script", "windows 11 script")), ("knock opening", ("knock",))):
    hit = any(any(w in t for w in words) for t in text)
    print(("PASS" if hit else "FAIL") + f" e-mail for a {what} ({len(msgs)} messages in mailpit)")
EOF
  while read -r r _; do if [ "$r" = PASS ]; then record PASS; else record FAIL; FAILS=$((FAILS + 1)); fi; done < "$WORK/mail.res"
else
  echo "notifications: not in this build"; tnotrun "notifications: not in this build (remotehound config-doc lists no RH_SMTP_HOST)"
fi

# ---- browser ----------------------------------------------------------------------
t rh settings "$URL" "$SERVER_IP"
WVM=rh-win2019; WVM_IP=$WIN_IP; WHOST=RHWIN2019
stage "Windows Server 2019 / RDP" "One-time session from an allowlisted address while the firewall enforces"
win_case "Windows 2019 OpenSSH 9.5 one-time" attended "" "for_Windows_9"   # left running for the browser stage
LIVE_RDP=$DEV
t rh svc "$LIVE_RDP" rdp 3389 rhadmin "$WORK/winpass"
t rh probe "$LIVE_RDP" rdp ok
t rh guac "$LIVE_RDP" rdp
t rh audit-has enrollment.redeem success

stage "Browser" "Device pages, probe, Connect RDP/SSH through Guacamole (incl. Windows 11), ended session, walkthrough"
if [ "${RH_E2E_BROWSER:-1}" != 0 ] && [ -d "$REPO/e2e/node_modules/@playwright" ]; then
  t node "$REPO/e2e/azure/browser.mjs" "$URL" "$OUT" "$LIVE_RDP" "$LIVE_SSH" "$ENDED" "$W11S"
  ( cd "$REPO/e2e" && RH_E2E_URL="$URL" RH_E2E_OPERATOR_URL="https://localhost:$OPORT" \
      npx playwright test walk/ --output "$OUT/walk" > "$OUT/walk.log" 2>&1 ) \
    && tpass "walkthrough suite: $(grep -Eo '[0-9]+ passed' "$OUT/walk.log" | tail -1)" \
    || tfail "walkthrough suite: see $OUT/walk.log"
else
  tnotrun "browser stage: RH_E2E_BROWSER=0, or the e2e deps are missing (cd e2e && npm ci)"
fi
win_stop

# ---- summary ----------------------------------------------------------------------
log "Summary ($OUT/results.txt, per stage in $OUT/summary.txt)"
MINS=$(( ($(date +%s) - T0) / 60 ))
{ echo "RemoteHound e2e release gate $RUN_ID — $(git -C "$REPO" rev-parse --short HEAD), $MINS min, region $LOCATION"
  awk -F '\t' '{ if (!($1 in st)) { order[++n] = $1; st[$1] = "PASS" }
                 c[$1]++
                 if ($2 == "FAIL") st[$1] = "FAIL"; else if ($2 == "NOT RUN" && st[$1] != "FAIL") st[$1] = "NOT RUN" }
       END { for (i = 1; i <= n; i++) printf "%-8s %-42s %d checks\n", st[order[i]], order[i], c[order[i]] }' "$OUT/stages.tsv"
} | tee "$OUT/summary.txt"
P=$(grep -c '^PASS' "$OUT/results.txt" || true); F=$(grep -c '^FAIL' "$OUT/results.txt" || true)
echo "$P passed, $F failed"
grep '^FAIL' "$OUT/results.txt" || true
[ "$FAILS" -eq 0 ] && [ "$F" -eq 0 ]
