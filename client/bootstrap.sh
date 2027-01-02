#!/bin/sh
# =============================================================================
#  RemoteHound device bootstrap for Linux and macOS            (Apache-2.0)
#  Client protocol v1 - see docs/specs/CLIENT_PROTOCOL.md in the RemoteHound repo
# =============================================================================
#
#  You were probably asked to run:    curl -sL https://<server>/e/<code> | sh
#  To read this script first, run:    curl -sL https://<server>/e/<code>
#  (Downloading it does not use up the code. Only step 3 below does.)
#
#  WHAT IT DOES
#   1. Checks this computer: OS, whether you are root, and which remote-access
#      services already listen on localhost (SSH 22, RDP 3389, VNC 5900).
#   2. Makes a new SSH key pair for this device (ed25519). The private key
#      never leaves this computer and is never printed or logged.
#   3. Sends the PUBLIC key, the one-time code, the hostname, the OS and the
#      service list to your RemoteHound server. The server answers with this
#      device's id and the server's host key, which is pinned.
#   4. Turns on built-in services where it can (root only): Remote Login/sshd;
#      on macOS it opens the Sharing settings so you can switch on Screen
#      Sharing; on Linux with GNOME (as your user) GNOME Remote Desktop.
#      It never installs packages and never opens a firewall port: all access
#      goes through the outbound tunnel below.
#   5. Writes a small watchdog script (tunnel.sh) and a service entry that
#      keeps ONE outbound `ssh -R` connection to the server running, and
#      starts it. The server can then reach only the forwarded local ports.
#   6. Waits until the server sees the tunnel and prints "Connected".
#
#  WHAT IT WRITES (nothing else on the system is changed)
#   Linux, root   /etc/remotehound/
#                 /etc/systemd/system/remotehound-tunnel.service
#   Linux, user   ~/.config/remotehound/
#                 ~/.config/systemd/user/remotehound-tunnel.service
#   macOS, root   /Library/Application Support/RemoteHound/
#                 /Library/LaunchDaemons/net.remotehound.tunnel.plist
#   macOS, user   ~/Library/Application Support/RemoteHound/
#                 ~/Library/LaunchAgents/net.remotehound.tunnel.plist
#   The folder holds: id_ed25519 (+ .pub), known_hosts, device.conf,
#   tunnel.sh, knock.sh, tunnel.log, state, uninstall.sh, and remotehound-tasks
#   with tasks.conf (device tasks; see below); and knock.conf when the
#   server's host firewall uses knocking: this device's own knock secret
#   (private like the key), so the tunnel can let itself back in when this
#   computer's public address changes.
#
#  DEVICE TASKS (off unless you turn them on)
#   RemoteHound can run maintenance tasks (OS updates, power settings, ...)
#   on this computer only if root here allows it. To allow the built-in tasks
#   at enrollment, run the script as root with:  | sudo sh -s -- --tasks=catalog
#   (--tasks=custom also allows scripts written by your RemoteHound admins).
#   Later, as root:  sh "<folder>/remotehound-tasks" enable catalog | disable
#   The built-in tasks include new versions of this client, but only ones signed
#   with a key in "<folder>/update-keys". The server does not have the private
#   key and cannot change that file. To refuse them and keep the other tasks, as
#   root:  sh "<folder>/remotehound-tasks" updates off
#
#  PASSKEY SIGN-IN OVER SSH (off unless you turn it on)
#   RemoteHound can open a terminal here as ONE account without its password,
#   after the person helping you confirmed with a passkey, only if root here
#   allows it. To allow it for the account ada at enrollment, run as root with:
#      | sudo sh -s -- --ssh-login=ada
#   It adds one marked line to that account's ~/.ssh/authorized_keys. Later, as
#   root:  sh "<folder>/remotehound-login" enable ada | disable | status
#   (The folder then also holds login.conf.) Never for root itself.
#
#  MORE SERVICES (none unless you add them)
#   Besides SSH, Screen Sharing / VNC and RDP on this computer, root here can let
#   RemoteHound reach up to 16 more (SSH, RDP, VNC or a web page): another port
#   here, or a machine on this computer's own network (private addresses only;
#   web pages never at 169.254.x, where cloud metadata answers). Each one waits until a
#   person approves it in the RemoteHound console. As root:
#      sh "<folder>/remotehound-services" add rdp 192.168.1.20:3389 | remove 10000 | list
#   A web page can get public links (no sign-in) only if root here allows it:
#      sh "<folder>/remotehound-services" add https localhost:8443 --public
#      sh "<folder>/remotehound-services" public 10000 on | off
#   (The folder then also holds services.conf.) System-wide installs only.
#
#  HOW TO UNDO
#   sh "<folder>/uninstall.sh"      (prefix with sudo if you installed with sudo)
#   It stops the tunnel, removes the service entry and the passkey sign-in line,
#   and deletes the folder.
#   It leaves sshd / Remote Login / Screen Sharing as they are, because you
#   may rely on them; turn those off yourself if you want.
#
#  Running it again with a new code is safe: the folder is reused, a fresh key
#  is made and the service entry is replaced. If enrollment fails, an existing
#  working connection is left untouched.
#
#  Exit status: 0 connected, 1 error, 2 enrolled but not online within 60 s
#  (the watchdog keeps retrying in the background), 3 connected but nothing to
#  reach (a Mac with Screen Sharing and Remote Login both off).
#
#  WHAT YOU SEE
#   After step 1 a short "Diagnostics" block: this computer's name and OS, its
#   public IP address as the server saw it, the server and SSH tunnel address,
#   the script and ssh versions and the install type. If anything fails, one
#   line says which step failed, why and what to do ("Fix: ..."), followed by
#   the same block, so whoever helps you can read it off your screen. It never
#   shows the code or any key.
# =============================================================================

# Everything lives in functions and runs from the last line, so a download
# that is cut short cannot run half a script.

set -eu
umask 077                      # every file and folder we create is private
LC_ALL=C; export LC_ALL        # predictable tr/sed/awk/grep behavior

# ---- filled in by the server when it hands out this script -----------------
RH_BASE_URL='__RH_BASE_URL__'
RH_CODE='__RH_CODE__'
# For the diagnostics block only (checked below, never used in a command): the
# address this computer fetched the script from, as the server saw it, and the
# server's SSH tunnel address from its settings. Empty if the server did not know.
RH_SEEN_IP='__RH_SEEN_IP__'
RH_SSH_ADDR='__RH_SSH_ADDR__'
# ---- filled in only for the install script a typed device fetches over SSH --
# (`ssh … <device>+install@<server> install v1 | sudo sh`, protocol section 10).
# Adopt mode: no code and no HTTPS; it reuses the key and the server key pin
# the typed ssh command made in ~/.remotehound/<server>-<port>/.
RH_ADOPT_ID='__RH_ADOPT_ID__'
RH_ADOPT_HOST='__RH_ADOPT_HOST__'
RH_ADOPT_PORT='__RH_ADOPT_PORT__'
RH_ADOPT_KH='__RH_ADOPT_KH__'
RH_ADOPT_FWD='__RH_ADOPT_FWD__'
RH_ADOPT_KEY='__RH_ADOPT_KEY__'
# 1: reinstall in place (protocol section 10a). The device's existing key, in
# the install folder, stays its key; nothing is bound, only rewritten.
RH_ADOPT_REINSTALL='__RH_ADOPT_REINSTALL__'
# (reinstall only) the public key the server knows this device by: the key found here must be it.
RH_ADOPT_PUB='__RH_ADOPT_PUB__'
# ---- this device's own knock credential (protocol section 11) ---------------
# Filled only in the install script of section 10 (empty: the server's firewall
# does not use knocking). A downloaded script gets it in the stage 3 answer.
RH_KNOCK_ID='__RH_KNOCK_ID__'
RH_KNOCK_SECRET='__RH_KNOCK_SECRET__'
RH_KNOCK_BASE='__RH_KNOCK_BASE__'
RH_KNOCK_RANGE='__RH_KNOCK_RANGE__'
RH_KNOCK_HOST='__RH_KNOCK_HOST__'
# ---- filled in (with 1) only for the client update a device runs as a task ---
# (`client.update`, protocol section 12): rewrites the scripts in the existing
# system install and restarts the tunnel; no code, no HTTPS, nothing else.
RH_UPDATE='__RH_UPDATE__'
# ---- the public keys that may sign new client versions (section 12.12) -------
# 0 to 4, separated by spaces. Written when this script is run by a person with
# root (enrollment, reinstall): no update or task ever takes keys from the server.
RH_UPDATE_KEYS='__RH_UPDATE_KEYS__'
# -----------------------------------------------------------------------------
RH_ADOPT=0; RH_KEYFILE=id_ed25519        # adopt mode may use id_rsa (older Macs)
RH_TASKS_LEVEL=off; RH_TASKS_SET=0       # --tasks=off|catalog|custom (protocol section 12)
RH_SIGNED=0                              # --signed-update (the runner only, section 12.12)
RH_LOGIN_ACCT=""                         # --ssh-login=<account> (protocol section 13)
RH_CLIENT_VERSION=18                     # 2: the watchdog knocks by itself (section 11); system.inventory (ADR-0010)
                                         # 3: software.install from the package allowlist (section 12.8)
                                         # 4: logs.errors, the error log summarised here (section 12.11)
                                         # 5: the runner lock no longer relies on mkdir (section 12.5)
                                         # 6: passkey sign-in over SSH, remotehound-login (section 13)
                                         # 7: signed client versions at level catalog (section 12.12)
                                         # 8: the first signed version; otherwise the same as 7
                                         # 9: product= and serial= on the agent line (section 4)
                                         # 10: security.posture, what the machine's own protection knows (section 12.13)
                                         # 11: posture names a journal it could not read and a ClamAV with no readable
                                         #     log; encryption is the root device's; clamd/firewalld errors are unknown
                                         # 12: this script can reinstall in place (section 10a); the installed files are those of 11
                                         # 13: more services, remotehound-services (section 14)
                                         # 14: added services of kind http and https (web pages, section 14)
                                         # 15: root may allow public links for a web page (--public, svc= :public, section 14)
                                         # 16: uninstall failures, stale locks, key swap
                                         # 17: os.patch on macOS installs updates by name, never a newer major macOS
                                         # 18: security.scan, a security scan at level 1, 2 or 3 (section 12.15)
RH_LABEL=net.remotehound.tunnel          # launchd label
RH_UNIT=remotehound-tunnel.service       # systemd unit name
RH_TEST=${RH_TEST_MODE:-0}               # 1 only under client/test/run.sh
RH_TMP=""; RH_NEWKEY=""; RH_ENABLE=""; RH_NOTES=""; RH_SERVICES=""
RH_MAC_MAJOR=99; RH_SHARING="System Settings > General > Sharing"   # older Macs: set in stage 1
# Diagnostics: each is set once it is known (and validated), "" until then.
RH_STAGE=0; RH_STAGE_NAME="starting"; RH_HOSTNAME=""; RH_OS_LABEL=""; RH_ROOT=""; RH_SSH_VER=""
RH_DIAG_URL=""; RH_DIAG_IP=""; RH_DIAG_SSH=""; RH_WHY=""; RH_FIX=""

# ---- output -----------------------------------------------------------------
step() {
  RH_STAGE=$1
  case $1 in
    1) RH_STAGE_NAME="checking this computer" ;;   2) RH_STAGE_NAME="creating the key" ;;
    3) RH_STAGE_NAME="registering" ;;              4) RH_STAGE_NAME="turning on services" ;;
    5) RH_STAGE_NAME="installing the tunnel" ;;    *) RH_STAGE_NAME="connecting the tunnel" ;;
  esac
  printf '\n[%s/6] %s\n' "$1" "$2"
}
ok()   { printf '  \342\234\223 %s\n' "$*"; }          # ✓
warn() { printf '  ! %s\n' "$*"; }
info() { printf '    %s\n' "$*"; }
note() { RH_NOTES="$RH_NOTES$*
"; }                                                     # shown in step 4

# rh_diag: the diagnostics block (protocol section 1a). Printed after stage 1
# and again after every failure, so whoever helps can see what happened.
# Every value in it was validated or charset-limited; no code, no key.
rh_diag() {
  case $RH_ROOT in
    1) rh_inst="system-wide (running as root)" ;;
    0) rh_inst="this user only (not root; '| sudo sh' installs system-wide)" ;;
    *) rh_inst="not checked yet" ;;
  esac
  if [ -n "$RH_DIAG_IP" ]; then rh_ipt="$RH_DIAG_IP (as the server sees it)"
  elif [ "$RH_ADOPT" = 1 ]; then rh_ipt="not known (installing over SSH)"
  else rh_ipt="not known"; fi
  printf '\n  Diagnostics (read these out to the person helping you):\n'
  printf '    Computer:    %s\n' "${RH_HOSTNAME:-not checked yet}${RH_OS_LABEL:+, $RH_OS_LABEL}"
  printf '    Public IP:   %s\n' "$rh_ipt"
  printf '    Server:      %s\n' "${RH_DIAG_URL:-not set (this script did not come from a RemoteHound server)}"
  printf '    SSH tunnel:  %s\n' "${RH_DIAG_SSH:-not known yet}"
  printf '    Client:      RemoteHound script v%s%s\n' "$RH_CLIENT_VERSION" "${RH_SSH_VER:+, $RH_SSH_VER}"
  printf '    Install:     %s\n' "$rh_inst"
}

# rh_fail STATUS MESSAGE: one line saying which step failed, why and the fix,
# then the diagnostics block; exits STATUS.
rh_fail() {
  rh_st=$1; shift
  if [ "$RH_STAGE" -ge 1 ]; then rh_where="Step $RH_STAGE of 6 ($RH_STAGE_NAME) failed: "
  else rh_where="Could not start: "; fi
  printf '\n  \342\234\227 %s\n' "$rh_where$*" >&2      # ✗
  rh_diag >&2
  exit "$rh_st"
}
die() { rh_fail 1 "$*"; }

# ---- small helpers ----------------------------------------------------------
have() { command -v "$1" >/dev/null 2>&1; }

# rh_match REGEX VALUE: VALUE is one line and matches the extended regex.
rh_match() {
  case $2 in *'
'*) return 1 ;; esac
  printf '%s\n' "$2" | grep -Eq "$1"
}

# rh_valid_ip VALUE: an IPv4 or IPv6 literal's characters only (the server sends
# a canonical address; this is the allow-list before it is printed).
rh_valid_ip() {
  rh_match '^([0-9]{1,3}(\.[0-9]{1,3}){3}|[0-9a-fA-F:.]{2,45})$' "$1" && case $1 in *:*|*.*) true ;; *) false ;; esac
}

# rh_clean VALUE ALLOWED_CHARS MAXLEN: drop every character not in the set.
rh_clean() { printf '%s' "$1" | tr -cd "$2" | cut -c "1-$3"; }

# rh_json_str VALUE: a JSON string literal (control chars dropped, \ and " escaped).
rh_json_str() {
  printf '"%s"' "$(printf '%s' "$1" | tr -d '\000-\037\177' | sed 's/\\/\\\\/g; s/"/\\"/g')"
}

# rh_json_flatten < json > kv: turns a JSON document into "path=value" lines,
# e.g. data.device_id=dev_x and data.forwards.0=22:localhost:22. A small
# recursive-descent parser in POSIX awk: no eval, no python (on macOS python3
# may only be an installer stub). Control characters are removed from values.
rh_json_flatten() {
  awk '
  function ws() { while (pos <= n && index(" \t\r\n", substr(s, pos, 1)) > 0) pos++ }
  function str(   c, out) {
    out = ""; pos++
    while (pos <= n) {
      c = substr(s, pos, 1)
      if (c == "\"") { pos++; return out }
      if (c == "\\") {
        pos++; c = substr(s, pos, 1)
        if (c == "u") { c = "?"; pos += 4 }
        else if (c == "n" || c == "r" || c == "t" || c == "b" || c == "f") c = " "
      }
      out = out c; pos++
    }
    bad = 1; return out
  }
  function val(path,   c, cl, d, k, i, start) {
    if (bad || depth > 20) { bad = 1; return }
    ws(); c = substr(s, pos, 1)
    if (c == "{" || c == "[") {
      cl = (c == "{") ? "}" : "]"
      depth++; pos++; ws(); i = 0
      if (substr(s, pos, 1) == cl) { pos++; depth--; return }
      while (!bad) {
        ws()
        if (c == "{") {
          if (substr(s, pos, 1) != "\"") { bad = 1; return }
          k = str(); ws()
          if (substr(s, pos, 1) != ":") { bad = 1; return }
          pos++
          val((path == "") ? k : (path "." k))
        } else {
          val((path == "") ? i : (path "." i)); i++
        }
        ws(); d = substr(s, pos, 1); pos++
        if (d == cl) { depth--; return }
        if (d != ",") { bad = 1; return }
      }
      return
    }
    if (c == "\"") { print path "=" str(); return }
    start = pos
    while (pos <= n && index("+-.0123456789abcdefghijklmnopqrstuvwxyzE", substr(s, pos, 1)) > 0) pos++
    if (pos == start) { bad = 1; return }
    print path "=" substr(s, start, pos - start)
  }
  { s = s $0 "\n" }
  END { n = length(s); pos = 1; depth = 0; bad = 0; val(""); if (bad) exit 2 }
  ' | tr -d '\000-\011\013-\037\177'
}

# rh_jget KEY: value of KEY from the last flattened response ($RH_KV).
rh_jget() { awk -v k="$1" 'index($0, k "=") == 1 { print substr($0, length(k) + 2); exit }' "$RH_KV"; }

# rh_http METHOD URL BODYFILE-or-"" OUTFILE: sets RH_STATUS ("000" = no answer).
rh_http() {
  : >"$4"
  if [ "$RH_HTTP" = curl ]; then
    if [ -n "$3" ]; then
      RH_STATUS=$(curl -sS --connect-timeout 15 --max-time 30 -o "$4" -w '%{http_code}' \
        -A "RemoteHound-bootstrap/$RH_CLIENT_VERSION" -H 'Accept: application/json' \
        -H 'Content-Type: application/json' -X "$1" --data-binary "@$3" "$2") || RH_STATUS=000
    else
      RH_STATUS=$(curl -sS --connect-timeout 15 --max-time 30 -o "$4" -w '%{http_code}' \
        -A "RemoteHound-bootstrap/$RH_CLIENT_VERSION" -H 'Accept: application/json' \
        -X "$1" "$2") || RH_STATUS=000
    fi
  else
    # wget: -S prints the response headers on stderr; --content-on-error keeps
    # the problem+json body of 4xx answers (GNU wget >= 1.14).
    if [ -n "$3" ]; then
      wget -q -S -T 30 -O "$4" --content-on-error --header='Content-Type: application/json' \
        --post-file="$3" "$2" 2>"$RH_TMP/wget.hdr" || :
    else
      wget -q -S -T 30 -O "$4" --content-on-error "$2" 2>"$RH_TMP/wget.hdr" || :
    fi
    RH_STATUS=$(awk '$1 ~ /^HTTP\// { c = $2 } END { print (c == "" ? "000" : c) }' "$RH_TMP/wget.hdr")
  fi
  case $RH_STATUS in [0-9][0-9][0-9]) ;; *) RH_STATUS=000 ;; esac
}

# rh_port_open PORT: 0 = something listens on 127.0.0.1:PORT, 1 = nothing,
# 2 = cannot tell. POSIX sh has no sockets, so: `nc -z` if present (BSD, OpenBSD,
# ncat and busybox nc all accept -z -w), else bash's /dev/tcp if bash exists,
# else 2 and the caller falls back to "is the matching daemon enabled?".
rh_port_open() {
  if have nc; then
    nc -z -w 1 127.0.0.1 "$1" </dev/null >/dev/null 2>&1 && return 0
    return 1
  fi
  if have bash; then
    bash -c 'exec 3<>"/dev/tcp/127.0.0.1/$1"' rh "$1" </dev/null >/dev/null 2>&1 && return 0
    return 1
  fi
  return 2
}

# Fallback for rh_port_open = 2: assume the service is there if its daemon runs.
rh_sd_active() { have systemctl && systemctl is-active --quiet "$1" 2>/dev/null; }
rh_daemon_enabled() {
  case $RH_OS:$1 in
    linux:ssh) rh_sd_active ssh || rh_sd_active sshd ;;
    linux:rdp) rh_sd_active xrdp || rh_sd_active gnome-remote-desktop ;;
    macos:ssh) launchctl print system/com.openssh.sshd >/dev/null 2>&1 ;;
    macos:vnc) launchctl print system/com.apple.screensharing >/dev/null 2>&1 ;;
    *) return 1 ;;
  esac
}

rh_add_service() {
  case " $RH_SERVICES " in *" $1 "*) ;; *) RH_SERVICES="${RH_SERVICES:+$RH_SERVICES }$1" ;; esac
}

rh_knock_off() { RH_KNOCK_ID=""; RH_KNOCK_SECRET=""; RH_KNOCK_BASE=""; RH_KNOCK_RANGE=""; RH_KNOCK_HOST=""; }

# rh_knock_check: keeps the knock credential only if every value passes its
# allow-list and it knocks at the host the tunnel dials; otherwise there is
# none (enrollment goes on: the device just does not knock by itself). An
# unfilled placeholder or a missing field (older server) means none. The
# secret is never printed.
rh_knock_check() {
  case $RH_KNOCK_ID$RH_KNOCK_SECRET$RH_KNOCK_BASE$RH_KNOCK_RANGE$RH_KNOCK_HOST in
    *__RH_*) rh_knock_off; return 0 ;;
  esac
  if [ -z "$RH_KNOCK_ID$RH_KNOCK_SECRET$RH_KNOCK_BASE$RH_KNOCK_RANGE$RH_KNOCK_HOST" ]; then return 0; fi
  if rh_match '^kn_[a-z0-9]{8,32}$' "$RH_KNOCK_ID" && rh_match '^[0-9a-f]{64}$' "$RH_KNOCK_SECRET" \
     && rh_match '^[1-9][0-9]{0,4}$' "$RH_KNOCK_BASE" && rh_match '^[1-9][0-9]{1,3}$' "$RH_KNOCK_RANGE" \
     && [ "$RH_KNOCK_RANGE" -ge 64 ] && [ "$RH_KNOCK_RANGE" -le 4096 ] \
     && [ $((RH_KNOCK_BASE + RH_KNOCK_RANGE - 1)) -le 65535 ] && [ "$RH_KNOCK_HOST" = "$RH_SSH_HOST" ]; then
    return 0
  fi
  warn "The server sent an unusable knock credential; this device will not knock by itself"
  rh_knock_off
}

# rh_proc_is PID NAME: is PID a process with NAME in its command line? /proc where
# there is one: BusyBox's ps has no -p, and minimal systems have no ps.
rh_proc_is() {
  case $1 in ''|*[!0-9]*) return 1 ;; esac
  if [ -r "/proc/$1/cmdline" ]; then tr '\000' ' ' <"/proc/$1/cmdline" 2>/dev/null | grep -q "$2"
  else ps -p "$1" -o args= 2>/dev/null | grep -q "$2"; fi
}
# Stops a watchdog started without a service manager (nohup fallback).
rh_kill_pidfile() {
  rh_pid=$(cat "$1" 2>/dev/null || :)
  rh_proc_is "$rh_pid" 'tunnel\.sh' || return 0
  kill "$rh_pid" 2>/dev/null || :
  rh_kw=0                                  # it deletes its files as it ends: not those of the next one
  while [ "$rh_kw" -lt 10 ] && rh_proc_is "$rh_pid" 'tunnel\.sh'; do sleep 1; rh_kw=$((rh_kw + 1)); done
  if rh_proc_is "$rh_pid" 'tunnel\.sh'; then kill -9 "$rh_pid" 2>/dev/null || :; fi
}

rh_cleanup() {
  if [ -n "$RH_NEWKEY" ]; then rm -f "$RH_NEWKEY" "$RH_NEWKEY.pub"; fi   # enrollment did not finish
  if [ -n "$RH_TMP" ]; then rm -rf "$RH_TMP"; fi
}

# =============================================================================
#  Stage 1: what is this computer?
# =============================================================================
stage1() {
  step 1 "Checking this computer"
  case $(uname -s) in
    Linux)  RH_OS=linux ;;
    Darwin) RH_OS=macos ;;
    *) die "This script is for Linux and macOS. On Windows use the PowerShell command instead." ;;
  esac
  for rh_tool in ssh ssh-keygen; do
    have "$rh_tool" || die "'$rh_tool' was not found. Fix: install the OpenSSH client (e.g. 'sudo apt install openssh-client' or 'sudo dnf install openssh-clients') and run the command again."
  done
  # e.g. "OpenSSH_9.6p1" (OS X 10.9: "OpenSSH_6.2p2"), for the diagnostics block
  RH_SSH_VER=$(rh_clean "$(ssh -V 2>&1 </dev/null | head -n 1 | cut -d, -f1)" 'A-Za-z0-9._ -' 40)
  if [ "$RH_ADOPT" = 1 ]; then RH_HTTP=none                              # adopt mode makes no web request
  elif have curl && [ "${RH_TEST_NO_CURL:-0}" != 1 ]; then RH_HTTP=curl     # (the override is for tests)
  elif have wget; then RH_HTTP=wget
  else die "Neither curl nor wget was found. Fix: install curl and run the command again."; fi
  if [ "$(id -u)" -eq 0 ]; then RH_ROOT=1; else RH_ROOT=0; fi

  # Hostname: only [A-Za-z0-9._-], at most 64 characters.
  if [ "$RH_TEST" = 1 ] && [ -n "${RH_TEST_HOSTNAME+x}" ]; then rh_h=$RH_TEST_HOSTNAME
  elif [ "$RH_OS" = macos ]; then rh_h=$(scutil --get LocalHostName 2>/dev/null || hostname 2>/dev/null || uname -n)
  else rh_h=$(hostname 2>/dev/null || uname -n); fi
  RH_HOSTNAME=$(rh_clean "$rh_h" 'A-Za-z0-9._-' 64)
  [ -n "$RH_HOSTNAME" ] || RH_HOSTNAME=device

  if [ "$RH_OS" = macos ]; then
    rh_v=$(sw_vers -productVersion 2>/dev/null || :); rh_pretty="macOS $rh_v"
    # Before macOS 13 the Sharing pane lives in System Preferences.
    case ${rh_v%%.*} in ''|*[!0-9]*) ;; *) RH_MAC_MAJOR=${rh_v%%.*} ;; esac
    if [ "$RH_MAC_MAJOR" -lt 13 ]; then RH_SHARING="System Preferences > Sharing"; fi
  else
    rh_v=$(awk -F= '$1 == "ID" { id = $2 } $1 == "VERSION_ID" { v = $2 }
      END { gsub(/"/, "", id); gsub(/"/, "", v); print id " " v }' /etc/os-release 2>/dev/null || :)
    rh_pretty="Linux $rh_v"
  fi
  RH_OS_VERSION=$(rh_clean "$rh_v" 'A-Za-z0-9._ -' 128)
  if [ "$RH_OS" = macos ]; then RH_OS_LABEL="macOS $RH_OS_VERSION"; else RH_OS_LABEL="Linux $RH_OS_VERSION"; fi
  ok "$rh_pretty, hostname $RH_HOSTNAME"

  # Where to install, and which service manager keeps the tunnel running.
  if [ "$RH_TEST" = 1 ]; then
    [ -n "${RH_TEST_DIR:-}" ] || die "RH_TEST_DIR must be set in test mode"
    RH_DIR="$RH_TEST_DIR/remotehound"; RH_SUP="test"
  elif [ "$RH_OS" = linux ]; then
    if [ "$RH_ROOT" = 1 ]; then
      RH_DIR=/etc/remotehound
      if [ -d /run/systemd/system ] && have systemctl; then RH_SUP=systemd-system; else RH_SUP="nohup"; fi
    else
      RH_DIR="${HOME:?}/.config/remotehound"
      if have systemctl && systemctl --user show-environment >/dev/null 2>&1; then RH_SUP=systemd-user; else RH_SUP="nohup"; fi
    fi
  else
    if [ "$RH_ROOT" = 1 ]; then RH_DIR="/Library/Application Support/RemoteHound"; RH_SUP=launchd-daemon
    else RH_DIR="${HOME:?}/Library/Application Support/RemoteHound"; RH_SUP=launchd-agent; fi
  fi
  if [ "$RH_ROOT" = 1 ]; then
    ok "Running as root: installing system-wide (the tunnel starts at boot)"
  else
    warn "Not running as root: installing for your user only. For a system-wide"
    info "install that also runs before anyone logs in, use '| sudo sh' instead."
  fi
  # Device tasks need the runner as root (tests: RH_TEST_ROOT=1 acts as root here).
  rh_troot=$RH_ROOT
  if [ "$RH_TEST" = 1 ] && [ "${RH_TEST_ROOT:-0}" = 1 ]; then rh_troot=1; fi
  if [ "$RH_TASKS_LEVEL" != off ] && [ "$rh_troot" != 1 ]; then
    warn "--tasks=$RH_TASKS_LEVEL needs a system-wide install (root): device tasks stay off."
    RH_TASKS_LEVEL=off
  fi
  case $RH_TASKS_LEVEL in
    off) if [ "$RH_TASKS_SET" = 1 ]; then ok "Device tasks: off"; fi ;;
    catalog)
      ok "Device tasks: catalog (RemoteHound may run the built-in maintenance tasks as root)"
      case $RH_UPDATE_KEYS in ''|*__RH_*) ;; *) info "and new versions of this client that are signed (as root: remotehound-tasks updates off)" ;; esac ;;
    custom) ok "Device tasks: custom (built-in tasks and admin-written scripts, as root)" ;;
  esac
  # Passkey sign-in: wrong accounts are refused now, before anything changes;
  # remotehound-login checks again, and the SSH server's settings, in stage 6.
  if [ -n "$RH_LOGIN_ACCT" ]; then
    case $rh_troot:$RH_CODE in
      1:rhp_*) warn "--ssh-login does not work with a provisioning code: passkey sign-in stays off."; RH_LOGIN_ACCT="" ;;
      1:*)
        rh_lu=$(id -u "$RH_LOGIN_ACCT" 2>/dev/null) || die "There is no account '$RH_LOGIN_ACCT' on this computer. Fix: use an existing account in --ssh-login=, or leave it out."
        [ "$rh_lu" != 0 ] || die "--ssh-login cannot be used for $RH_LOGIN_ACCT: it has user ID 0, like root. Fix: use an ordinary account."
        ok "Passkey sign-in: for $RH_LOGIN_ACCT, turned on once this computer is connected" ;;
      *) warn "--ssh-login needs a system-wide install (root): passkey sign-in stays off."; RH_LOGIN_ACCT="" ;;
    esac
  fi

  # Reinstall: the services the server already has for this device; nothing is
  # looked for or turned on (exact matches: the values are checked in stage 3).
  if [ "$RH_ADOPT_REINSTALL" = 1 ]; then
    for rh_s in ssh:22 rdp:3389 vnc:5900; do
      rh_port=${rh_s#*:}
      case " $RH_ADOPT_FWD " in *" $rh_port:localhost:$rh_port "*) rh_add_service "$rh_s" ;; esac
    done
    ok "Services stay as they are"
    return 0
  fi

  # Which services are listening already? (localhost only, 1 s timeout)
  if [ "$RH_TEST" = 1 ] && [ -n "${RH_TEST_SERVICES:-}" ]; then
    for rh_s in $RH_TEST_SERVICES; do
      rh_match '^(ssh|rdp|vnc):[0-9]{1,5}$' "$rh_s" || die "bad RH_TEST_SERVICES entry"
      rh_add_service "$rh_s"
    done
    ok "Services (test override): $RH_SERVICES"
    return 0
  fi
  for rh_s in ssh:22 rdp:3389 vnc:5900; do
    rh_kind=${rh_s%%:*}; rh_port=${rh_s#*:}; rh_rc=0
    rh_port_open "$rh_port" || rh_rc=$?
    if [ "$rh_rc" -eq 0 ]; then
      ok "$(echo "$rh_kind" | tr a-z A-Z) is listening on port $rh_port"; rh_add_service "$rh_s"
    elif [ "$rh_rc" -eq 2 ] && rh_daemon_enabled "$rh_kind"; then
      ok "$(echo "$rh_kind" | tr a-z A-Z) service is enabled (no nc/bash to test the port)"; rh_add_service "$rh_s"
    fi
  done

  # Plan stage 4 now, so that services it will turn on are part of the
  # registration in stage 3 (the protocol includes them even if not yet up).
  case " $RH_SERVICES " in *" ssh:22 "*) ;; *)
    if [ "$RH_OS" = linux ] && [ "$RH_ROOT" = 1 ]; then
      rh_unit=""
      for rh_u in ssh sshd; do
        if have systemctl && systemctl cat "$rh_u.service" >/dev/null 2>&1; then rh_unit=$rh_u; break; fi
      done
      if [ -n "$rh_unit" ]; then RH_ENABLE="$RH_ENABLE sshd:$rh_unit"; rh_add_service ssh:22
      else note "No SSH server is installed (package openssh-server). This script never installs packages."; fi
    elif [ "$RH_OS" = linux ]; then
      note "The SSH server is off. Turning it on needs root: sudo systemctl enable --now ssh"
    elif [ "$RH_ROOT" = 1 ]; then
      RH_ENABLE="$RH_ENABLE mac-ssh"; rh_add_service ssh:22
    else
      note "Remote Login (SSH) is off. Turning it on needs an admin: $RH_SHARING >"
      note "  Remote Login, or run the command again with '| sudo sh'."
    fi ;;
  esac
  if [ "$RH_OS" = linux ]; then
    case " $RH_SERVICES " in *" rdp:3389 "*) ;; *)
      if have grdctl && [ "$RH_ROOT" = 0 ]; then
        RH_ENABLE="$RH_ENABLE grd"; rh_add_service rdp:3389
      elif have grdctl; then
        note "GNOME Remote Desktop is set up per user. As your desktop user run:"
        note "  grdctl rdp enable && grdctl rdp set-credentials <user> <password>"
      elif have krdpserver || [ "${XDG_CURRENT_DESKTOP:-}" = KDE ]; then
        note "KDE: turn on remote desktop in System Settings > Remote Desktop (krdp)."
      fi ;;
    esac
  else
    case " $RH_SERVICES " in *" vnc:5900 "*) ;; *)
      if [ -z "${SSH_CONNECTION:-}" ]; then RH_ENABLE="$RH_ENABLE mac-screen"; rh_add_service vnc:5900
      else note "Screen Sharing is off. Turn it on at the Mac: $RH_SHARING > Screen Sharing."; fi ;;
    esac
  fi
  if [ -z "$RH_SERVICES" ]; then
    rh_add_service ssh:22
    warn "No remote-access service found; registering SSH (22) so the operator can add more later"
  fi
}

# =============================================================================
#  Stage 2: a fresh key pair. It is written as id_ed25519.new and only
#  replaces the current key after the server accepted it (stage 5).
# =============================================================================
stage2() {
  if [ "$RH_ADOPT" = 1 ]; then stage2_adopt; return; fi
  step 2 "Creating this device's key"
  mkdir -p "$RH_DIR" && chmod 700 "$RH_DIR" || die "Could not create $RH_DIR. Fix: run the command again with '| sudo sh' (an administrator's password), or free some disk space."
  RH_NEWKEY="$RH_DIR/id_ed25519.new"
  rm -f "$RH_NEWKEY" "$RH_NEWKEY.pub"
  ssh-keygen -q -t ed25519 -N '' -C remotehound -f "$RH_NEWKEY" </dev/null >/dev/null 2>&1 \
    || die "ssh-keygen could not create a key in $RH_DIR"
  RH_PUBKEY=$(cat "$RH_NEWKEY.pub")
  rh_match '^ssh-ed25519 [A-Za-z0-9+/]+=*( [A-Za-z0-9@._-]*)?$' "$RH_PUBKEY" || die "ssh-keygen wrote an unexpected public key"
  RH_FPR=$(ssh-keygen -l -f "$RH_NEWKEY.pub" 2>/dev/null | awk '{ print $2 }')
  rh_match '^SHA256:[A-Za-z0-9+/]+=*$' "$RH_FPR" || die "Could not read the key fingerprint (OpenSSH 6.8 or newer is needed)"
  ok "New ed25519 key $RH_FPR (the private key stays on this computer)"
}

# rh_user_home USER: USER's home folder ("" if unknown). dscl prints a value
# with spaces on the next line ("NFSHomeDirectory:\n /Users/a b").
rh_user_home() {
  rh_match '^[A-Za-z_][A-Za-z0-9_.-]{0,31}$' "$1" || return 0
  case $RH_OS in
    macos) dscl . -read "/Users/$1" NFSHomeDirectory 2>/dev/null | awk '
             NR == 1 && sub(/^NFSHomeDirectory: /, "") { print; exit }
             NR == 2 { sub(/^ +/, ""); print; exit }' ;;
    *)     getent passwd "$1" 2>/dev/null | cut -d: -f6 ;;
  esac
}

# Adopt mode: a FRESH key, made here (root-owned when run with sudo). The key
# the typed ssh command made lives in the user's home, where anything running
# as that user can read it; stage 3 uses it once, to bind this new key in its
# place (`rekey v1`), and the server stops accepting it.
stage2_adopt() {
  if [ "$RH_ADOPT_REINSTALL" = 1 ]; then stage2_reinstall; return; fi
  step 2 "Creating this device's own key"
  mkdir -p "$RH_DIR" && chmod 700 "$RH_DIR" || die "Could not create $RH_DIR. Fix: run the command again with '| sudo sh' (an administrator's password), or free some disk space."
  rh_home=${HOME:-}
  if [ "$RH_TEST" = 1 ]; then rh_home=${RH_TEST_ADOPT_HOME:-$rh_home}
  elif [ "$RH_ROOT" = 1 ] && [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != root ]; then
    rh_home=$(rh_user_home "$SUDO_USER")
  fi
  RH_TYPEDKEY="$rh_home/.remotehound/$RH_ADOPT_HOST-$RH_ADOPT_PORT/$RH_ADOPT_KEY"
  [ -f "$RH_TYPEDKEY" ] \
    || die "The key from the typed ssh command is not in $RH_TYPEDKEY. Run this as the user who ran that command (with sudo)."
  # ed25519 where this ssh has it (OpenSSH 6.5+), else RSA: Apple's OpenSSH 6.2
  # (OS X 10.9/10.10) is built without ECC, so it has no ECDSA either.
  for rh_t in ed25519 rsa; do
    RH_KEYFILE=id_$rh_t; RH_NEWKEY="$RH_DIR/$RH_KEYFILE.new"
    rm -f "$RH_NEWKEY" "$RH_NEWKEY.pub"
    # -m PEM: the format OpenSSH 6.2 reads (6.2's own ssh-keygen writes PEM anyway).
    if [ "$rh_t" = ed25519 ]; then rh_kg="-t ed25519"; else rh_kg="-t rsa -b 3072 -m PEM"; fi
    # $rh_kg is deliberately unquoted: two or six words.
    ssh-keygen -q $rh_kg -N '' -C remotehound -f "$RH_NEWKEY" </dev/null >/dev/null 2>&1 && break
    RH_NEWKEY=""
  done
  [ -n "$RH_NEWKEY" ] || die "ssh-keygen could not create a key in $RH_DIR"
  RH_PUBKEY=$(cat "$RH_NEWKEY.pub")
  rh_match '^(ssh-ed25519|ssh-rsa) [A-Za-z0-9+/]+=*( [A-Za-z0-9@._-]*)?$' "$RH_PUBKEY" || die "ssh-keygen wrote an unexpected public key"
  # OpenSSH before 6.8 prints MD5 fingerprints: shown, never compared.
  RH_FPR=$(rh_clean "$(ssh-keygen -l -f "$RH_NEWKEY.pub" 2>/dev/null | awk '{ print $2 }')" 'A-Za-z0-9+/=:' 120)
  ok "New ${rh_t} key${RH_FPR:+ $RH_FPR} (the private key stays on this computer)"
}

# Reinstall mode: the key that fetched this script is the one that stays.
stage2_reinstall() {
  step 2 "Checking this device's key"
  RH_KEYFILE=$RH_ADOPT_KEY
  [ -f "$RH_DIR/$RH_KEYFILE" ] && [ -r "$RH_DIR/$RH_KEYFILE" ] \
    || die "This device's key is not in $RH_DIR. Nothing was changed. Fix: run the command exactly as shown on the device's page (with or without sudo, as it says); if the key is gone, enroll this computer again."
  # Read from the private key: the .pub file may be missing or wrong.
  RH_PUBKEY=$(ssh-keygen -y -P '' -f "$RH_DIR/$RH_KEYFILE" </dev/null 2>/dev/null | awk '{ print $1 " " $2 }') || RH_PUBKEY=""
  rh_match '^(ssh-ed25519|ssh-rsa) [A-Za-z0-9+/]+=*$' "$RH_PUBKEY" \
    || die "This device's key in $RH_DIR cannot be read. Nothing was changed. Fix: enroll this computer again."
  # Another device's key (say, a per-user install's command run with sudo): writing
  # this device's name next to it would break both.
  [ "$RH_PUBKEY" = "$RH_ADOPT_PUB" ] \
    || die "The key in $RH_DIR belongs to another RemoteHound device than this command. Nothing was changed. Fix: run the command exactly as shown on the device's page, with or without sudo as it says."
  printf '%s remotehound\n' "$RH_PUBKEY" >"$RH_TMP/key.pub"
  RH_FPR=$(rh_clean "$(ssh-keygen -l -f "$RH_TMP/key.pub" 2>/dev/null | awk '{ print $2 }')" 'A-Za-z0-9+/=:' 120)
  ok "Keeping this device's key${RH_FPR:+ $RH_FPR}"
}

# =============================================================================
#  Stage 3: redeem the code. The response is validated field by field before
#  anything from it is written to a file or used in a command.
# =============================================================================
stage3() {
  if [ "$RH_ADOPT" = 1 ]; then stage3_adopt; return; fi
  step 3 "Registering with $RH_BASE_URL"
  rh_sj=""
  for rh_s in $RH_SERVICES; do   # entries are validated kind:digits
    rh_sj="${rh_sj:+$rh_sj,}{\"kind\":\"${rh_s%%:*}\",\"remote_port\":${rh_s#*:}}"
  done
  # How this run installs, so the console can show it: "system" (root) or
  # "user" (this account's logins only).
  if [ "$RH_ROOT" = 1 ]; then rh_scope=system; rh_iuser=""
  else rh_scope=user; rh_iuser=$(rh_clean "$(id -un 2>/dev/null || :)" 'A-Za-z0-9._-' 64); fi
  printf '{"code":%s,"public_key":%s,"hostname":%s,"os":%s,"os_version":%s,"services":[%s],"client_version":%s,"install_scope":%s,"install_user":%s}\n' \
    "$(rh_json_str "$RH_CODE")" "$(rh_json_str "$RH_PUBKEY")" "$(rh_json_str "$RH_HOSTNAME")" \
    "$(rh_json_str "$RH_OS")" "$(rh_json_str "$RH_OS_VERSION")" "$rh_sj" \
    "$(rh_json_str "$RH_CLIENT_VERSION")" "$(rh_json_str "$rh_scope")" "$(rh_json_str "$rh_iuser")" >"$RH_TMP/request.json"

  rh_http POST "$RH_BASE_URL/api/v1/enroll" "$RH_TMP/request.json" "$RH_TMP/response.json"
  RH_KV="$RH_TMP/response.kv"
  rh_json_flatten <"$RH_TMP/response.json" >"$RH_KV" 2>/dev/null || :
  case $RH_STATUS in
    201) ;;
    000) die "Could not reach the server at $RH_BASE_URL (no answer: network, proxy, firewall or TLS problem). Fix: check that this computer is online and can open $RH_BASE_URL in a browser, then run the command again." ;;
    *)
      rh_detail=$(rh_jget detail | cut -c1-300)
      [ -n "$rh_detail" ] || rh_detail=$(rh_jget title | cut -c1-300)
      [ -n "$rh_detail" ] || rh_detail="HTTP $RH_STATUS"
      rh_detail=${rh_detail%.}
      rh_ecode=$(rh_clean "$(rh_jget code)" 'A-Z_' 40)
      case $rh_ecode in
        ENROLL_CODE_*)       rh_hint="ask whoever gave you the command for a new code." ;;
        RATE_LIMITED)        rh_hint="wait a minute, then run the same command again." ;;
        ENROLL_WRONG_OS)     rh_hint="run it on the machine it was made for, or ask for a code for this kind of machine." ;;
        ENROLL_WRONG_METHOD) rh_hint="use the ssh command shown with the code instead." ;;
        *) case $RH_STATUS in
             5*) rh_hint="the server has a problem; tell the person helping you, then try again later." ;;
             *)  rh_hint="tell the person helping you what this says." ;;
           esac ;;
      esac
      die "The server refused the enrollment: $rh_detail${rh_ecode:+ ($rh_ecode)}. Fix: $rh_hint" ;;
  esac
  # The address this request came from, as the server saw it (may differ from
  # the one that fetched the script, e.g. a script saved and run elsewhere).
  rh_ip=$(rh_jget data.client_ip)
  if rh_valid_ip "$rh_ip" && [ "$rh_ip" != "$RH_DIAG_IP" ]; then
    [ -z "$RH_DIAG_IP" ] || info "Public IP as the server sees it now: $rh_ip (the script was fetched from $RH_DIAG_IP)"
    RH_DIAG_IP=$rh_ip
  fi

  RH_DEVICE_ID=$(rh_jget data.device_id)
  rh_match '^dev_[a-z0-9]{6,40}$' "$RH_DEVICE_ID" || die "The server sent an invalid device id; stopping. Fix: nothing on this computer; tell the person helping you (their server or something in between sent it)."
  RH_SSH_HOST=$(rh_jget data.ssh_host)
  rh_match '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$' "$RH_SSH_HOST" || die "The server sent an invalid tunnel host; stopping. Fix: nothing on this computer; tell the person helping you (their server or something in between sent it)."
  RH_SSH_PORT=$(rh_jget data.ssh_port)
  rh_match '^[0-9]{1,5}$' "$RH_SSH_PORT" && [ "$RH_SSH_PORT" -ge 1 ] && [ "$RH_SSH_PORT" -le 65535 ] \
    || die "The server sent an invalid tunnel port; stopping. Fix: nothing on this computer; tell the person helping you (their server or something in between sent it)."
  RH_FORWARDS=""; rh_i=0
  while [ "$rh_i" -lt 16 ]; do
    rh_f=$(rh_jget "data.forwards.$rh_i"); [ -n "$rh_f" ] || break
    rh_match '^[0-9]{1,5}:localhost:[0-9]{1,5}$' "$rh_f" || die "The server sent an invalid port forward; stopping. Fix: nothing on this computer; tell the person helping you (their server or something in between sent it)."
    RH_FORWARDS="${RH_FORWARDS:+$RH_FORWARDS }$rh_f"; rh_i=$((rh_i + 1))
  done
  [ -n "$RH_FORWARDS" ] || warn "The server allowed no port forwards yet; the operator can add services later"
  RH_KNOWN_HOSTS=$(rh_jget data.known_hosts_line)
  rh_match '^(\[[A-Za-z0-9.-]+\]:[0-9]{1,5}|[A-Za-z0-9.-]+) (ssh-ed25519|ecdsa-sha2-nistp(256|384|521)|rsa-sha2-(256|512)|ssh-rsa) [A-Za-z0-9+/]+=*$' \
    "$RH_KNOWN_HOSTS" || die "The server sent an invalid host key line; stopping. Fix: nothing on this computer; tell the person helping you (their server or something in between sent it)."
  if [ "$RH_SSH_PORT" = 22 ]; then rh_kh=$RH_SSH_HOST; else rh_kh="[$RH_SSH_HOST]:$RH_SSH_PORT"; fi
  case $RH_KNOWN_HOSTS in "$rh_kh "*) ;; *) warn "The pinned host key is not for $rh_kh; the tunnel may fail to connect" ;; esac
  rh_sfpr=$(rh_jget data.fingerprint)
  if [ -n "$rh_sfpr" ] && [ "${rh_sfpr%%=*}" != "${RH_FPR%%=*}" ]; then
    warn "The server reports a different key fingerprint than this device's key"
  fi
  RH_DEVICE_NAME=$(rh_jget data.device_name | cut -c1-64)
  [ -n "$RH_DEVICE_NAME" ] || RH_DEVICE_NAME=$RH_HOSTNAME
  RH_DIAG_SSH="$RH_SSH_HOST:$RH_SSH_PORT"     # what the tunnel really dials
  # This device's own knock credential (section 11); an older server sends none.
  RH_KNOCK_ID=$(rh_jget data.knock.id); RH_KNOCK_SECRET=$(rh_jget data.knock.secret)
  RH_KNOCK_BASE=$(rh_jget data.knock.base); RH_KNOCK_RANGE=$(rh_jget data.knock.range)
  RH_KNOCK_HOST=$(rh_jget data.knock.host)
  rh_knock_check
  ok "Registered as $RH_DEVICE_NAME ($RH_DEVICE_ID)"
  ok "Tunnel endpoint $RH_SSH_HOST:$RH_SSH_PORT, forwarding ${RH_FORWARDS:-nothing yet}"
  rh_knock_note
}

# rh_knock_note: says whether the tunnel will knock by itself (no secret).
rh_knock_note() {
  if [ -n "$RH_KNOCK_ID" ]; then
    ok "The server's firewall uses knocking: the tunnel knocks by itself when it cannot connect"
  fi
}

# Adopt mode: the device is registered already (by the typed command). Its
# values came with this script over the pinned SSH connection; they are
# checked as strictly as a stage 3 answer.
stage3_adopt() {
  step 3 "Using this device's registration"
  RH_DEVICE_ID=$RH_ADOPT_ID; RH_SSH_HOST=$RH_ADOPT_HOST; RH_SSH_PORT=$RH_ADOPT_PORT; RH_KNOWN_HOSTS=$RH_ADOPT_KH
  rh_match '^dev_[a-z0-9]{6,40}$' "$RH_DEVICE_ID" || die "This script carries an invalid device id; stopping. Fix: nothing on this computer; tell the person helping you (their server or something in between sent it)."
  rh_match '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$' "$RH_SSH_HOST" || die "This script carries an invalid tunnel host; stopping. Fix: nothing on this computer; tell the person helping you (their server or something in between sent it)."
  rh_match '^[0-9]{1,5}$' "$RH_SSH_PORT" && [ "$RH_SSH_PORT" -ge 1 ] && [ "$RH_SSH_PORT" -le 65535 ] \
    || die "This script carries an invalid tunnel port; stopping. Fix: nothing on this computer; tell the person helping you (their server or something in between sent it)."
  RH_FORWARDS=""
  for rh_f in $RH_ADOPT_FWD; do
    rh_match '^[0-9]{1,5}:localhost:[0-9]{1,5}$' "$rh_f" || die "This script carries an invalid port forward; stopping. Fix: nothing on this computer; tell the person helping you (their server or something in between sent it)."
    RH_FORWARDS="${RH_FORWARDS:+$RH_FORWARDS }$rh_f"
  done
  rh_match '^(\[[A-Za-z0-9.-]+\]:[0-9]{1,5}|[A-Za-z0-9.-]+) (ssh-ed25519|ssh-rsa) [A-Za-z0-9+/]+=*$' "$RH_KNOWN_HOSTS" \
    || die "This script carries an invalid host key line; stopping. Fix: nothing on this computer; tell the person helping you (their server or something in between sent it)."
  RH_DEVICE_NAME=$RH_DEVICE_ID; RH_DIAG_SSH="$RH_SSH_HOST:$RH_SSH_PORT"
  rh_knock_check
  ok "Device $RH_DEVICE_ID, tunnel $RH_SSH_HOST:$RH_SSH_PORT, forwarding ${RH_FORWARDS:-nothing yet}"
  rh_knock_note
}

# rh_key_swap (v16): the new pair in place, neither pair lost on a failure (section 10).
rh_key_swap() {
  rh_n=$RH_NEWKEY; RH_NEWKEY=""; rh_k="$RH_DIR/$RH_KEYFILE"
  rm -f "$rh_k.pub.old" "$rh_k.pub.tmp"
  if { [ ! -f "$rh_k.pub" ] || cp -p "$rh_k.pub" "$rh_k.pub.old"; } && cp "$rh_n.pub" "$rh_k.pub.tmp" \
     && mv -f "$rh_k.pub.tmp" "$rh_k.pub" && mv -f "$rh_n" "$rh_k"; then
    rm -f "$rh_n.pub" "$rh_k.pub.old"
    for rh_f in id_ed25519 id_rsa; do   # one key per install
      [ "$rh_f" = "$RH_KEYFILE" ] || rm -f "$RH_DIR/$rh_f" "$RH_DIR/$rh_f.pub" "$RH_DIR/$rh_f.new" "$RH_DIR/$rh_f.new.pub"
    done
    return 0
  fi
  if [ -f "$rh_k.pub.old" ]; then mv -f "$rh_k.pub.old" "$rh_k.pub" 2>/dev/null || :
  elif cmp -s "$rh_n.pub" "$rh_k.pub"; then rm -f "$rh_k.pub"; fi
  rm -f "$rh_k.pub.tmp"
  die "This device's new key could not be put in place (disk full?); it is kept as $rh_n. Fix: free some disk space, then tell the person helping you."
}

# Adopt mode: bind the new key, logged in once more with the typed key
# (protocol section 10). Run at the start of stage 5, after every prompt, and
# the key is moved into place at once: from here on the typed key no longer
# works, so the new key must not be lost to an interruption (rh_cleanup).
rh_adopt_rekey() {
  printf '%s\n' "$RH_KNOWN_HOSTS" >"$RH_TMP/known_hosts"
  rh_hka=$(printf '%s' "$RH_KNOWN_HOSTS" | awk '{ print $2 }')
  rh_pk=$(printf '%s' "$RH_PUBKEY" | awk '{ print $1 " " $2 }')
  rh_out=$(ssh -T -F /dev/null -i "$RH_TYPEDKEY" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o "UserKnownHostsFile=\"$RH_TMP/known_hosts\"" -o GlobalKnownHostsFile=/dev/null -o "HostKeyAlgorithms=$rh_hka" \
    -o CheckHostIP=no -o ConnectTimeout=15 -o LogLevel=ERROR -p "$RH_SSH_PORT" \
    "$RH_DEVICE_ID+install@$RH_SSH_HOST" rekey v1 $rh_pk </dev/null 2>"$RH_TMP/rekey.err") || :
  if [ "$rh_out" != ok ]; then
    rh_e=$(head -n 1 "$RH_TMP/rekey.err" 2>/dev/null | tr -d '\000-\037\177' | cut -c1-300)
    die "The server did not take this device's new key${rh_e:+: $rh_e}. Nothing was installed. Fix: run the install command again; if it fails again, tell the person helping you."
  fi
  # A session that came in through the typed tunnel may drop now: finish anyway,
  # writing nowhere (with set -e a write to the dead terminal would stop us).
  trap 'exec >/dev/null 2>&1' HUP
  rh_key_swap
  ok "The server now knows only this new key (the typed command's key no longer works)"
}

# =============================================================================
#  Stage 4: built-in services (planned in stage 1). Never installs packages
#  and never touches the firewall.
# =============================================================================
stage4() {
  step 4 "Turning on remote access services"
  if [ "$RH_TEST" = 1 ]; then info "(test mode) would run:${RH_ENABLE:- nothing}"; RH_ENABLE=""; fi
  for rh_e in $RH_ENABLE; do
    case $rh_e in
      sshd:*)
        if systemctl enable --now "${rh_e#sshd:}.service" >/dev/null 2>&1; then ok "SSH server (${rh_e#sshd:}) enabled and started"
        else warn "Could not start ${rh_e#sshd:}.service; see: systemctl status ${rh_e#sshd:}"; fi ;;
      grd)
        if grdctl rdp enable </dev/null >/dev/null 2>&1; then
          ok "GNOME Remote Desktop (RDP) enabled for $(id -un)"
          info "Set the login it asks for:  grdctl rdp set-credentials <user> <password>"
          info "and keep it running:        systemctl --user enable --now gnome-remote-desktop"
        else warn "grdctl rdp enable failed; turn on Remote Desktop in GNOME Settings > Sharing"; fi ;;
      mac-ssh)
        rh_out=$(systemsetup -setremotelogin on </dev/null 2>&1 || :)
        if rh_port_open 22 || systemsetup -getremotelogin 2>/dev/null | grep -q 'On'; then
          ok "Remote Login (SSH) turned on"
        else
          case $rh_out in *"Full Disk Access"*)
            warn "macOS needs Full Disk Access for your terminal app to change Remote Login:"
            info "System Settings > Privacy & Security > Full Disk Access > turn on Terminal,"
            info "or simply switch on $RH_SHARING > Remote Login." ;;
          *) warn "Could not turn on Remote Login; switch it on in $RH_SHARING." ;;
          esac
        fi ;;
      mac-screen)
        rh_pane='x-apple.systempreferences:com.apple.Sharing-Settings.extension'
        [ "$RH_MAC_MAJOR" -ge 13 ] || rh_pane=/System/Library/PreferencePanes/SharingPref.prefPane
        if [ -n "${SUDO_USER:-}" ]; then sudo -u "$SUDO_USER" open "$rh_pane" >/dev/null 2>&1 || :
        else open "$rh_pane" >/dev/null 2>&1 || :; fi
        warn "Screen Sharing cannot be switched on by a script. In the Sharing window that"
        info "just opened, turn on \"Screen Sharing\". The operator signs in with this Mac's"
        info "user name and password." ;;
    esac
  done
  if [ -n "$RH_NOTES" ]; then printf '%s' "$RH_NOTES" | while IFS= read -r rh_l; do warn "$rh_l"; done; fi
  if [ -z "$RH_ENABLE" ] && [ -z "$RH_NOTES" ]; then ok "Nothing to change"; fi
}

# =============================================================================
#  Stage 5: write the files and the service entry, then start the tunnel.
# =============================================================================
stage5() {
  step 5 "Installing the tunnel"
  RH_LOGSTART=$({ wc -l <"$RH_DIR/tunnel.log"; } 2>/dev/null | tr -d ' ')   # stage 6 reads only newer lines
  if [ "$RH_ADOPT_REINSTALL" = 1 ]; then
    # A session that came in through this device's tunnel drops when it stops: finish anyway.
    trap 'exec >/dev/null 2>&1' HUP
    cat "$RH_TMP/key.pub" >"$RH_DIR/$RH_KEYFILE.pub"
  elif [ "$RH_ADOPT" = 1 ]; then rh_adopt_rekey      # moves the key into place itself
  elif [ -n "$RH_NEWKEY" ]; then rh_key_swap; fi       # before anything is stopped
  # A signed update would put its files over the new ones: none runs until .installing is deleted below.
  # Not before the step above, which can fail: the update's runner may be what brings this computer back.
  if [ -f "$RH_DIR/remotehound-tasks" ]; then /bin/sh "$RH_DIR/remotehound-tasks" _stop-update </dev/null >/dev/null 2>&1 || :; fi
  rh_stop_existing
  rh_login_reset
  [ "$RH_ADOPT_REINSTALL" = 1 ] || rh_retire_user_install
  chmod 600 "$RH_DIR/$RH_KEYFILE"; chmod 644 "$RH_DIR/$RH_KEYFILE.pub"
  # Never half written: a reinstall reads its server key from this file.
  printf '%s\n' "$RH_KNOWN_HOSTS" >"$RH_DIR/known_hosts.tmp"; mv -f "$RH_DIR/known_hosts.tmp" "$RH_DIR/known_hosts"
  # Every value was validated in stage 1/3; the watchdog validates them again.
  {
    printf 'RH_BASE_URL=%s\n' "$RH_BASE_URL"
    printf 'RH_DEVICE_ID=%s\n' "$RH_DEVICE_ID"
    printf 'RH_SSH_HOST=%s\n' "$RH_SSH_HOST"
    printf 'RH_SSH_PORT=%s\n' "$RH_SSH_PORT"
    printf 'RH_FORWARDS=%s\n' "$RH_FORWARDS"
    printf 'RH_CLIENT_VERSION=%s\n' "$RH_CLIENT_VERSION"
    printf 'RH_OS=%s\n' "$RH_OS"
    printf 'RH_SERVICES=%s\n' "$RH_SERVICES"
    printf 'RH_KEYFILE=%s\n' "$RH_KEYFILE"
  } >"$RH_DIR/device.conf.tmp"
  mv -f "$RH_DIR/device.conf.tmp" "$RH_DIR/device.conf"
  # The knock secret: private like the key (the folder is 700; root-only for a
  # system install). Validated in stage 3; knock.sh validates it again.
  # A reinstall that brings none (the firewall did not answer) keeps the one here.
  rm -f "$RH_DIR/knock.conf.tmp" "$RH_DIR/.knock_window"
  if [ -z "$RH_KNOCK_ID" ] && [ "$RH_ADOPT_REINSTALL" != 1 ]; then rm -f "$RH_DIR/knock.conf"; fi
  rh_files="key, known_hosts, device.conf"
  if [ -n "$RH_KNOCK_ID" ]; then
    : >"$RH_DIR/knock.conf.tmp"; chmod 600 "$RH_DIR/knock.conf.tmp"
    {
      printf 'RH_KNOCK_ID=%s\n' "$RH_KNOCK_ID"
      printf 'RH_KNOCK_SECRET=%s\n' "$RH_KNOCK_SECRET"
      printf 'RH_KNOCK_HOST=%s\n' "$RH_KNOCK_HOST"
      printf 'RH_KNOCK_BASE=%s\n' "$RH_KNOCK_BASE"
      printf 'RH_KNOCK_RANGE=%s\n' "$RH_KNOCK_RANGE"
    } >>"$RH_DIR/knock.conf.tmp"
    mv -f "$RH_DIR/knock.conf.tmp" "$RH_DIR/knock.conf"
    rh_files="$rh_files, knock.conf"
  fi
  rm -rf "$RH_DIR/previous" "$RH_DIR/next" "$RH_DIR/.connected"     # an update that was being tried ends here
  rh_write_knock >"$RH_DIR/knock.sh.tmp"; chmod 700 "$RH_DIR/knock.sh.tmp"; mv -f "$RH_DIR/knock.sh.tmp" "$RH_DIR/knock.sh"
  rh_write_tunnel >"$RH_DIR/tunnel.sh.tmp"; chmod 700 "$RH_DIR/tunnel.sh.tmp"; mv -f "$RH_DIR/tunnel.sh.tmp" "$RH_DIR/tunnel.sh"
  rh_write_uninstall >"$RH_DIR/uninstall.sh.tmp"; chmod 700 "$RH_DIR/uninstall.sh.tmp"; mv -f "$RH_DIR/uninstall.sh.tmp" "$RH_DIR/uninstall.sh"
  rh_write_tasks >"$RH_DIR/remotehound-tasks.tmp"; chmod 700 "$RH_DIR/remotehound-tasks.tmp"; mv -f "$RH_DIR/remotehound-tasks.tmp" "$RH_DIR/remotehound-tasks"
  if [ "$rh_troot" = 1 ]; then
    rh_write_login >"$RH_DIR/remotehound-login.tmp"; chmod 700 "$RH_DIR/remotehound-login.tmp"; mv -f "$RH_DIR/remotehound-login.tmp" "$RH_DIR/remotehound-login"
    rh_files="$rh_files, remotehound-login"
    rh_write_services >"$RH_DIR/remotehound-services.tmp"; chmod 700 "$RH_DIR/remotehound-services.tmp"; mv -f "$RH_DIR/remotehound-services.tmp" "$RH_DIR/remotehound-services"
    rh_files="$rh_files, remotehound-services"
  fi
  # More services (section 14) belong to this enrollment: enrolling again starts
  # without them; a reinstall in place keeps them.
  if [ "$RH_ADOPT_REINSTALL" != 1 ]; then rm -f "$RH_DIR/services.conf"; fi
  # Enrolling trusts this server once: its keys replace the ones of an earlier enrollment.
  rm -f "$RH_DIR/update-keys"
  if [ "$rh_troot" = 1 ]; then rh_write_keys; fi
  # The task level: set with --tasks, else an earlier choice made at this computer
  # stays. So does "updates off".
  if [ "$RH_TASKS_SET" = 1 ] || [ ! -f "$RH_DIR/tasks.conf" ]; then
    rh_upd=$(sed -n 's/^RH_UPDATES=//p' "$RH_DIR/tasks.conf" 2>/dev/null | head -n 1 || :)
    case $rh_upd in ''|on) rh_upd=on ;; *) rh_upd=off ;; esac
    printf 'RH_TASKS=%s\nRH_TASKS_PAUSED=0\nRH_UPDATES=%s\n' "$RH_TASKS_LEVEL" "$rh_upd" >"$RH_DIR/tasks.conf.tmp"
    chmod 600 "$RH_DIR/tasks.conf.tmp"; mv -f "$RH_DIR/tasks.conf.tmp" "$RH_DIR/tasks.conf"
  fi
  rm -f "$RH_DIR/state" "$RH_DIR/.installing"          # clears an old "revoked"; the task runner may work again
  printf '%s INFO enrolled as %s (%s)\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$RH_DEVICE_ID" "$RH_FPR" >>"$RH_DIR/tunnel.log"
  ok "Wrote $rh_files, tunnel.sh, remotehound-tasks, tasks.conf, uninstall.sh to $RH_DIR"

  rh_tunnel="$RH_DIR/tunnel.sh"
  case $RH_SUP in
    test)
      info "(test mode) would install a $RH_SUP-style service entry running: /bin/sh '$rh_tunnel'"
      # Tests only: log what the watchdog logs when ssh fails twice (stage 6 reads it).
      if [ -n "${RH_TEST_SSH_ERR:-}" ]; then
        rh_now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
        for rh_n in 1 2; do
          printf '%s WARN ssh: %s\n%s INFO ssh exited rc=255\n' "$rh_now" "$RH_TEST_SSH_ERR" "$rh_now" >>"$RH_DIR/tunnel.log"
        done
      fi ;;
    systemd-system|systemd-user)
      if [ "$RH_SUP" = systemd-system ]; then
        rh_unitdir=/etc/systemd/system; rh_sc="systemctl"; rh_want=multi-user.target
      else
        rh_unitdir="$HOME/.config/systemd/user"; rh_sc="systemctl --user"; rh_want=default.target
      fi
      mkdir -p "$rh_unitdir"
      rh_exec=$(printf '%s' "$rh_tunnel" | sed 's/%/%%/g; s/\$/$$/g')
      {
        printf '%s\n' '[Unit]' 'Description=RemoteHound tunnel (outbound SSH to the RemoteHound server)' \
          'Wants=network-online.target' 'After=network-online.target' 'StartLimitIntervalSec=0' '' \
          '[Service]' 'Type=simple'
        printf 'ExecStart=/bin/sh "%s"\n' "$rh_exec"
        printf '%s\n' 'Restart=always' 'RestartSec=5' \
          '# The watchdog exits 0 only when the server revoked this device: stay down.' \
          'RestartPreventExitStatus=0' '' '[Install]' "WantedBy=$rh_want"
      } >"$rh_unitdir/$RH_UNIT.tmp"
      chmod 644 "$rh_unitdir/$RH_UNIT.tmp"; mv -f "$rh_unitdir/$RH_UNIT.tmp" "$rh_unitdir/$RH_UNIT"
      # $rh_sc is deliberately unquoted: "systemctl" or "systemctl --user".
      if $rh_sc daemon-reload && $rh_sc enable "$RH_UNIT" >/dev/null 2>&1 && $rh_sc restart "$RH_UNIT"; then
        ok "Started $RH_UNIT ($RH_SUP)"
      else
        die "Could not start $RH_UNIT; see: $rh_sc status $RH_UNIT"
      fi
      if [ "$RH_SUP" = systemd-user ] && ! loginctl show-user "$(id -un)" -p Linger 2>/dev/null | grep -q 'yes'; then
        warn "A user service stops when you log out. To keep the tunnel up after logout and"
        info "reboot, ask an admin to run:  sudo loginctl enable-linger $(id -un)"
      fi ;;
    launchd-daemon|launchd-agent)
      if [ "$RH_SUP" = launchd-daemon ]; then
        rh_plist="/Library/LaunchDaemons/$RH_LABEL.plist"; rh_domain=system
      else
        rh_plist="$HOME/Library/LaunchAgents/$RH_LABEL.plist"; rh_domain="gui/$(id -u)"
        mkdir -p "$HOME/Library/LaunchAgents"
      fi
      rh_write_plist "$rh_tunnel" >"$rh_plist.tmp"
      chmod 644 "$rh_plist.tmp"; mv -f "$rh_plist.tmp" "$rh_plist"
      launchctl enable "$rh_domain/$RH_LABEL" >/dev/null 2>&1 || :
      rh_try=0; rh_started=0
      while [ "$rh_try" -lt 3 ]; do       # bootstrap can fail briefly right after bootout
        if launchctl bootstrap "$rh_domain" "$rh_plist" >/dev/null 2>&1; then rh_started=1; break; fi
        rh_try=$((rh_try + 1)); sleep 1
      done
      if [ "$rh_started" = 0 ] && launchctl load -w "$rh_plist" >/dev/null 2>&1; then rh_started=1; fi
      if [ "$rh_started" = 1 ]; then ok "Started $RH_LABEL ($RH_SUP)"
      else die "launchctl could not load $rh_plist"; fi ;;
    nohup)
      nohup /bin/sh "$rh_tunnel" </dev/null >/dev/null 2>&1 &
      ok "Started the tunnel in the background (pid $!)"
      warn "No service manager found, so it will not start again after a reboot. To fix,"
      info "add this line with 'crontab -e':  @reboot /bin/sh '$rh_tunnel'" ;;
  esac
}

# rh_write_keys: the public keys that may sign client versions, one per line. An
# unusable list is left out: this device then refuses signed updates.
rh_write_keys() {
  case $RH_UPDATE_KEYS in ''|*__RH_*) return 0 ;; esac
  rh_kn=0; : >"$RH_DIR/update-keys.tmp"; chmod 600 "$RH_DIR/update-keys.tmp"
  for rh_k in $(printf '%s' "$RH_UPDATE_KEYS" | tr -cd 'A-Za-z0-9+/= '); do
    if [ "${#rh_k}" -ge 500 ] && [ "${#rh_k}" -le 800 ] && rh_match '^[A-Za-z0-9+/]+=?=?$' "$rh_k"; then
      printf '%s\n' "$rh_k" >>"$RH_DIR/update-keys.tmp"; rh_kn=$((rh_kn + 1))
    else rh_kn=99; fi
  done
  if [ "$rh_kn" -ge 1 ] && [ "$rh_kn" -le 4 ]; then mv -f "$RH_DIR/update-keys.tmp" "$RH_DIR/update-keys"
  else rm -f "$RH_DIR/update-keys.tmp"; echo "  ! The server's keys for client updates are unusable; this computer will not take signed updates"; fi
}

# Passkey sign-in belongs to one enrollment: enrolled again as another device, the
# line made for the old one is removed (--ssh-login or remotehound-login turns it
# on again).
rh_login_reset() {
  [ -f "$RH_DIR/login.conf" ] || return 0
  [ "$(sed -n 's/^RH_LOGIN_DEVICE=//p' "$RH_DIR/login.conf" | head -n 1)" != "$RH_DEVICE_ID" ] || return 0
  if /bin/sh "$RH_DIR/remotehound-login" _forget </dev/null >"$RH_TMP/forget" 2>&1; then
    ok "Passkey sign-in of the earlier enrollment turned off"
  else
    while IFS= read -r rh_l; do warn "$(rh_clean "$rh_l" '[:print:]' 300)"; done <"$RH_TMP/forget"
  fi
}

# Stop a running tunnel before its key and config are replaced (re-enrollment).
# A system-wide install (sudo) replaces a per-user install made earlier by the
# same person: otherwise both tunnels keep running, as two devices. Runs that
# install's own uninstall.sh as its owner. Only reached after this enrollment
# succeeded, so a failed upgrade never removes the working per-user tunnel.
rh_retire_user_install() {
  if [ "$RH_TEST" = 1 ] || [ "$RH_ROOT" != 1 ]; then return 0; fi
  rh_u=${SUDO_USER:-}
  case $rh_u in ''|root) return 0 ;; esac
  rh_match '^[A-Za-z_][A-Za-z0-9_.-]{0,31}$' "$rh_u" || return 0
  rh_h=$(rh_user_home "$rh_u")
  case $RH_OS in
    macos) rh_ud="$rh_h/Library/Application Support/RemoteHound" ;;
    *)     rh_ud="$rh_h/.config/remotehound" ;;
  esac
  case $rh_h in /*) ;; *) return 0 ;; esac
  [ -f "$rh_ud/uninstall.sh" ] || return 0
  rh_uid=$(id -u "$rh_u" 2>/dev/null) || return 0
  if sudo -u "$rh_u" -H env XDG_RUNTIME_DIR="/run/user/$rh_uid" sh "$rh_ud/uninstall.sh" >/dev/null 2>&1; then
    ok "Removed the earlier install for $rh_u only: this system-wide one replaces it"
    info "Its old entry in RemoteHound shows 'Check identity' (enrolled twice): delete it there."
  else
    warn "An earlier install for $rh_u is still in $rh_ud. Remove it with:"
    info "  sh '$rh_ud/uninstall.sh'   (as $rh_u, without sudo)"
  fi
}

rh_stop_existing() {
  if [ "$RH_TEST" = 1 ]; then return 0; fi
  case $RH_SUP in
    systemd-system) systemctl stop "$RH_UNIT" >/dev/null 2>&1 || : ;;
    systemd-user)   systemctl --user stop "$RH_UNIT" >/dev/null 2>&1 || : ;;
    launchd-daemon) launchctl bootout "system/$RH_LABEL" >/dev/null 2>&1 \
                      || launchctl unload "/Library/LaunchDaemons/$RH_LABEL.plist" >/dev/null 2>&1 || : ;;   # OS X < 10.10
    launchd-agent)  launchctl bootout "gui/$(id -u)/$RH_LABEL" >/dev/null 2>&1 \
                      || launchctl unload "$HOME/Library/LaunchAgents/$RH_LABEL.plist" >/dev/null 2>&1 || : ;;
  esac
  rh_kill_pidfile "$RH_DIR/tunnel.pid"
}

# launchd job: start at load, restart unless it exited 0 (0 = revoked).
rh_write_plist() {
  rh_x=$(printf '%s' "$1" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g')
  cat <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- RemoteHound tunnel. Remove with uninstall.sh next to tunnel.sh. -->
<plist version="1.0">
<dict>
  <key>Label</key><string>$RH_LABEL</string>
  <key>ProgramArguments</key>
  <array><string>/bin/sh</string><string>$rh_x</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>StandardOutPath</key><string>/dev/null</string>
  <key>StandardErrorPath</key><string>/dev/null</string>
</dict>
</plist>
EOF
}

# -----------------------------------------------------------------------------
#  tunnel.sh - the watchdog (protocol sections 4 and 5). Written verbatim.
# -----------------------------------------------------------------------------
rh_write_tunnel() {
  cat <<'RH_TUNNEL_EOF'
#!/bin/sh
# RemoteHound tunnel watchdog (written by the RemoteHound bootstrap; protocol
# v1 with the `agent v2` line of section 12).
#
# Keeps ONE outbound SSH connection to the RemoteHound server open. It carries
# reverse port forwards (-R) so the server can reach the local services listed
# in device.conf (e.g. SSH on 22, Screen Sharing on 5900). No inbound firewall
# port is opened on this computer and nothing else is reachable.
#
#  - systemd / launchd start it and restart it if it dies.
#  - On connect it sends the last 50 lines of tunnel.log on stdin, so the
#    operator can see why a device is struggling (heartbeat "ping" lines are
#    skipped so they do not crowd out real events). The private key is never
#    logged.
#  - Control lines from the server (ok / ping / reconnect / revoked) are
#    appended to tunnel.log as "server: <line>".
#  - Device tasks (system install only): it reports this computer's task level
#    (tasks.conf, set by root with remotehound-tasks) as tasks=<level>; on
#    "task <run-id>" it starts remotehound-tasks, which fetches and checks the
#    task itself, and after every "ok" it lets the runner re-send results.
#  - Signed client versions (protocol section 12.12): it reports the IDs of the
#    keys in update-keys as updates=<ids> (or off, none), and at "ok" it writes its
#    version to .connected, which tells the runner that a new version works.
#  - Passkey sign-in (system install only): while root has it on
#    (remotehound-login, login.conf), it reports the account as login=<account>.
#    "revoked" removes it from this computer.
#  - More services (system install only, protocol section 14): the entries root
#    added with remotehound-services (services.conf) are checked again at every
#    connect and forwarded with -R <identity>:<host>:<port>, and reported as
#    svc=<identity>:<kind>:<host>:<port>[:public],... (svc=none when there are
#    none; :public only for an http/https service root allowed public links).
#  - "revoked": writes "revoked" to ./state and exits 0, which the service
#    manager treats as "stay down". Re-running the enroll command resets it.
#  - Reconnects with exponential backoff, 2 s doubling to 5 min, plus random
#    jitter of up to half the delay; a session that lasted over 60 s resets it.
#  - Knocking (only with knock.conf, i.e. the server's firewall uses it): on
#    start, and before reconnecting after a connect that was refused or timed
#    out (never after the server refused the key), it runs knock.sh (bash +
#    openssl) to open this computer's current address, at most once per 30 s
#    window, then waits 1.5 s. The secret is never logged.
#  - SIGTERM/SIGINT/SIGHUP: stops ssh, logs, and exits by the same signal.
#  - tunnel.log is rotated at 1 MB; one old copy (tunnel.log.1) is kept.
set -u
umask 077
LC_ALL=C; export LC_ALL

DIR=${RH_DIR:-$(cd "$(dirname "$0")" && pwd)}
CONF="$DIR/device.conf"; LOG="$DIR/tunnel.log"; STATE="$DIR/state"; PIDF="$DIR/tunnel.pid"
FIFO="$DIR/.control"; LAST="$DIR/.last_control"; TAILF="$DIR/.log_tail"; ERRF="$DIR/.ssh_err"
KNOCKF="$DIR/knock.conf"; KNOCKSH="$DIR/knock.sh"; KNOCKW="$DIR/.knock_window"
SSH_PID=""; READER_PID=""; NAP_PID=""; NETFAIL=0; KNOCK_SKIP=""; loops=0
TEST=${RH_TEST_MODE:-0}

# log LEVEL MESSAGE...: "<RFC3339 UTC> <LEVEL> <message>", with rotation.
log() {
  size=$(wc -c <"$LOG" 2>/dev/null | tr -d ' ')
  if [ "${size:-0}" -gt 1048576 ] 2>/dev/null; then mv -f "$LOG" "$LOG.1"; fi
  lvl=$1; shift
  printf '%s %s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$lvl" "$*" >>"$LOG"
}

# printable, length-limited copy of untrusted text
clean() { printf '%s' "$1" | tr -d '\000-\037\177' | cut -c "1-$2"; }

valid() { printf '%s\n' "$2" | grep -Eq "$1"; }

# Sleep in the background so a signal interrupts it (traps wait for
# foreground commands). RH_TEST_FAST=1 (tests only) skips the delay.
nap() {
  if [ "$TEST" = 1 ] && [ "${RH_TEST_FAST:-0}" = 1 ]; then return 0; fi
  sleep "$1" & NAP_PID=$!
  wait "$NAP_PID"; NAP_PID=""
}

load_conf() {
  DEVICE_ID=""; SSH_HOST=""; SSH_PORT=""; FORWARDS=""; CLIENT_VERSION=1; OS=""; SERVICES=""; KEYFILE=id_ed25519
  [ -r "$CONF" ] || return 1
  while IFS='=' read -r k v || [ -n "$k" ]; do      # parsed, never sourced
    case $k in
      RH_DEVICE_ID) DEVICE_ID=$v ;;      RH_SSH_HOST) SSH_HOST=$v ;;
      RH_SSH_PORT) SSH_PORT=$v ;;        RH_FORWARDS) FORWARDS=$v ;;
      RH_CLIENT_VERSION) CLIENT_VERSION=$v ;;
      RH_OS) OS=$v ;;                    RH_SERVICES) SERVICES=$v ;;
      RH_KEYFILE) KEYFILE=$v ;;
    esac
  done <"$CONF"
  valid '^dev_[a-z0-9]{6,40}$' "$DEVICE_ID" || return 1
  valid '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$' "$SSH_HOST" || return 1
  valid '^[0-9]{1,5}$' "$SSH_PORT" || return 1
  for f in $FORWARDS; do valid '^[0-9]{1,5}:localhost:[0-9]{1,5}$' "$f" || return 1; done
  for s in $SERVICES; do valid '^(ssh|rdp|vnc):[0-9]{1,5}$' "$s" || return 1; done
  valid '^[A-Za-z0-9._-]{1,32}$' "$CLIENT_VERSION" || CLIENT_VERSION=1
  case $OS in linux|macos) ;; *) case $(uname -s) in Darwin) OS=macos ;; *) OS=linux ;; esac ;; esac
  case $KEYFILE in id_ed25519|id_rsa) ;; *) return 1 ;; esac
  # Name the pinned host key's type: the server has two (ed25519, and RSA
  # for Apple's OpenSSH 6.2), and an old ssh may not prefer the pinned one by itself.
  HOSTKEYALG=$(awk 'NR == 1 { print $2 }' "$DIR/known_hosts" 2>/dev/null)
  case $HOSTKEYALG in ssh-ed25519|ssh-rsa) ;; *) return 1 ;; esac
  [ -r "$DIR/$KEYFILE" ] && [ -r "$DIR/known_hosts" ]
}

host_fact() {
  if [ "$OS" = macos ]; then h=$(scutil --get LocalHostName 2>/dev/null || hostname 2>/dev/null || uname -n)
  else h=$(hostname 2>/dev/null || uname -n); fi
  h=$(printf '%s' "$h" | tr -cd 'A-Za-z0-9._-' | cut -c1-64)
  printf '%s' "${h:-device}"
}

# Mac facts for the agent line (model=, user=, osver=): hardware model, the
# account signed in at the screen ("root" at the login window) and the macOS
# version. Each is charset-limited; an empty one is left out. Sets MAC_FACTS
# (space-separated, no spaces inside a value).
mac_facts() {
  MAC_FACTS=""
  v=$(sysctl -n hw.model 2>/dev/null | tr -cd 'A-Za-z0-9,.' | cut -c1-64)
  [ -n "$v" ] && MAC_FACTS="model=$v"
  v=$(stat -f%Su /dev/console 2>/dev/null | tr -cd 'A-Za-z0-9._-' | cut -c1-32)
  [ -n "$v" ] && MAC_FACTS="$MAC_FACTS user=$v"
  v=$(sw_vers -productVersion 2>/dev/null | tr -cd '0-9.' | cut -c1-16)
  [ -n "$v" ] && MAC_FACTS="$MAC_FACTS osver=$v"
  return 0
}

# Hardware facts for the agent line (protocol section 4, client 9): product=
# (spaces as "_", brackets as "~") and serial=, macOS and Linux. Read once per
# watchdog: system_profiler is slow. Sets HW_FACTS; the server drops
# placeholders such as "To be filled by O.E.M.".
hw_facts() {
  [ -n "${HW_READ:-}" ] && return 0
  HW_READ=1; HW_FACTS=""; p=""; s=""
  if [ -n "${RH_TEST_HW_DIR:-}" ] && [ "$TEST" = 1 ]; then
    p=$(cat "$RH_TEST_HW_DIR/product" 2>/dev/null); s=$(cat "$RH_TEST_HW_DIR/serial" 2>/dev/null)
  elif [ "$OS" = macos ]; then
    p=$(ioreg -r -k product-name -d1 2>/dev/null | sed -n 's/.*"product-name" = <"\([^"]*\)">.*/\1/p' | head -n 1)
    [ -n "$p" ] || p=$(system_profiler SPHardwareDataType 2>/dev/null | sed -n 's/^ *Model Name: //p' | head -n 1)
    s=$(ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null | sed -n 's/.*"IOPlatformSerialNumber" = "\([^"]*\)".*/\1/p' | head -n 1)
  elif [ "$OS" = linux ]; then
    if [ -r /proc/device-tree/model ]; then p=$(tr -d '\000' </proc/device-tree/model 2>/dev/null)
    else
      p=$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null)
      p="$p $(cat /sys/class/dmi/id/product_name 2>/dev/null)"
    fi
    if [ -r /proc/device-tree/serial-number ]; then s=$(tr -d '\000' </proc/device-tree/serial-number 2>/dev/null)
    else s=$(cat /sys/class/dmi/id/product_serial 2>/dev/null); fi
  fi
  p=$(printf '%s' "$p" | tr ' ()' '_~~' | tr -cd 'A-Za-z0-9._,~-' | sed 's/^_*//; s/_*$//' | cut -c1-80)
  s=$(printf '%s' "$s" | tr -cd 'A-Za-z0-9._-' | cut -c1-64)
  [ -n "$p" ] && HW_FACTS="product=$p"
  [ -n "$s" ] && HW_FACTS="$HW_FACTS serial=$s"
  return 0
}

# Device tasks (protocol section 12): only a system install (root) with the
# runner next to this file takes part. TASKS_ON says the runner may be
# started; TASK_LEVEL is what the agent line reports (off when paused).
tasks_setup() {
  TASKS_ON=0; TASK_LEVEL=off; UPDATES=""
  if [ "$TEST" = 1 ] && [ "${RH_TEST_ROOT:-0}" = 1 ]; then root=1
  elif [ "$(id -u)" -eq 0 ]; then root=1; else root=0; fi
  [ "$root" = 1 ] && [ -f "$DIR/remotehound-tasks" ] || return 0
  TASKS_ON=1
  lv=off; pz=0
  if [ -r "$DIR/tasks.conf" ]; then
    while IFS='=' read -r k v || [ -n "$k" ]; do
      case $k in RH_TASKS) lv=$v ;; RH_TASKS_PAUSED) pz=$v ;; esac
    done <"$DIR/tasks.conf"
  fi
  case $lv in catalog|custom) [ "$pz" = 1 ] || TASK_LEVEL=$lv ;; esac
  if [ "$TASK_LEVEL" != off ]; then
    UPDATES=$(/bin/sh "$DIR/remotehound-tasks" _updates </dev/null 2>/dev/null)
    valid '^(off|none|[0-9a-f]{12}(,[0-9a-f]{12}){0,3})$' "$UPDATES" || UPDATES=""
  fi
  return 0
}

# Passkey sign-in (protocol section 13.3): LOGIN is the account to report, only
# when the line for the server's current key is in place for this device.
login_setup() {
  LOGIN=""
  [ "$root" = 1 ] && [ -r "$DIR/login.conf" ] || return 0
  la=""; ld=""; lr=0
  while IFS='=' read -r k v || [ -n "$k" ]; do
    case $k in RH_LOGIN_ACCOUNT) la=$v ;; RH_LOGIN_DEVICE) ld=$v ;; RH_LOGIN_READY) lr=$v ;; esac
  done <"$DIR/login.conf"
  [ "$lr" = 1 ] && [ "$ld" = "$DEVICE_ID" ] && valid '^[A-Za-z_][A-Za-z0-9._-]{0,31}$' "$la" || return 0
  if /bin/sh "$DIR/remotehound-login" _check </dev/null >/dev/null 2>&1; then LOGIN=$la
  else log WARN "passkey sign-in: the line for $la is missing or cannot be read; not offering it (run remotehound-login status)"; fi
}

# This device was revoked: take the passkey sign-in line back out.
login_forget() {
  [ -f "$DIR/login.conf" ] && [ -f "$DIR/remotehound-login" ] || return 0
  out=$(/bin/sh "$DIR/remotehound-login" _forget 2>&1 </dev/null)
  log INFO "$(clean "$out" 300)"
}

# More services (protocol section 14): SVC_R holds the -R arguments and SVC the
# svc= value, from services.conf, each line checked again here (a name is
# resolved again at every connect and forwarded by address). Only a system
# install (root, remotehound-services next to this file) reports svc=;
# anything else reports nothing. A line "public <identity>" (client v15) is
# root's consent to public links for that http/https service: its svc= entry
# ends in :public. Clients before v15 skip such a line (and log it).
svc_v4() {     # svc_v4 ADDR: 0 a private IPv4 address, 2 loopback, 1 anything else
  case $1 in ''|*[!0-9.]*|.*|*.|*..*) return 1 ;; esac
  o=$IFS; IFS=.; set -- $1; IFS=$o
  [ $# = 4 ] || return 1
  for q in "$@"; do case $q in 0) ;; 0*|????*) return 1 ;; esac; [ "$q" -le 255 ] || return 1; done
  case $1 in
    127) return 2 ;;
    10) return 0 ;;
    172) [ "$2" -ge 16 ] && [ "$2" -le 31 ] && return 0 ;;
    192) [ "$2" = 168 ] && return 0 ;;
    169) [ "$2" = 254 ] && return 0 ;;
  esac
  return 1
}
svc_host() {   # svc_host HOST: a target services.conf may hold (localhost, private IPv4, a name)
  [ "$1" = localhost ] && return 0
  case $1 in *[!0-9.]*) ;; *) svc_v4 "$1"; return $? ;; esac   # all digits and dots: an address
  case .$1 in *.0[xX]*) return 1 ;; esac   # inet_aton reads 0x… as a number (0x8.0x8.0x8.0x8 is 8.8.8.8)
  [ "${#1}" -le 63 ] && valid '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$' "$1"
}
svc_resolve() {   # svc_resolve NAME [web]: its first IPv4 address, only if every one is on this network
  # (web: and none is link-local, 169.254.x, where cloud metadata answers)
  if [ "$OS" = macos ]; then svr_all=$(dscacheutil -q host -a name "$1" 2>/dev/null | sed -n 's/^ip_address: *//p')
  else svr_all=$(getent ahostsv4 "$1" 2>/dev/null | awk '{ print $1 }'); fi
  svr_first=""
  for svr_a in $(printf '%s\n' "$svr_all" | sort -u | head -n 32); do
    svc_v4 "$svr_a"; [ $? != 1 ] || return 1
    if [ "${2:-}" = web ]; then case $svr_a in 169.254.*) return 1 ;; esac; fi
    [ -n "$svr_first" ] || svr_first=$svr_a
  done
  [ -n "$svr_first" ] && printf '%s\n' "$svr_first"
}
svc_setup() {
  SVC=""; SVC_R=""
  [ "$root" = 1 ] && [ -f "$DIR/remotehound-services" ] || return 0
  SVC=none; sn=0; seen=" "
  [ -r "$DIR/services.conf" ] || return 0
  spub=" "
  while read -r si sk sx || [ -n "$si" ]; do
    if [ "$si" = public ] && [ -z "$sx" ] && valid '^1[0-9]{4}$' "$sk"; then spub="$spub$sk "; fi
  done <"$DIR/services.conf"
  while read -r si sk sv sp sx || [ -n "$si" ]; do
    [ -n "$si" ] || continue
    if [ "$si" = public ] && [ -z "$sv" ] && valid '^1[0-9]{4}$' "$sk"; then continue; fi   # read above
    if [ -n "$sx" ] || ! valid '^1[0-9]{4}$' "$si" || [ "$si" -gt 10999 ] || ! valid '^(ssh|rdp|vnc|http|https)$' "$sk" \
      || ! valid '^[0-9]{1,5}$' "$sp" || [ "$sp" -lt 1 ] || [ "$sp" -gt 65535 ] || ! svc_host "$sv"; then
      log WARN "services.conf: skipped a line that is not valid ($(clean "$si $sk $sv $sp $sx" 120))"; continue
    fi
    case $seen in *" $si "*) log WARN "services.conf: skipped a second line for $si"; continue ;; esac
    [ "$sn" -lt 16 ] || { log WARN "services.conf: more than 16 entries; skipped $si"; continue; }
    seen="$seen$si "; sn=$((sn + 1))
    # A name is resolved now and ssh gets the address, so what it connects to
    # is what was checked (never an IPv6 or a later, public answer). If it does
    # not resolve to this network now, it is still reported (svc=) but not
    # forwarded: a lookup failing at boot must not delete the service.
    # Web pages (http, https) never reach 169.254.x, where cloud metadata answers.
    sa=$sv; sw=""
    case $sk in http|https) sw=web ;; esac
    case $sv in
      localhost) ;;
      *[!0-9.]*) sa=$(svc_resolve "$sv" "$sw") || sa="" ;;
      169.254.*) [ -z "$sw" ] || sa="" ;;
    esac
    if [ -n "$sa" ]; then SVC_R="$SVC_R $si:$sa:$sp"
    else case $sv in
      *[!0-9.]*) log WARN "services.conf: $si: $(clean "$sv" 64) does not resolve to an address on this network now${sw:+ (169.254.x not counted for web pages)}; not forwarded" ;;
      *) log WARN "services.conf: $si: web pages cannot be reached at 169.254.x (link-local addresses include cloud metadata); not forwarded" ;;
    esac; fi
    se="$si:$sk:$sv:$sp"
    case $spub in *" $si "*)
      if [ -n "$sw" ]; then se="$se:public"
      else log WARN "services.conf: $si: public links are only for web pages (http, https); ignored"; fi ;;
    esac
    if [ "$SVC" = none ]; then SVC=$se; else SVC="$SVC,$se"; fi
  done <"$DIR/services.conf"
  return 0
}

# Starts the runner outside this watchdog's lifetime, so stopping or
# restarting the tunnel never kills a running task: a transient systemd unit
# where systemd runs, else a new process group (launchd ends the job's group).
# Not with nohup: macOS 26's refuses to run in a system service.
start_runner() {
  [ "$TASKS_ON" = 1 ] || return 0
  if [ "$TEST" = 1 ] && [ -n "${RH_TEST_TASKS_LOG:-}" ]; then printf '%s\n' "$*" >>"$RH_TEST_TASKS_LOG"; return 0; fi
  r="$DIR/remotehound-tasks"
  if [ -d /run/systemd/system ] && command -v systemd-run >/dev/null 2>&1; then
    RUNNERS=$((${RUNNERS:-0} + 1))         # two runs in one second need two names
    for c in --collect --quiet; do         # systemd before 236 has no --collect
      systemd-run --quiet "$c" --unit="remotehound-task-$1-$(date +%s)-$$-$RUNNERS" /bin/sh "$r" "$@" </dev/null >/dev/null 2>&1 && return 0
    done
  fi
  (
    trap '' HUP
    command -v setsid && exec setsid /bin/sh "$r" "$@"
    command -v perl && exec perl -e 'setpgrp(0, 0); exec @ARGV' -- /bin/sh "$r" "$@"
    exec /bin/sh "$r" "$@"
  ) </dev/null >/dev/null 2>&1 &
}

# Reads ssh's stdout (the server's control lines) as they arrive.
reader() {
  while IFS= read -r line || [ -n "$line" ]; do
    line=$(clean "$line" 200)
    [ -n "$line" ] || continue
    printf '%s\n' "$line" >"$LAST"
    log INFO "server: $line"
    case $line in
      "ok $DEVICE_ID")
        printf '%s\n' "$CLIENT_VERSION" >"$DIR/.connected.tmp" && mv -f "$DIR/.connected.tmp" "$DIR/.connected"
        start_runner flush ;;
      "task "*) if valid '^task run_[a-z0-9]{6,40}$' "$line"; then start_runner run "${line#task }"; fi ;;
    esac
  done
}

# One SSH session (blocking). Returns ssh's exit code.
run_session() {
  grep -v ' server: ping$' "$LOG" 2>/dev/null | tail -n 50 >"$TAILF"
  : >"$LAST"; : >"$ERRF"
  rm -f "$FIFO"
  mkfifo "$FIFO" || { log ERROR "cannot create $FIFO"; return 1; }
  tasks_setup                              # read before the reader starts: it needs TASKS_ON
  login_setup
  svc_setup
  reader <"$FIFO" &
  READER_PID=$!
  set -f                                   # forwards are expanded unquoted below
  set -- -T -F /dev/null -i "$DIR/$KEYFILE" \
    -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o "HostKeyAlgorithms=$HOSTKEYALG" \
    -o "UserKnownHostsFile=\"$DIR/known_hosts\"" -o GlobalKnownHostsFile=/dev/null \
    -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -o ServerAliveCountMax=3 \
    -o ConnectTimeout=15 -o LogLevel=ERROR -p "$SSH_PORT"
  for f in $FORWARDS; do set -- "$@" -R "$f"; done
  for f in $SVC_R; do set -- "$@" -R "$f"; done      # checked by svc_setup: no spaces, no glob characters
  set -- "$@" "$DEVICE_ID@$SSH_HOST" agent v2 "os=$OS" "ver=$CLIENT_VERSION" \
    "host=$(host_fact)" "services=$(printf '%s' "$SERVICES" | tr ' ' ',')" "tasks=$TASK_LEVEL"
  [ -z "$LOGIN" ] || set -- "$@" "login=$LOGIN"
  [ -z "$UPDATES" ] || set -- "$@" "updates=$UPDATES"
  [ -z "$SVC" ] || set -- "$@" "svc=$SVC"
  if [ "$OS" = macos ]; then mac_facts; set -- "$@" $MAC_FACTS; fi   # under set -f: split, never globbed
  hw_facts; set -- "$@" $HW_FACTS
  set +f
  ssh "$@" <"$TAILF" >"$FIFO" 2>"$ERRF" &
  SSH_PID=$!
  wait "$SSH_PID"; rc=$?
  SSH_PID=""
  wait "$READER_PID" 2>/dev/null; READER_PID=""
  rm -f "$FIFO" "$TAILF"
  NETFAIL=0
  while IFS= read -r e || [ -n "$e" ]; do          # ssh's own messages
    e=$(clean "$e" 300); [ -n "$e" ] && log WARN "ssh: $e"
    # The server could not be reached (a firewall may have closed this
    # address): knock before the next attempt. Not for "Permission denied".
    case $e in *'Connection refused'*|*'timed out'*|*'Timeout, server'*) NETFAIL=1 ;; esac
  done <"$ERRF"
  rm -f "$ERRF"
  return "$rc"
}

# knock: this device's knock (protocol section 11), when knock.conf exists.
# At most once per 30 s window (the server opens each window once), then
# 1.5 s for the server to open this address. Without bash or openssl it says
# so once and the watchdog carries on as before. knock.sh reads the secret
# from knock.conf itself and prints only "<host> <credential id>".
knock() {
  [ -f "$KNOCKF" ] && [ -f "$KNOCKSH" ] || return 0
  if ! command -v bash >/dev/null 2>&1 || ! command -v openssl >/dev/null 2>&1; then
    [ -n "$KNOCK_SKIP" ] || log INFO "not knocking: bash or openssl is not installed"
    KNOCK_SKIP=1; return 0
  fi
  w=$(($(date +%s) / 30))
  if [ "$TEST" = 1 ] && [ -n "${RH_TEST_KNOCK_WINDOW:-}" ]; then   # tests: window = base + attempts x step
    w=$((RH_TEST_KNOCK_WINDOW + loops * ${RH_TEST_KNOCK_STEP:-0}))
  fi
  [ "$(cat "$KNOCKW" 2>/dev/null)" = "$w" ] && return 0
  printf '%s\n' "$w" >"$KNOCKW"
  if out=$(bash "$KNOCKSH" "$KNOCKF" </dev/null 2>/dev/null); then
    log INFO "knocked $(clean "$out" 120)"
  else
    krc=$?
    rm -f "$KNOCKW"                        # nothing (complete) was sent: the next attempt may knock
    log WARN "knock failed (rc=$krc)"
  fi
  nap 1.5 || nap 2                         # an old sleep without fractions: 2 s
}

on_signal() {
  trap - TERM INT HUP
  for p in $SSH_PID $READER_PID $NAP_PID; do kill "$p" 2>/dev/null; done
  rm -f "$FIFO" "$TAILF" "$ERRF" "$PIDF"
  log INFO "stopping (SIG$1)"
  kill -s "$1" "$$"                        # die by the signal: a clean stop for systemd
  exit 143
}

main() {
  [ -d "$DIR" ] || exit 1
  trap 'on_signal TERM' TERM; trap 'on_signal INT' INT; trap 'on_signal HUP' HUP
  echo "$$" >"$PIDF"
  if ! load_conf; then
    log ERROR "device.conf, the key or known_hosts is missing or invalid; run the enroll command again"
    nap 60; rm -f "$PIDF"; exit 1
  fi
  # On power, a Mac does not sleep while this watchdog runs, so it stays
  # reachable; on battery it sleeps as usual (-s only: no -i). The display
  # still sleeps and locks. caffeinate (OS X 10.8+) ends with the watchdog.
  if [ "$OS" = macos ] && command -v caffeinate >/dev/null 2>&1; then
    caffeinate -s -w "$$" </dev/null >/dev/null 2>&1 &
  fi
  backoff=2; loops=0; knock_next=1            # knock on start (if there is a credential)
  while :; do
    if [ "$(cat "$STATE" 2>/dev/null)" = revoked ]; then
      log INFO "device is revoked; not connecting (run the enroll command again to reconnect)"
      login_forget
      rm -f "$PIDF"; exit 0
    fi
    if [ "$knock_next" = 1 ]; then knock; fi
    start=$(date +%s)
    log INFO "connecting to $SSH_HOST:$SSH_PORT as $DEVICE_ID (forwards: ${FORWARDS:-none})"
    run_session; rc=$?
    log INFO "ssh exited rc=$rc"
    if [ "$(cat "$LAST" 2>/dev/null)" = revoked ]; then
      printf 'revoked\n' >"$STATE"
      log WARN "the server revoked this device; stopping for good"
      login_forget
      rm -f "$PIDF" "$LAST"; exit 0
    fi
    knock_next=$NETFAIL                    # refused / timed out: knock before the next try
    if [ $(($(date +%s) - start)) -gt 60 ]; then backoff=2
    else backoff=$((backoff * 2)); [ "$backoff" -gt 300 ] && backoff=300; fi
    jitter=$(awk -v b="$backoff" -v seed="$(($$ + loops * 7919 + $(date +%s)))" \
      'BEGIN { srand(seed); print int(rand() * (int(b / 2) + 1)) }')
    log INFO "retrying in ${backoff}s (+${jitter}s jitter)"
    loops=$((loops + 1))
    if [ "$TEST" = 1 ] && [ "$loops" -ge "${RH_TEST_MAX_LOOPS:-1000000}" ]; then
      log INFO "test: stopping after $loops attempts"; rm -f "$PIDF"; exit 0
    fi
    nap $((backoff + jitter))
  done
}

main "$@"
RH_TUNNEL_EOF
}

# -----------------------------------------------------------------------------
#  knock.sh - the watchdog's knock (protocol section 11). Written verbatim.
#  bash only for /dev/udp; the watchdog itself stays /bin/sh.
# -----------------------------------------------------------------------------
rh_write_knock() {
  cat <<'RH_KNOCK_EOF'
#!/bin/bash
# RemoteHound knock (written by the RemoteHound bootstrap; protocol section 11).
#
#   bash knock.sh <knock.conf>
#
# Sends this device's knock to the RemoteHound server's host firewall, so it
# lets this computer's current public address reach the tunnel port for a
# while. Three UDP datagrams "rh1 <id> <i>" go to ports derived from the
# secret and the current 30-second window:
#   h = HMAC-SHA256(key = the secret's hex text, "rh-knock-v1|<id>|<window>")
#   port i = base + (16-bit big-endian h[2i..2i+1]) mod range
# A knock is not a login: the tunnel still needs this device's key.
# The secret is read from knock.conf and never put on a command line (other
# users of this computer can see command lines): the HMAC is built from two
# plain SHA-256 runs of openssl. Prints "<host> <id>" on success, never the
# secret. Exit 2: knock.conf missing or invalid; 3: no openssl; 4: hashing
# failed; 5: a datagram could not be sent.
set -u
LC_ALL=C; export LC_ALL
f=${1:-}
[ -r "$f" ] || exit 2
command -v openssl >/dev/null 2>&1 || exit 3
id=""; s=""; h=""; b=""; r=""
while IFS='=' read -r k v || [ -n "$k" ]; do            # parsed, never sourced
  case $k in
    RH_KNOCK_ID) id=$v ;;     RH_KNOCK_SECRET) s=$v ;;   RH_KNOCK_HOST) h=$v ;;
    RH_KNOCK_BASE) b=$v ;;    RH_KNOCK_RANGE) r=$v ;;
  esac
done <"$f"
re_id='^kn_[a-z0-9]{8,32}$'; re_hex='^[0-9a-f]{64}$'
re_host='^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$'; re_num='^[1-9][0-9]{0,4}$'
[[ $id =~ $re_id && $s =~ $re_hex && $h =~ $re_host && $b =~ $re_num && $r =~ $re_num ]] || exit 2
(( r >= 64 && r <= 4096 && b + r - 1 <= 65535 )) || exit 2
# The key is 64 bytes, exactly one SHA-256 block: no key hashing, no padding.
# HMAC = H((K xor opad) || H((K xor ipad) || message)), the pads as \x escapes.
ipad=""; opad=""
for ((i = 0; i < 64; i++)); do
  printf -v c '%d' "'${s:i:1}"
  printf -v ipad '%s\\x%02x' "$ipad" $((c ^ 0x36))
  printf -v opad '%s\\x%02x' "$opad" $((c ^ 0x5c))
done
w=$(($(date +%s) / 30))
# shellcheck disable=SC2059 # the pads are format strings of \x escapes on purpose
mac=$({ printf "$opad"; { printf "$ipad"; printf 'rh-knock-v1|%s|%s' "$id" "$w"; } | openssl dgst -sha256 -binary; } |
  openssl dgst -sha256 | sed 's/.*= *//')
[[ $mac =~ $re_hex ]] || exit 4
for i in 0 1 2; do
  p=$((b + 16#${mac:i*4:4} % r))
  printf 'rh1 %s %s' "$id" "$i" >"/dev/udp/$h/$p" || exit 5
  [ "$i" = 2 ] || sleep 0.3
done
printf '%s %s\n' "$h" "$id"
RH_KNOCK_EOF
}

# -----------------------------------------------------------------------------
#  uninstall.sh - written verbatim. Works out what to remove from where it is.
# -----------------------------------------------------------------------------
rh_write_uninstall() {
  cat <<'RH_UNINSTALL_EOF'
#!/bin/sh
# RemoteHound uninstaller: stops the tunnel, removes its service entry and
# deletes this folder (key, config, logs). It does NOT turn off sshd, Remote
# Login, Screen Sharing or GNOME Remote Desktop: you may rely on them.
# Run with sudo if RemoteHound was installed with sudo.
set -u
DIR=$(cd "$(dirname "$0")" && pwd)
LABEL=net.remotehound.tunnel
UNIT=remotehound-tunnel.service

run() {   # runs a command quietly; RH_TEST_MODE=1 (tests only) prints it instead
  if [ "${RH_TEST_MODE:-0}" = 1 ]; then echo "  (test mode) would run: $*"; return 0; fi
  "$@" >/dev/null 2>&1
}
need_root() {
  [ "$(id -u)" -eq 0 ] || { echo "Run this with sudo:  sudo sh '$DIR/uninstall.sh'"; exit 1; }
  # A signed update would start the tunnel again: none runs from here on.
  if [ -f "$DIR/remotehound-tasks" ]; then run /bin/sh "$DIR/remotehound-tasks" _stop-update; fi
}
proc_is() {   # PID NAME: is PID a process with NAME in its command line? (not every ps knows -p)
  case $1 in ''|*[!0-9]*) return 1 ;; esac
  if [ -r "/proc/$1/cmdline" ]; then tr '\000' ' ' <"/proc/$1/cmdline" 2>/dev/null | grep -q "$2"
  else ps -p "$1" -o args= 2>/dev/null | grep -q "$2"; fi
}
# Every step is tried, then checked (v16): what is left is named, exit 1.
FAILED=""
failed() { FAILED="${FAILED:+$FAILED; }$1"; }
gone() {      # PATH must be gone now
  if [ "${RH_TEST_MODE:-0}" != 1 ] && [ -e "$1" ]; then failed "$1"; fi
}
loaded() {    # DOMAIN: job loaded? (10.9: no print)
  case $(sw_vers -productVersion 2>/dev/null) in 10.[0-9]|10.[0-9].*) launchctl list "$LABEL" ;; *) launchctl print "$1/$LABEL" ;; esac
}
users() {     # PIDs using $DIR (a stray ssh -R)
  { ps ax -o pid= -o args= 2>/dev/null || ps -o pid= -o args=; } | D="$DIR/" awk -v me=$$ \
    'index($0, ENVIRON["D"]) && !index($0, ENVIRON["D"] "uninstall.sh") && $1 != me { printf "%s%s", s, $1; s = " " }'
}
some() { [ -n "$("$@")" ]; }
still() {     # COMMAND...: still true after 5 s?
  [ "${RH_TEST_MODE:-0}" != 1 ] || return 1
  s_i=0
  while "$@" >/dev/null 2>&1; do
    s_i=$((s_i + 1)); [ "$s_i" -lt 5 ] || return 0; sleep 1
  done
  return 1
}

main() {
  case $DIR in */remotehound|*/RemoteHound) ;; *) echo "Refusing to run from $DIR"; exit 1 ;; esac
  sudo=""
  case $(uname -s) in
    Linux)
      if [ "$DIR" = /etc/remotehound ]; then
        need_root; sudo="sudo "
        run systemctl disable --now "$UNIT"
        if still systemctl is-active --quiet "$UNIT"; then failed "the service $UNIT is still running"; fi
        run rm -f "/etc/systemd/system/$UNIT"; gone "/etc/systemd/system/$UNIT"
        run systemctl daemon-reload
      elif [ -f "$HOME/.config/systemd/user/$UNIT" ]; then
        run systemctl --user disable --now "$UNIT"
        if still systemctl --user is-active --quiet "$UNIT"; then failed "the service $UNIT is still running"; fi
        run rm -f "$HOME/.config/systemd/user/$UNIT"; gone "$HOME/.config/systemd/user/$UNIT"
        run systemctl --user daemon-reload
      fi ;;
    Darwin)
      if [ "$DIR" = "/Library/Application Support/RemoteHound" ]; then
        need_root; sudo="sudo "
        run launchctl bootout "system/$LABEL" \
          || run launchctl unload "/Library/LaunchDaemons/$LABEL.plist"   # OS X < 10.10
        if still loaded system; then failed "the service $LABEL is still loaded"; fi
        run rm -f "/Library/LaunchDaemons/$LABEL.plist"; gone "/Library/LaunchDaemons/$LABEL.plist"
      else
        run launchctl bootout "gui/$(id -u)/$LABEL" \
          || run launchctl unload "$HOME/Library/LaunchAgents/$LABEL.plist"
        if still loaded "gui/$(id -u)"; then failed "the service $LABEL is still loaded"; fi
        run rm -f "$HOME/Library/LaunchAgents/$LABEL.plist"; gone "$HOME/Library/LaunchAgents/$LABEL.plist"
      fi ;;
  esac
  # A watchdog started without a service manager (or still shutting down).
  pid=$(cat "$DIR/tunnel.pid" 2>/dev/null || :)
  if proc_is "$pid" 'tunnel\.sh'; then
    run pkill -P "$pid"     # its ssh, knock and sleep children first: they write in $DIR
    run kill "$pid"
    if still proc_is "$pid" 'tunnel\.sh'; then failed "the tunnel (process $pid) is still running"; fi
  fi
  if [ "${RH_TEST_MODE:-0}" != 1 ]; then
    for p in $(users); do run kill "$p"; done
    if still some users; then failed "processes still using $DIR ($(users))"; fi
  fi
  # The passkey sign-in line, while what removes it is still here.
  if [ -f "$DIR/login.conf" ]; then
    if [ "${RH_TEST_MODE:-0}" = 1 ]; then echo "  (test mode) would run: remotehound-login _forget"
    elif ! /bin/sh "$DIR/remotehound-login" _forget </dev/null; then     # it says what to delete by hand
      failed "the passkey sign-in line (see above)"
    fi
  fi
  # A child still finishing (a knock writing .knock_window, ssh closing its
  # log) can create a file while rm runs and leave the folder behind: retry.
  run rm -rf "$DIR"
  i=0
  while [ "${RH_TEST_MODE:-0}" != 1 ] && [ -d "$DIR" ] && [ $i -lt 5 ]; do
    i=$((i + 1)); sleep 1
    run rm -rf "$DIR"
  done
  gone "$DIR"
  if [ -n "$FAILED" ]; then
    echo "RemoteHound could not be removed completely. Still there: $FAILED."
    echo "Fix: run this again (${sudo}sh '$DIR/uninstall.sh'), or remove those by hand."
    exit 1
  fi
  echo "RemoteHound has been removed from this computer."
  echo "SSH / Remote Login / Screen Sharing were left as they are; turn them off in"
  echo "your system settings if you no longer need them."
}

main "$@"
RH_UNINSTALL_EOF
}

# -----------------------------------------------------------------------------
#  remotehound-tasks - the device task runner (ADR-0007, protocol section 12).
#  Written verbatim.
# -----------------------------------------------------------------------------
rh_write_tasks() {
  cat <<'RH_TASKS_EOF'
#!/bin/sh
# RemoteHound task runner (written by the RemoteHound bootstrap; protocol
# section 12). Runs as root, one task at a time.
#
# What this computer runs is decided HERE, by its level in tasks.conf, which
# only root on this computer can change:
#   off      nothing (the default)
#   catalog  the maintenance tasks built into this file (and system.inventory,
#            logs.errors and security.posture, which only read; security.scan can
#            also install approved scanners). The server only names a task and sends
#            parameters; every parameter is checked against this file's own
#            rules before anything runs. Also new versions of this client, but
#            only newer ones signed with a key in update-keys ("updates off"
#            refuses them too).
#   custom   the catalog, plus scripts written by RemoteHound admins (and unsigned
#            client updates), each run only if its SHA-256 matches.
#
# Usage (as root):
#   sh remotehound-tasks status | history
#   sh remotehound-tasks enable catalog|custom | disable | pause | resume
#   sh remotehound-tasks updates on|off
# Used by tunnel.sh:
#   remotehound-tasks run <run-id>   the server said "task <run-id>"
#   remotehound-tasks flush          after every connect: re-send results,
#                                    recover interrupted runs, fetch queued ones
#
# Every run has a folder tasks/runs/<run-id>/ whose "state" is written before
# each step, so a crash, power loss or restart is noticed by the next flush:
# a run found "running" is reported "interrupted" and not run again, unless
# the task is idempotent. Results wait in tasks/outbox/ until the server
# confirms them. Events are logged to tasks/tasks.log (never passwords, never
# script bodies).
set -u
umask 077
LC_ALL=C; export LC_ALL

SELF=$0
TEST=${RH_TEST_MODE:-0}
# A fixed PATH, set before any other command runs: everything below runs as
# root, so a command must never resolve to a folder another account can write
# (/usr/local/bin is often the console user's on a Mac with Homebrew). Tests
# put their stub commands first on PATH.
if [ "$TEST" != 1 ]; then PATH=/usr/sbin:/usr/bin:/sbin:/bin; fi
export PATH
DIR=${RH_DIR:-$(cd "$(dirname "$0")" && pwd)}
CONF="$DIR/device.conf"; TCONF="$DIR/tasks.conf"; T="$DIR/tasks"
RUNS="$T/runs"; INBOX="$T/inbox"; OUTBOX="$T/outbox"; LOCK="$T/lock"; TLOG="$T/tasks.log"
MAX_PART=520000         # output kept on disk: two parts of about 512 KiB (at most 1 MiB)
MAX_SEND=262144          # output sent with a result: the last 256 KiB
MAX_SCRIPT=65536         # custom scripts
MAX_UPDATE=196608        # the client.update script (the whole bootstrap in update mode); client.signed, packed
MAX_PAYLOAD=307200       # a task-fetch answer (base64 of the update script + JSON)
MAX_RUNS=500             # run folders kept (oldest final ones are pruned first)
HAVE_LOCK=0; FETCH_FAILED=0; P_ERR=""; SECRET_B64=""; SCRIPT_B64=""
LOGIND_DIR=/etc/systemd/logind.conf.d; REBOOT_REQ=/var/run/reboot-required; PSDIR=/sys/class/power_supply
OCLP_DIR="/Library/Application Support/Dortania"
GRACE=10
if [ "$TEST" = 1 ]; then         # test hooks (client/test/run.sh only)
  LOGIND_DIR=${RH_TEST_LOGIND_DIR:-$T/test-logind}; REBOOT_REQ=${RH_TEST_REBOOT_REQUIRED:-$T/test-reboot-required}
  OCLP_DIR=${RH_TEST_OCLP_DIR:-$T/test-oclp}
  PSDIR=${RH_TEST_POWER_SUPPLY:-$T/test-power}; GRACE=${RH_TEST_KILL_GRACE:-$GRACE}
fi
RUN_RE='^run_[a-z0-9]{6,40}$'

# ---- small helpers ------------------------------------------------------------
have() { command -v "$1" >/dev/null 2>&1; }
log() {
  [ -d "$T" ] || return 0
  size=$(wc -c 2>/dev/null <"$TLOG" | tr -d ' ')
  if [ "${size:-0}" -gt 1048576 ] 2>/dev/null; then mv -f "$TLOG" "$TLOG.1"; fi
  lvl=$1; shift
  printf '%s %s %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$lvl" "$*" >>"$TLOG"
}
clean() { printf '%s' "$1" | tr -d '\000-\037\177' | cut -c "1-$2"; }
valid() {
  case $2 in *'
'*) return 1 ;; esac
  printf '%s\n' "$2" | grep -Eq "$1"
}
die() { printf 'remotehound-tasks: %s\n' "$*" >&2; exit 1; }
now() { if [ "$TEST" = 1 ] && [ -n "${RH_TEST_NOW:-}" ]; then printf '%s' "$RH_TEST_NOW"; else date +%s; fi; }
is_root() {
  if [ "$TEST" = 1 ] && [ "${RH_TEST_ROOT:-0}" = 1 ]; then return 0; fi
  [ "$(id -u)" -eq 0 ]
}
boot_id() {
  if [ "$TEST" = 1 ] && [ -n "${RH_TEST_BOOT_ID:-}" ]; then b=$RH_TEST_BOOT_ID
  elif [ -r /proc/sys/kernel/random/boot_id ]; then b=$(cat /proc/sys/kernel/random/boot_id)
  else b=$(sysctl -n kern.boottime 2>/dev/null | sed -n 's/^{ sec = \([0-9]*\),.*/\1/p'); fi
  printf '%s' "$b" | tr -cd 'A-Za-z0-9-' | cut -c1-64
}
b64dec() {   # stdin -> stdout
  if printf 'QQ==' | base64 -d >/dev/null 2>&1; then base64 -d
  elif printf 'QQ==' | base64 -D >/dev/null 2>&1; then base64 -D
  else openssl base64 -d -A; fi
}
sha256f() {
  if have sha256sum; then sha256sum "$1" | awk '{ print $1 }'
  elif have shasum; then shasum -a 256 "$1" | awk '{ print $1 }'
  else openssl dgst -sha256 "$1" | awk '{ print $NF }'; fi
}
set_state() { printf '%s\n' "$2" >"$1/state.tmp" && mv -f "$1/state.tmp" "$1/state"; }
alive() { case $1 in ''|*[!0-9]*) return 1 ;; esac; kill -0 "$1" 2>/dev/null; }
# proc_is PID NAME: is PID a process with NAME in its command line? /proc where
# there is one: BusyBox's ps has no -p, and minimal systems have no ps.
proc_is() {
  case $1 in ''|*[!0-9]*) return 1 ;; esac
  if [ -r "/proc/$1/cmdline" ]; then tr '\000' ' ' <"/proc/$1/cmdline" 2>/dev/null | grep -q "$2"
  else ps -p "$1" -o args= 2>/dev/null | grep -q "$2"; fi
}

# device.conf: parsed, never sourced; the same rules as tunnel.sh.
load_conf() {
  DEVICE_ID=""; SSH_HOST=""; SSH_PORT=""; OS=""; KEYFILE=id_ed25519
  [ -r "$CONF" ] || return 1
  while IFS='=' read -r k v || [ -n "$k" ]; do
    case $k in
      RH_DEVICE_ID) DEVICE_ID=$v ;; RH_SSH_HOST) SSH_HOST=$v ;; RH_SSH_PORT) SSH_PORT=$v ;;
      RH_OS) OS=$v ;; RH_KEYFILE) KEYFILE=$v ;;
    esac
  done <"$CONF"
  valid '^dev_[a-z0-9]{6,40}$' "$DEVICE_ID" || return 1
  valid '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$' "$SSH_HOST" || return 1
  valid '^[0-9]{1,5}$' "$SSH_PORT" || return 1
  case $OS in linux|macos) ;; *) case $(uname -s) in Darwin) OS=macos ;; *) OS=linux ;; esac ;; esac
  if [ "$TEST" = 1 ] && [ -n "${RH_TEST_OS:-}" ]; then OS=$RH_TEST_OS; fi
  case $KEYFILE in id_ed25519|id_rsa) ;; *) return 1 ;; esac
  HOSTKEYALG=$(awk 'NR == 1 { print $2 }' "$DIR/known_hosts" 2>/dev/null)
  case $HOSTKEYALG in ssh-ed25519|ssh-rsa) ;; *) return 1 ;; esac
  [ -r "$DIR/$KEYFILE" ]
}

# tasks.conf: LEVEL (off|catalog|custom), PAUSED (0|1) and UPDATES (on|off, signed
# client versions; on when not set). Anything odd is off.
read_level() {
  LEVEL=off; PAUSED=0; UPDATES=on
  [ -r "$TCONF" ] || return 0
  while IFS='=' read -r k v || [ -n "$k" ]; do
    case $k in RH_TASKS) LEVEL=$v ;; RH_TASKS_PAUSED) PAUSED=$v ;; RH_UPDATES) UPDATES=$v ;; esac
  done <"$TCONF"
  case $UPDATES in on) ;; *) UPDATES=off ;; esac
  case $LEVEL in off|catalog|custom) ;; *) LEVEL=off ;; esac
  case $PAUSED in 1) ;; *) PAUSED=0 ;; esac
}
write_level() {
  printf 'RH_TASKS=%s\nRH_TASKS_PAUSED=%s\nRH_UPDATES=%s\n' "$LEVEL" "$PAUSED" "$UPDATES" >"$TCONF.tmp" && chmod 600 "$TCONF.tmp" && mv -f "$TCONF.tmp" "$TCONF"
}

# The task login (protocol 11.4): its own connection, never the tunnel.
ssh_task() {
  set -- -T -F /dev/null -i "$DIR/$KEYFILE" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o "HostKeyAlgorithms=$HOSTKEYALG" -o "UserKnownHostsFile=\"$DIR/known_hosts\"" -o GlobalKnownHostsFile=/dev/null \
    -o ConnectTimeout=15 -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -o LogLevel=ERROR \
    -p "$SSH_PORT" "$DEVICE_ID+task@$SSH_HOST" "$@"
  if [ "${SSH_EXEC:-0}" = 1 ]; then exec ssh "$@"; fi
  ssh "$@"
}
# The answer has FETCH_MAX seconds in all. Without that limit a server could keep a
# runner waiting for days and have it act after things changed on this computer.
FETCH_MAX=300
if [ "$TEST" = 1 ]; then FETCH_MAX=${RH_TEST_FETCH_MAX:-$FETCH_MAX}; fi
fetch_run() {            # RUN-ID
  ( SSH_EXEC=1; ssh_task task-fetch v1 "$1" ) </dev/null &
  fp=$!
  (
    exec >/dev/null 2>&1; fi=0
    while kill -0 "$fp" && [ "$fi" -lt "$FETCH_MAX" ]; do sleep 1; fi=$((fi + 1)); done
    kill "$fp"; sleep 2; kill -9 "$fp"
  ) &
  fk=$!
  wait "$fp"; fr=$?
  kill "$fk" 2>/dev/null
  return "$fr"
}

# JSON -> "path=value" lines (the bootstrap's parser): no eval, control
# characters removed. Long values (scripts, the password) are cut out of the
# payload before it gets here: they arrive base64-encoded.
jflat() {
  awk '
  function ws() { while (pos <= n && index(" \t\r\n", substr(s, pos, 1)) > 0) pos++ }
  function str(   c, out) {
    out = ""; pos++
    while (pos <= n) {
      c = substr(s, pos, 1)
      if (c == "\"") { pos++; return out }
      if (c == "\\") {
        pos++; c = substr(s, pos, 1)
        if (c == "u") { c = "?"; pos += 4 }
        else if (c == "n" || c == "r" || c == "t" || c == "b" || c == "f") c = " "
      }
      out = out c; pos++
    }
    bad = 1; return out
  }
  function val(path,   c, cl, d, k, i, start) {
    if (bad || depth > 4) { bad = 1; return }
    ws(); c = substr(s, pos, 1)
    if (c == "{" || c == "[") {
      cl = (c == "{") ? "}" : "]"
      depth++; pos++; ws(); i = 0
      if (substr(s, pos, 1) == cl) { pos++; depth--; return }
      while (!bad) {
        ws()
        if (c == "{") {
          if (substr(s, pos, 1) != "\"") { bad = 1; return }
          k = str(); ws()
          if (substr(s, pos, 1) != ":") { bad = 1; return }
          pos++
          val((path == "") ? k : (path "." k))
        } else {
          val((path == "") ? i : (path "." i)); i++
        }
        ws(); d = substr(s, pos, 1); pos++
        if (d == cl) { depth--; return }
        if (d != ",") { bad = 1; return }
      }
      return
    }
    if (c == "\"") { print path "=" str(); return }
    start = pos
    while (pos <= n && index("+-.0123456789abcdefghijklmnopqrstuvwxyzE", substr(s, pos, 1)) > 0) pos++
    if (pos == start) { bad = 1; return }
    print path "=" substr(s, start, pos - start)
  }
  { s = s $0 "\n" }
  END { n = length(s); pos = 1; depth = 0; bad = 0; val(""); if (bad) exit 2 }
  ' | tr -d '\000-\011\013-\037\177'
}
kvget() { awk -v k="$2" 'index($0, k "=") == 1 { print substr($0, length(k) + 2); exit }' "$1"; }

# ---- the lock: one run at a time, stale locks taken over -----------------------
lock_alive() {
  [ "$1" != "$$" ] && proc_is "$1" 'remotehound-tasks'
}
# Creates FILE holding this runner's PID, only if FILE does not exist. The shell
# does it itself (noclobber: O_CREAT|O_EXCL). mkdir must not decide who holds a
# lock: the one in uutils coreutils (Ubuntu 26.04) looks first and creates
# afterwards, so several callers "create" the same folder at once.
lock_make() { ( set -C; echo "$$" >"$1" ) 2>/dev/null; }
lock_mine() { [ "$(cat "$1" 2>/dev/null)" = "$$" ]; }
lock_old() { [ -n "$(find "$1" -prune -mmin +1 2>/dev/null)" ]; }
# Whoever creates lock/pid holds the lock.
lock_take() {
  if ! lock_get; then return 1; fi
  if held; then log INFO "RemoteHound is being installed or removed; not now"; lock_drop; return 1; fi      # after taking it: _stop-update looks for holders
}
HOLD="$DIR/.installing"
held() { [ -n "$(find "$HOLD" -prune -mmin -10 2>/dev/null)" ] && [ "$(cat "$HOLD" 2>/dev/null)" = "$(boot_id)" ]; }
lock_get() {
  mkdir -p "$T" "$RUNS" "$INBOX" "$OUTBOX" && chmod 700 "$T" 2>/dev/null
  lt=0
  while :; do
    mkdir -p "$LOCK" 2>/dev/null
    if lock_make "$LOCK/pid"; then HAVE_LOCK=1; rm -f "$LOCK"/pid.claim.*; return 0; fi
    if lp=$(cat "$LOCK/pid" 2>/dev/null); then break; fi
    # No pid file after all: its holder has just let go. Try again.
    lt=$((lt + 1)); [ "$lt" -lt 5 ] || return 1
  done
  if [ -z "$lp" ]; then
    # Created but not written yet; after a minute its writer is gone.
    sleep 1; lp=$(cat "$LOCK/pid" 2>/dev/null) || return 1
    if [ -z "$lp" ] && ! lock_old "$LOCK/pid"; then return 1; fi
  fi
  if lock_alive "$lp"; then return 1; fi
  # Stale: one taker (lock_steal); the marker before v16 (lock.takeover) is ignored.
  if lock_old "$LOCK.takeover"; then rm -rf "$LOCK.takeover"; fi
  if lock_steal "$LOCK/pid" "$lp"; then
    HAVE_LOCK=1; rm -f "$LOCK"/pid.claim.*
    log WARN "took over a stale lock (pid ${lp:-none} is gone)"
    rm -f "$LOCK/run"
  fi
  [ "$HAVE_LOCK" = 1 ]
}
# lock_steal FILE SEEN: one taker of a stale lock (v16, protocol section 12.5).
lock_gone() { if [ -n "$1" ]; then ! lock_alive "$1"; else lock_old "$2"; fi; }
lock_steal() {
  ls_c="$1.claim.${2:-none}"; ls_d=0; ls_h=
  while :; do
    if lock_make "$ls_c"; then
      ls_r=1
      if [ "$(cat "$1" 2>/dev/null)" = "$2" ] && lock_gone "$2" "$1"; then
        if { echo "$$" >"$1.new.$$" && mv -f "$1.new.$$" "$1"; } 2>/dev/null; then ls_r=0; fi
        rm -f "$1.new.$$"
      fi
      if [ "$(cat "$1" 2>/dev/null)" != "$2" ]; then
        while [ "$ls_d" -ge 0 ]; do rm -f "$ls_c"; ls_c=${ls_c%.*}; ls_d=$((ls_d - 1)); done
      fi
      return "$ls_r"
    fi
    ls_o=$(cat "$ls_c" 2>/dev/null) || return 1
    case $ls_o in *[!0-9]*) return 1 ;; esac
    lock_gone "$ls_o" "$ls_c" || return 1
    ls_d=$((ls_d + 1))
    if [ "$ls_d" -gt 3 ]; then   # all gone, 5 min old (full disk): again, once
      [ -z "$ls_h" ] && [ -n "$(find "$ls_c" -prune -mmin +5 2>/dev/null)" ] || return 1; rm -f "$1".claim.*; ls_h=1; ls_c="$1.claim.${2:-none}"; ls_d=0; continue
    fi
    ls_c="$ls_c.${ls_o:-none}"
  done
}
# HAVE_LOCK first: a signal in here runs lock_drop again, when the lock may
# already be the next runner's. The pid file goes last; rmdir leaves the folder
# alone if the next runner is already in it.
lock_drop() {
  [ "$HAVE_LOCK" = 1 ] || return 0
  HAVE_LOCK=0
  lock_mine "$LOCK/pid" || return 0
  rm -f "$LOCK/run" "$LOCK/pid.new"; rm -f "$LOCK/pid"
  rmdir "$LOCK" 2>/dev/null || :
}

# ---- results ---------------------------------------------------------------------
# finish DIR ID STATUS EXIT [MESSAGE]: final state, then queue the result.
finish() {
  [ $# -ge 5 ] && printf '%s\n' "$5" >>"$1/output.log"
  printf '%s\n' "$4" >"$1/exit"
  date +%s >"$1/finished"
  set_state "$1" "$3"
  printf '%s %s\n' "$3" "$4" >"$OUTBOX/$2.tmp" && mv -f "$OUTBOX/$2.tmp" "$OUTBOX/$2"
  log INFO "run $2: $3 (exit $4)"
}
assemble_output() {   # DIR: the captured parts become output.log (after any earlier lines)
  if [ -f "$1/out.1" ] || [ -f "$1/out.0" ]; then
    cat "$1/out.1" "$1/out.0" 2>/dev/null >>"$1/output.log"
    rm -f "$1/out.1" "$1/out.0"
  fi
}
send_outbox() {
  for f in "$OUTBOX"/run_*; do
    [ -f "$f" ] || continue
    id=${f##*/}
    case $id in *.tmp) continue ;; esac
    valid "$RUN_RE" "$id" || { rm -f "$f"; continue; }
    read -r st ex <"$f" || :
    valid '^(done|failed|timed_out|refused|interrupted|expired|skipped)$' "${st:-}" && valid '^-?[0-9]{1,3}$' "${ex:-}" \
      || { log WARN "run $id: queued result unreadable; dropped"; rm -f "$f"; continue; }
    out=$(tail -c "$MAX_SEND" "$RUNS/$id/output.log" 2>/dev/null | ssh_task task-result v1 "$id" "$st" "$ex" 2>"$T/result.err"); rc=$?
    if [ "$out" = ok ]; then
      rm -f "$f"; log INFO "run $id: result $st delivered"
    elif grep -q 'not-found' "$T/result.err" 2>/dev/null; then
      rm -f "$f"; log WARN "run $id: the server does not expect this result any more; dropped"
    else
      log WARN "run $id: result not delivered (ssh rc=$rc); kept for the next connect"
      [ "$rc" -eq 255 ] && break            # no connection: try them all later
    fi
  done
  rm -f "$T/result.err"
}

# ---- parameters (protocol 11.6): this file's rules are the authority -------------
p_has() { grep -q "^params\.$1=" "$KV"; }
p_get() { kvget "$KV" "params.$1"; }
p_ok() { printf '%s=%s\n' "$1" "$2" >>"$PDIR/params.ok"; }
p_enum() {   # NAME DEFAULT VALUE...
  pn=$1; pd=$2; shift 2
  if p_has "$pn"; then pv=$(p_get "$pn"); else pv=$pd; fi
  [ -n "$pv" ] || { P_ERR="parameter '$pn' is required"; return 1; }
  for po in "$@"; do if [ "$pv" = "$po" ]; then p_ok "$pn" "$pv"; return 0; fi; done
  P_ERR="parameter '$pn' must be one of: $*"; return 1
}
p_int() {    # NAME DEFAULT MIN MAX ("" default: optional)
  if p_has "$1"; then pv=$(p_get "$1"); else pv=$2; fi
  [ -n "$pv" ] || return 0
  # leading zeros dropped (007 -> 7), so no later $(( )) reads the value as octal
  if valid '^[0-9]{1,6}$' "$pv"; then pv=$(printf '%s' "$pv" | sed 's/^0*\([0-9]\)/\1/'); fi
  if valid '^[0-9]{1,6}$' "$pv" && [ "$pv" -ge "$3" ] && [ "$pv" -le "$4" ]; then p_ok "$1" "$pv"; return 0; fi
  P_ERR="parameter '$1' must be a whole number from $3 to $4"; return 1
}
p_re() {     # NAME REQUIRED(1|0) REGEX
  if p_has "$1"; then pv=$(p_get "$1")
  elif [ "$2" = 1 ]; then P_ERR="parameter '$1' is required"; return 1
  else return 0; fi
  if valid "$3" "$pv"; then p_ok "$1" "$pv"; return 0; fi
  P_ERR="parameter '$1' is not valid"; return 1
}
# software.install (protocol 12.8): the allowlist and bundles. The device is the
# authority: an ID that is not here is refused, whatever the server sends.
SI_BUNDLES="admin-tools network-tools"
SI_ADMIN="chrome putty sysinternals powershell vscode 7zip notepadplusplus winscp wireshark git"
SI_NET="mtr traceroute tcptraceroute tracepath arping iperf3 speedtest iftop nload bmon nethogs iptraf-ng vnstat termshark ngrep tcpflow socat net-tools conntrack ethtool ipcalc drill lsof httpie swaks nmap tcpdump dig whois netcat"
SI_OTHER="whatsapp"   # allowlisted, in no bundle
SI_ALL="$SI_ADMIN $SI_NET $SI_OTHER"
SI_SET_RE='^[a-z0-9][a-z0-9-]{0,30}(,[a-z0-9][a-z0-9-]{0,30}){0,63}$'
SC_IDS="clamav lynis yara trivy hayabusa"   # security.scan: the approved tools (protocol 12.15)
p_set() {    # NAME KNOWN: an optional comma-separated set of known IDs, no duplicates
  p_has "$1" || return 0
  pv=$(p_get "$1"); [ -n "$pv" ] || return 0
  valid "$SI_SET_RE" "$pv" || { P_ERR="parameter '$1' must be a comma-separated list of at most 64 IDs"; return 1; }
  ps_seen=" "
  for pe in $(printf '%s' "$pv" | tr ',' ' '); do   # only [a-z0-9-] after the check above
    case " $2 " in *" $pe "*) ;; *) P_ERR="parameter '$1': unknown ID '$pe' (this client does not have it)"; return 1 ;; esac
    case $ps_seen in *" $pe "*) P_ERR="parameter '$1': '$pe' is listed twice"; return 1 ;; esac
    ps_seen="$ps_seen$pe "
  done
  p_ok "$1" "$pv"
}
check_params() {   # DIR TASK: writes DIR/params.ok, or sets P_ERR
  PDIR=$1; : >"$PDIR/params.ok"
  case $2 in
    os.patch) pa="restart allow_battery" ;;
    user.add) pa="username full_name admin" ;;
    power.set) pa="on sleep_minutes display_sleep_minutes disk_sleep_minutes" ;;
    system.restart) pa="delay_minutes force" ;;
    software.install) pa="bundles packages" ;;
    logs.errors) pa="hours" ;;
    security.scan) pa="level tools" ;;
    *) pa="" ;;
  esac
  sed -n 's/^params\.\([^=]*\)=.*/\1/p' "$KV" >"$PDIR/params.names"
  while IFS= read -r pn || [ -n "$pn" ]; do
    valid '^[a-z_]{1,32}$' "$pn" || { P_ERR="a parameter name is not valid"; return 1; }
    case " $pa " in *" $pn "*) ;; *) P_ERR="unknown parameter '$pn' for $2"; return 1 ;; esac
  done <"$PDIR/params.names"
  rm -f "$PDIR/params.names"
  case $2 in
    os.patch) p_enum restart never never if-required && p_enum allow_battery false true false ;;
    user.add) p_re username 1 '^[a-z_][a-z0-9_-]{0,30}$' && p_re full_name 0 "^[A-Za-z0-9 .,'-]{0,64}\$" &&
              p_enum admin false true false ;;
    power.set)
      p_enum on "" ac battery both && p_int sleep_minutes "" 0 180 && p_int display_sleep_minutes "" 0 180 &&
        p_int disk_sleep_minutes "" 0 180 || return 1
      grep -Eq '^(sleep|display_sleep|disk_sleep)_minutes=' "$PDIR/params.ok" \
        || { P_ERR="give at least one of sleep_minutes, display_sleep_minutes, disk_sleep_minutes"; return 1; } ;;
    system.restart) p_int delay_minutes 1 1 60 && p_enum force false true false ;;
    logs.errors) p_int hours 24 1 168 ;;
    security.scan) p_enum level 1 1 2 3 && p_set tools "$SC_IDS" ;;
    software.install)
      p_set bundles "$SI_BUNDLES" && p_set packages "$SI_ALL" || return 1
      grep -Eq '^(bundles|packages)=.' "$PDIR/params.ok" \
        || { P_ERR="give at least one of bundles, packages"; return 1; } ;;
    *) return 0 ;;
  esac
}
pv() { kvget "$D/params.ok" "$1"; }

# consent DIR ID TASK: re-reads tasks.conf right before anything runs (a first
# run, or an idempotent run again after a crash or restart). Level off, paused,
# or below what TASK needs -> the run is finished as refused and 1 returned.
consent() {
  read_level
  if [ "$LEVEL" = off ]; then
    finish "$1" "$2" refused -1 "refused: device tasks are off on this computer (level off). Someone at the computer can turn them on as root: remotehound-tasks enable catalog"
    return 1
  fi
  if [ "$PAUSED" = 1 ]; then
    finish "$1" "$2" refused -1 "refused: device tasks are paused on this computer (as root: remotehound-tasks resume)"
    return 1
  fi
  case $3 in
    client.update|script)
      if [ "$LEVEL" != custom ]; then
        finish "$1" "$2" refused -1 "refused: $3 needs task level custom; this computer is at level $LEVEL"
        return 1
      fi ;;
    client.signed)
      if [ "$UPDATES" != on ]; then
        finish "$1" "$2" refused -1 "refused: signed client updates are off on this computer (as root: remotehound-tasks updates on)"
        return 1
      fi ;;
  esac
  return 0
}

idempotent() {   # DIR TASK
  case $2 in
    os.patch|software.update|software.install|power.set|system.inventory|logs.errors|security.posture|security.scan) return 0 ;;
    script) grep -q '^# remotehound: idempotent' "$1/script.sh" 2>/dev/null ;;
    *) return 1 ;;
  esac
}
start_state() {  # DIR TASK: tasks that may restart the computer say so first
  case $2 in
    system.restart) echo reboot_pending ;;
    os.patch) if [ "$(kvget "$1/params.ok" restart)" = if-required ]; then echo reboot_pending; else echo running; fi ;;
    *) echo running ;;
  esac
}

# ---- pre-checks (reported as "skipped: <reason>") ----------------------------------
console_user() {
  if [ "$TEST" = 1 ] && [ -n "${RH_TEST_CONSOLE_USER+set}" ]; then cu=$RH_TEST_CONSOLE_USER   # "" = nobody
  elif [ "$OS" = macos ]; then cu=$(stat -f%Su /dev/console 2>/dev/null || :)
  else cu=$(who 2>/dev/null | awk 'NR == 1 { print $1 }'); fi
  clean "$cu" 32
}
precheck() {   # TASK: prints a reason to skip, or nothing
  case $1 in
    os.patch)
      fk=$(df -Pk / 2>/dev/null | awk 'NR == 2 { print $4 }')
      if valid '^[0-9]+$' "${fk:-x}" && [ "$fk" -lt 2097152 ]; then echo "less than 2 GiB free on / ($((fk / 1024)) MiB)"; return; fi
      if [ "$(pv allow_battery)" != true ]; then
        if [ "$OS" = macos ]; then
          if pmset -g batt 2>/dev/null | grep -q "'Battery Power'"; then echo "running on battery (allow_battery=true runs it anyway)"; fi
        else
          bat=0; ac=0
          for ps in "$PSDIR"/*; do
            [ -r "$ps/type" ] || continue
            case $(cat "$ps/type" 2>/dev/null) in
              Battery) bat=1 ;;
              Mains|USB*) [ "$(cat "$ps/online" 2>/dev/null)" = 1 ] && ac=1 ;;
            esac
          done
          if [ "$bat" = 1 ] && [ "$ac" = 0 ]; then echo "running on battery (allow_battery=true runs it anyway)"; fi
        fi
      fi ;;
    system.restart)
      if [ "$(pv force)" != true ]; then
        cu=$(console_user)
        if [ -n "$cu" ] && [ "$cu" != root ]; then echo "someone is signed in ($cu); force=true restarts anyway"; fi
      fi ;;
    user.add)
      # macOS has no unattended way to set a password from stdin: sysadminctl
      # and dscl take it on the command line (visible in the process list) or
      # prompt on a terminal. Rather than expose it, macOS skips user.add.
      if [ "$OS" = macos ]; then echo "macOS: the password cannot be set without exposing it on the command line, so user.add does not run on Macs"; return; fi
      if id "$(pv username)" >/dev/null 2>&1; then echo "the user $(pv username) already exists"; fi ;;
    software.install)
      # Homebrew runs as the person signed in at the screen (it refuses root).
      if [ "$OS" = macos ]; then
        cu=$(console_user)
        if ! valid '^[A-Za-z_][A-Za-z0-9._-]{0,31}$' "$cu" || [ "$cu" = root ]; then
          echo "nobody is signed in at the screen; Homebrew installs as that person, so nothing was installed"
          return
        fi
        # Homebrew belongs to and runs as that person: only an administrator
        # (who can become root with sudo anyway) may get that. RemoteHound never
        # installs Homebrew: without it, a run with nothing but Homebrew
        # packages is skipped (one that also asks for tools macOS ships runs,
        # and lists the Homebrew ones as not available).
        # shellcheck disable=SC2046 # allowlist IDs only
        if si_needs_brew $(si_ids); then
          CU=$cu
          if ! si_cu_admin; then echo "$(si_not_admin_why)"; return; fi
          # shellcheck disable=SC2046
          if ! si_find_brew && ! si_has_builtin $(si_ids); then echo "$SI_NOBREW_SKIP"; fi
        fi
      fi ;;
  esac
}

# ---- running a task: own process group, timeout, capped output ---------------------
killgroup() {   # SIGNAL
  if [ "$GROUPED" = 1 ]; then kill -s "$1" -- "-$TPID" 2>/dev/null; else killtree "$1" "$TPID"; fi
}
kids() {   # PID: its children (pgrep is not everywhere)
  if have pgrep; then pgrep -P "$1" 2>/dev/null
  else cat /proc/[0-9]*/stat 2>/dev/null | awk -v p="$1" '{ i = $1; sub(/^.*\) /, ""); if ($2 == p) print i }'; fi
}
killtree() {
  for kc in $(kids "$2"); do killtree "$1" "$kc"; done
  kill -s "$1" "$2" 2>/dev/null
}
group_exec() {  # runs in the background subshell: becomes the task, in a new process group
  if [ "$GROUPED" = 1 ] && have setsid; then exec setsid "$@"
  elif [ "$GROUPED" = 1 ]; then exec perl -e 'setpgrp(0, 0) or die "setpgrp: $!\n"; exec @ARGV or die "exec: $!\n"' -- "$@"
  else exec "$@"; fi
}
run_task() {   # DIR ID STATE
  D=$1; date +%s >"$D/started"
  set_state "$D" "$3"
  rm -f "$D/timedout" "$D/restarting" "$D/refused" "$D/out.fifo" "$D/out.lines"
  to=$(cat "$D/timeout" 2>/dev/null); valid '^[0-9]{1,6}$' "${to:-x}" || to=1800
  if ! mkfifo "$D/out.fifo" || ! mkfifo "$D/out.lines"; then
    rm -f "$D/out.fifo" "$D/out.lines"; finish "$D" "$2" failed -1 "failed: could not create a pipe for the output"; return
  fi
  # fold cuts lines at 4096 bytes, so output without newlines (even gigabytes)
  # never piles up in memory; awk keeps at most two halves on disk.
  fold -b -w 4096 <"$D/out.fifo" >"$D/out.lines" &
  FOLD=$!
  awk -v a="$D/out.0" -v b="$D/out.1" -v m="$MAX_PART" '
    { print > a; n += length($0) + 1
      if (n >= m) { close(a); printf "" > b; while ((getline l < a) > 0) print l > b; close(a); close(b); printf "" > a; n = 0 } }
    END { close(a) }' <"$D/out.lines" &
  CAP=$!
  GROUPED=0
  if have setsid || have perl; then GROUPED=1; fi
  if [ "$TEST" = 1 ] && [ "${RH_TEST_NOGROUP:-0}" = 1 ]; then GROUPED=0; fi
  # The user.add password reaches the task on its stdin (printf is a shell
  # builtin): never in an argument, the environment or a file. $! is the task.
  printf '%s' "$SECRET_B64" | group_exec /bin/sh "$SELF" _exec "$2" >"$D/out.fifo" 2>&1 &
  TPID=$!
  printf '%s\n' "$TPID" >"$D/pid"
  log INFO "run $2: started (pid $TPID, timeout ${to}s)"
  (
    i=0
    while kill -0 "$TPID" 2>/dev/null; do
      if [ "$i" -ge "$to" ]; then
        : >"$D/timedout"; killgroup TERM
        g=0; while [ "$g" -lt "$GRACE" ] && kill -0 "$TPID" 2>/dev/null; do sleep 1; g=$((g + 1)); done
        killgroup KILL; exit 0
      fi
      sleep 1; i=$((i + 1))
    done
  ) &
  WD=$!
  wait "$TPID"; rc=$?
  if [ -f "$D/timedout" ]; then killgroup KILL; fi
  kill "$WD" 2>/dev/null; wait "$WD" 2>/dev/null
  w=0; while [ "$w" -lt 3 ] && kill -0 "$CAP" 2>/dev/null; do sleep 1; w=$((w + 1)); done   # a child may hold the pipe
  kill "$FOLD" "$CAP" 2>/dev/null; wait "$FOLD" 2>/dev/null; wait "$CAP" 2>/dev/null
  rm -f "$D/out.fifo" "$D/out.lines"
  assemble_output "$D"
  [ "$rc" -gt 255 ] && rc=255
  if [ -f "$D/timedout" ]; then
    finish "$D" "$2" timed_out "$rc" "timed out after ${to}s: the task's processes were stopped"
  elif [ "$rc" -eq 0 ] && [ -f "$D/restarting" ]; then
    printf '0\n' >"$D/exit"; set_state "$D" reboot_pending
    log INFO "run $2: the computer restarts; the result is sent after the restart"
  elif [ "$rc" -eq 0 ]; then finish "$D" "$2" "done" 0
  elif [ -f "$D/refused" ]; then finish "$D" "$2" refused -1      # client.signed: a check failed, nothing changed
  else finish "$D" "$2" failed "$rc"; fi
}

# ---- one run: checks in the order of protocol 11.5 ----------------------------------
process_run() {
  id=$1; D="$RUNS/$id"
  rm -f "$INBOX/$id"
  [ -d "$D" ] && return 0
  mkdir -p "$D/work" || return 1
  : >"$D/output.log"
  set_state "$D" received
  boot_id >"$D/boot"
  echo "$id" >"$LOCK/run" 2>/dev/null
  consent "$D" "$id" "" || return 0          # off or paused: refused without fetching
  # The payload is kept in memory only (it may carry the password), at most
  # MAX_PAYLOAD bytes; only the exit status goes to a file.
  rm -f "$D/fetch.rc"
  raw=$( { fetch_run "$id" 2>"$D/fetch.err"; echo "$?" >"$D/fetch.rc"; } | head -c "$((MAX_PAYLOAD + 1))" )
  rc=$(cat "$D/fetch.rc" 2>/dev/null || echo 1); rm -f "$D/fetch.rc"
  if [ "${#raw}" -gt "$MAX_PAYLOAD" ]; then
    raw=""; rm -f "$D/fetch.err"; finish "$D" "$id" refused -1 "refused: the task payload is too large"; return 0
  fi
  if [ "$rc" != 0 ]; then
    raw=""
    if grep -q 'not-found' "$D/fetch.err" 2>/dev/null; then
      log WARN "run $id: the server has no such run for this device; dropped"
      rm -f "$D/fetch.err"; set_state "$D" dropped
    else
      log WARN "run $id: fetch failed (ssh rc=$rc: $(clean "$(head -n 1 "$D/fetch.err" 2>/dev/null)" 200)); retried at the next connect"
      rm -rf "$D"; : >"$INBOX/$id"; FETCH_FAILED=1
    fi
    return 0
  fi
  rm -f "$D/fetch.err"
  if [ "$TEST" = 1 ] && [ "${RH_TEST_KILL_AFTER_FETCH:-0}" = 1 ]; then kill -9 $$; fi   # tests: power loss right after the fetch
  # The password and the script are base64 (no quotes inside): cut them out
  # first, so neither is written to disk with the payload nor fed to the parser.
  # (printf is a shell builtin: the payload is never in a command line.)
  SECRET_B64=$(printf '%s\n' "$raw" | sed -n 's/.*"secret_b64":"\([A-Za-z0-9+/=]*\)".*/\1/p' | head -n 1)
  SCRIPT_B64=$(printf '%s\n' "$raw" | sed -n 's/.*"script_b64":"\([A-Za-z0-9+/=]*\)".*/\1/p' | head -n 1)
  printf '%s\n' "$raw" | sed 's/"secret_b64":"[^"]*"/"secret_b64":""/g; s/"script_b64":"[^"]*"/"script_b64":""/g' >"$D/payload.json"
  raw=""
  KV="$D/payload.kv"
  if ! jflat <"$D/payload.json" >"$KV" 2>/dev/null; then
    SECRET_B64=""; finish "$D" "$id" refused -1 "refused: the server sent a payload that is not valid JSON"; return 0
  fi
  if [ "$(kvget "$KV" run_id)" != "$id" ]; then
    SECRET_B64=""; log WARN "run $id: the payload names another run; dropped"; set_state "$D" dropped; return 0
  fi
  TASK=$(kvget "$KV" task)
  case $TASK in
    os.patch|software.update|software.install|user.add|power.set|system.restart|system.inventory|logs.errors|security.posture|security.scan) need=catalog ;;
    client.update|script) need=custom ;;
    client.signed) need=signed ;;
    *) SECRET_B64=""; finish "$D" "$id" refused -1 "refused: unknown task '$(clean "$TASK" 40)' (this client does not have it)"; return 0 ;;
  esac
  log INFO "run $id: task $TASK"
  consent "$D" "$id" "$TASK" || { SECRET_B64=""; return 0; }
  if ! check_params "$D" "$TASK"; then
    SECRET_B64=""; finish "$D" "$id" refused -1 "refused: $P_ERR"; return 0
  fi
  dl=$(kvget "$KV" deadline_unix)
  if ! valid '^[0-9]{1,12}$' "$dl"; then SECRET_B64=""; finish "$D" "$id" refused -1 "refused: the payload has no valid deadline"; return 0; fi
  if [ "$(now)" -gt "$dl" ]; then
    SECRET_B64=""; finish "$D" "$id" expired -1 "expired: the deadline passed before this computer got the task, so it did not run"; return 0
  fi
  case $OS in linux|macos) ;; *) SECRET_B64=""; finish "$D" "$id" refused -1 "refused: this OS is not supported"; return 0 ;; esac
  to=$(kvget "$KV" timeout_seconds)
  { valid '^[0-9]{1,6}$' "$to" && [ "$to" -gt 0 ]; } || to=1800
  case $TASK in os.patch) ceil=10800 ;; software.install) ceil=3600 ;;
    security.scan) case $(pv level) in 3) ceil=10800 ;; 2) ceil=3600 ;; *) ceil=900 ;; esac ;;
    *) ceil=1800 ;; esac
  [ "$to" -gt "$ceil" ] && to=$ceil
  # Not the server's to cut short: stopped halfway, it could not go back by itself.
  [ "$TASK" = client.signed ] && to=$((SU_WAIT * 2 + 600))
  printf '%s\n' "$to" >"$D/timeout"
  if [ "$need" = custom ]; then
    want=$(kvget "$KV" script_sha256)
    if ! valid '^[A-Za-z0-9+/]+=*$' "$SCRIPT_B64" || ! valid '^[0-9a-f]{64}$' "$want"; then
      finish "$D" "$id" refused -1 "refused: the payload has no script or no valid SHA-256"; return 0
    fi
    if ! printf '%s' "$SCRIPT_B64" | b64dec >"$D/script.sh" 2>/dev/null; then
      rm -f "$D/script.sh"; finish "$D" "$id" refused -1 "refused: the script could not be decoded"; return 0
    fi
    SCRIPT_B64=""
    ssz=$(wc -c <"$D/script.sh" | tr -d ' ')
    if [ "$TASK" = client.update ]; then smax=$MAX_UPDATE; slabel="192 KiB"; else smax=$MAX_SCRIPT; slabel="64 KiB"; fi
    if [ "$ssz" -gt "$smax" ]; then rm -f "$D/script.sh"; finish "$D" "$id" refused -1 "refused: the script is larger than $slabel"; return 0; fi
    got=$(sha256f "$D/script.sh")
    if [ "$got" != "$want" ]; then rm -f "$D/script.sh"; finish "$D" "$id" refused -1 "refused: the script's SHA-256 does not match ($got)"; return 0; fi
    chmod 600 "$D/script.sh"
  fi
  if [ "$need" = signed ]; then
    if ! su_receive; then
      SCRIPT_B64=""; rm -f "$D/script.gz"
      finish "$D" "$id" refused -1 "refused: the payload has no complete signed client version"; return 0
    fi
    SCRIPT_B64=""
  fi
  if [ "$TASK" = user.add ]; then
    pwlen=0; pwok=-1
    if valid '^[A-Za-z0-9+/]+=*$' "$SECRET_B64"; then
      pwlen=$(printf '%s' "$SECRET_B64" | b64dec 2>/dev/null | wc -c | tr -d ' ')
      pwok=$(printf '%s' "$SECRET_B64" | b64dec 2>/dev/null | tr -d '\000-\037\177' | wc -c | tr -d ' ')
    fi
    if [ "$pwlen" -lt 8 ] || [ "$pwlen" -gt 128 ] || [ "$pwlen" != "$pwok" ]; then
      SECRET_B64=""; finish "$D" "$id" refused -1 "refused: the password is missing or not 8-128 printable characters"; return 0
    fi
  fi
  if [ "$need" = catalog ]; then
    why=$(precheck "$TASK")
    if [ -n "$why" ]; then SECRET_B64=""; finish "$D" "$id" skipped -1 "skipped: $why"; return 0; fi
  fi
  consent "$D" "$id" "$TASK" || { SECRET_B64=""; return 0; }   # again, right before it runs
  run_task "$D" "$id" "$(start_state "$D" "$TASK")"
  SECRET_B64=""
  if [ "$TASK" = client.signed ]; then su_settle; fi      # stopped halfway: finish or undo it now
}

drain() {
  FETCH_FAILED=0
  while [ "$FETCH_FAILED" = 0 ] && ! held && ! su_stopped; do
    next=""
    for f in "$INBOX"/run_*; do [ -f "$f" ] && { next=${f##*/}; break; }; done
    [ -n "$next" ] || break
    if valid "$RUN_RE" "$next"; then process_run "$next"; send_outbox; else rm -f "$INBOX/$next"; fi
  done
}

# flush: runs left behind by a crash, power loss or restart (protocol 11.5).
recover() {
  cur=$(boot_id)
  for D in "$RUNS"/run_*; do
    [ -d "$D" ] || continue
    id=${D##*/}; valid "$RUN_RE" "$id" || continue
    ! held || return 0
    rm -f "$D/payload.raw"            # older runners wrote the fetch answer here (it can hold the password)
    st=$(cat "$D/state" 2>/dev/null || :)
    old=$(cat "$D/boot" 2>/dev/null || :)
    case $st in
      received)
        finish "$D" "$id" interrupted -1 "interrupted before the task started (the runner stopped); not run" ;;
      running|reboot_pending)
        if [ "$cur" = "$old" ] && alive "$(cat "$D/pid" 2>/dev/null)"; then continue; fi
        assemble_output "$D"
        ex=$(cat "$D/exit" 2>/dev/null || :); valid '^-?[0-9]{1,3}$' "${ex:-x}" || ex=-1
        if [ "$st" = reboot_pending ] && [ "$cur" != "$old" ]; then
          [ -f "$D/restarting" ] || ex=0
          finish "$D" "$id" "done" "$ex" "the computer restarted as the task allowed; finished after the restart"
          continue
        fi
        if [ "$st" = reboot_pending ] && [ -f "$D/restarting" ]; then continue; fi   # restart still to come
        KV="$D/payload.kv"; TASK=$(kvget "$KV" task); dl=$(kvget "$KV" deadline_unix)
        if idempotent "$D" "$TASK" && valid '^[0-9]{1,12}$' "${dl:-x}" && [ "$(now)" -le "$dl" ]; then
          consent "$D" "$id" "$TASK" || continue   # the level may have been lowered meanwhile
          printf '%s\n' "--- interrupted; $TASK is idempotent, so it runs again ---" >>"$D/output.log"
          log INFO "run $id: interrupted; running the idempotent task $TASK again"
          echo "$id" >"$LOCK/run" 2>/dev/null      # what _stop-update leaves alone
          SECRET_B64=""; run_task "$D" "$id" "$(start_state "$D" "$TASK")"
        else
          finish "$D" "$id" interrupted "$ex" "interrupted: the runner stopped while the task ran (crash, power loss or restart); not run again"
        fi ;;
    esac
  done
}
final_run() {   # DIR: final and its result delivered (or never to be sent)
  case $(cat "$1/state" 2>/dev/null) in done|failed|timed_out|refused|interrupted|expired|skipped|dropped) ;; *) return 1 ;; esac
  [ ! -f "$OUTBOX/${1##*/}" ]
}
# prune: final runs older than 30 days, "dropped" ones (a server can make many)
# after a day, and beyond MAX_RUNS folders the oldest final ones.
prune() {
  for D in "$RUNS"/run_*; do
    [ -d "$D" ] || continue
    final_run "$D" || continue
    if [ "$(cat "$D/state" 2>/dev/null)" = dropped ]; then age=+0; else age=+30; fi
    if [ -n "$(find "$D" -prune -mtime "$age" 2>/dev/null)" ]; then rm -rf "$D"; fi
  done
  n=0; for D in "$RUNS"/run_*; do [ -d "$D" ] && n=$((n + 1)); done
  [ "$n" -gt "$MAX_RUNS" ] || return 0
  # shellcheck disable=SC2012
  ls -tr "$RUNS" 2>/dev/null | while IFS= read -r old; do
    [ "$n" -gt "$MAX_RUNS" ] || break
    valid "$RUN_RE" "$old" || continue
    final_run "$RUNS/$old" || continue
    rm -rf "${RUNS:?}/$old"; n=$((n - 1))
  done
}

# ---- commands ------------------------------------------------------------------------
need_root() { is_root || die "run this as root: sudo sh '$SELF' $*"; }
need_conf() { load_conf || die "device.conf, the key or known_hosts in $DIR is missing or invalid"; }
has_inbox() { for f in "$INBOX"/run_*; do [ -f "$f" ] && return 0; done; return 1; }

cmd_run() {
  valid "$RUN_RE" "$1" || die "not a run ID: $(clean "$1" 60)"
  need_root run; need_conf
  mkdir -p "$T" "$RUNS" "$INBOX" "$OUTBOX"; chmod 700 "$T"
  if [ -d "$RUNS/$1" ]; then log INFO "run $1: already received; ignored"; return 0; fi
  : >"$INBOX/$1"
  while :; do
    if ! lock_take; then log INFO "run $1: another run is in progress; queued"; return 0; fi
    su_settle; drain; prune; lock_drop
    [ "$FETCH_FAILED" = 0 ] && has_inbox && ! held && ! su_stopped || break
  done
}
cmd_flush() {
  need_root flush; need_conf
  if ! lock_take; then log INFO "flush: another run is in progress"; return 0; fi
  su_settle; recover; prune; send_outbox; drain
}
cmd_status() {
  read_level
  if [ "$PAUSED" = 1 ]; then pz=" (paused)"; else pz=""; fi
  printf 'Device tasks: level %s%s\n' "$LEVEL" "$pz"
  case $(su_report) in
    off) echo "Signed client updates: off" ;;
    none) echo "Signed client updates: not possible (no key in $UKEYS)" ;;
    *) echo "Signed client updates: on (trusted keys: $(su_report | sed 's/,/, /g'))" ;;
  esac
  lp=$(cat "$LOCK/pid" 2>/dev/null || :)
  if lock_alive "$lp"; then printf 'Running: %s (pid %s)\n' "$(cat "$LOCK/run" 2>/dev/null)" "$lp"; else echo "Running: nothing"; fi
  q=0; for f in "$OUTBOX"/run_*; do [ -f "$f" ] && q=$((q + 1)); done
  w=0; for f in "$INBOX"/run_*; do [ -f "$f" ] && w=$((w + 1)); done
  printf 'Results waiting to be sent: %s\nRuns waiting: %s\n' "$q" "$w"
  printf 'Change it (as root): sh %s enable catalog|custom | disable | pause | resume | updates on|off\n' "'$SELF'"
}
cmd_history() {
  [ -d "$RUNS" ] || { echo "No runs yet."; return 0; }
  # shellcheck disable=SC2012
  ls -t "$RUNS" 2>/dev/null | head -n 20 | while IFS= read -r id; do
    valid "$RUN_RE" "$id" || continue
    hd="$RUNS/$id"; ts=$(cat "$hd/started" 2>/dev/null || cat "$hd/finished" 2>/dev/null || :)
    when=""
    if valid '^[0-9]+$' "${ts:-x}"; then when=$(date -u -r "$ts" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d "@$ts" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo "$ts"); fi
    printf '%s  %-16s %-14s exit %-4s %s\n' "$id" "$(kvget "$hd/payload.kv" task 2>/dev/null)" "$(cat "$hd/state" 2>/dev/null)" "$(cat "$hd/exit" 2>/dev/null)" "$when"
  done
}
reconnect() {
  if [ "$TEST" = 1 ]; then log INFO "test: would reconnect the tunnel"; echo "(test mode) would reconnect the tunnel"; return 0; fi
  tp=$(cat "$DIR/tunnel.pid" 2>/dev/null || :)
  case $tp in ''|*[!0-9]*) echo "RemoteHound sees the change the next time the tunnel connects."; return 0 ;; esac
  if pkill -P "$tp" -x ssh 2>/dev/null; then echo "The tunnel reconnects now, so RemoteHound sees the change in a few seconds."
  else echo "RemoteHound sees the change the next time the tunnel connects."; fi
}
cmd_set() {
  need_root "$@"
  read_level
  case $1 in
    enable)
      case ${2:-} in catalog|custom) LEVEL=$2; PAUSED=0 ;; *) die "usage: enable catalog|custom" ;; esac ;;
    disable) LEVEL=off; PAUSED=0 ;;
    pause) PAUSED=1 ;;
    resume) PAUSED=0 ;;
    updates) case ${2:-} in on|off) UPDATES=$2 ;; *) die "usage: updates on|off" ;; esac ;;
  esac
  mkdir -p "$T"; chmod 700 "$T"
  write_level || die "could not write $TCONF"
  log INFO "level set to $LEVEL (paused=$PAUSED, updates=$UPDATES) by root on this computer"
  if [ "$PAUSED" = 1 ]; then pz=", paused"; else pz=""; fi
  echo "Device tasks: level $LEVEL$pz. Signed client updates: $UPDATES."
  [ "$LEVEL" = custom ] && echo "Level custom also runs scripts written by RemoteHound admins, as root, on this computer."
  reconnect
}

# ---- the task itself (runs as "_exec <run-id>" in its own process group) ------------
run_cmd() { printf '+ %s\n' "$*"; "$@"; }
restart_in() {   # MINUTES REASON
  if run_cmd shutdown -r "+$1" "RemoteHound: $2"; then : >"$D/restarting"; return 0; fi
  return 1
}
# mac_patch RESTART: updates by name, no macOS one that could strand the Mac (v17, protocol 12.6).
# mac_key: a macOS version's major release (26.7.5 -> 26; on 10.x the minor too: 10.14.6 -> 10.14).
mac_key() {
  mk=$(printf '%s\n' "$1" | sed -n 's/^[^0-9]*\([0-9][0-9]*\)\(\.[0-9][0-9]*\)\{0,1\}.*/\1\2/p')
  case $mk in 10.*) echo "$mk" ;; *) echo "${mk%%.*}" ;; esac
}

mac_patch() {
  mp_rs=$1
  ver=$(sw_vers -productVersion 2>/dev/null); cur=$(mac_key "$ver")
  oclp=0; [ -d "$OCLP_DIR" ] && oclp=1
  printf '+ softwareupdate -l\n'
  list=$(softwareupdate -l 2>&1); lrc=$?
  printf '%s\n' "$list"
  [ "$lrc" = 0 ] || return "$lrc"
  if printf '%s\n' "$list" | grep -q '^\* Label: '; then
    rows=$(printf '%s\n' "$list" | awk '
      /^\* Label: /{ l = substr($0, 10); next }
      l != "" && /Title: / { t = $0; sub(/^[ \t]*Title: /, "", t); v = t; sub(/,.*/, "", t)
        if (v ~ /Version: /) { sub(/.*Version: /, "", v); sub(/,.*/, "", v) } else v = ""
        print l "\t" v "\t" t; l = "" }')
  elif ! printf '%s\n' "$list" | grep -q '^ *\* '; then echo "No updates to install."; return 0
  elif [ "${cur%%.*}" = 10 ] && [ "${cur#*.}" -le 14 ] 2>/dev/null; then
    # before 10.15: "   * <label>", then a tab and "<title> (<version>), <size>K [recommended]"
    rows=$(printf '%s\n' "$list" | awk '
      /^ *\* /{ l = $0; sub(/^ *\* /, "", l); next }
      l != "" && /^\t/ { t = $0; sub(/^\t+/, "", t); v = ""
        if (t ~ /\([0-9][0-9.]*\)/) { v = t; sub(/.*\(/, "", v); sub(/\).*/, "", v) }
        sub(/ \(.*/, "", t); print l "\t" v "\t" t; l = "" }')
  else echo "Not installed: this softwareupdate list cannot be read update by update on macOS ${ver:-(unknown version)}."; return 1; fi
  tab=$(printf '\t')
  set --
  oifs=$IFS; IFS='
'
  set -f
  for row in $rows; do
    l=${row%%"$tab"*}; r=${row#*"$tab"}; v=${r%%"$tab"*}; t=${r#*"$tab"}
    case $l in -*) echo "Skipped $l: a label that starts with - is never passed to softwareupdate."; continue ;; esac
    case "$t $l" in
      *macOS*|*"OS X"*)
        k=$(mac_key "${v:-$t}")
        if [ "$oclp" = 1 ]; then
          echo "Skipped $t: this Mac runs OpenCore Legacy Patcher, and a macOS update removes its Wi-Fi and graphics patches (install it at the Mac, then re-apply the patches)."; continue
        elif [ -z "$cur" ] || [ -z "$k" ]; then
          echo "Skipped $t: its version or this Mac's could not be read, so it might be a new major macOS (install it by hand)."; continue
        elif [ "$k" != "$cur" ]; then
          echo "Skipped $t: a newer major macOS is never installed by this task (upgrade by hand)."; continue
        fi ;;
    esac
    set -- "$@" "$l"
  done
  set +f; IFS=$oifs
  if [ $# = 0 ]; then echo "No updates to install."; return 0; fi
  if [ "$mp_rs" = if-required ]; then run_cmd softwareupdate -i "$@" --restart; else run_cmd softwareupdate -i "$@"; fi
}

t_os_patch() {
  rs=$(pv restart)
  if [ "$OS" = macos ]; then mac_patch "$rs"; return; fi
  need=0
  if have apt-get; then
    DEBIAN_FRONTEND=noninteractive; export DEBIAN_FRONTEND
    run_cmd apt-get -q update || return
    run_cmd apt-get -q -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold dist-upgrade || return
    [ -f "$REBOOT_REQ" ] && need=1
  elif have dnf || have yum; then
    pm=dnf; have dnf || pm=yum
    run_cmd "$pm" -y upgrade || return
    if have needs-restarting; then needs-restarting -r >/dev/null 2>&1; [ $? -eq 1 ] && need=1; fi
  else
    echo "No supported package manager (apt-get, dnf, yum)."; return 1
  fi
  if [ "$need" = 1 ] && [ "$rs" = if-required ]; then restart_in 1 "restarting to finish installing updates"
  elif [ "$need" = 1 ]; then echo "A restart is needed to finish the updates (not restarting: restart=never)."; fi
  return 0
}
t_software_update() {
  rc=0; did=0
  if [ "$OS" = macos ]; then
    # Homebrew (and mas, only from inside the same checked Homebrew prefix) run
    # as the console user, under the same rules as software.install: an
    # administrator, and a brew no other account could have planted.
    CU=$(console_user)
    if si_find_brew; then
      did=1
      if ! valid '^[A-Za-z_][A-Za-z0-9._-]{0,31}$' "$CU" || [ "$CU" = root ]; then
        echo "Homebrew is installed but nobody is signed in at the screen; brew runs as that user, so it was skipped."
      elif ! si_cu_admin; then
        echo "Homebrew is installed but $CU, signed in at the screen, is not an administrator; brew runs as that user, so it was skipped."
      else
        BREW_WHY=""
        if ! si_brew_trusted; then
          echo "Homebrew: refused to run $BREW as $CU: $BREW_WHY. Nothing was updated with it."; rc=1
        else
          si_brew update && si_brew upgrade || rc=1
          if [ -e "$BREW_PREFIX/bin/mas" ] || [ -L "$BREW_PREFIX/bin/mas" ]; then
            if si_mas_trusted; then ( cd / && run_cmd sudo -u "$CU" -H "$MAS" upgrade ) || rc=1
            else echo "mas: refused to run it as $CU: $BREW_WHY."; rc=1; fi
          fi
        fi
      fi
    fi
  else
    if have apt-get; then
      did=1; DEBIAN_FRONTEND=noninteractive; export DEBIAN_FRONTEND
      run_cmd apt-get -q update && run_cmd apt-get -q -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade || rc=1
    elif have dnf; then did=1; run_cmd dnf -y upgrade || rc=1; fi
    if have snap; then did=1; run_cmd snap refresh || rc=1; fi
    if have flatpak; then did=1; run_cmd flatpak update -y --noninteractive || rc=1; fi
  fi
  [ "$did" = 1 ] || echo "Nothing to update with on this computer."
  return "$rc"
}
t_user_add() {
  un=$(pv username); fn=$(pv full_name); adm=$(pv admin)
  pw=$(printf '%s' "$SECRET_IN" | b64dec 2>/dev/null)
  SECRET_IN=""
  [ -n "$pw" ] || { echo "No password was delivered."; return 1; }
  # The password never goes on a command line: useradd without -p, then
  # chpasswd reads "user:password" on stdin. (macOS is skipped in precheck.)
  [ "$OS" = linux ] || { pw=""; echo "user.add runs on Linux only."; return 1; }
  run_cmd useradd -m -c "$fn" "$un" || { pw=""; return 1; }
  echo "+ chpasswd (the password goes on stdin)"
  printf '%s:%s\n' "$un" "$pw" | chpasswd || { pw=""; return 1; }
  pw=""
  if [ "$adm" = true ]; then
    if getent group sudo >/dev/null 2>&1; then run_cmd usermod -aG sudo "$un"
    elif getent group wheel >/dev/null 2>&1; then run_cmd usermod -aG wheel "$un"
    else echo "No sudo or wheel group: $un was not made an administrator."; return 1; fi
  fi
}
t_power_set() {
  on=$(pv on); sl=$(pv sleep_minutes); ds=$(pv display_sleep_minutes); dk=$(pv disk_sleep_minutes)
  if [ "$OS" = macos ]; then
    case $on in ac) fl=-c ;; battery) fl=-b ;; *) fl=-a ;; esac
    set -- "$fl"
    [ -n "$sl" ] && set -- "$@" sleep "$sl"
    [ -n "$ds" ] && set -- "$@" displaysleep "$ds"
    [ -n "$dk" ] && set -- "$@" disksleep "$dk"
    run_cmd pmset "$@"; return
  fi
  applied=0; prc=0
  [ "$on" = both ] || echo "Note: Linux does not tell AC and battery apart for these settings; they apply to both."
  if [ -n "$sl" ]; then
    if [ -d /run/systemd/system ] || { [ "$TEST" = 1 ] && [ -n "${RH_TEST_LOGIND_DIR:-}" ]; }; then
      if [ "$sl" = 0 ]; then act=ignore; else act=suspend; fi
      mkdir -p "$LOGIND_DIR" && printf '[Login]\n# Written by RemoteHound (power.set). Delete this file to undo.\nIdleAction=%s\nIdleActionSec=%smin\n' "$act" "$sl" >"$LOGIND_DIR/remotehound-power.conf.tmp" \
        && chmod 644 "$LOGIND_DIR/remotehound-power.conf.tmp" && mv -f "$LOGIND_DIR/remotehound-power.conf.tmp" "$LOGIND_DIR/remotehound-power.conf" || prc=1
      if [ "$prc" = 0 ]; then
        applied=1; echo "+ wrote $LOGIND_DIR/remotehound-power.conf (IdleAction=$act, IdleActionSec=${sl}min)"
        run_cmd systemctl kill -s HUP systemd-logind || echo "systemd-logind did not reload; the setting applies after the next restart."
      fi
    else
      echo "systemd-logind is not present: sleep_minutes was not applied."
    fi
  fi
  if [ -n "$ds" ]; then
    gu=$(console_user)
    if have gsettings && valid '^[A-Za-z_][A-Za-z0-9._-]{0,31}$' "$gu" && [ "$gu" != root ]; then
      guid=$(id -u "$gu" 2>/dev/null || :)
      if run_cmd sudo -u "$gu" env "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$guid/bus" gsettings set org.gnome.desktop.session idle-delay "$((ds * 60))"; then applied=1; else prc=1; fi
    else
      echo "gsettings or a signed-in desktop user is not present: display_sleep_minutes was not applied."
    fi
  fi
  [ -n "$dk" ] && echo "disk_sleep_minutes is not applied on Linux."
  [ "$prc" = 0 ] || return 1
  [ "$applied" = 1 ] || return 1
}
t_restart() { dm=$(pv delay_minutes); restart_in "$dm" "restarting in $dm minute(s)"; }

# ---- software.install: packages from the allowlist (protocol 12.8) ------------------
# si_map PM ID: the package for ID with package manager PM (brew|apt|dnf), or
# nothing (not available). brew: "cask:<token>" is a cask, "builtin:<path>" a
# tool macOS ships (present when the path exists). apt/dnf: "a|b" = the first
# one this computer's repositories offer. Never a repository: names only.
si_map() {
  case $1:$2 in
    brew:chrome) echo cask:google-chrome ;;   brew:vscode) echo cask:visual-studio-code ;;
    brew:wireshark) echo cask:wireshark-app ;; brew:7zip) echo sevenzip ;;
    brew:putty|brew:powershell|brew:git|brew:mtr|brew:tcptraceroute|brew:arping|brew:iperf3|brew:iftop|brew:nload|brew:bmon) echo "$2" ;;
    brew:nethogs|brew:vnstat|brew:ngrep|brew:tcpflow|brew:socat|brew:ipcalc|brew:httpie|brew:swaks|brew:nmap|brew:tcpdump|brew:netcat) echo "$2" ;;
    brew:speedtest) echo speedtest-cli ;;     brew:drill) echo ldns ;;   brew:dig) echo bind ;;
    brew:traceroute) echo builtin:/usr/sbin/traceroute ;; brew:lsof) echo builtin:/usr/sbin/lsof ;;
    brew:whois) echo builtin:/usr/bin/whois ;; brew:whatsapp) echo cask:whatsapp ;;
    apt:7zip) echo '7zip|p7zip-full' ;;       apt:mtr) echo mtr-tiny ;;
    apt:tracepath) echo iputils-tracepath ;;  apt:arping) echo iputils-arping ;;
    apt:speedtest|dnf:speedtest) echo speedtest-cli ;;
    apt:drill) echo ldnsutils ;;              apt:dig) echo 'bind9-dnsutils|dnsutils' ;;
    apt:netcat) echo netcat-openbsd ;;        apt:tcptraceroute|apt:termshark) echo "$2" ;;
    dnf:7zip) echo '7zip|p7zip' ;;            dnf:tracepath|dnf:arping) echo iputils ;;
    dnf:conntrack) echo conntrack-tools ;;    dnf:drill) echo ldns-utils ;;
    dnf:dig) echo bind-utils ;;               dnf:netcat) echo nmap-ncat ;;
    apt:conntrack) echo conntrack ;;
    apt:putty|apt:wireshark|apt:git|apt:traceroute|apt:iperf3|apt:iftop|apt:nload|apt:bmon|apt:nethogs|apt:iptraf-ng|apt:vnstat) echo "$2" ;;
    dnf:putty|dnf:wireshark|dnf:git|dnf:mtr|dnf:traceroute|dnf:iperf3|dnf:iftop|dnf:nload|dnf:bmon|dnf:nethogs|dnf:iptraf-ng|dnf:vnstat) echo "$2" ;;
    apt:ngrep|apt:tcpflow|apt:socat|apt:net-tools|apt:ethtool|apt:ipcalc|apt:lsof|apt:httpie|apt:swaks|apt:nmap|apt:tcpdump|apt:whois) echo "$2" ;;
    dnf:ngrep|dnf:tcpflow|dnf:socat|dnf:net-tools|dnf:ethtool|dnf:ipcalc|dnf:lsof|dnf:httpie|dnf:swaks|dnf:nmap|dnf:tcpdump|dnf:whois) echo "$2" ;;
    *) ;;   # sysinternals, notepadplusplus, winscp everywhere; chrome, vscode, powershell on Linux (extra repositories); ...
  esac
}
SI_INST=""; SI_PRESENT=""; SI_NA=""; SI_NOBREW=""; SI_FAILED=""; SI_TODO=""
si_addw() { case " $1 " in *" $2 "*) printf '%s' "$1" ;; *) printf '%s' "${1:+$1 }$2" ;; esac; }   # LIST WORD: LIST with WORD once
si_report() {
  [ -n "$SI_INST" ] && echo "installed: $SI_INST"
  [ -n "$SI_PRESENT" ] && echo "already present: $SI_PRESENT"
  [ -n "$SI_NA" ] && echo "not available on $OS: $SI_NA"
  [ -n "$SI_NOBREW" ] && echo "not available on $OS (Homebrew is not installed): $SI_NOBREW"
  [ -n "$SI_FAILED" ] && echo "failed: $SI_FAILED"
  return 0
}
si_settle() {   # CHECKFN: after the installs, each "id:pkg" in SI_TODO is installed when its package is
  for it in $SI_TODO; do
    if "$1" "${it#*:}"; then SI_INST=$(si_addw "$SI_INST" "${it%%:*}"); else SI_FAILED=$(si_addw "$SI_FAILED" "${it%%:*}"); fi
  done
}

# Linux: apt-get (after update) or dnf; one call for everything, then one call
# per package that is still missing, so one bad package does not hide the rest.
si_apt_has() { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q 'install ok installed'; }
si_apt_offers() { apt-cache show --no-all-versions "$1" >/dev/null 2>&1; }
si_dnf_has() { rpm -q "$1" >/dev/null 2>&1; }
si_dnf_offers() { dnf -q list --available "$1" >/dev/null 2>&1; }
si_apt_install() { run_cmd apt-get -q -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install --no-install-recommends "$@"; }
si_dnf_install() { run_cmd dnf -y install "$@"; }
si_linux() {   # IDS
  pm=""
  if [ "$TEST" = 1 ] && [ -n "${RH_TEST_PKG_MGR:-}" ]; then pm=$RH_TEST_PKG_MGR   # apt|dnf|none
  elif have apt-get; then pm=apt
  elif have dnf; then pm=dnf; fi
  case $pm in apt|dnf) ;; *)
    echo "No supported package manager (apt-get, dnf): nothing was installed."
    for id in "$@"; do if [ -n "$(si_map apt "$id")$(si_map dnf "$id")" ]; then SI_FAILED=$(si_addw "$SI_FAILED" "$id"); else SI_NA=$(si_addw "$SI_NA" "$id"); fi; done
    return ;;
  esac
  if [ "$pm" = apt ]; then
    DEBIAN_FRONTEND=noninteractive; export DEBIAN_FRONTEND
    run_cmd apt-get -q update || echo "apt-get update failed: using the package lists already on this computer."
  fi
  pkgs=""
  for id in "$@"; do
    spec=$(si_map "$pm" "$id")
    [ -n "$spec" ] || { SI_NA=$(si_addw "$SI_NA" "$id"); continue; }
    pick=""; have_one=""
    for p in $(printf '%s' "$spec" | tr '|' ' '); do
      if "si_${pm}_has" "$p"; then have_one=$p; break; fi
    done
    if [ -n "$have_one" ]; then SI_PRESENT=$(si_addw "$SI_PRESENT" "$id"); continue; fi
    for p in $(printf '%s' "$spec" | tr '|' ' '); do
      if "si_${pm}_offers" "$p"; then pick=$p; break; fi
    done
    if [ -z "$pick" ]; then
      echo "$id: this computer's repositories do not offer $(printf '%s' "$spec" | sed 's/|/ or /g')."
      SI_NA=$(si_addw "$SI_NA" "$id"); continue
    fi
    SI_TODO=$(si_addw "$SI_TODO" "$id:$pick"); pkgs=$(si_addw "$pkgs" "$pick")
  done
  if [ -n "$pkgs" ]; then
    # shellcheck disable=SC2086 # package names from si_map only
    if ! "si_${pm}_install" $pkgs; then
      echo "Installing them together failed: trying one at a time."
      for p in $pkgs; do "si_${pm}_has" "$p" || "si_${pm}_install" "$p" || :; done
    fi
  fi
  si_settle "si_${pm}_has"
}

# macOS: an existing Homebrew, run as the console user. RemoteHound never
# installs Homebrew (Homebrew's own package could hand the installation to
# another signed-in account); an administrator installs it from brew.sh.
si_find_brew() {
  BREW=""
  if [ "$TEST" = 1 ]; then set -- "${RH_TEST_BREW:-$T/test-no-brew}"   # never the real one in tests
  else set -- /opt/homebrew/bin/brew /usr/local/bin/brew; fi
  for b in "$@"; do [ -x "$b" ] && { BREW=$b; return 0; }; done
  return 1
}
SI_NOBREW_SKIP="Homebrew is not installed on this Mac (an administrator can install it from brew.sh); RemoteHound does not install Homebrew, so nothing was installed"
si_needs_brew() {   # IDS: 0 when one of them is a Homebrew formula or cask
  for id in "$@"; do case $(si_map brew "$id") in ''|builtin:*) ;; *) return 0 ;; esac; done
  return 1
}
si_has_builtin() {   # IDS: 0 when one of them is a tool macOS ships
  for id in "$@"; do case $(si_map brew "$id") in builtin:*) return 0 ;; esac; done
  return 1
}
si_ids() {   # the union of the checked bundles and packages, in order
  sids=""
  for b in $(pv bundles | tr ',' ' '); do   # checked IDs only ([a-z0-9-])
    case $b in admin-tools) sb=$SI_ADMIN ;; network-tools) sb=$SI_NET ;; *) sb="" ;; esac
    for id in $sb; do sids=$(si_addw "$sids" "$id"); done
  done
  for id in $(pv packages | tr ',' ' '); do sids=$(si_addw "$sids" "$id"); done
  printf '%s' "$sids"
}
# brew runs as the console user: refuse one that another account could have
# planted. The brew found (followed through symlinks) and every folder from it
# up to its Homebrew prefix and above must belong to the console user or root
# and not be writable by others. Group write is allowed only for the group
# admin (gid 80) on macOS: Homebrew's own folders are drwxrwxr-x <user> admin,
# and admin members can already become root with sudo. On macOS no access
# control entry may allow anyone else to write; "ls -lde" lists the entries
# (the mode's "+" cannot be relied on: it shows "@" instead when the file also
# has extended attributes). (Tests: the test user also counts as an owner.)
si_owner_ok() {   # PATH: prints a reason when PATH fails the rule
  # "<mode> <links> <owner> <group> ...", then (macOS -e) one line per ACL entry
  if [ "$OS" = macos ]; then
    so=$(ls -lde "$1" 2>/dev/null) || { [ "$TEST" = 1 ] && so=$(ls -ld "$1" 2>/dev/null); } || { echo "cannot read $1"; return; }
  else
    so=$(ls -ld "$1" 2>/dev/null) || { echo "cannot read $1"; return; }
  fi
  hd=$(printf '%s\n' "$so" | head -n 1)
  md=$(printf '%s' "$hd" | awk '{ print $1 }'); ow=$(printf '%s' "$hd" | awk '{ print $3 }'); gr=$(printf '%s' "$hd" | awk '{ print $4 }')
  case $ow in "$CU"|root) ;; *) if [ "$TEST" != 1 ] || [ "$ow" != "$(id -un)" ]; then echo "$1 belongs to $ow"; return; fi ;; esac
  # other (9th) and group (6th) write bits, e.g. -rwxr-xrwx, drwxrwxr-x
  case $md in ????????w*) echo "$1 is writable by other accounts ($md)"; return ;; esac
  case $md in ?????w*)
    if [ "$OS" != macos ] || [ "$gr" != admin ] || { [ "$TEST" != 1 ] && [ "$(stat -f %g "$1" 2>/dev/null)" != 80 ]; }; then
      echo "$1 is writable by other accounts (group $gr, $md)"; return
    fi ;;
  esac
  if [ "$OS" = macos ]; then
    # entries look like " 0: group:staff allow add_file,delete_child" (or
    # "... inherited allow ..."); deny entries take rights away, so they are fine
    ab=$(printf '%s\n' "$so" | sed 1d | awk -v cu="$CU" '
      /^ *[0-9]+: / {
        s = $2; if (s == "user:" cu || s == "user:root") next
        if ($0 ~ / allow / && $0 ~ /(write|append|add_file|add_subdirectory|delete|chown)/) { print s; exit }
      }')
    [ -z "$ab" ] || echo "$1 has an access control entry that lets $ab change it"
  else
    case $md in *+) echo "$1 has an access control list" ;; esac   # Linux: no ACL tools assumed
  fi
}
si_brew_trusted() {   # 0 when $BREW passes (then BREW = the checked file); otherwise BREW_WHY says why
  p=$BREW; n=0
  while [ -L "$p" ] && [ "$n" -lt 8 ]; do
    l=$(readlink "$p") || break
    case $l in /*) p=$l ;; *) p=$(dirname "$p")/$l ;; esac
    n=$((n + 1))
  done
  [ -L "$p" ] && { BREW_WHY="brew ($BREW) is a chain of more than 8 symbolic links"; return 1; }
  [ -f "$p" ] || { BREW_WHY="brew ($BREW) does not lead to a file"; return 1; }
  rd=$(cd -P "$(dirname "$p")" 2>/dev/null && pwd -P) || { BREW_WHY="cannot resolve $p"; return 1; }
  real="$rd/$(basename "$p")"
  case $real in
    */bin/brew) prefix=${real%/bin/brew} ;;
    *) if [ "$TEST" = 1 ]; then prefix=$rd; else BREW_WHY="brew resolves to $real, outside a Homebrew prefix"; return 1; fi ;;
  esac
  # the file itself, its folder, the prefix, the code brew sources, and every
  # folder above the prefix (so none of them can be swapped by another account)
  set -- "$real" "$rd" "$prefix"
  [ -d "$prefix/Library/Homebrew" ] && set -- "$@" "$prefix/Library/Homebrew"
  if [ "$TEST" != 1 ]; then   # (tests: the stub sits under the world-writable temp folder)
    up=$(dirname "$prefix")
    while :; do set -- "$@" "$up"; [ "$up" = / ] && break; up=$(dirname "$up"); done
  fi
  for x in "$@"; do
    r=$(si_owner_ok "$x"); [ -z "$r" ] || { BREW_WHY=$r; return 1; }
  done
  BREW=$real   # run exactly the file that was checked, not the link
  BREW_PREFIX=$prefix
  return 0
}
# mas (software.update) only from the checked Homebrew prefix: $BREW_PREFIX/bin/mas
# must lead to a file inside that prefix, and the file and every folder from it
# up to the prefix pass si_owner_ok. A mas installed anywhere else is not run.
si_mas_trusted() {   # after si_brew_trusted; 0 = MAS is the checked file, else BREW_WHY says why
  MAS=""; p="$BREW_PREFIX/bin/mas"; n=0
  while [ -L "$p" ] && [ "$n" -lt 8 ]; do
    l=$(readlink "$p") || break
    case $l in /*) p=$l ;; *) p=$(dirname "$p")/$l ;; esac
    n=$((n + 1))
  done
  [ -L "$p" ] && { BREW_WHY="$BREW_PREFIX/bin/mas is a chain of more than 8 symbolic links"; return 1; }
  [ -f "$p" ] || { BREW_WHY="$BREW_PREFIX/bin/mas does not lead to a file"; return 1; }
  rd=$(cd -P "$(dirname "$p")" 2>/dev/null && pwd -P) || { BREW_WHY="cannot resolve $p"; return 1; }
  m="$rd/$(basename "$p")"
  case $m in "$BREW_PREFIX"/*) ;; *) BREW_WHY="mas resolves to $m, outside the Homebrew prefix $BREW_PREFIX"; return 1 ;; esac
  x=$m
  while :; do
    r=$(si_owner_ok "$x"); [ -z "$r" ] || { BREW_WHY=$r; return 1; }
    [ "$x" = "$BREW_PREFIX" ] && break
    x=$(dirname "$x")
  done
  MAS=$m
}
# Homebrew belongs to and runs as the console user, so that user must be an
# administrator: an admin can already become root with sudo, so owning
# software that root installs gives them nothing new. A standard user must not
# get a Homebrew that installs software for everyone (/etc/paths.d/homebrew
# puts it on every account's PATH).
si_cu_admin() { valid '^[A-Za-z_][A-Za-z0-9._-]{0,31}$' "$CU" && dseditgroup -o checkmember -m "$CU" admin >/dev/null 2>&1; }
si_not_admin_why() { echo "$CU, signed in at the screen, is not an administrator; Homebrew installs as, belongs to and runs as that person, so it is used only for administrators and nothing was installed"; }
si_brew() { ( cd / && run_cmd sudo -u "$CU" -H "$BREW" "$@" ); }
si_brew_has_formula() { ( cd / && sudo -u "$CU" -H "$BREW" list --formula "$1" ) >/dev/null 2>&1; }
si_brew_has_cask() { ( cd / && sudo -u "$CU" -H "$BREW" list --cask "$1" ) >/dev/null 2>&1; }
si_brew_has() { case $1 in cask:*) si_brew_has_cask "${1#cask:}" ;; *) si_brew_has_formula "$1" ;; esac; }
si_mac() {   # IDS
  CU=$(console_user)
  if ! valid '^[A-Za-z_][A-Za-z0-9._-]{0,31}$' "$CU" || [ "$CU" = root ]; then   # the pre-check skips this
    echo "Nobody is signed in at the screen."; for id in "$@"; do SI_FAILED=$(si_addw "$SI_FAILED" "$id"); done; return
  fi
  want=""
  for id in "$@"; do
    spec=$(si_map brew "$id")
    case $spec in
      '') SI_NA=$(si_addw "$SI_NA" "$id") ;;
      builtin:*) if [ -x "${spec#builtin:}" ]; then SI_PRESENT=$(si_addw "$SI_PRESENT" "$id"); else SI_NA=$(si_addw "$SI_NA" "$id"); fi ;;
      *) want="${want:+$want }$id:$spec" ;;
    esac
  done
  [ -n "$want" ] || return 0
  if ! si_cu_admin; then   # (the pre-check skips these runs; a re-run after a crash gets here)
    echo "Homebrew: $(si_not_admin_why)."
    for it in $want; do SI_FAILED=$(si_addw "$SI_FAILED" "${it%%:*}"); done; return
  fi
  if ! si_find_brew; then   # (the pre-check skips runs with nothing else to do)
    echo "Homebrew is not installed on this Mac (an administrator can install it from brew.sh); RemoteHound does not install Homebrew."
    for it in $want; do SI_NOBREW=$(si_addw "$SI_NOBREW" "${it%%:*}"); done; return
  fi
  BREW_WHY=""
  if ! si_brew_trusted; then
    echo "Homebrew: refused to run $BREW as $CU: $BREW_WHY. Nothing was installed with it."
    for it in $want; do SI_FAILED=$(si_addw "$SI_FAILED" "${it%%:*}"); done; return
  fi
  forms=""; casks=""
  for it in $want; do
    id=${it%%:*}; spec=${it#*:}
    if si_brew_has "$spec"; then SI_PRESENT=$(si_addw "$SI_PRESENT" "$id"); continue; fi
    SI_TODO=$(si_addw "$SI_TODO" "$id:$spec")
    case $spec in cask:*) casks=$(si_addw "$casks" "${spec#cask:}") ;; *) forms=$(si_addw "$forms" "$spec") ;; esac
  done
  # shellcheck disable=SC2086 # package names from si_map only
  if [ -n "$forms" ] && ! si_brew install --formula $forms; then
    echo "Installing the formulae together failed: trying one at a time."
    for p in $forms; do si_brew_has_formula "$p" || si_brew install --formula "$p" || :; done
  fi
  # shellcheck disable=SC2086
  if [ -n "$casks" ] && ! si_brew install --cask $casks; then
    echo "Installing the casks together failed: trying one at a time."
    for p in $casks; do si_brew_has_cask "$p" || si_brew install --cask "$p" || :; done
  fi
  si_settle si_brew_has
}
t_software_install() {
  ids=$(si_ids)
  echo "Packages: $ids"
  # shellcheck disable=SC2086 # IDs from the allowlist only
  if [ "$OS" = macos ]; then si_mac $ids; else si_linux $ids; fi
  si_report
  [ -z "$SI_FAILED" ]
}
t_script() {
  cd "$D/work" || return 1
  printf '+ sh script (sha256 %s)\n' "$(kvget "$KV" script_sha256)"
  /bin/sh "$D/script.sh"
}
# ---- client.signed: a signed client version (ADR-0013, protocol 12.12) --------------
# The server only delivers it. What decides is the signature over the manifest,
# checked with the keys in update-keys; only a manifest that passed, or root on
# this computer, changes that file. Every check passes on an exact result only: a
# tool that crashes, or answers anything else, is a refusal.
UKEYS="$DIR/update-keys"; NEXT="$DIR/next"; PREV="$DIR/previous"; CONNF="$DIR/.connected"
SU_HEAD="remotehound-client-update v1"; SU_NS=remotehound-client
SU_MAX=1048576           # the unpacked script
SU_WAIT=600              # seconds the new version has to connect
if [ "$TEST" = 1 ]; then SU_WAIT=${RH_TEST_SU_WAIT:-$SU_WAIT}; fi

su_key_ok() { [ "${#1}" -ge 500 ] && [ "${#1}" -le 800 ] && valid '^[A-Za-z0-9+/]+=?=?$' "$1"; }
# The trusted keys, one per line (base64 of the public key). Nothing if any line is odd.
su_keys() {
  [ -r "$UKEYS" ] || return 1
  sn=0; sk=""
  while IFS= read -r k || [ -n "$k" ]; do
    su_key_ok "$k" || return 1
    sn=$((sn + 1)); sk="$sk$k
"
  done <"$UKEYS"
  [ "$sn" -ge 1 ] && [ "$sn" -le 4 ] || return 1
  printf '%s' "$sk"
}
# What the agent line reports: off, none (no usable key), or a short ID per key.
su_report() {
  [ "$UPDATES" = on ] || { echo off; return 0; }
  ks=$(su_keys) || { echo none; return 0; }
  ids=""
  for k in $ks; do ids="$ids,$(printf '%s' "$k" | b64dec | sha256f /dev/stdin | cut -c1-12)"; done
  printf '%s\n' "${ids#,}"
}
su_installed() {         # the installed version, or nothing
  iv=$(sed -n 's/^RH_CLIENT_VERSION=//p' "$CONF" 2>/dev/null | head -n 1)
  if valid '^[1-9][0-9]{0,5}$' "$iv"; then printf '%s' "$iv"; fi
}
# su_receive: the payload's fields as files in the run folder. Nothing is trusted yet.
su_field() {             # NAME FILE: at most 8 KiB
  sf=$(kvget "$KV" "$1")
  valid '^[A-Za-z0-9+/]+=?=?$' "$sf" && [ "${#sf}" -le 10924 ] && printf '%s' "$sf" | b64dec >"$2" 2>/dev/null && [ -s "$2" ]
}
su_receive() {
  su_field manifest_b64 "$D/manifest" && su_field signature_rsa_b64 "$D/manifest.rsa" \
    && su_field signature_ssh_b64 "$D/manifest.ssh" || return 1
  valid '^[A-Za-z0-9+/]+=?=?$' "$SCRIPT_B64" && printf '%s' "$SCRIPT_B64" | b64dec >"$D/script.gz" 2>/dev/null \
    && [ -s "$D/script.gz" ] && [ "$(wc -c <"$D/script.gz" | tr -d ' ')" -le "$MAX_UPDATE" ]
}

su_refuse() {            # nothing was changed yet: the run ends as "refused"
  rm -rf "$NEXT"; rm -f "$D/script.gz" "$D/script.sh"
  printf 'refused: %s. Nothing was changed.\n' "$1"; : >"$D/refused"; exit 1
}
su_pem() { echo '-----BEGIN PUBLIC KEY-----'; printf '%s\n' "$1" | fold -w 64; echo '-----END PUBLIC KEY-----'; }
# su_verify: is the manifest, byte for byte, signed with a trusted key? With
# openssl if it is here, else ssh-keygen: a failed check is final, the other tool
# is not asked.
su_verify() {
  ks=$(su_keys) || su_refuse "this computer has no usable key to check a client update with (update-keys)"
  if have openssl && ! { [ "$TEST" = 1 ] && [ "${RH_TEST_NO_OPENSSL:-0}" = 1 ]; }; then
    for k in $ks; do
      su_pem "$k" >"$D/work/key.pem"
      if so=$(openssl dgst -sha256 -verify "$D/work/key.pem" -signature "$D/manifest.rsa" "$D/manifest" 2>/dev/null) \
         && [ "$so" = "Verified OK" ]; then SU_HOW=openssl; return 0; fi
    done
  else
    : >"$D/work/signers"
    for k in $ks; do
      su_pem "$k" >"$D/work/key.pem"
      sl=$(ssh-keygen -i -m PKCS8 -f "$D/work/key.pem" 2>/dev/null) && valid '^ssh-rsa [A-Za-z0-9+/]+=?=?$' "$sl" \
        && printf 'signer namespaces="%s" %s\n' "$SU_NS" "$sl" >>"$D/work/signers"
    done
    so=$(ssh-keygen -Y verify -f "$D/work/signers" -I signer -n "$SU_NS" -s "$D/manifest.ssh" <"$D/manifest" 2>&1); src=$?
    case $src:$so in
      "0:Good \"$SU_NS\" signature for signer with RSA key "*) SU_HOW=ssh-keygen; return 0 ;;
      *'unknown option'*|*'illegal option'*|*'invalid option'*)
        su_refuse "nothing on this computer can check the signature. Install openssl and start the update again" ;;
    esac
  fi
  su_refuse "the update is not signed with a key this computer trusts"
}
# su_manifest: its values, only after su_verify. The text is built again from them
# and must be the same file: one way to write each manifest, nothing unread in it.
su_manifest() {
  m="$D/manifest"
  [ "$(sed -n 1p "$m" | tr -d '\000')" = "$SU_HEAD" ] || su_refuse "the update has a format this client does not know"
  NEWV=$(sed -n '2s/^version=//p' "$m"); SKIND=$(sed -n '3s/^kind=//p' "$m")
  SSIZE=$(sed -n '4s/^size=//p' "$m"); SSHA=$(sed -n '5s/^sha256=//p' "$m"); NKEYS=$(sed -n '6,$s/^key=//p' "$m")
  valid '^[1-9][0-9]{0,5}$' "$NEWV" && valid '^(release|urgent|build)$' "$SKIND" && valid '^[1-9][0-9]{0,6}$' "$SSIZE" \
    && [ "$SSIZE" -le "$SU_MAX" ] && valid '^[0-9a-f]{64}$' "$SSHA" || su_refuse "the update's manifest is malformed"
  nk=0; : >"$D/work/keys"
  for k in $NKEYS; do su_key_ok "$k" || su_refuse "the update's manifest is malformed"; nk=$((nk + 1)); printf '%s\n' "$k" >>"$D/work/keys"; done
  [ "$nk" -ge 1 ] && [ "$nk" -le 4 ] || su_refuse "the update's manifest is malformed"
  { printf '%s\nversion=%s\nkind=%s\nsize=%s\nsha256=%s\n' "$SU_HEAD" "$NEWV" "$SKIND" "$SSIZE" "$SSHA"; sed 's/^/key=/' "$D/work/keys"; } >"$D/work/manifest"
  mh=$(sha256f "$m")                     # not cmp: minimal systems do not have it
  valid '^[0-9a-f]{64}$' "$mh" && [ "$(sha256f "$D/work/manifest")" = "$mh" ] || su_refuse "the update's manifest is malformed"
}
su_script() {            # unpack (never more than SU_MAX bytes), compare, check the syntax
  have gzip || su_refuse "this computer has no gzip to unpack the update with"
  gzip -dc <"$D/script.gz" 2>/dev/null | head -c "$((SU_MAX + 1))" >"$D/script.sh"
  rm -f "$D/script.gz"
  [ "$(wc -c <"$D/script.sh" | tr -d ' ')" = "$SSIZE" ] && [ "$(sha256f "$D/script.sh")" = "$SSHA" ] \
    || su_refuse "the script is not the one that was signed"
  /bin/sh -n "$D/script.sh" 2>/dev/null || su_refuse "this computer's shell cannot read the script"
}
# su_stage: the signed script writes the new files into next/, and nowhere else.
su_stage() {
  rm -rf "$NEXT" && mkdir "$NEXT" && chmod 700 "$NEXT" || su_refuse "could not create $NEXT"
  /bin/sh "$D/script.sh" --signed-update </dev/null || su_refuse "the new files could not be written"
  for f in tunnel.sh remotehound-tasks uninstall.sh; do [ -s "$NEXT/$f" ] || su_refuse "the update has no $f"; done
  for f in "$NEXT"/* "$NEXT"/.[!.]*; do
    [ -e "$f" ] || [ -L "$f" ] || continue
    n=${f##*/}
    valid '^[a-z][a-z-]{0,40}(\.sh)?$' "$n" && [ -f "$f" ] && ! [ -L "$f" ] || su_refuse "the update has an unexpected file"
    case $n in update-keys|tasks|next|previous|state|id_*) su_refuse "the update has an unexpected file" ;; esac
    case $(head -n 1 "$f") in
      *bash) if have bash; then bash -n "$f" 2>/dev/null || su_refuse "this computer's bash cannot read the new $n"; fi ;;
      *) /bin/sh -n "$f" 2>/dev/null || su_refuse "this computer's shell cannot read the new $n" ;;
    esac
    chmod 700 "$f" || su_refuse "could not write to $NEXT"
  done
  RH_DIR="$DIR" /bin/sh "$NEXT/remotehound-tasks" status </dev/null >/dev/null 2>&1 || su_refuse "the new remotehound-tasks does not start here"
}
# Not sync alone: it can hang on an unreachable network disk.
su_sync() {
  sync & sy=$!; sn=0
  while kill -0 "$sy" 2>/dev/null && [ "$sn" -lt 30 ]; do
    if [ "$sn" -ge 5 ] || ! sleep 0.1 2>/dev/null; then sleep 1; fi
    sn=$((sn + 1))
  done
  return 0
}
su_copy() {              # FROM TO: copied, not empty, and the same
  cp -p "$1" "$2" 2>/dev/null && [ -s "$2" ] || return 1
  ch=$(sha256f "$1"); [ -n "$ch" ] && [ "$(sha256f "$2")" = "$ch" ]
}
# su_save: everything needed to go back, and everything the switch puts in place,
# before anything is replaced. "pending" comes last, when the rest is on the disk;
# from then on files are only moved, and this update is either finished or undone.
su_save() {
  mkdir "$PREV" && chmod 700 "$PREV" && mkdir "$PREV/files" && : >"$PREV/added" || return 1
  for f in "$NEXT"/*; do
    n=${f##*/}
    if [ -f "$DIR/$n" ]; then su_copy "$DIR/$n" "$PREV/files/$n" || return 1
    else printf '%s\n' "$n" >>"$PREV/added" || return 1; fi
  done
  su_copy "$UKEYS" "$PREV/update-keys" && su_copy "$CONF" "$PREV/device.conf" \
    && su_copy "$D/work/keys" "$PREV/new-keys" && su_copy "$D/work/keys" "$PREV/switch-keys" \
    && sed "s/^RH_CLIENT_VERSION=.*/RH_CLIENT_VERSION=$NEWV/" "$CONF" >"$PREV/switch-conf" \
    && [ "$(sed -n 's/^RH_CLIENT_VERSION=//p' "$PREV/switch-conf")" = "$NEWV" ] \
    && [ "$(wc -l <"$PREV/switch-conf")" -eq "$(wc -l <"$CONF")" ] \
    && chmod 600 "$PREV/switch-keys" "$PREV/switch-conf" \
    && printf '%s %s %s\n' "$1" "$OLDV" "$NEWV" >"$PREV/pending.tmp" || return 1
  su_sync; mv -f "$PREV/pending.tmp" "$PREV/pending" || return 1
  su_sync
}
# The watchdog goes after the other files: until then the old one still connects.
su_switch() {
  for f in "$NEXT"/*; do n=${f##*/}; [ "$n" = tunnel.sh ] || mv -f "$f" "$DIR/$n" || return 1; done
  mv -f "$NEXT/tunnel.sh" "$DIR/tunnel.sh" && mv -f "$PREV/switch-keys" "$UKEYS" && mv -f "$PREV/switch-conf" "$CONF" || return 1
  su_sync
}
# su_undo: the old files, keys and version are moved back. Once begun it is final:
# "pending" becomes "undo", and whoever finds "undo" does the rest, so a stop
# halfway never leaves a mix that counts as installed. Returns 1 if something is
# still to do, 2 if there is no update to undo (installed again or removed).
su_undo() {
  if [ ! -e "$PREV/undo" ]; then
    [ -e "$PREV/pending" ] || return 2
    mv -f "$PREV/pending" "$PREV/undo" || { log ERROR "client update: going back could not begin; tried again at the next connect"; return 1; }
    su_sync
  fi
  ur=0
  for f in "$PREV/files/tunnel.sh" "$PREV/files/remotehound-tasks" "$PREV/files"/*; do      # the watchdog first: it has to connect
    if [ -s "$f" ]; then mv -f "$f" "$DIR/${f##*/}" || ur=1; fi
  done
  while IFS= read -r n; do
    if valid '^[a-z][a-z-]{0,40}(\.sh)?$' "$n"; then rm -f "$DIR/$n" || ur=1; fi
  done <"$PREV/added"
  # Only the list this update wrote: root may have changed it since.
  if [ -s "$PREV/update-keys" ] && [ -s "$UKEYS" ] && [ "$(cat "$UKEYS")" = "$(cat "$PREV/new-keys")" ]; then
    mv -f "$PREV/update-keys" "$UKEYS" || ur=1
  fi
  if [ -s "$PREV/device.conf" ]; then mv -f "$PREV/device.conf" "$CONF" || ur=1; fi
  [ "$ur" = 0 ] || { log ERROR "client update: the old version could not be put back completely; tried again at the next connect"; return 1; }
  su_sync; rm -rf "$NEXT"; rm -f "$PREV/undo"; rm -rf "$PREV"
}
# su_rebooting: is a restart of this computer coming? It would cut the update off
# before the new version connected, and the server can ask for one.
su_rebooting() {
  [ ! -e /run/systemd/shutdown/scheduled ] || return 0
  if pgrep -x shutdown >/dev/null 2>&1; then return 0; fi
  cb=$(boot_id)
  for r in "$RUNS"/run_*; do             # after two hours it was called off at this computer
    if [ "$(cat "$r/state" 2>/dev/null)" = reboot_pending ] && [ "$(cat "$r/boot" 2>/dev/null)" = "$cb" ] \
       && [ -n "$(find "$r/state" -mmin -120 2>/dev/null)" ]; then return 0; fi
    # A Mac's softwareupdate can end before the restart it asked for begins.
    if [ "$OS" = macos ] && [ "$(cat "$r/boot" 2>/dev/null)" = "$cb" ] && [ -n "$(find "$r/finished" -mmin -15 2>/dev/null)" ] \
       && [ "$(kvget "$r/payload.kv" task 2>/dev/null)" = os.patch ] && [ "$(kvget "$r/params.ok" restart 2>/dev/null)" = if-required ]; then return 0; fi
  done
  return 1
}
# su_separate: will this runner outlive a restart of the tunnel, and can it find its
# own processes? Without both it could not go back.
su_separate() {
  cg=/proc/self/cgroup; if [ "$TEST" = 1 ]; then cg=${RH_TEST_CGROUP:-$cg}; fi
  ! grep -q 'remotehound-tunnel\.service' "$cg" 2>/dev/null \
    || su_refuse "the task runner is part of the tunnel's service here, so it could not put the old version back"
  proc_is "$$" 'remotehound-tasks' || su_refuse "this computer has no way to tell which processes run (install ps)"
}
# su_stopped [back]: is the tunnel not running, because someone at this computer
# stopped it? An update must not start it again. With "back" the new version may
# also have ended by itself: then it was not.
su_stopped() {
  if [ "$TEST" = 1 ]; then [ -e "${RH_TEST_SU_STOPPED:-/nonexistent}" ]; return; fi
  u=remotehound-tunnel.service; l=net.remotehound.tunnel
  if [ -f "/etc/systemd/system/$u" ] && have systemctl; then
    # A stopped watchdog ended by the signal it got; a broken one exited by itself.
    # systemd forgets how a unit that root also disabled ended (code 0).
    us=$(systemctl show -p ActiveState -p ExecMainCode -p ExecMainStatus "$u" 2>/dev/null | sort | tr '\n' ' ')
    case ${1:-}:$us in
      back:'ActiveState=inactive ExecMainCode=2 ExecMainStatus=15 ') return 0 ;;
      back:'ActiveState=inactive ExecMainCode=0 '*) ! systemctl is-enabled "$u" >/dev/null 2>&1; return ;;
      back:*) return 1 ;;
      *:'ActiveState=inactive '*|*:'ActiveState=failed '*|*:'ActiveState=deactivating '*) return 0 ;;
    esac
    return 1
  fi
  if [ -f "/Library/LaunchDaemons/$l.plist" ]; then ! launchctl list "$l" >/dev/null 2>&1; return; fi
  # Without a service manager a stopped watchdog and a broken one look the same.
  [ "${1:-}" != back ] && ! proc_is "$(cat "$DIR/tunnel.pid" 2>/dev/null)" 'tunnel\.sh'
}
# su_restart [back]: the tunnel; this runner is outside its service. With "back", a
# service that root stopped meanwhile stays stopped.
su_restart() {
  if [ "$TEST" = 1 ]; then
    echo "(test mode) would restart the tunnel"
    if [ -n "${RH_TEST_SU_HOOK:-}" ]; then /bin/sh "$RH_TEST_SU_HOOK" "$DIR"; fi
    return 0
  fi
  if [ "${1:-}" = back ] && su_stopped back; then log INFO "the tunnel was stopped at this computer; not started"; return 0; fi
  u=remotehound-tunnel.service; l=net.remotehound.tunnel; p="/Library/LaunchDaemons/$l.plist"
  if [ -f "/etc/systemd/system/$u" ] && have systemctl; then
    systemctl reset-failed "$u" >/dev/null 2>&1     # a version that kept crashing may have used up its restarts
    systemctl restart "$u" >/dev/null 2>&1
  elif [ -f "$p" ]; then
    launchctl kickstart -k "system/$l" >/dev/null 2>&1 \
      || { launchctl unload "$p" >/dev/null 2>&1; launchctl load -w "$p" >/dev/null 2>&1; }      # OS X < 10.10
  else
    tp=$(cat "$DIR/tunnel.pid" 2>/dev/null || :)
    if proc_is "$tp" 'tunnel\.sh'; then  # it removes its files as it ends: the new one starts after that
      kill "$tp" 2>/dev/null; sw=0
      while kill -0 "$tp" 2>/dev/null && [ "$sw" -lt 10 ]; do sleep 1; sw=$((sw + 1)); done
      if proc_is "$tp" 'tunnel\.sh'; then kill -9 "$tp" 2>/dev/null; sleep 1; fi
    fi
    ( trap '' HUP; have setsid && exec setsid /bin/sh "$DIR/tunnel.sh"; exec /bin/sh "$DIR/tunnel.sh" ) </dev/null >/dev/null 2>&1 &
  fi
}
su_connected() { [ "$(cat "$CONNF" 2>/dev/null)" = "$1" ]; }   # written by the watchdog at "ok <device>"
t_client_signed() {      # RUN-ID
  D=$(cd "$D" && pwd) || return 1
  [ ! -e "$PREV/pending" ] && [ ! -e "$PREV/undo" ] || su_refuse "another client update has not finished yet"
  rm -rf "$PREV"
  su_separate
  ! su_stopped || su_refuse "the tunnel is stopped on this computer, and an update would start it again"
  ! su_rebooting || su_refuse "this computer is about to restart. Start the update again after that"
  su_verify
  su_manifest
  OLDV=$(su_installed)
  [ -n "$OLDV" ] || su_refuse "the installed version in device.conf is not a number"
  [ "$NEWV" -gt "$OLDV" ] || su_refuse "version $NEWV is not newer than the installed version $OLDV"
  su_script
  su_stage
  if ! su_save "$1"; then rm -rf "$PREV"; su_refuse "could not save the installed version (is the disk full?)"; fi
  if held; then rm -rf "$PREV"; su_refuse "RemoteHound is being installed or removed on this computer"; fi
  if su_stopped; then rm -rf "$PREV"; su_refuse "the tunnel was stopped on this computer meanwhile"; fi
  echo "Client version $NEWV ($SKIND), signature checked with $SU_HOW. Replacing version $OLDV."
  log INFO "client update: version $OLDV -> $NEWV ($SKIND), signature good"
  rm -f "$CONNF" "$D/script.sh"
  if ! su_switch; then
    if su_undo; then echo "failed: the new files could not be put in place; version $OLDV stays."
    else echo "failed: the new files could not be put in place, and version $OLDV could not be put back completely. Tried again at the next connect."; fi
    return 1
  fi
  rm -rf "$NEXT"
  if su_stopped; then                    # while the files were moved and flushed
    su_undo; echo "failed: the tunnel was stopped on this computer meanwhile, so version $OLDV stays and the tunnel is not started."; return 1
  fi
  how=back; su_restart || how=again      # not started at all: start it again in any case
  i=0
  while [ "$i" -lt "$SU_WAIT" ]; do
    if su_connected "$NEWV"; then
      rm -f "$PREV/pending"; rm -rf "$PREV"
      log INFO "client update: version $NEWV connected"
      echo "Version $NEWV is installed and connected."; return 0
    fi
    [ -f "$PREV/pending" ] || break
    sleep 2; i=$((i + 2))
  done
  su_undo; src=$?
  if [ "$src" = 2 ]; then echo "failed: RemoteHound was installed again or removed meanwhile."; return 1; fi
  log WARN "client update: version $NEWV did not connect; going back to version $OLDV"
  su_restart "$how"
  if [ "$src" = 0 ]; then echo "failed: version $NEWV did not connect within $((SU_WAIT / 60)) minutes, so version $OLDV is back."
  else echo "failed: version $NEWV did not connect, and version $OLDV could not be put back completely. Tried again at the next connect."; fi
  return 1
}
# su_settle: an update whose runner is gone (crash, power loss). Called with the
# lock, after a connect: the new version is kept if it is the one that connected
# and going back had not begun, else the old one is put back.
su_settle() {
  sm="$PREV/undo"; [ -e "$sm" ] || sm="$PREV/pending"
  [ -e "$sm" ] || return 0
  sid=""; so=""; sv=""
  read -r sid so sv <"$sm" || :
  if valid "$RUN_RE" "$sid" && valid '^[1-9][0-9]{0,5}$' "$sv"; then
    SD="$RUNS/$sid"
    if [ "$(cat "$SD/boot" 2>/dev/null)" = "$(boot_id)" ] && proc_is "$(cat "$SD/pid" 2>/dev/null)" 'remotehound-tasks'; then return 0; fi
  else log WARN "client update: $sm cannot be read; going back"; sid=""; sv=""; SD=""; fi
  sback=0
  if [ "$sm" = "$PREV/pending" ] && [ -n "$sv" ] && [ "$(su_installed)" = "$sv" ] && su_connected "$sv"; then
    rm -f "$PREV/pending"; rm -rf "$PREV" "$NEXT"
    sst="done"; sx=0; smsg="The runner was stopped during the update. Version $sv is installed and connected."
  else
    su_undo || return 0
    sback=1; sst=failed; sx=1; smsg="failed: the runner was stopped during the update, so version $(su_installed) is back."
  fi
  log WARN "client update: $smsg"
  if [ -n "$sid" ] && [ "$(cat "$SD/state" 2>/dev/null)" = running ]; then assemble_output "$SD"; finish "$SD" "$sid" "$sst" "$sx" "$smsg"; fi
  if [ "$sback" = 1 ]; then su_restart back; fi
}
# _stop-update, for the enrollment script and uninstall.sh: while they write or
# delete files, no runner may put an update's files over them or start the tunnel.
# New runners stay out while .installing exists ("held"), then the one that has the
# lock ends, unless it is in the middle of another task: that one goes on, and
# finds the hold before its next run. Enrollment deletes .installing when its files
# are written; if it died, the hold ends by itself after 10 minutes or a restart.
cmd_stop_update() {
  boot_id >"$HOLD.tmp" && mv -f "$HOLD.tmp" "$HOLD" || exit 1
  slp=$(cat "$LOCK/pid" 2>/dev/null)
  [ -n "$slp" ] || { sleep 1; slp=$(cat "$LOCK/pid" 2>/dev/null); }       # being written
  si=$(cat "$LOCK/run" 2>/dev/null); ss=""; st=""
  if valid "$RUN_RE" "$si"; then ss=$(cat "$RUNS/$si/state" 2>/dev/null); st=$(kvget "$RUNS/$si/payload.kv" task 2>/dev/null); fi
  case $ss in running|reboot_pending) [ "$st" = client.signed ] || slp="" ;; esac
  end_proc "$slp"                          # the runner first: it would settle the update
  # The update's own process, also if its runner is gone.
  sx=""; [ ! -e "$PREV/pending" ] || read -r sx st <"$PREV/pending" || :
  for si in "$si" "$sx"; do
    if valid "$RUN_RE" "$si" && [ "$(kvget "$RUNS/$si/payload.kv" task 2>/dev/null)" = client.signed ]; then end_proc "$(cat "$RUNS/$si/pid" 2>/dev/null)"; fi
  done
}
end_proc() {             # PID: one of this runner's processes; waits until it is gone
  if [ "$1" = "$$" ] || ! proc_is "$1" 'remotehound-tasks'; then return 0; fi
  kill "$1" 2>/dev/null; ew=0
  while proc_is "$1" 'remotehound-tasks'; do
    [ "$ew" -lt 5 ] || { kill -9 "$1" 2>/dev/null; sleep 1; break; }
    sleep 1; ew=$((ew + 1))
  done
}

# ---- system.inventory: read-only facts for the Health view (protocol 11.7) ----------
# Every probe runs with stdin from /dev/null under its own timeout; a probe that
# fails, times out or prints something unexpected leaves its facts out and is
# named in "errors". Values are allow-listed and cut short here, then checked
# again by the server. Nothing is installed, written or changed.
INV_J=""; INV_ERR=""
inv_err() { case ",$INV_ERR," in *",$1,"*) ;; *) INV_ERR="${INV_ERR:+$INV_ERR,}$1" ;; esac; }
inv_str() {   # KEY VALUE MAXLEN: a string fact, only safe characters kept
  iv=$(printf '%s' "$2" | tr -cd 'A-Za-z0-9 ._()/+-' | cut -c "1-$3" | sed 's/^ *//; s/ *$//')
  [ -n "$iv" ] && INV_J="$INV_J,\"$1\":\"$iv\""
  return 0
}
inv_num() {   # KEY VALUE: a whole number fact (leading zeros dropped: JSON forbids them)
  if valid '^[0-9]{1,15}$' "$2"; then
    iv=$(printf '%s' "$2" | sed 's/^0*\([0-9]\)/\1/')
    INV_J="$INV_J,\"$1\":$iv"
  fi
  return 0
}
inv_raw() { INV_J="$INV_J,\"$1\":$2"; }   # KEY true|false|"on"|"off" (literal, from this file only)
inv_onoff() {  # KEY on|off
  case $2 in on|off) inv_raw "$1" "\"$2\"" ;; esac
}
# probe SECONDS NAME CMD...: CMD's stdout (at most 64 KiB) in $PO; 1 when it
# failed or timed out (then NAME is added to the errors).
probe() {
  pt=$1; pn=$2; shift 2
  if [ "$TEST" = 1 ] && [ -n "${RH_TEST_PROBE_TIMEOUT:-}" ]; then pt=$RH_TEST_PROBE_TIMEOUT; fi
  PO="$D/work/probe.out"; rm -f "$PO"; sc_unmark "$D/work/probe.to"
  ( [ -z "${PMAX:-}" ] || ulimit -f 8192; "$@" ) </dev/null >"$D/work/probe.raw" 2>/dev/null &
  pp=$!
  sc_watch "$pt" "$pp" "$D/work/probe.to" </dev/null >/dev/null 2>&1 & pw=$!
  wait "$pp"; prc=$?
  sc_unwatch "$pw" "$D/work/probe.to"
  [ "$(wc -c <"$D/work/probe.raw")" -le "${PMAX:-65536}" ] || PCUT=1
  head -c "${PMAX:-65536}" "$D/work/probe.raw" >"$PO" 2>/dev/null; rm -f "$D/work/probe.raw"
  if [ -f "$D/work/probe.to" ]; then rm -f "$D/work/probe.to"; inv_err "${pn}_timeout"; return 1; fi
  PRC=$prc
  return 0
}
pfail() { inv_err "$1"; return 1; }

# Disk encryption and firewall: the same facts for system.inventory and security.posture.
enc_mac() {
  if probe 15 encryption fdesetup status && [ "$PRC" = 0 ]; then
    if grep -q 'FileVault is On' "$PO"; then inv_onoff encryption on
    elif grep -q 'FileVault is Off' "$PO"; then inv_onoff encryption off
    else pfail encryption; fi
  else pfail encryption; fi
}
fw_mac() {
  if probe 15 firewall "$SFW" --getglobalstate && [ "$PRC" = 0 ]; then
    if grep -qi 'enabled' "$PO"; then inv_onoff firewall on
    elif grep -qi 'disabled' "$PO"; then inv_onoff firewall off
    else pfail firewall; fi
  else pfail firewall; fi
}
# enc_linux: is the device / is on encrypted? findmnt names it, lsblk -s lists
# it and every device under it; a crypt among them means on. Encrypted swap, a
# LUKS stick or data disk says nothing about /. A root that is not a block
# device (ZFS, overlay) cannot be told: named, not guessed.
enc_linux() {
  have lsblk || return 0
  if ! have findmnt; then pfail encryption; return 0; fi
  if probe 15 encryption findmnt -no SOURCE / && [ "$PRC" = 0 ]; then
    er=$(head -n 1 "$PO" | sed 's/\[.*//')   # btrfs: /dev/mapper/x[/@]
    case $er in
      /dev/*) ;;
      *) pfail encryption; return 0 ;;
    esac
    if probe 15 encryption lsblk -rnso TYPE "$er" && [ "$PRC" = 0 ] && grep -q . "$PO"; then
      if grep -qx crypt "$PO"; then inv_onoff encryption on; else inv_onoff encryption off; fi
    else pfail encryption; fi
  else pfail encryption; fi
}
fw_linux() {
  if have ufw; then
    if probe 15 firewall ufw status && [ "$PRC" = 0 ]; then
      if grep -q '^Status: active' "$PO"; then inv_onoff firewall on
      elif grep -q '^Status: inactive' "$PO"; then inv_onoff firewall off
      else pfail firewall; fi
    else pfail firewall; fi
  elif have firewall-cmd; then
    if probe 15 firewall firewall-cmd --state; then
      if grep -qx running "$PO"; then inv_onoff firewall on
      elif grep -qx 'not running' "$PO"; then inv_onoff firewall off
      else pfail firewall; fi   # D-Bus or firewalld failed: unknown, not off
    fi
  fi
}

inv_mac() {
  if probe 15 os sw_vers && [ "$PRC" = 0 ]; then
    inv_str os_name "$(awk -F':' '$1 ~ /ProductName/ { sub(/^[ \t]+/, "", $2); print $2; exit }' "$PO")" 64
    inv_str os_version "$(awk -F':' '$1 ~ /ProductVersion/ { gsub(/[ \t]/, "", $2); print $2; exit }' "$PO")" 32
    INV_MJ=$(awk -F':' '$1 ~ /ProductVersion/ { gsub(/[ \t]/, "", $2); split($2, a, "."); print (a[1] == 10 ? 10 + a[2] / 100 : a[1] + 0); exit }' "$PO")
    inv_str os_build "$(awk -F':' '$1 ~ /BuildVersion/ { gsub(/[ \t]/, "", $2); print $2; exit }' "$PO")" 48
  else pfail os; fi
  # softwareupdate -l lists updates ("* Label: ..." on 10.15+, "   * name" before).
  # macOS point releases carry Apple's security fixes, so macOS / OS X updates
  # and anything labelled Security count as security updates; a newer major
  # macOS is an upgrade, counted apart (updates_major, client v17, 12.7).
  if probe 180 updates softwareupdate -l; then
    if [ "$PRC" = 0 ] || grep -q '^ *\* ' "$PO"; then
      inv_num updates_pending "$(grep -c '^ *\* ' "$PO" | tr -d ' ')"
      iu=$(grep '^ *\* ' "$PO" | awk -v mj="${INV_MJ:-0}" '{ ma = 0
        if ($0 ~ /^ *\* (Label: )?(macOS|OS X)/) { t = $0; sub(/.*(macOS|OS X)[^0-9]*/, "", t); ma = int(t); if (ma == 10) { sub(/^[0-9]+\./, "", t); ma = 10 + int(t) / 100 } }
        if (mj > 0 && ma > mj) m++; else if (tolower($0) ~ /security|macos|os x/) c++ }
        END { print c + 0 " " m + 0 }')
      inv_num updates_security "${iu% *}"
      inv_num updates_major "${iu#* }"
    else pfail updates; fi
  fi
  if probe 15 boot sysctl -n kern.boottime && [ "$PRC" = 0 ]; then
    bt=$(sed -n 's/^{ *sec *= *\([0-9]*\),.*/\1/p' "$PO" | head -n 1)
    if valid '^[0-9]{9,12}$' "${bt:-x}"; then
      inv_num boot_unix "$bt"; up=$(( $(now) - bt )); [ "$up" -ge 0 ] && inv_num uptime_seconds "$up"
    else pfail boot; fi
  else pfail boot; fi
  if probe 15 battery pmset -g batt && [ "$PRC" = 0 ]; then
    if grep -q 'InternalBattery' "$PO"; then
      inv_raw battery_present true
      inv_num battery_percent "$(grep 'InternalBattery' "$PO" | sed -n 's/.*[^0-9]\([0-9]\{1,3\}\)%.*/\1/p' | head -n 1)"
      if probe 60 battery system_profiler SPPowerDataType && [ "$PRC" = 0 ]; then
        inv_num battery_cycles "$(sed -n 's/^ *Cycle Count: *\([0-9]*\).*/\1/p' "$PO" | head -n 1)"
        inv_str battery_condition "$(sed -n 's/^ *Condition: *//p' "$PO" | head -n 1)" 32
      else pfail battery; fi
    else
      inv_raw battery_present false
    fi
  else pfail battery; fi
  # pmset -g custom: a "Battery Power:" and/or "AC Power:" section, each with "sleep N".
  if probe 15 power pmset -g custom && [ "$PRC" = 0 ]; then
    inv_num sleep_ac_minutes "$(awk '/^AC Power/ { s = 1; next } /^[A-Za-z]/ { s = 0 } s && $1 == "sleep" { print $2; exit }' "$PO")"
    inv_num sleep_battery_minutes "$(awk '/^Battery Power/ { s = 1; next } /^[A-Za-z]/ { s = 0 } s && $1 == "sleep" { print $2; exit }' "$PO")"
  else pfail power; fi
  enc_mac
  fw_mac
  # A launchd job that is loaded = the sharing service is on.
  if probe 15 sharing launchctl list com.openssh.sshd; then
    if [ "$PRC" = 0 ]; then inv_onoff remote_login on; else inv_onoff remote_login off; fi
  fi
  if probe 15 sharing launchctl list com.apple.screensharing; then
    if [ "$PRC" = 0 ]; then inv_onoff screen_sharing on; else inv_onoff screen_sharing off; fi
  fi
}

# logind_sleep: minutes after which logind suspends an idle machine (0 = never),
# from logind.conf and its drop-ins (the last setting wins).
logind_sleep() {
  ia=""; ias=""
  for f in "$LOGIND_CONF" "$LOGIND_DIR"/*.conf; do
    [ -r "$f" ] || continue
    v=$(sed -n 's/^[ \t]*IdleAction[ \t]*=[ \t]*\([A-Za-z-]*\).*/\1/p' "$f" | tail -n 1); [ -n "$v" ] && ia=$v
    v=$(sed -n 's/^[ \t]*IdleActionSec[ \t]*=[ \t]*\([0-9A-Za-z]*\).*/\1/p' "$f" | tail -n 1); [ -n "$v" ] && ias=$v
  done
  case $ia in
    suspend|hibernate|hybrid-sleep|suspend-then-hibernate) ;;
    *) echo 0; return ;;
  esac
  # Only plain numbers reach $(( )): "5ms", "1h30min" or letters leave the fact out.
  num=""; unit=""
  case ${ias:-30min} in
    *min) num=${ias%min}; unit=min ;; *m) num=${ias%m}; unit=min ;;
    *h) num=${ias%h}; unit=h ;; *s) num=${ias%s}; unit=s ;;
    *) num=$ias; unit=s ;;
  esac
  n=""
  if [ -z "$ias" ]; then n=30
  elif valid '^[0-9]{1,6}$' "$num"; then
    case $unit in min) n=$num ;; h) n=$(( num * 60 )) ;; s) n=$(( num / 60 )) ;; esac
  fi
  if valid '^[0-9]{1,6}$' "${n:-x}"; then [ "$n" = 0 ] && n=1; echo "$n"; fi
}

inv_linux() {
  if [ -r "$OSREL" ]; then
    inv_str os_name "$(sed -n 's/^NAME="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' "$OSREL" | head -n 1)" 64
    inv_str os_version "$(sed -n 's/^VERSION_ID="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' "$OSREL" | head -n 1)" 32
  else inv_err os; fi
  if probe 15 os uname -r && [ "$PRC" = 0 ]; then inv_str os_build "$(head -n 1 "$PO")" 48; fi
  # Pending updates from the package lists already on the machine (no refresh,
  # no lock, nothing installed): apt-get -s, or dnf --cacheonly.
  if have apt-get; then
    if probe 120 updates env DEBIAN_FRONTEND=noninteractive apt-get -s -o Debug::NoLocking=1 dist-upgrade && [ "$PRC" = 0 ]; then
      inv_num updates_pending "$(grep -c '^Inst ' "$PO" | tr -d ' ')"
      inv_num updates_security "$(grep '^Inst ' "$PO" | grep -ic 'security' | tr -d ' ')"
    else pfail updates; fi
  elif have dnf; then
    # check-update exits 100 when there are updates, 0 when none.
    if probe 120 updates dnf -q --cacheonly check-update && { [ "$PRC" = 0 ] || [ "$PRC" = 100 ]; }; then
      inv_num updates_pending "$(grep -Ec '^[A-Za-z0-9_.+-]+\.[A-Za-z0-9_]+[ \t]+[^ \t]+[ \t]+[^ \t]+[ \t]*$' "$PO" | tr -d ' ')"
      if probe 120 updates dnf -q --cacheonly updateinfo list --security && [ "$PRC" = 0 ]; then
        inv_num updates_security "$(grep -Ec '^[A-Z0-9-]+[ \t]+[A-Za-z/.]+[ \t]+' "$PO" | tr -d ' ')"
      fi
    else pfail updates; fi
  fi
  if [ -r "$UPTIME_F" ]; then
    up=$(awk '{ printf "%d", $1 }' "$UPTIME_F" 2>/dev/null)
    if valid '^[0-9]{1,12}$' "${up:-x}"; then inv_num uptime_seconds "$up"; inv_num boot_unix "$(( $(now) - up ))"; else inv_err boot; fi
  else inv_err boot; fi
  # Batteries in /sys/class/power_supply: condition from capacity vs design.
  bp=false
  for ps in "$PSDIR"/*; do
    [ "$(cat "$ps/type" 2>/dev/null)" = Battery ] || continue
    bp=true
    inv_num battery_percent "$(head -c 8 "$ps/capacity" 2>/dev/null | tr -cd '0-9')"
    inv_num battery_cycles "$(head -c 12 "$ps/cycle_count" 2>/dev/null | tr -cd '0-9')"
    full=$(head -c 16 "$ps/energy_full" 2>/dev/null | tr -cd '0-9'); des=$(head -c 16 "$ps/energy_full_design" 2>/dev/null | tr -cd '0-9')
    if [ -z "$full" ]; then full=$(head -c 16 "$ps/charge_full" 2>/dev/null | tr -cd '0-9'); des=$(head -c 16 "$ps/charge_full_design" 2>/dev/null | tr -cd '0-9'); fi
    if valid '^[0-9]{1,15}$' "${full:-x}" && valid '^[0-9]{1,15}$' "${des:-x}" && [ "$des" -gt 0 ]; then
      if [ $((full * 100 / des)) -lt 80 ]; then inv_str battery_condition "Service Recommended" 32; else inv_str battery_condition Normal 32; fi
    fi
    break
  done
  [ -d "$PSDIR" ] && inv_raw battery_present "$bp"
  # Linux does not tell AC and battery apart here: one value for both.
  sm=$(logind_sleep)
  if valid '^[0-9]{1,6}$' "${sm:-x}"; then inv_num sleep_ac_minutes "$sm"; inv_num sleep_battery_minutes "$sm"; fi
  enc_linux
  fw_linux
}

t_inventory() {
  SFW=/usr/libexec/ApplicationFirewall/socketfilterfw; OSREL=/etc/os-release; UPTIME_F=/proc/uptime; LOGIND_CONF=/etc/systemd/logind.conf
  if [ "$TEST" = 1 ]; then
    SFW=${RH_TEST_SOCKETFILTERFW:-socketfilterfw}; OSREL=${RH_TEST_OS_RELEASE:-$T/test-os-release}
    UPTIME_F=${RH_TEST_PROC_UPTIME:-$T/test-uptime}; LOGIND_CONF=${RH_TEST_LOGIND_CONF:-$T/test-logind.conf}
  fi
  df=$(df -Pk / 2>/dev/null | awk 'NR == 2 { print $2 " " $4 }')
  dt=${df% *}; dfree=${df#* }
  if valid '^[0-9]{1,15}$' "${dt:-x}" && valid '^[0-9]{1,15}$' "${dfree:-x}"; then inv_num disk_total_kb "$dt"; inv_num disk_free_kb "$dfree"; else inv_err disk; fi
  if [ "$OS" = macos ]; then inv_mac; else inv_linux; fi
  [ -n "$INV_ERR" ] && INV_J="$INV_J,\"errors\":\"$INV_ERR\""
  line="{\"v\":1$INV_J}"
  if [ "${#line}" -gt 8000 ]; then line='{"v":1,"errors":"too_large"}'; fi
  [ -n "$INV_ERR" ] && echo "Some facts could not be read: $INV_ERR"
  printf 'RH-INVENTORY-V1 %s\n' "$line"
  rm -f "$D/work/probe.out"
  return 0
}
# ---- logs.errors: the error log, summarised here (protocol 12.11) -------------------
# Reads the error and fault entries of the last <hours> hours, at most LG_MAX of
# them (the newest), under one time limit, and prints only a summary worked out
# on this computer: how many, the top sources, the most frequent messages (with
# numbers, IDs and paths replaced) and the latest entries, every line cut short.
# Read-only: nothing is written but the run's own work folder (the raw entries
# there are deleted at the end); no log, setting or service is touched.
LG_MAX=10000; LG_TIME=300; LG_SCAN=200000; LG_TOP=15; LG_LATEST=20
lg_date() {   # EPOCH FORMAT: that time, local (GNU date -d, else BSD date -r)
  # Never "date -d" on a Mac: before macOS 12, BSD date reads -d as "set the kernel's DST value".
  if [ "$OS" = macos ]; then date -r "$1" "+$2" 2>/dev/null; return; fi
  date -d "@$1" "+$2" 2>/dev/null || date -r "$1" "+$2" 2>/dev/null
}
# lg_read CMD...: the last LG_MAX lines of CMD's stdout (cut at 1024 bytes,
# control characters other than tab removed) in $LG_RAW; CMD and everything it
# started are stopped after LG_TIME seconds (LG_TO=1). LG_RC = its exit status.
lg_read() {
  lgf="$D/work/lg.fifo"; rm -f "$LG_RAW" "$lgf"; sc_unmark "$D/work/lg.to"; LG_TO=0; LG_RC=1
  mkfifo "$lgf" || return 1
  "$@" </dev/null 2>/dev/null >"$lgf" &
  lp=$!
  fold -b -w 1024 <"$lgf" | tr -d '\000-\010\013-\037\177' | tail -n "$LG_MAX" >"$LG_RAW" &
  lr=$!
  sc_watch "$LG_TIME" "$lp" "$D/work/lg.to" </dev/null >/dev/null 2>&1 & lw=$!
  wait "$lp"; LG_RC=$?
  sc_unwatch "$lw" "$D/work/lg.to"
  # Something CMD started may still hold the pipe open: give the reader 5 s, then stop it.
  lk=0; while [ "$lk" -lt 5 ] && kill -0 "$lr" 2>/dev/null; do sleep 1; lk=$((lk + 1)); done
  kill "$lr" 2>/dev/null; wait "$lr" 2>/dev/null
  rm -f "$lgf"
  if [ -f "$D/work/lg.to" ]; then rm -f "$D/work/lg.to"; LG_TO=1; fi
  return 0
}
# lg_tsv FORMAT: $LG_RAW as "time<TAB>source<TAB>message" lines (time
# "YYYY-MM-DD HH:MM:SS"); lines that do not parse (headers, cut-off pieces of
# long lines) are left out. FORMAT: compact (log show) | iso (journalctl
# short-iso) | syslog (RFC 3339 or traditional syslog, kept from LG_CUT on).
lg_tsv() {
  awk -v fmt="$1" -v cut="${LG_CUT:-}" -v now="${LG_NOWS:-}" '
    BEGIN { split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", mn, " "); for (i = 1; i <= 12; i++) mon[mn[i]] = sprintf("%02d", i) }
    # C1 controls, line separators and bidi overrides (UTF-8) go too: they could make one line look like another
    function plain(m) { gsub(/\302[\200-\237]|\342\200[\250-\256]|\342\201[\246-\251]/, "", m); return m }
    function rest(n,   m, i) { m = $0; for (i = 1; i <= n; i++) sub(/^[ \t]*[^ \t]+/, "", m); sub(/^[ \t]+/, "", m); gsub(/\t/, " ", m); return plain(m) }
    function src(s) { sub(/\[.*/, "", s); sub(/:$/, "", s); gsub(/[^A-Za-z0-9._@\/()-]/, "", s); if (s == "") s = "unknown"; return substr(s, 1, 48) }
    function out(ts, s, m) { if (cut != "" && ts < cut) return; print ts "\t" s "\t" m }
    fmt == "compact" && $1 ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/ && $2 ~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]/ {
      m = rest(4); sub(/^\([^ ]*\) /, "", m); sub(/^\[[^ ]*\] /, "", m)
      out($1 " " substr($2, 1, 8), src($4), m); next
    }
    (fmt == "iso" || fmt == "syslog") && $1 ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]/ {
      out(substr($1, 1, 10) " " substr($1, 12, 8), src($3), rest(3)); next
    }
    fmt == "syslog" && ($1 in mon) && $2 ~ /^[0-9][0-9]?$/ && $3 ~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/ {
      # no year in this form: this year, or last year if that would be in the future
      ts = substr(now, 1, 4) "-" mon[$1] "-" sprintf("%02d", $2) " " $3
      if (ts > now) ts = (substr(now, 1, 4) - 1) substr(ts, 5)
      out(ts, src($5), rest(5)); next
    }'
}
# lg_summary HOURS FROM: the summary of the "time<TAB>source<TAB>message" lines on stdin.
lg_summary() {
  awk -F '\t' -v hours="$1" -v from="$2" -v cap="$LG_MAX" -v capped="$LG_CAPPED" -v to="$LG_TO" -v secs="$LG_TIME" \
      -v top="$LG_TOP" -v latest="$LG_LATEST" '
    # A message pattern: paths, URLs, IDs (hex, UUIDs, addresses, times) and
    # every other number replaced, so repeats of one problem count together.
    function pattern(m,   n, w, i, o, t) {
      n = split(m, w, " "); o = ""
      for (i = 1; i <= n; i++) {
        t = w[i]
        if (t ~ /^["'\''(<[{]*(\/|~\/|\.\.?\/|[A-Za-z]:\\)/) t = "<path>"
        else if (t ~ /^["'\''(<[{]*[A-Za-z][A-Za-z0-9+.-]*:\/\//) t = "<url>"
        else if (t ~ /^["'\''(<[{]*0[xX][0-9A-Fa-f]+/) t = "<hex>"
        else if (length(t) >= 6 && t ~ /[0-9]/ && t ~ /^["'\''(<[{]*[0-9A-Fa-f][0-9A-Fa-f:.\/_-]*[0-9A-Fa-f][]"'\''>),.;:}]*$/) t = "<id>"
        else gsub(/[0-9]+/, "<n>", t)
        o = o (o == "" ? "" : " ") t
        if (length(o) > 150) { o = substr(o, 1, 150) "..."; break }
      }
      return o
    }
    function cutl(s, n) { return length(s) > n ? substr(s, 1, n) "..." : s }
    # topn ARRAY: the keys with the most entries (ties: alphabetical) in tk[1..]; returns how many
    function topn(a,   i, k, best, nk) {
      nk = 0
      for (k in a) used[k] = 0
      for (i = 1; i <= top; i++) {
        best = ""
        for (k in a) if (!used[k] && (best == "" || a[k] > a[best] || (a[k] == a[best] && k < best))) best = k
        if (best == "") break
        used[best] = 1; tk[i] = best; nk = i
      }
      for (k in used) delete used[k]
      return nk
    }
    NF >= 3 {
      n++; ts = $1; s = $2; m = $3
      if (first == "" || ts < first) first = ts
      if (ts > last) last = ts
      bys[s]++
      k = s "\t" pattern(m)
      if (!(k in byk)) { kfirst[k] = ts; klast[k] = ts }
      byk[k]++
      if (ts < kfirst[k]) kfirst[k] = ts
      if (ts > klast[k]) klast[k] = ts
      ring[n % latest] = cutl(ts " " s ": " m, 240)
    }
    END {
      printf "Error log summary: the last %d hours on this computer (from %s).\n", hours, from
      if (n == 0) printf "No error or fault entries in the last %d hours.\n", hours
      else printf "Entries: %d (%s to %s)\n", n, first, last
      if (capped == 1) printf "Note: only the newest %d entries were read; the counts cover those.\n", cap
      if (to == 1) printf "Note: reading the log stopped after %d seconds; the summary covers what was read by then.\n", secs
      if (n == 0) exit
      k = topn(bys)
      printf "\nTop sources (entries, source):\n"
      for (i = 1; i <= k; i++) printf "%7d  %s\n", bys[tk[i]], tk[i]
      k = topn(byk)
      printf "\nMost frequent messages (entries, first .. last seen, source: message; numbers, IDs and paths replaced):\n"
      for (i = 1; i <= k; i++) { split(tk[i], kk, "\t"); printf "%7d  %s .. %s  %s: %s\n", byk[tk[i]], kfirst[tk[i]], klast[tk[i]], kk[1], kk[2] }
      j = n > latest ? latest : n
      printf "\nLatest %d entries (oldest first, each cut at 240 characters):\n", j
      for (i = n - j + 1; i <= n; i++) print ring[i % latest]
    }'
}
t_logs_errors() {
  H=$(pv hours); valid '^[0-9]{1,3}$' "${H:-x}" || H=24
  LGLOG=/usr/bin/log; JCTL=journalctl; LGDIR=/var/log
  if [ "$TEST" = 1 ]; then
    LGLOG=${RH_TEST_LOG_SHOW:-$LGLOG}; JCTL=${RH_TEST_JOURNALCTL:-$JCTL}; LGDIR=${RH_TEST_SYSLOG_DIR:-$T/test-varlog}
    LG_TIME=${RH_TEST_PROBE_TIMEOUT:-$LG_TIME}
  fi
  LG_RAW="$D/work/lg.raw"; LG_TSV="$D/work/lg.tsv"; LG_CAPPED=0; LG_TO=0; LG_CUT=""; LG_NOWS=""; from=""; fmt=""; lf=""
  # The raw entries never outlive the run, not even one stopped at the task's time limit.
  trap 'rm -f "$LG_RAW" "$LG_TSV" "$D/work/lg.fifo"' EXIT
  trap 'rm -f "$LG_RAW" "$LG_TSV" "$D/work/lg.fifo"; exit 143' TERM INT HUP
  if [ "$OS" = macos ]; then
    from="log show, error and fault entries"; fmt=compact
    lg_read "$LGLOG" show --style compact --predicate 'messageType == error OR messageType == fault' --last "${H}h"
    if [ "$LG_TO" = 0 ] && [ "$LG_RC" != 0 ] && ! [ -s "$LG_RAW" ]; then
      rm -f "$LG_RAW"; echo "failed: log show could not read the log (exit $LG_RC)"; return 1
    fi
  else
    if have "$JCTL"; then
      from="journalctl -p err"; fmt=iso
      lg_read "$JCTL" -q -p err --since "-${H}h" -o short-iso --no-pager -n "$LG_MAX"
      if [ "$LG_TO" = 0 ] && [ "$LG_RC" != 0 ] && ! [ -s "$LG_RAW" ]; then
        echo "journalctl could not read the journal (exit $LG_RC); reading the syslog file instead."; fmt=""
      fi
    fi
    if [ -z "$fmt" ]; then
      for f in "$LGDIR/syslog" "$LGDIR/messages"; do if [ -f "$f" ] && [ -r "$f" ]; then lf=$f; break; fi; done
      if [ -z "$lf" ]; then
        rm -f "$LG_RAW"; echo "failed: no journal (journalctl) and no readable $LGDIR/syslog or $LGDIR/messages on this computer"; return 1
      fi
      from="$lf, lines that mention an error or failure; the current file only"; fmt=syslog
      ln=$(now); LG_CUT=$(lg_date "$((ln - H * 3600))" '%Y-%m-%d %H:%M:%S'); LG_NOWS=$(lg_date "$ln" '%Y-%m-%d %H:%M:%S')
      lg_read /bin/sh -c 'tail -n "$1" "$2" 2>/dev/null | grep -Ei "error|fail|fatal|critical|panic|segfault|emerg|alert"' lg "$LG_SCAN" "$lf"
    fi
  fi
  [ "$(wc -l <"$LG_RAW" | tr -d ' ')" -ge "$LG_MAX" ] && LG_CAPPED=1
  lg_tsv "$fmt" <"$LG_RAW" >"$LG_TSV"
  lg_summary "$H" "$from" <"$LG_TSV"
  rm -f "$LG_RAW" "$LG_TSV"
  return 0
}
# ---- security.posture: what the machine's own protection knows (protocol 12.13) ------------
# Reads facts only: never scans, updates signatures, or changes a setting. Every
# probe has a time limit and its stdin from /dev/null; a probe that fails or
# times out leaves its facts out and is named in "errors". Detections are read
# only from sources a local user cannot write: clamd's own log file (a regular
# file owned by root or the ClamAV account, not writable by others) and journal
# entries matched on _SYSTEMD_UNIT and _UID (set by journald, not the sender);
# on macOS only entries whose process image is inside XProtect.app. No file
# path, user name or raw log line leaves the computer: only signature names,
# counts and times. The output ends with exactly one line
# "RH-POSTURE-V1 <run-id> <json>" (at most 8000 bytes); the server decides
# what the facts mean.
PS_WIN=14      # days of detections read
PS_FOUND=2000  # journal detection lines read (the newest); more is named in errors
PS_TAIL=33554432  # bytes read from the end of each clamd log file
# clamd log lines -> "epoch<TAB>name" for each FOUND line (epoch empty when the
# log has no times and the file is recent). LogTime lines look like
# "Mon Dec  7 10:00:00 2026 -> ..." in local time (off = the zone's offset).
# The first time seen is written to the file "first".
PS_LAWK='function days(y, m, d,   era, yoe, doy) {
    y -= (m <= 2); era = int((y >= 0 ? y : y - 399) / 400); yoe = y - era * 400
    doy = int((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5) + d - 1
    return era * 146097 + yoe * 365 + int(yoe / 4) - int(yoe / 100) + doy - 719468
  }
  BEGIN { split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", mn, " "); for (i = 1; i <= 12; i++) mon[mn[i]] = i; last = "" }
  {
    l = $0; t = ""; timed = 0
    if (l ~ /^[A-Z][a-z][a-z] [A-Z][a-z][a-z] +[0-9]+ [0-9][0-9]:[0-9][0-9]:[0-9][0-9] [0-9][0-9][0-9][0-9] -> /) {
      timed = 1; split(l, w, " "); split(w[4], hms, ":")
      if (w[2] in mon) t = days(w[5] + 0, mon[w[2]], w[3] + 0) * 86400 + hms[1] * 3600 + hms[2] * 60 + hms[3] - off
      l = substr(l, index(l, " -> ") + 4)
    }
    # A log with LogTime on starts every write with a time, so a line without one
    # comes only right after a timed line. One before any timed line (the first
    # line may be cut by tail) means LogTime is off: then every time seen was
    # written by a file name, and none is taken.
    if (timed) seen = 1
    else if (!seen && NR > 1) notimes = 1
    if (logtime == "no") notimes = 1
    if (notimes) t = ""
    if (t != "") {
      if (t > now + 300) t = ""   # in the future: not taken; the line counts as one without a time
      else { if (last != "" && t < last) t = last; last = t; if (!wrote) { printf "%.0f\n", t > first; close(first); wrote = 1 } }
    }
    if (l !~ / FOUND$/) next
    # Without its own time a detection takes the last time seen, if that is inside the window.
    if (t == "" && last != "" && !notimes && last >= now - win) t = last
    if (t == "" && recent != 1) next
    sub(/ FOUND$/, "", l); if (index(l, ": ") == 0) next
    n = l; while ((j = index(n, ": ")) > 0) n = substr(n, j + 2)
    sub(/\([^()]*\)$/, "", n); gsub(/\t/, " ", n)
    if (t == "") printf "\t%s\n", n; else printf "%.0f\t%s\n", t, n
  }'
# The journal's clamd entries -> "epoch<TAB>name" for each FOUND line. An entry
# whose message holds a newline goes on in lines without a time: they keep the
# entry's time (only an unindented line is a new entry: a continuation line that
# starts with digits cannot set the time).
PS_JAWK='$0 ~ /^[0-9]+(\.[0-9]+)? / { e = $1; sub(/\..*/, "", e); l = $0; sub(/^[^ ]+ [^ ]+ [^ ]+ /, "", l) }
$0 !~ /^[0-9]+(\.[0-9]+)? / { l = $0; sub(/^[ \t]+/, "", l) }
e != "" && l ~ / FOUND$/ { sub(/ FOUND$/, "", l); if (index(l, ": ") == 0) next
  n = l; while ((j = index(n, ": ")) > 0) n = substr(n, j + 2)
  sub(/\([^()]*\)$/, "", n); gsub(/\t/, " ", n); print e "\t" n }'
PS_XPR=/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS/XProtectRemediator
ps_mtime() {   # FILE: its modification time (seconds since 1970), or nothing
  pm=$(stat -c %Y "$1" 2>/dev/null) || pm=$(stat -f %m "$1" 2>/dev/null) || pm=""
  if valid '^[0-9]{1,12}$' "${pm:-x}"; then printf '%s\n' "$pm"; fi
}
ps_epoch() {   # utc|local TEXT BSD-FORMAT: TEXT as seconds since 1970 (GNU date -d, else BSD date -j -f)
  # Never "date -d" on a Mac's BSD date (see lg_date); only a GNU date (one that
  # answers --version) takes the -d path there.
  if [ "$OS" = macos ] && ! date --version >/dev/null 2>&1; then
    if [ "$1" = utc ]; then env TZ=UTC date -j -f "$3" "$2" +%s 2>/dev/null; else date -j -f "$3" "$2" +%s 2>/dev/null; fi
    return
  fi
  if [ "$1" = utc ]; then
    env TZ=UTC date -d "$2" +%s 2>/dev/null || env TZ=UTC date -j -f "$3" "$2" +%s 2>/dev/null
  else
    date -d "$2" +%s 2>/dev/null || date -j -f "$3" "$2" +%s 2>/dev/null
  fi
}
ps_hours() {   # KEY EPOCH: whole hours from EPOCH to now (0 if EPOCH is in the future)
  valid '^[0-9]{1,12}$' "${2:-x}" || return 0
  ph=$(( ($(now) - $2) / 3600 )); [ "$ph" -lt 0 ] && ph=0
  inv_num "$1" "$ph"
}
ps_owner() {   # PATH: "uid gid mode" (mode in octal, e.g. 640)
  stat -c '%u %g %a' "$1" 2>/dev/null || stat -f '%u %g %Lp' "$1" 2>/dev/null
}
# ps_trusted FILE: a readable regular file (not a link) owned by a trusted
# account (PS_UIDS), that others cannot write and its group only if the group is
# trusted (PS_GIDS); its folder owned by a trusted account, not writable by
# others, and by its group only if that group is trusted (or syslog's, as for
# Ubuntu's /var/log): so nobody else can replace or delete the file.
ps_trusted() {
  [ -f "$1" ] && [ -r "$1" ] && ! [ -L "$1" ] || return 1
  po=$(ps_owner "$1") || return 1
  set -- "$1" $po
  case " $PS_UIDS " in *" $2 "*) ;; *) return 1 ;; esac
  case $4 in *[2367]) return 1 ;; esac
  case $4 in *[2367]?) case " $PS_GIDS " in *" $3 "*) ;; *) return 1 ;; esac ;; esac
  po=$(ps_owner "$(dirname "$1")") || return 1
  set -- $po
  case " $PS_UIDS " in *" $1 "*) ;; *) return 1 ;; esac
  case $3 in *[2367]) return 1 ;; esac
  case $3 in *[2367]?) case " $PS_GIDS $PS_DIRGIDS " in *" $2 "*) ;; *) return 1 ;; esac ;; esac
  return 0
}
# ps_threats SOURCE STATE FILE: FILE has "epoch<TAB>name" lines (epoch may be
# empty: time unknown). Detections older than the window or in the future are
# left out (5 minutes of clock skew allowed), repeats (same time and name, e.g. a
# log file and the journal) count once; a name that is not a signature name
# (allow-listed characters, nothing like a path) is counted as
# "unrecognised-name", never sent and never dropped. Adds "threats" (at most 20,
# newest first) and "threats_total".
ps_threats() {
  pt_out=$(awk -F '\t' -v src="$1" -v st="$2" -v now="$(now)" -v win="$((PS_WIN * 86400))" '
    function ok(n) { return n ~ /^[A-Za-z0-9 ._:\/!()+-]+$/ && length(n) <= 96 && n !~ /^\// && n !~ /\/.*\// }
    NF >= 2 {
      e = $1; n = $2
      if (!ok(n)) n = "unrecognised-name"
      if (e != "" && (e !~ /^[0-9]+$/ || e + 0 < now - win || e + 0 > now + 300)) next
      if (e != "" && ((e "|" n) in seen)) next
      seen[e "|" n] = 1
      if (!(n in c)) { k++; nm[k] = n; last[n] = "" }
      c[n]++
      if (e != "" && (last[n] == "" || e + 0 > last[n] + 0)) last[n] = e
    }
    END {
      printf "%d\n", k
      for (i = 1; i <= k && i <= 20; i++) {
        b = 0
        for (j = 1; j <= k; j++) if (!(j in used) && (b == 0 || last[nm[j]] + 0 > last[nm[b]] + 0)) b = j
        used[b] = 1; n = nm[b]
        o = "{\"source\":\"" src "\",\"name\":\"" n "\",\"state\":\"" st "\",\"count\":" (c[n] > 100000 ? 100000 : c[n])
        if (last[n] != "") o = o ",\"last_unix\":" last[n]
        printf "%s%s", (i > 1 ? "," : ""), o "}"
      }
      printf "\n"
    }' "$3")
  pt_n=$(printf '%s\n' "$pt_out" | head -n 1)
  inv_num threats_total "$pt_n"
  inv_raw threats "[$(printf '%s\n' "$pt_out" | sed -n 2p)]"
  PS_NTHREATS=$pt_n
}

ps_mac() {
  xpb="$PR/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist"
  inv_str av_product XProtect 64
  if [ -f "$xpb" ]; then inv_raw av_state '"on"'; else inv_raw av_state '"absent"'; fi
  xv=""; xe=""
  # macOS 15+: "Version: 5377 Installed: 2026-11-21 18:25:17 +0000"; earlier, the bundle's own version.
  if [ -x "$XPROTECT" ]; then
    if probe 15 xprotect "$XPROTECT" version && [ "$PRC" = 0 ]; then
      xv=$(sed -n 's/.*Version: *\([A-Za-z0-9._-]\{1,32\}\).*/\1/p' "$PO" | head -n 1)
      xi=$(sed -n 's/.*Installed: *\([0-9]\{4\}-[0-9][0-9]-[0-9][0-9] [0-9][0-9]:[0-9][0-9]:[0-9][0-9]\) +0000.*/\1/p' "$PO" | head -n 1)
      [ -n "$xi" ] && xe=$(ps_epoch utc "$xi" '%Y-%m-%d %H:%M:%S')
    else pfail xprotect; fi
  fi
  if [ -z "$xv" ] && [ -f "$xpb" ]; then
    if probe 15 xprotect defaults read "${xpb%.plist}" CFBundleShortVersionString && [ "$PRC" = 0 ]; then
      xv=$(head -n 1 "$PO" | tr -cd 'A-Za-z0-9._-' | cut -c 1-32)
    else pfail xprotect; fi
  fi
  [ -z "$xe" ] && [ -f "$xpb" ] && xe=$(ps_mtime "$xpb")
  inv_str xprotect_version "$xv" 32
  ps_hours av_sig_age_hours "$xe"
  # XProtect Remediator's last run: the newest unified-log entry whose process
  # image is one of XProtect.app's XProtectRemediator* programs (the system sets
  # that field; a sender cannot). Its detections are redacted in the log, so none
  # are reported. Anyone can start such a program, so this is shown, never trusted.
  LG_RAW="$D/work/ps.raw"; LG_MAX=5; LG_TIME=90; [ "$TEST" = 1 ] && LG_TIME=${RH_TEST_PROBE_TIMEOUT:-$LG_TIME}
  lg_read "$LGLOG" show --last 7d --style compact --predicate "processImagePath BEGINSWITH \"$PS_XPR\""
  if [ "$LG_TO" = 1 ]; then inv_err xpr_timeout
  else
    xl=$(grep -E '^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}' "$LG_RAW" | tail -n 1 | cut -c 1-19)
    if [ -n "$xl" ]; then ps_hours xpr_last_run_hours "$(ps_epoch local "$xl" '%Y-%m-%d %H:%M:%S')"
    elif [ "$LG_RC" != 0 ]; then inv_err xpr; fi
  fi
  rm -f "$LG_RAW"
  if probe 15 gatekeeper spctl --status; then
    if grep -q 'assessments enabled' "$PO"; then inv_onoff gatekeeper on
    elif grep -q 'assessments disabled' "$PO"; then inv_onoff gatekeeper off
    else pfail gatekeeper; fi
  fi
  if probe 15 sip csrutil status; then
    # "unknown (Custom Configuration)": some protections are off.
    if grep -q 'status: enabled' "$PO"; then inv_onoff sip on
    elif grep -Eq 'status: (disabled|unknown)' "$PO"; then inv_onoff sip off
    else pfail sip; fi
  fi
  enc_mac
  fw_mac
}

ps_linux() {
  cdb="$PR/var/lib/clamav"; cav=0; best=""; bf=""
  for f in "$cdb/daily.cld" "$cdb/daily.cvd"; do
    [ -f "$f" ] || continue
    cav=1; m=$(ps_mtime "$f")
    if [ -n "$m" ] && { [ -z "$best" ] || [ "$m" -gt "$best" ]; }; then best=$m; bf=$f; fi
  done
  if have clamscan || have clamd || have clamdscan; then cav=1; fi
  if [ "$cav" = 1 ]; then
    inv_str av_product ClamAV 64
    ps_hours av_sig_age_hours "$best"
    # The database header: "ClamAV-VDB:<date>:<version>:..."
    [ -n "$bf" ] && inv_str av_sig_version "$(head -c 512 "$bf" | cut -d: -f3 | tr -cd '0-9' | cut -c 1-12)" 32
    if have "$SYSTEMCTL"; then
      # One line per unit; "active" for a running daemon (the exit status says nothing useful here).
      if probe 15 clamd "$SYSTEMCTL" is-active clamav-daemon.service clamd@scan.service; then
        if grep -qx active "$PO"; then inv_onoff clamd on
        elif grep -Eqx 'inactive|failed|unknown|activating|deactivating|reloading' "$PO"; then inv_onoff clamd off
        else pfail clamd; fi   # no state at all (systemd or D-Bus failed): unknown, not off
      fi
    fi
  fi
  # Detections: FOUND lines of clamd's own log files, and of its journal.
  # clamd's own config says whether its log lines carry times (LogTime; off by
  # default): when it is off, no time in the log is taken, since only a file name
  # could have written one. Without a readable config, the log itself decides.
  PS_LOGTIME=""
  for f in "$PR/etc/clamav/clamd.conf" "$PR/etc/clamd.d/scan.conf"; do
    [ -e "$f" ] || continue
    ps_trusted "$f" || continue
    lt=$(awk 'tolower($1) == "logtime" { v = tolower($2) } END { print v }' "$f")
    case $lt in yes|true|on|1) PS_LOGTIME=yes ;; *) [ "$PS_LOGTIME" = yes ] || PS_LOGTIME=no ;; esac
  done
  det="$D/work/ps.det"; : >"$det"
  # src: a detection source was read in full (a trusted log file, or the
  # journal with journalctl exiting 0). Without one, nothing can say "no
  # threats": the report names clamd_no_log and leaves the threat facts out.
  src=0
  for f in "$PR/var/log/clamav/clamav.log" "$PR/var/log/clamav/clamd.log" "$PR/var/log/clamd.scan"; do
    [ -e "$f" ] || continue
    if ! ps_trusted "$f"; then inv_err clamd_log; continue; fi
    cav=1; src=1
    # A line without a time (LogTime off) counts only if the file changed within the window.
    fm=$(ps_mtime "$f"); recent=0
    [ -n "$fm" ] && [ $(( $(now) - fm )) -le $((PS_WIN * 86400)) ] && recent=1
    # The last PS_TAIL bytes, NUL bytes (common after a crash) and CRs removed.
    # clamd appends in time order, so a line's time never goes below the time
    # before it: a file name that holds a newline and an old date cannot date its
    # own detection out of the window. A time in the future is not taken, and a
    # detection carrying one is left out.
    rm -f "$D/work/ps.first"
    tail -c "$PS_TAIL" "$f" 2>/dev/null | tr -d '\000\r' | awk -v now="$(now)" -v win="$((PS_WIN * 86400))" -v off="$PS_TZOFF" -v recent="$recent" -v logtime="$PS_LOGTIME" \
        -v first="$D/work/ps.first" "$PS_LAWK" >>"$det"
    # Cut short and still inside the window at the cut: older detections may be missing.
    fs=$(wc -c <"$f" | tr -d ' '); ft=$(cat "$D/work/ps.first" 2>/dev/null)
    if valid '^[0-9]{1,15}$' "${fs:-x}" && [ "$fs" -gt "$PS_TAIL" ]; then
      if ! valid '^[0-9]{1,12}$' "${ft:-x}" || [ "$ft" -ge $(( $(now) - PS_WIN * 86400 )) ]; then inv_err clamd_log_capped; fi
    fi
    rm -f "$D/work/ps.first"
  done
  if have "$JCTL"; then
    set --; for u in $PS_UIDS; do set -- "$@" "_UID=$u"; done
    # The detections are picked out as the journal is read (before any cap), and
    # a message that a newline split keeps its entry's time.
    LG_RAW="$D/work/ps.raw"; LG_MAX=$PS_FOUND; LG_TIME=60; [ "$TEST" = 1 ] && LG_TIME=${RH_TEST_PROBE_TIMEOUT:-$LG_TIME}
    # The pipe's status is awk's, so journalctl writes its own to jrc: a journal
    # it could not read (unreadable, an option an old systemd lacks) is named,
    # never taken for "no detections" (as logs.errors learned, #29).
    jrc="$D/work/ps.jrc"; rm -f "$jrc"
    lg_read /bin/sh -c 'p=$1; r=$2; j=$3; shift 3; { "$j" "$@"; echo $? >"$r"; } | LC_ALL=C awk "$p"' ps "$PS_JAWK" "$jrc" \
      "$JCTL" -a -q -o short-unix --no-pager --since "-${PS_WIN}d" _SYSTEMD_UNIT=clamav-daemon.service _SYSTEMD_UNIT=clamd@scan.service "$@"
    if [ "$LG_TO" = 1 ]; then inv_err clamd_journal
    elif [ "$(cat "$jrc" 2>/dev/null)" = 0 ]; then src=1
    else inv_err clamd_journal; fi
    rm -f "$jrc"
    [ "$(wc -l <"$LG_RAW" | tr -d ' ')" -ge "$PS_FOUND" ] && inv_err clamd_journal_capped
    cat "$LG_RAW" >>"$det"
    rm -f "$LG_RAW"
  fi
  if [ "$cav" = 1 ] && [ "$src" = 0 ] && [ ! -s "$det" ]; then
    inv_err clamd_no_log   # ClamAV is here, but no log of its detections could be read
  elif [ "$cav" = 1 ] || [ -s "$det" ]; then
    inv_num window_days "$PS_WIN"
    ps_threats clamav unknown "$det"
  fi
  rm -f "$det"
  f="$PR/var/log/rkhunter.log"
  if [ -e "$f" ]; then
    if ps_trusted "$f"; then
      ps_hours rkhunter_age_hours "$(ps_mtime "$f")"; inv_num rkhunter_warnings "$(grep -c 'Warning:' "$f")"
    else inv_err rkhunter; fi
  fi
  f="$PR/var/log/chkrootkit/log.today"
  if [ -e "$f" ]; then
    if ps_trusted "$f"; then
      ps_hours chkrootkit_age_hours "$(ps_mtime "$f")"; inv_num chkrootkit_infected "$(grep -c 'INFECTED' "$f")"
    else inv_err chkrootkit; fi
  fi
  if [ -s "$PR/etc/ld.so.preload" ] && grep -Eq '^[[:space:]]*[^#[:space:]]' "$PR/etc/ld.so.preload"; then
    inv_onoff ld_preload on
  else inv_onoff ld_preload off; fi
  aa="$PR/sys/kernel/security/apparmor/profiles"
  if have "$GETENFORCE"; then
    if probe 15 mac_enforce "$GETENFORCE" && [ "$PRC" = 0 ]; then
      case $(head -n 1 "$PO") in
        Enforcing) inv_raw mac_enforce '"enforcing"' ;; Permissive) inv_raw mac_enforce '"permissive"' ;;
        Disabled) inv_raw mac_enforce '"off"' ;; *) inv_err mac_enforce ;;
      esac
    else pfail mac_enforce; fi
  elif [ -r "$aa" ]; then
    if grep -q '(enforce)$' "$aa"; then inv_raw mac_enforce '"enforcing"'
    elif grep -q '(complain)$' "$aa"; then inv_raw mac_enforce '"permissive"'
    else inv_raw mac_enforce '"off"'; fi
  elif [ "$(head -c 1 "$PR/sys/module/apparmor/parameters/enabled" 2>/dev/null)" = N ]; then
    inv_raw mac_enforce '"off"'
  fi
  enc_linux
  fw_linux
}

t_posture() {
  RID=$1; PR=""; PS_NTHREATS=""
  SFW=/usr/libexec/ApplicationFirewall/socketfilterfw; LGLOG=/usr/bin/log; JCTL=journalctl; XPROTECT=/usr/bin/xprotect
  SYSTEMCTL=systemctl; GETENFORCE=getenforce; PS_UIDS=0
  if [ "$TEST" = 1 ]; then
    PR=${RH_TEST_POSTURE_ROOT:-$T/test-posture}; SFW=${RH_TEST_SOCKETFILTERFW:-socketfilterfw}; LGLOG=${RH_TEST_LOG_SHOW:-$LGLOG}
    JCTL=${RH_TEST_JOURNALCTL:-$JCTL}; XPROTECT=${RH_TEST_XPROTECT:-$T/test-no-xprotect}
    SYSTEMCTL=${RH_TEST_SYSTEMCTL:-$T/test-no-systemctl}; GETENFORCE=${RH_TEST_GETENFORCE:-$T/test-no-getenforce}
    if valid '^[0-9]{1,10}$' "${RH_TEST_TRUSTED_UID:-x}"; then PS_UIDS="0 $RH_TEST_TRUSTED_UID"; fi
    if valid '^[0-9]{1,9}$' "${RH_TEST_LOG_TAIL:-x}"; then PS_TAIL=$RH_TEST_LOG_TAIL; fi
  fi
  PS_GIDS=0
  # The ClamAV accounts, from the local files only (a directory service could stall).
  for iu in $(awk -F: '$1 == "clamav" || $1 == "clamscan" { print $3 }' /etc/passwd 2>/dev/null); do
    valid '^[0-9]{1,10}$' "$iu" && PS_UIDS="$PS_UIDS $iu"
  done
  for iu in $(awk -F: '$1 == "clamav" || $1 == "clamscan" { print $3 }' /etc/group 2>/dev/null); do
    valid '^[0-9]{1,10}$' "$iu" && PS_GIDS="$PS_GIDS $iu"
  done
  PS_DIRGIDS=""
  for iu in $(awk -F: '$1 == "syslog" { print $3 }' /etc/group 2>/dev/null); do
    valid '^[0-9]{1,10}$' "$iu" && PS_DIRGIDS="$PS_DIRGIDS $iu"
  done
  # Nothing read from a log outlives the run, not even one stopped at the task's time limit.
  trap 'rm -f "$D/work/ps.raw" "$D/work/ps.det" "$D/work/ps.first" "$D/work/lg.fifo"' EXIT
  trap 'rm -f "$D/work/ps.raw" "$D/work/ps.det" "$D/work/ps.first" "$D/work/lg.fifo"; exit 143' TERM INT HUP
  # The local zone's offset from UTC in seconds ("+0100" -> 3600), for clamd's local times.
  tz=$(date +%z 2>/dev/null); PS_TZOFF=0
  if valid '^[+-][0-9]{4}$' "${tz:-x}"; then
    hh=$(printf '%s' "$tz" | cut -c 2-3); mm=$(printf '%s' "$tz" | cut -c 4-5)
    PS_TZOFF=$(( (1$hh - 100) * 3600 + (1$mm - 100) * 60 ))   # "1"-prefixed: never read as octal
    case $tz in -*) PS_TZOFF=$(( -PS_TZOFF )) ;; esac
  fi
  if [ "$OS" = macos ]; then ps_mac; else ps_linux; fi
  [ -n "$INV_ERR" ] && INV_J="$INV_J,\"errors\":\"$INV_ERR\""
  line="{\"v\":1$INV_J}"
  if [ "${#line}" -gt 8000 ]; then line='{"v":1,"errors":"too_large"}'; fi
  echo "Security posture: what this computer's own protection reports. Nothing was scanned or changed."
  if [ "$OS" = macos ]; then
    echo "macOS: XProtect's version and the OS protections only; XProtect Remediator's detections cannot be read."
  elif [ -n "$PS_NTHREATS" ]; then
    echo "ClamAV detections in the last $PS_WIN days: $PS_NTHREATS"
  else
    echo "No ClamAV on this computer: no detections can be reported."
  fi
  [ -n "$INV_ERR" ] && echo "Some facts could not be read: $INV_ERR"
  printf 'RH-POSTURE-V1 %s %s\n' "$RID" "$line"
  rm -f "$D/work/probe.out"
  return 0
}
# ---- security.scan: a security scan at level 1, 2 or 3 (ADR-0025, protocol 12.15) -----------
# Level 1 reads only: sign-ins, accounts, what starts by itself, settings. Level
# 2 adds ClamAV and Lynis, level 3 YARA-X and Trivy; a tool is used only when
# the run's "tools" names it, and comes only from this computer's own signed
# packages or from the table in sc_tool (fixed version, URL, size and SHA-256:
# nothing in it comes from the server). Nothing found is ever removed or moved.
#
# File names, log lines and tool output are written by whoever attacks this
# computer. They are parsed, never printed, never evaluated and never passed as
# an option; every value in the report has each byte outside 0x20-0x7e replaced
# by "?". Each area runs as its own process with its own time limit, and writes
# its findings to a file as it goes, so the report ("RH-SCAN-V1 <run-id> <json>"
# lines) always prints, also when an area is stopped. Whatever was cut, skipped
# or not readable makes its area "partial" (sc_cov), never "ok". The server
# decides what a finding means.
SC_WIN=7          # days of sign-in logs read
SC_BURST=10       # failed sign-ins from one address that count as a burst
SC_TAB=$(printf '\t')
SC_NL='
'
SC_NAME_RE='^[A-Za-z0-9_][A-Za-z0-9._@-]*$'
# By severity, 1 (critical) to 4 (the server's own table decides; this is the order for the report's room).
SC_CHECKS="1 malware.detected account.uid0 account.empty_password config.writable_root_file config.ssh_empty_passwords
 2 malware.yara signin.success_after_failures signin.log_cleared account.new_admin persist.ld_preload persist.temp_path persist.new_ssh_key persist.new_root_cert
 config.gatekeeper_off config.sip_off config.cleartext_service config.docker_exposed
 3 signin.admin_remote signin.failed_burst account.guest_enabled persist.unsigned_startup persist.new_startup persist.new_task persist.new_service persist.new_profile
 config.firewall_off config.disk_unencrypted config.auto_updates_off config.auto_login config.ssh_root_login config.sudo_nopasswd config.setuid_unusual
 4 signin.new_source account.new_user persist.new_extension config.ssh_password_login config.reboot_required config.wide_listener
 vuln.package harden.lynis"

# sc_tool KEY: TV (version), TS (bytes), TH (SHA-256), TU (URL) of an approved download
# for this OS and processor; 1 when there is none. Changing a line here takes a new signed
# client. Each was hashed from the publisher's own download and was at least 14 days old when chosen.
sc_tool() {
  gh=https://github.com
  case $1:$OS:$SC_ARCH in
    clamav:macos:*) TV=1.5.5; TS=153556707; TH=b69eecbfc4eba394d7ee44b07abe9d0215801c14819465876b6e5c739205fb51
      TU=$gh/Cisco-Talos/clamav/releases/download/clamav-1.5.5/clamav-1.5.5.macos.universal.pkg ;;
    lynis:*) TV=3.1.7; TS=355590; TH=b5314a07fd85fa3ffc7da57b508f0108ec3280d84e4af823f805d95cbbc2428c
      TU=https://downloads.cisofy.com/lynis/lynis-3.1.7.tar.gz ;;
    yara:*) TV=1.25.0
      case $OS:$SC_ARCH in
        linux:x86_64) TS=10443569; TH=d41f47bf8f22fd68c70ca4d72c1d26276a81b247b23afb48acc19944ac2a3cd8; y=x86_64-unknown-linux-gnu ;;
        linux:arm64) TS=9356743; TH=06d73202cfccaa842c883083988812fe1e484241f563f41a2c0bfcd2d33a51c4; y=aarch64-unknown-linux-gnu ;;
        macos:x86_64) TS=9550659; TH=a18674b2412a332a86fd3821a63a99f067d84ecb73d39a4d7965d9b6d86d8b08; y=x86_64-apple-darwin ;;
        macos:arm64) TS=8515264; TH=67d44ab94d746a1f493315764a60b1c17f5aeb2bd0bc2ad7848545a572a3f099; y=aarch64-apple-darwin ;;
        *) return 1 ;;
      esac
      TU=$gh/VirusTotal/yara-x/releases/download/v$TV/yara-x-v$TV-$y.tar.gz ;;
    yararules:*) TV=20261213; TS=1738534; TH=798f55f48546b5ee37d05b5b848ac875260d4aabb245b4b1f02976df52f337a2
      TU=$gh/YARAHQ/yara-forge/releases/download/20261213/yara-forge-rules-core.zip ;;
    trivy:linux:x86_64|trivy:linux:arm64) TV=0.77.0
      if [ $SC_ARCH = arm64 ]; then TS=47708446; TH=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595; y=ARM64; else TS=53080331; TH=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6; y=64bit; fi
      TU=$gh/aquasecurity/trivy/releases/download/v$TV/trivy_${TV}_Linux-$y.tar.gz ;;
    *) return 1 ;;
  esac
  # tests only: "<key> <bytes> <sha256>" of the stub downloads
  if [ "$TEST" = 1 ] && [ -n "${RH_TEST_SCAN_TABLE:-}" ]; then
    TS=$(awk -v k="$1" '$1 == k { print $2 }' "$RH_TEST_SCAN_TABLE"); TH=$(awk -v k="$1" '$1 == k { print $3 }' "$RH_TEST_SCAN_TABLE")
  fi
  return 0
}

# ---- processes: time limits, low priority, no environment of anybody ----
# PID and everything below it
sc_tree() { for sk in $(kids "$1"); do sc_tree "$sk"; done; echo "$1"; }
sc_kill() {   # PID: the whole tree, listed first (a child of a dead parent cannot be found later)
  skl=$(sc_tree "$1")
  # shellcheck disable=SC2086 # process IDs
  kill -s TERM $skl 2>/dev/null
  ski=0; while [ "$ski" -lt 3 ] && kill -0 "$1" 2>/dev/null; do sleep 1; ski=$((ski + 1)); done
  # shellcheck disable=SC2086
  kill -s KILL $skl 2>/dev/null
}
sc_watch() {   # SECONDS PID MARK: in the background; stops PID's tree after SECONDS and creates MARK
  sl=""; trap '[ -z "$sl" ] || kill "$sl" 2>/dev/null; exit 0' TERM
  ! [ -e "$3.off" ] || exit 0
  sleep "$1" & sl=$!
  wait "$sl"
  trap '' TERM; : >"$3"; sc_kill "$2"      # from here on it ends by itself
}
# sc_unwatch WATCHER MARK: calls it off, or waits until it has killed everything: a program
# that ignores TERM outlives the shell around it. A TERM can be lost while a shell starts, so
# the file says it too. Before a start, both files go (sc_unmark MARK), or the limit would be off.
sc_unwatch() { [ -f "$2" ] || { : >"$2.off"; kill -s TERM "$1" 2>/dev/null; }; wait "$1" 2>/dev/null; rm -f "$2.off"; }
sc_unmark() { rm -f "$1" "$1.off"; }
sc_left() { echo $((SC_PEND - $(date +%s))); }   # seconds this area still has
# sc_run SECONDS OUT FILTER CMD...: CMD's stdout through the function FILTER into OUT.
# SC_RC: its exit status; SC_TO = 1: it was stopped at the limit (then OUT has what
# came before). Its stderr is never read.
sc_run() {
  st=$1; so=$2; sf=$3; shift 3
  SC_TO=0; SC_RC=1; sl=$(sc_left)
  if [ "$TEST" = 1 ] && [ -n "${RH_TEST_PROBE_TIMEOUT:-}" ]; then st=$RH_TEST_PROBE_TIMEOUT; fi
  [ "$st" -gt "$sl" ] && st=$sl
  if [ "$st" -lt 1 ]; then : >"$so"; SC_TO=1; return 0; fi
  rm -f "$SW/fifo"; sc_unmark "$SW/to"; mkfifo "$SW/fifo" || { : >"$so"; return 0; }
  "$sf" <"$SW/fifo" >"$so" 2>/dev/null & sr=$!
  # shellcheck disable=SC2086 # SC_ENV and SC_NICE are word lists from this file
  env $SC_ENV PATH="$PATH" HOME="$SW/tmp" TMPDIR="$SW/tmp" LC_ALL=C $SC_NICE "$@" </dev/null >"$SW/fifo" 2>/dev/null & sp=$!
  sc_watch "$st" "$sp" "$SW/to" </dev/null >/dev/null 2>&1 & sw=$!
  wait "$sp"; SC_RC=$?
  sc_unwatch "$sw" "$SW/to"; if [ -f "$SW/to" ]; then SC_TO=1; fi
  sk=0; while [ "$sk" -lt 25 ] && kill -0 "$sr" 2>/dev/null; do sleep 0.2 2>/dev/null || { sleep 1; sk=$((sk + 4)); }; sk=$((sk + 1)); done   # a child may hold the pipe
  # a filter that failed or had to be stopped must not pass for a command that found nothing
  if kill "$sr" 2>/dev/null || ! wait "$sr" 2>/dev/null; then SC_RC=125; fi
  rm -f "$SW/fifo" "$SW/to"
  return 0
}
# sc_look SECONDS OUT FILTER ARG...: sc_run for find ARG. SC_RC: 0: all was seen; 1: $SW/nf folders could not be
# read; 3: it was cut. A folder that is moved while a Mac's find is in it makes find give up on the folders beside
# it, and say that THEY do not exist. So when a path it names is there, or it speaks of its own walk, it looks
# again, at most twice. One that is really gone is no gap, or a busy computer would always have one.
SC_FIND='o=$1; shift; : >"$o.p"; { { find "$@" 2>&1 >&3; echo "= $?"; } | awk -v o="$o" "
  /^= [0-9]+\$/ { r = \$2; next }
  /^find: .*: No such file or directory\$/ && !/^find: fts_/ { sub(/^find: \047?/, \"\"); sub(/\047?: No such file or directory\$/, \"\"); if (++m <= 200) print >(o \".p\"); next }
  /^find: .*: (Permission denied|Operation not permitted)\$/ { n++; next } { x = 1 }
  END { print n + 0 >o; exit r > 1 ? r : (x || m > 200) ? 3 : n ? 1 : (m && r == 1) ? 0 : r }"; } 3>&1'
sc_look() {
  li=$1; lo=$2; lf=$3; shift 3; lt=0; lz=$(wc -c 2>/dev/null <"$SW/cloud"); le=""
  if [ -n "${SC_KEEP:-}" ]; then      # time that is for the scan itself: a look, with its repeats, gets a quarter of the rest
    lm=$((($(sc_left) - SC_KEEP) / 4)); [ "$li" -le "$lm" ] || li=$lm
    le=$(($(date +%s) + li))
  fi
  while :; do
    [ -z "$le" ] || li=$((le - $(date +%s)))
    sc_run "$li" "$lo" "$lf" sh -c "$SC_FIND" sh "$SW/nf" "$@"
    [ "$SC_TO" = 0 ] || return 0
    if [ "$SC_RC" -le 1 ]; then while IFS= read -r lp; do if ! sc_here "$lp" || [ -e "$lp" ] || [ -L "$lp" ]; then SC_RC=3; break; fi; done <"$SW/nf.p"; fi
    [ "$SC_RC" = 3 ] || return 0
    lt=$((lt + 1)); if [ "$lt" = 3 ]; then echo "Not complete: find stopped early, or folders were moved meanwhile." >>"$SW/why"; return 0; fi
    [ -z "$lz" ] || dd if=/dev/null of="$SW/cloud" bs=1 seek="$((lz))" 2>/dev/null      # without what the cut look listed
  done
}
sc_cap() { head -c 4194304; }   # a filter: at most 4 MiB
sc_sh() { "$@" </dev/null 2>/dev/null; }   # a quick system command, quiet

# sc_part AREA SECONDS FUNCTION: FUNCTION in its own process, then its coverage.
sc_part() {
  pa=$1; pl=$2; pf=$3; SC_CUR=$1
  if [ "$TEST" = 1 ] && [ -n "${RH_TEST_SCAN_PART:-}" ]; then pl=$RH_TEST_SCAN_PART; fi
  pr=$((SC_END - $(date +%s))); [ "$pl" -gt "$pr" ] && pl=$pr
  rm -f "$SW/cov" "$SW/at" "$SW/why"; sc_unmark "$SW/pto"; : >"$SW/items"
  if [ "$pl" -lt 1 ]; then echo "$pa unavailable timeout" >>"$SW/cover"; return 0; fi
  (
    trap - EXIT TERM INT HUP
    SC_PEND=$(($(date +%s) + pl - (pl > 60 ? 10 : pl / 5)))      # its tools stop first, so what they found is kept
    "$pf"
  ) </dev/null & SC_PP=$!
  sc_watch "$pl" "$SC_PP" "$SW/pto" </dev/null >/dev/null 2>&1 & SC_PW=$!
  wait "$SC_PP"; prc=$?
  sc_unwatch "$SC_PW" "$SW/pto"; SC_PP=""; SC_PW=""
  if [ -f "$SW/pto" ]; then sc_cov partial timeout; elif [ "$prc" != 0 ]; then sc_cov partial failed; fi
  sc_seen      # what an area that was stopped had collected
  if [ -f "$SW/pto" ]; then echo "$pa partial timeout"
  elif [ -s "$SW/cov" ]; then
    # One answer, the most serious: a real gap, then one that limits some checks only, then notes.
    awk -v a="$pa" '{ n = ($1 == "unavailable") ? 4 : ($2 ~ /^(cloud_files|large_files|mounts_skipped)$/) ? 1 : (a == "config" && $2 == "odd_mount") ? 2 : 3
      if (n > b) { b = n; s = $1; r = $2 } } END { print a, s, r }' "$SW/cov"
  else echo "$pa ok"; fi >>"$SW/cover"
  awk '{ n += $1 } END { if (n) printf "Not complete: find could not read %d folder(s).\n", n }' "$SW/nfs" 2>/dev/null
  if [ -f "$SW/why" ]; then sort "$SW/why" | uniq -c | awk '{ n = $1; sub(/^ *[0-9]+ /, ""); print $0 (n > 1 ? " " n " times." : "") }'; fi
  rm -f "$SW/cov" "$SW/pto" "$SW/at" "$SW/nfs"
}
# sc_lim SECONDS FUNCTION ARG...: a piece of an area as its own process, stopped after SECONDS
sc_lim() {
  lt=$1; shift; ls=$(sc_left); [ "$lt" -le "$ls" ] || lt=$ls
  if [ "$lt" -lt 1 ]; then sc_cov partial timeout; return 0; fi
  lf="$SW/lto$SC_D"; sc_unmark "$lf"      # one in another has its own mark
  ( SC_D=${SC_D}x; SC_PEND=$(($(date +%s) + lt)); "$@" ) </dev/null & lp=$!
  sc_watch "$lt" "$lp" "$lf" </dev/null >/dev/null 2>&1 & lw=$!
  wait "$lp"; lr=$?
  sc_unwatch "$lw" "$lf"
  if [ -f "$lf" ]; then sc_cov partial timeout; elif [ "$lr" != 0 ]; then sc_cov partial failed; fi
  rm -f "$lf"
}
# sc_cov partial|unavailable|skipped REASON: every cut, skip and limit is one. Where an area names
# its steps (sc_at NAME, a fixed text), the report says which one it was, also when that was stopped.
sc_cov() { echo "$1 $2" >>"$SW/cov"; [ ! -s "$SW/at" ] || echo "Not complete: $(cat "$SW/at") ($2)." >>"$SW/why"; }
sc_at() { echo "$1" >"$SW/at"; }
# sc_cnt [LIMIT]: one more (sn=0 before the first); 1 and a gap past LIMIT
sc_cnt() { sn=$((sn + 1)); [ "$sn" -le "${1:-200}" ] || { sc_cov partial too_many; return 1; }; }
sc_probes() {   # probes that failed, or whose output was cut
  if [ -n "$INV_ERR" ]; then echo "Some facts could not be read: $INV_ERR"; sc_cov partial unreadable; INV_ERR=""; fi
  if [ -n "$PCUT" ]; then sc_cov partial too_many; PCUT=""; fi
}

# ---- findings ----
sc_line() { printf '%s' "$1" | tr -c '\040-\176' '?' | cut -c 1-200; }   # one line of printable ASCII
sc_f() {   # CHECK SUBJECT [COUNT] [LAST] (SC_WHO: the person it belongs to, or nothing)
  printf '%s\t%s\t%s\t%s\t\t%s\n' "$1" "$(sc_line "$2")" "${3:-}" "${4:-}" "$SC_WHO" >>"$SW/found"
}
sc_paths() { tr '\n\t\000' '??\n' | tr -c '\012\040-\176' '?'; }   # find -print0 -> one printable line per file
# An item is a finding for 14 days, unless it was there when its kind was first read. What
# belongs to a person must have been read in the first scan (SC_PPL is 1 after it).
sc_item() {   # KIND CHECK SUBJECT IDENTITY [COUNT] [LAST]
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$(sc_line "$3")" "${5:-}" "${6:-}" "$(printf '%s' "$4" | tr '\n\t' '??')" "$SC_WHO" >>"$SW/items"
}
# sc_kind KIND: read to the end or its item limit, with no stop or read error since sc_start
# (sc_start before the first item of a kind, sc_kind after the last; sc_bad counts the stops and errors so far)
sc_bad() { cat "$SW/cov" 2>/dev/null | grep -Ec ' (timeout|unreadable|failed)$'; }
sc_start() { skg=$(sc_bad); }
sc_kind() { [ "$(sc_bad)" != "$skg" ] || printf 'base\t%s\n' "$1" >>"$SW/items"; }
if have sha256sum; then SC_SHA=sha256sum; else SC_SHA="shasum -a 256"; fi
sc_sha() { $SC_SHA; }
sc_read() {   # FILE: its first MiB, as lines
  [ "$(wc -c <"$1")" -le 1048576 ] || sc_cov partial too_many
  head -c 1048576 "$1" | tr '\000' '\n'
}
sc_hash() {   # of a regular file: size and SHA-256 (of 16 MiB)
  [ -f "$1" ] || return 0
  hz=$(wc -c <"$1" | tr -d ' '); [ "${hz:-0}" -le 16777216 ] || sc_cov partial too_many
  echo "$hz $(head -c 16777216 "$1" 2>/dev/null | sc_sha | cut -d ' ' -f 1)"
}
# Each kind has its own room and first drops its own that this scan did not see;
# what does not fit is reported in every scan. People's kinds share 2000.
sc_seen() {
  [ -s "$SW/items" ] || return 0
  [ ! -s "$SW/at" ] || sc_at "the list of known items"
  rm -rf "$SW/ids" "$SW/gaps"; mkdir "$SW/ids" || { sc_cov partial failed; return 0; }
  awk -F '\t' -v d="$SW/ids/" '$1 != "base" { f = d NR; printf "%s\n%s", $1, $6 > f; close(f) }' "$SW/items"
  # shellcheck disable=SC2086 # a command with its options; the names are numbers
  ( cd "$SW/ids" && find . -type f | sed 's|^\./||' | xargs $SC_SHA ) >"$SW/hashes" 2>/dev/null
  rm -rf "$SW/ids"
  [ -f "$SC_SEEN" ] || : >"$SC_SEEN"
  awk -F '\t' -v now="$(now)" -v since="$SC_START" -v adopt="${1:-}" -v pk="$SC_PPL" -v out="$SC_SEEN.tmp" -v gaps="$SW/gaps" '
    function ppl(k) { return k ~ /^(key\.|home\.|spool$)/ }
    function room(k,   i, b, q) {
      q = k; sub(/\..*/, "", q); q = (q in Q) ? Q[q] : 100
      while (C[k] >= q || (ppl(k) && P >= 2000)) {
        b = 0; if (!(k in none)) for (i = 1; i <= n; i++) if ((i in ord) && K[i] == k && last[ord[i]] < since && (!b || last[ord[i]] < last[ord[b]])) b = i
        if (!b) { none[k] = 1; return 0 }
        delete first[ord[b]]; delete ord[b]; C[k]--; P -= ppl(k)
      }
      return 1
    }
    function add(k, kd, f) { ord[++n] = k; K[n] = kd; first[k] = f; last[k] = now; C[kd]++; P += ppl(kd) }
    function tell() { if (adopt == "" && f > 0 && now - f <= 14 * 86400) printf "%s\t%s\t%s\t%s\t\t%s\n", $2, $3, $4, $5, $7 }
    BEGIN {
      zero = sprintf("%064d", 0); m = split("service 900 source 500 startup 350 cron 300 user 300 timer 200 cert 200 admin 100 loginitem 100 profile 50 key 300 home 150 spool 200", w, " ")
      for (i = 1; i < m; i += 2) Q[w[i]] = w[i + 1] + 0
    }
    FILENAME == ARGV[1] {
      if (split($0, w, " ") != 4 || w[1] !~ /^[0-9]+$/ || w[4] !~ /^[0-9]+$/ || length(w[3]) != 64) next
      k = w[2] " " w[3]; if ((w[2] !~ /^base\./ && now - w[4] > 90 * 86400) || (k in first)) next
      add(k, w[2], w[1] + 0); last[k] = w[4] + 0; next
    }
    FILENAME == ARGV[2] { split($0, w, " "); h[w[2]] = w[1]; next }
    $1 == "base" { if (adopt == "") base[$2] = 1; next }
    !(FNR in h) { print "failed" > gaps; next }
    {
      k = $1 " " h[FNR]
      if (k in first) { f = first[k]; last[k] = now; tell(); next }
      f = (adopt == "" && ((("base." $1 " " zero) in first) || (pk && ppl($1)))) ? now : 0
      tell(); if (!(k in nk)) { nk[k] = f; kd[k] = $1; nl[++nn] = k }
    }
    END {
      for (j = 1; j <= nn; j++) { k = nl[j]; if (room(kd[k])) add(k, kd[k], nk[k]); else print "list_full" > gaps }
      for (b in base) { k = "base." b " " zero; if (!(k in first)) add(k, "base." b, 0); last[k] = now }
      printf "" > out
      for (i = 1; i <= n; i++) if (i in ord) { split(ord[i], w, " "); printf "%.0f %s %s %.0f\n", first[ord[i]], w[1], w[2], last[ord[i]] > out }
    }' "$SC_SEEN" "$SW/hashes" "$SW/items" >>"$SW/found" && mv -f "$SC_SEEN.tmp" "$SC_SEEN" || sc_cov partial failed
  if [ -f "$SW/gaps" ]; then for sg in $(sort -u "$SW/gaps"); do sc_cov partial "$sg"; done; fi
  : >"$SW/items"
}

# ---- sign-ins ----
# Log lines -> "L" (one was read), "O oldest", "F address count last", "S user address
# count last", "H user address last" (success after failures), "C log last" (cleared),
# "X" (too many). sshd logs the name a stranger typed, so there the address is after
# the LAST " from "; for a real account after the first, since the ID of a certificate
# may follow (with both, nobody can tell).
# The time formats (fmt): unix (journalctl short-unix), syslog (RFC 3339 or traditional),
# compact (log show). A line counts only when its message starts with the program's own words.
SC_AUTH='function days(y, m, d,   era, yoe, doy) {
    y -= (m <= 2); era = int((y >= 0 ? y : y - 399) / 400); yoe = y - era * 400
    doy = int((153 * (m + (m > 2 ? -3 : 9)) + 2) / 5) + d - 1
    return era * 146097 + yoe * 365 + int(yoe / 4) - int(yoe / 100) + doy - 719468
  }
  function iso(d, h) { return days(substr(d, 1, 4) + 0, substr(d, 6, 2) + 0, substr(d, 9, 2) + 0) * 86400 + substr(h, 1, 2) * 3600 + substr(h, 4, 2) * 60 + substr(h, 7, 2) }
  function addr(a) { return (a ~ /^[0-9A-Fa-f.:]+(%[A-Za-z0-9]+)?$/ || a ~ /^[A-Za-z0-9][A-Za-z0-9.-]*$/) && length(a) <= 64 }
  function usr(u) { return (u ~ /^[A-Za-z0-9_][A-Za-z0-9._@-]*$/ && length(u) <= 64) ? u : "unrecognised-name" }
  function fail(a, t, k,   i) {
    if (!addr(a)) a = "unrecognised-address"
    if (!(a in F)) { if (nf >= 20000) { X = 1; return } nf++ }
    F[a] += k; if (t > L[a]) L[a] = t
    for (i = 0; i < k && i < 10; i++) { R[a, C[a] % 10] = t; C[a]++ }
  }
  function good(u, a, t,   k) {
    if (!addr(a)) return
    u = usr(u); k = u "\t" a
    if (!(k in S)) { if (ns >= 20000) { X = 1; return } ns++ }
    S[k]++; if (t > SL[k]) SL[k] = t
    if (C[a] >= 10 && R[a, C[a] % 10] >= t - 3600) H[k] = t
  }
  BEGIN { split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", mn, " "); for (i = 1; i <= 12; i++) mon[mn[i]] = i; yr = substr(today, 1, 4) + 0 }
  {
    t = ""; l = $0
    if (fmt == "unix") { if ($1 !~ /^[0-9]+\.[0-9]+$/) next; t = int($1); p = $3; sub(/^[^ ]+ +[^ ]+ +[^ ]+ /, "", l) }
    else if (fmt == "compact") {
      if ($1 !~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]$/ || $2 !~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]/) next
      t = iso($1, $2) - off; p = $4; sub(/^[^ ]+ +[^ ]+ +[^ ]+ +[^ ]+ /, "", l)
      sub(/^\([^ ]*\) /, "", l); sub(/^\[[^ ]*\] /, "", l)
    }
    else if ($1 ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]/) {
      t = iso(substr($1, 1, 10), substr($1, 12, 8)); z = substr($1, 20); sub(/^\.[0-9]+/, "", z)
      if (z ~ /^[+-][0-9][0-9]:?[0-9][0-9]$/) { s = (substr(z, 1, 1) == "-") ? -1 : 1; gsub(/[+:-]/, "", z); t -= s * (substr(z, 1, 2) * 3600 + substr(z, 3, 2) * 60) }
      p = $3; sub(/^[^ ]+ +[^ ]+ +[^ ]+ /, "", l)
    }
    else if (($1 in mon) && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/) {
      t = days(yr, mon[$1], $2 + 0) * 86400 + substr($3, 1, 2) * 3600 + substr($3, 4, 2) * 60 + substr($3, 7, 2) - off
      if (t > now + 86400) t -= 365 * 86400
      p = $5; sub(/^[^ ]+ +[^ ]+ +[^ ]+ +[^ ]+ +[^ ]+ /, "", l)
    }
    else next
    any = 1; if (!ol || t < ol) ol = t
    if (t < now - win || t > now + 300) next
    pid = p; sub(/[\[:].*/, "", p); k = 1
    if (match(l, /^message repeated [0-9]+ times: \[ /)) { split(l, w, " "); k = w[3] + 0; l = substr(l, RLENGTH + 1); if (k > 100000) k = 100000; if (k < 1) k = 1 }
    if (p ~ /^sshd/) {
      if (l ~ /^(Failed|Accepted) [a-z\/-]+ for /) {
        o = (l ~ /^Accepted/); q = (l ~ /^[A-Za-z]+ publickey /); sub(/^[A-Za-z]+ [a-z\/-]+ for /, "", l); s = sub(/^invalid user /, "", l)
        if (!(i = index(l, " from "))) next
        u = substr(l, 1, i - 1); r = substr(l, i + 6)
        if (s) while ((i = index(r, " from ")) > 0) { if (q) { r = "?"; break } r = substr(r, i + 6) }
        split(r, w, " ")
        if (o) good(u, w[1], t); else { fail(w[1], t, k); if (np++ > 20000) { split("", P); np = 0 } P[pid] = 1 }
      }
      else if (l ~ /^(Connection (closed|reset) by|Disconnected from) (authenticating|invalid) user / && l ~ / port [0-9]+( \[preauth\])?$/ && !(pid in P)) {
        sub(/ port [0-9]+( \[preauth\])?$/, "", l); i = split(l, w, " "); fail(w[i], t, 1)
      }
    }
    else if (p == "screensharingd" && l ~ /^Authentication: (SUCCEEDED|FAILED) :: User Name: /) {
      o = (l ~ /^Authentication: S/); i = index(l, " :: Viewer Address: "); if (i == 0) next
      u = substr(l, 1, i - 1); sub(/^.* :: User Name: /, "", u); r = substr(l, i + 20); split(r, w, " ")
      if (o) good(u, w[1], t); else fail(w[1], t, k)
    }
    else {
      if (l ~ /^pam_unix\([^ ]*\): authentication failure;/ && l ~ / rhost= /) fail("local", t, k)
      else if (fmt == "compact" && p == "sudo" && match(l, / : [0-9]+ incorrect password attempts? ; /)) { split(substr(l, RSTART + 3), w, " "); fail("local", t, w[1] > 100 ? 100 : w[1] + 0) }
      # What sudo ran, not what it refused; a folder may be named " ; COMMAND=" too
      if (p == "sudo" && l ~ /^ *[^ ]+ : (HOST|TTY|CHROOT|PWD|USER)=/) while ((i = index(l, " ; COMMAND=")) > 0) {
        r = l = substr(l, i + 11); split(r, w, " "); b = w[1]; sub(/^.*\//, "", b)
        if (b == "log" && w[2] == "erase") CL["unified log"] = t
        else if (b == "journalctl" && r ~ /--vacuum-(time|size|files)=(0|1)[a-zA-Z]*( |$)/) CL["journal"] = t
        else if (b ~ /^(rm|shred|truncate|cp|ln|tee|dd|wipe|unlink)$/ && match(r, /\/var\/log\/(wtmp|btmp|lastlog|auth\.log|secure|syslog|messages|audit\/audit\.log|journal)([ \/]|$)/)) {
          r = substr(r, RSTART + 9, RLENGTH - 9); sub(/[ \/]$/, "", r); CL[r] = t
        }
      }
    }
  }
  END {
    if (any) print "L"; if (X) print "X"; if (ol) printf "O\t%.0f\n", ol
    for (a in F) printf "F\t%s\t%d\t%.0f\n", a, F[a], L[a]
    for (k in S) printf "S\t%s\t%d\t%.0f\n", k, S[k], SL[k]
    for (k in H) printf "H\t%s\t%.0f\n", k, H[k]
    for (k in CL) printf "C\t%s\t%.0f\n", k, CL[k]
  }'
sc_authf() { tr -d '\000' | awk -v fmt="$SC_FMT" -v now="$(now)" -v win="$((SC_WIN * 86400))" -v off="$PS_TZOFF" -v today="$(lg_date "$(now)" %Y)" "$SC_AUTH"; }
# last(1): "user tty address Tue Dec 30 10:00[:00] [2026] ..." -> "S" lines as above
sc_lastf() {
  awk -v now="$(now)" -v win="$((SC_WIN * 86400))" -v off="$PS_TZOFF" -v today="$(lg_date "$(now)" %Y)" "${SC_AUTH%%BEGIN*}"'
    BEGIN { split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", mn, " "); for (i = 1; i <= 12; i++) mon[mn[i]] = i; yr = substr(today, 1, 4) + 0 }
    $3 ~ /^([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+|[0-9A-Fa-f]*:[0-9A-Fa-f:.]+)$/ && $3 != "0.0.0.0" && ($5 in mon) && $6 ~ /^[0-9]+$/ && $7 ~ /^[0-9][0-9]:[0-9][0-9]/ {
      y = ($8 ~ /^[0-9][0-9][0-9][0-9]$/) ? $8 + 0 : yr
      t = days(y, mon[$5], $6 + 0) * 86400 + substr($7, 1, 2) * 3600 + substr($7, 4, 2) * 60 - off
      if (y == yr && t > now + 86400) t -= 365 * 86400
      if (t < now - win) old = 1
      if (t < now - win || t > now + 300) next
      k = usr($1) "\t" $3
      S[k]++; if (t > SL[k]) SL[k] = t
    }
    END { if (NR >= 5000 && !old) print "X"; for (k in S) printf "S\t%s\t%d\t%.0f\n", k, S[k], SL[k] }'
}
sc_short() {   # TIME of the oldest line: does the log cover the window?
  valid '^[0-9]{1,11}$' "${1:-x}" && [ "$1" -gt $(($(now) - SC_WIN * 86400 + 3600)) ] && sc_cov partial log_short
  return 0
}
sc_signin() {
  sa="$SW/auth"; : >"$sa"; read=0; sc_start
  if [ "$OS" = macos ]; then
    SC_FMT=compact
    # Only Apple's own programs (the system sets the image path; a sender cannot).
    sc_run 400 "$sa" sc_authf "$LGLOG" show --last "${SC_WIN}d" --style compact --predicate '(processImagePath == "/usr/sbin/sshd" OR processImagePath BEGINSWITH "/usr/libexec/sshd-" OR processImagePath == "/usr/bin/sudo" OR processImagePath ENDSWITH "/RemoteManagement/screensharingd.bundle/Contents/MacOS/screensharingd") AND (eventMessage BEGINSWITH "Failed " OR eventMessage BEGINSWITH "Accepted " OR eventMessage BEGINSWITH "Connection " OR eventMessage BEGINSWITH "Disconnected " OR eventMessage BEGINSWITH "Authentication: " OR eventMessage CONTAINS "COMMAND=" OR eventMessage CONTAINS "incorrect password attempt")'
    if [ "$SC_TO" = 1 ]; then sc_cov partial timeout; read=1; elif [ "$SC_RC" = 0 ]; then read=1; fi
  else
    if have "$JCTL"; then
      # _COMM, _UID and _EXE are set by journald, not by the sender (sudo and su keep their caller's _UID).
      SC_FMT=unix
      sc_run 240 "$sa" sc_authf "$JCTL" -q -a -o short-unix --no-pager --since "-${SC_WIN}d" \
        _UID=0 _COMM=sshd _COMM=sshd-session _COMM=login _COMM=gdm-session-wor + _EXE=/usr/bin/sudo _EXE=/usr/bin/su _EXE=/bin/su
      if [ "$SC_TO" = 1 ]; then sc_cov partial timeout; read=1
      elif [ "$SC_RC" = 0 ]; then
        if grep -qx L "$sa" || [ -n "$(sc_sh "$JCTL" -q -n 1 --no-pager | head -c 1)" ]; then read=1; fi
      fi
      if grep -qx L "$sa"; then sc_short "$(sc_sh "$JCTL" -q -o short-unix --no-pager | head -n 1 | cut -d . -f 1)"; fi
    fi
    # No journal, or one without sign-ins: the syslog files, the older one first.
    if ! grep -qx L "$sa"; then
      SC_FMT=syslog; : >"$SW/alist"
      for f in "$PR/var/log/auth.log.1" "$PR/var/log/auth.log" "$PR"/var/log/secure-[0-9]* "$PR/var/log/secure"; do
        [ -f "$f" ] && [ -s "$f" ] || continue
        if ps_trusted "$f"; then printf '%s\n' "$f" >>"$SW/alist"; else sc_cov partial untrusted_log; fi
        [ "$(wc -c <"$f")" -le 134217728 ] || sc_cov partial log_capped
      done
      if [ -s "$SW/alist" ]; then
        sc_run 240 "$sa" sc_authf /bin/sh -c 'while IFS= read -r f; do tail -c 134217728 "$f"; done <"$1"' a "$SW/alist"
        read=1; if [ "$SC_TO" = 1 ]; then sc_cov partial timeout; elif [ "$SC_RC" != 0 ]; then sc_cov partial unreadable; fi
        sc_short "$(sed -n 's/^O.//p' "$sa")"
      fi
    fi
  fi
  # Sign-ins that do not go through sshd are in wtmp.
  if have last; then
    if [ "$OS" = macos ]; then sc_run 30 "$SW/last" sc_lastf last -5000
    else sc_run 30 "$SW/last" sc_lastf last -F -i -w -n 5000; fi
    if [ "$SC_RC" = 0 ]; then
      if [ "$read" = 0 ] && [ -s "$PR/var/log/wtmp" ]; then read=1; sc_cov partial no_failures; fi
      cat "$SW/last" >>"$sa"
    elif [ -s "$PR/var/log/wtmp" ]; then sc_cov partial unreadable; fi
  fi
  if grep -qx X "$sa" || [ "$(grep -c '^S' "$sa")" -gt 1000 ]; then sc_cov partial too_many; fi
  # A log that leads to /dev/null records nothing.
  for f in wtmp btmp lastlog auth.log secure syslog messages audit/audit.log; do
    if [ -L "$PR/var/log/$f" ] && [ "$(readlink "$PR/var/log/$f")" = /dev/null ]; then sc_f signin.log_cleared "$f"; fi
  done
  while IFS=$SC_TAB read -r ty a b c e; do
    case $ty in
      F) if [ "$b" -ge "$SC_BURST" ]; then sc_f signin.failed_burst "$a" "$b" "$c"; fi ;;
      H) sc_f signin.success_after_failures "$a from $b" "" "$c" ;;
      C) sc_f signin.log_cleared "$a" "" "$b" ;;
      S) sc_item source signin.new_source "$a from $b" "$a $b" "$c" "$e"
         if [ "$a" = root ]; then sc_f signin.admin_remote "$a from $b" "$c" "$e"; fi ;;
    esac
  done <<EOF
$(grep -v '^[LX]$' "$sa" | sort -t "$SC_TAB" -k1,1 -k3,3nr | awk -F '\t' -v b="$SC_BURST" '$1 == "F" && $3 < b { next } ++n[$1] <= ($1 == "S" ? 1000 : 100)')
EOF
  rm -f "$sa" "$SW/last" "$SW/alist"
  if [ "$read" = 1 ]; then sc_kind source; else sc_cov unavailable no_log; fi
  sc_seen
}

# ---- accounts ----
sc_users() {   # "user<TAB>uid<TAB>home<TAB>shell" of every local account, in $SW/users
  if [ "$OS" = macos ]; then
    INV_ERR=""      # (root has two homes there, "/var/root /private/var/root", which are one; of another person all count)
    if probe 30 users dscl . -list /Users UniqueID && [ "$PRC" = 0 ]; then cp "$PO" "$SW/uids"; else return 1; fi
    if probe 30 users dscl . -list /Users NFSHomeDirectory && [ "$PRC" = 0 ]; then cp "$PO" "$SW/uhomes"; else return 1; fi
    awk 'NR == FNR { u[$1] = $2; next } ($1 in u) { n = $1; sub(/^[^ ]+ +/, ""); k = split($0, h, / \//); for (i = 1; i <= (n == "root" ? 1 : k); i++) print n "\t" u[n] "\t" (i > 1 ? "/" : "") h[i] "\t/bin/sh" }' "$SW/uids" "$SW/uhomes"
  else
    [ -r "$PR/etc/passwd" ] || return 1
    awk -F: 'NF >= 7 { gsub(/\t/, "?"); print $1 "\t" $3 "\t" $6 "\t" $7 }' "$PR/etc/passwd"
  fi >"$SW/users"
  # "user<TAB>home<TAB>uid" of each (/dev/null: none)
  sort -t "$SC_TAB" -k2,2n "$SW/users" | while IFS=$SC_TAB read -r u i h s; do
    case $h in /dev/*|/proc/*|/sys/*|/bin|/sbin|/usr/bin|/usr/sbin|/var/empty) h=/dev/null ;; /*[!/]*) ;; *) h=/dev/null ;; esac
    case $i in ''|*[!0-9-]*) i=x ;; esac
    printf '%s\t%s\t%s\n' "$u" "$h" "$i"
  done >"$SW/homes"
  [ -s "$SW/users" ]
}
sc_account() {
  sc_start
  if ! [ -s "$SW/users" ]; then sc_cov unavailable unreadable; return; fi
  while IFS=$SC_TAB read -r u i h s; do
    if [ "$i" = 0 ] && [ "$u" != root ]; then sc_f account.uid0 "$u"; fi
    if [ "$OS" = macos ]; then case $i:$u in *:root|*:daemon|*:nobody|[0-9]:_*|[0-9][0-9]:_*|[0-4][0-9][0-9]:_*) continue ;; esac
    else case $i:$s in 65534:*|0:*) continue ;; [0-9][0-9][0-9][0-9]*) ;; *:*/nologin|*:*/false|*:*/sync|*:*/shutdown|*:*/halt) continue ;; esac; fi
    sc_item user account.new_user "$u" "$u $i"
  done <"$SW/users"
  sc_kind user
  if [ "$OS" = macos ]; then
    if probe 15 admins dscl . -read /Groups/admin GroupMembership && [ "$PRC" = 0 ]; then
      for u in $(sed -n 's/^GroupMembership://p' "$PO" | tr -c 'A-Za-z0-9._@\n-' ' '); do [ "$u" = root ] || sc_item admin account.new_admin "$u" "$u"; done
      sc_kind admin
    else pfail admins; fi
    if [ "$(sc_sh defaults read "$PR/Library/Preferences/com.apple.loginwindow" GuestEnabled)" = 1 ]; then sc_f account.guest_enabled guest; fi
  else
    if [ -r "$PR/etc/group" ]; then
      for u in $(awk -F: 'NR == FNR { g[$4] = g[$4] " " $1; next } $1 == "sudo" || $1 == "wheel" || $1 == "admin" { gsub(/,/, " ", $4); print $4, g[$3] }' "$PR/etc/passwd" "$PR/etc/group" | tr -c 'A-Za-z0-9._@\n-' ' '); do
        [ "$u" = root ] || sc_item admin account.new_admin "$u" "$u"
      done
      sc_kind admin
    else sc_cov partial unreadable; fi
    if [ -r "$PR/etc/shadow" ]; then
      for u in $(awk -F: '$1 != "" && NF > 2 && $2 == "" { print $1 }' "$PR/etc/shadow" | tr -c 'A-Za-z0-9._@\n-' '?'); do sc_f account.empty_password "$u"; done
    else sc_cov partial unreadable; fi
  fi
  sc_probes
  sc_seen
}

# ---- persistence: what starts by itself ----
if stat -c %u / >/dev/null 2>&1; then SC_STF=-c; SC_STA='%u %a %n'; else SC_STF=-f; SC_STA='%u %Lp %N'; fi
# sc_norm PATH: q: its real folder (no links, "..", "//") and its name; ql: the same as this system
# compares names (the shell's own pwd keeps what was written). A Mac ignores case, and has one volume at / and at /System/Volumes/Data.
sc_norm() {
  if qd=$(cd -P "$PR${1%/*}/" 2>/dev/null && /bin/pwd -P && echo x); then qd=${qd%"${SC_NL}x"}; qd=${qd#"$SC_PRP"}
  else qd=$(printf '%s\n' "${1%/*}" | awk -F/ '{ n = 0; for (i = 2; i <= NF; i++) if ($i == "..") { if (n) n-- } else if ($i != "" && $i != ".") a[++n] = $i; for (i = 1; i <= n; i++) printf "/%s", a[i] }'); fi
  q=${qd%/}/${1##*/}; ql=$q
  [ "$OS" = macos ] || return 0
  ql=$(printf '%s' "$q" | tr A-Z a-z)
  case $ql in /system/volumes/data/*) q=/${q#/*/*/*/}; ql=/${ql#/*/*/*/} ;; esac
}
# sc_open ROOT: can others write $q or a folder above it, or for ROOT (1): is one not root's?
# (on a Mac an administrator's programs are of the one who installed them) / comes last: without
# an answer for it, stat did not run to the end.
sc_open() {
  SJ=$q SP=$PR awk 'BEGIN { q = ENVIRON["SJ"]; for (i = length(q); i > 1; i--) if (i == length(q) || substr(q, i + 1, 1) == "/") printf "%s%s\001", ENVIRON["SP"], substr(q, 1, i); printf "%s/\001", ENVIRON["SP"] }' |
  tr '\001' '\000' | xargs -0 -n 100 stat -L "$SC_STF" "$SC_STA" 2>/dev/null |
  awk -v r="$1" -v o="$SC_ROOT" -v m="$OS" -v n="${#PR}" '$2 ~ /^[0-7]+$/ { p = tolower(substr($0, index($0, "/") + n)); if (p == "/") l = 1
    if ($2 ~ /[2367]$/ || (r == 1 && $1 != o && !(m == "macos" && p ~ /^\/(applications|usr\/local|opt)(\/|$)/))) f = 1 } END { exit f ? 0 : l ? 1 : 2 }'
  so=$?; [ "$so" -lt 2 ] || sc_cov partial unreadable
  return "$so"
}
# sc_prog SUBJECT PROGRAM ROOT: is the program, or a folder or link on the way, temporary or open to others?
sc_prog() {
  case $2 in /*) ;; *) return 0 ;; esac
  q=$2; hop=0
  while :; do
    if [ "${#q}" -ge 4096 ]; then sc_cov partial too_many; return 0; fi      # more than the kernel takes
    sc_here "$PR$q" || return 0
    sc_norm "$q"
    case $ql in /tmp/*|/var/tmp/*|/dev/shm/*|/run/user/*|/private/tmp/*|/private/var/tmp/*|/private/var/folders/*|/users/shared/*) hop=99 ;; esac
    if [ "$hop" = 99 ] || sc_open "$3"; then sc_f persist.temp_path "$1"; return 0; fi
    [ -L "$PR$q" ] && [ "$hop" -lt 40 ] || return 0      # (the kernel follows 40)
    qd=$(readlink "$PR$q"); case $qd in /*) q=$qd ;; *) q=${q%/*}/$qd ;; esac; hop=$((hop + 1))
  done
}
# The program of each command on stdin, and what it starts: a shell's or interpreter's script, the
# command after env, sudo and their like (u: after su, whose first plain word is a user), what it reads.
SC_PROGS='{ gsub(/["\047`(){}<]/, " "); n = split($0, seg, /[;&|]+/); for (i = 1; i <= n; i++) { k = split(seg[i], w, /[ \t]+/); v = u = 0
    for (j = 1; j <= k; j++) { p = w[j]; if (p ~ /^[0-9]*>/) { if (p ~ />$/) j++; continue }
      if (v && p ~ /^-[ugnpCks]$/ && w[j + 1] !~ /^\//) { j++; continue }
      if (p == "" || p == "-" || p ~ /^-[^\/]/ || p ~ /^[0-9.]+[smhd]?$/ || p ~ /^[A-Za-z_][A-Za-z0-9_]*=/) continue
      sub(/^[@:+!-]+/, "", p); if (p ~ /^\//) print p; else if (u) { u = 0; continue }
      b = p; sub(/^.*\//, "", b); if (b ~ /^(su|runuser)$/) u = 1; v = (b ~ /^(nohup|exec|nice|ionice|env|sudo|doas|su|runuser|setsid|timeout|command|time|eval|source|\.)$/)
      if (!v && b !~ /^(sh|bash|dash|zsh|ksh|python[0-9.]*|perl|ruby|node|php|osascript)$/) break } } }'
sc_progs() {   # SUBJECT ROOT: notes the programs (500) of the commands on stdin for sc_checks
  case $SC_WHO in '') pw=0 ;; root) pw=1root ;; *) pw=2$SC_WHO ;; esac
  awk "$SC_PROGS" | sort -u | SJ="$pw$SC_TAB$2$SC_TAB$(sc_line "$1")" awk 'NR > 500 { exit 1 } { print ENVIRON["SJ"] "\t" $0 }' >>"$SW/prog" || sc_cov partial too_many
}
# What was noted is checked after everything is on the list: the system's first, then
# root's, then each person's, with an equal part of the time.
sc_checks() {
  cut -f 1 "$SW/prog" | sort -u >"$SW/who"; cl=$(wc -l <"$SW/who" | tr -d ' ')
  while IFS= read -r x; do ht=$(($(sc_left) / cl)); cl=$((cl - 1))
    case $x in 0*) uk="the system" ;; 1*) uk=root ;; *) uk="a person" ;; esac; sc_at "programs started for $uk"; sc_lim "$ht" sc_check "$x"; done <"$SW/who"
  : >"$SW/prog"
}
sc_check() {
  SC_WHO=${1#?}; sn=0
  SJ=$1 awk -F '\t' '$1 == ENVIRON["SJ"]' "$SW/prog" | sort -u | while IFS=$SC_TAB read -r x r sj pp; do sc_cnt 500 || break; sc_prog "$sj" "$pp" "$r"; done
  return 0
}
sc_execs() {   # FILE: the commands of a unit or a desktop entry (systemd skips comments inside a command too)
  xt=/run; case $1 in */user/*) xt=/run/user/0 ;; esac
  sc_read "$1" | awk -v t="$xt" '/^[ \t]*[#;]/ { next } { l = l $0; if (l ~ /\\$/) { sub(/\\$/, " ", l); next }
    if (l ~ /^[ \t]*Exec[A-Za-z]*[ \t]*=/) { sub(/^[^=]*=[ \t]*/, "", l); gsub(/%%/, "\001", l); gsub(/%T/, "/tmp", l); gsub(/%V/, "/var/tmp", l); gsub(/%t/, t, l); print l } l = "" }'
}

# ---- folders and files of anybody ----
# A Mac marks what only the cloud has as "dataless" (the system alone can): reading such a file,
# or listing such a folder, would download it, and no part of the scan may. What is read or listed
# by name goes through sc_here; the places the tools scan go through sc_cloud.
# sc_here PATH: is it on this disk, with each folder and link on the way? If not, a gap. One step
# at a time from the top: to ask for something in a dataless folder is to list that folder.
# hp: where PATH really is. SC_DL: how find tells such an item. SC_OK: the folders seen so far, "/FOLDER/" each.
sc_dl() { case $SC_DL:$SC_CUR in -*:malware|-*:yara) sc_cov partial cloud_files ;; *) sc_cov partial unreadable ;; esac; }   # one was seen
sc_here() {
  [ "$OS" = macos ] || return 0
  hr=$1; hp=""; hn=0
  while [ -n "$hr" ]; do
    hc=${hr%%/*}; case $hr in */*) hr=${hr#*/} ;; *) hr="" ;; esac
    case $hc in ''|.) continue ;; ..) hp=${hp%/*}; continue ;; esac
    hq=$hp/$hc
    case $SC_OK in *"/$hq/"*) hp=$hq; continue ;; esac
    # shellcheck disable=SC2086 # SC_DL: words for find
    if ! hx=$(sc_sh find "$hq" -maxdepth 0 $SC_DL) && { [ -L "$hq" ] || [ -e "$hq" ]; }; then sc_cov partial unreadable; return 1; fi
    if [ -n "$hx" ]; then sc_dl; return 1; fi
    if [ -L "$hq" ] && [ "$hn" -lt 40 ]; then
      hn=$((hn + 1)); hx=$(readlink "$hq"; echo x); hx=${hx%"${SC_NL}x"}; case $hx in /*) hp=""; hx=$PR$hx ;; esac; hr=$hx/$hr
    else hp=$hq; [ -z "$hr" ] || SC_OK="$SC_OK/$hq/"; fi
  done
  return 0
}
# sc_ls FOLDER: $SW/ls when it can be read; a gap when it cannot, but not when there is none
# (root cannot read every folder: a network home, a mount of a user's)
sc_ls() {
  sc_here "$1" || return 0
  le=$(LC_ALL=C ls -a "$1/" 2>&1 >/dev/null; if [ -x "$1/" ]; then echo OK; fi)
  case $le in OK) : >"$SW/ls" ;; *": No such file or directory"|*": Not a directory") ;; *) sc_cov partial unreadable ;; esac
}
sc_lst() { rm -f "$SW/ls"; if [ "$dm" = 0 ]; then sc_ls "$1"; else sc_lim 10 sc_ls "$1"; fi; [ -f "$SW/ls" ]; }
sc_one() {   # FUNCTION FILE: when it is a file; one that is there and cannot be looked at is a gap
  sc_here "$2" || return 0
  if [ -f "$2" ]; then "$1" "$2"; elif ! [ -e "$2" ] && ! [ -L "$2" ]; then
    case $(LC_ALL=C ls -d "$2" 2>&1) in *": No such file or directory"|*": Not a directory") ;; *) sc_cov partial unreadable ;; esac; fi
  return 0
}
# sc_dir LIMIT FUNCTION FOLDER PATTERN...: FUNCTION for each file there. With a LIMIT (a person's)
# each has its own time, so that one that hangs does not end the rest.
sc_dir() {
  dm=$1; dc=$2; dd=$PR$3; shift 3
  sc_lst "$dd" || return 0
  for g in "$@"; do sc_glob "$dd" "$g" || return 1; done
}
sc_glob() {   # FOLDER PATTERN: one folder after the other, so that the shell itself lists none that is not here
  case $2 in */*) for f in "$1"/${2%%/*}; do [ "$dm" = 0 ] || sc_cnt "$dm" || return 1; if sc_lst "$f"; then sc_glob "$f" "${2#*/}" || return 1; fi; done; return 0 ;; esac
  for f in "$1"/$2; do
    [ "$f" != "$1/$2" ] || [ -L "$f" ] || [ -e "$f" ] || continue      # nothing matched
    if [ "$dm" = 0 ]; then sc_one "$dc" "$f"; else sc_cnt "$dm" || return 1; sc_lim "$SC_IT" sc_one "$dc" "$f"; fi
  done
}
sc_fp() {   # BASE64 key: its SHA256 fingerprint, as ssh shows it
  fh=$(printf '%s' "$1" | b64dec 2>/dev/null | sc_sha | cut -c 1-64)
  fo=$(printf '%s\n' "$fh" | awk '{ h = "0123456789abcdef"; for (i = 1; i < 64; i += 2) printf "\\%03o", (index(h, substr($0, i, 1)) - 1) * 16 + index(h, substr($0, i + 1, 1)) - 1 }')
  # shellcheck disable=SC2059 # 32 octal escapes made above
  printf "$fo" | if have base64; then base64; else openssl base64; fi | tr -d '=\n'
}
# As sshd reads it: a key, or options (blanks count inside quotes, \" does not end them)
# and a key; other white space inside the key does not matter. Any other line is a gap.
sc_keys() {   # FILE: the keys of user $u, of kind $KK
  if ! [ -r "$1" ]; then sc_cov partial unreadable; return 0; fi
  sc_read "$1" | awk '
    function key(s, o,   i, t) {
      if (!(i = match(s, /[ \t]/))) return 0
      t = substr(s, 1, i - 1); s = substr(s, i); sub(/^[ \t]+/, "", s); sub(/[ \t].*/, "", s); gsub(/[\013\014\015]/, "", s)
      if (t !~ /^[A-Za-z0-9@.-]+$/ || length(t) > 64 || s !~ /^AAAA[A-Za-z0-9+\/]+=*$/) return 0
      print t, s, o; return 1
    }
    { sub(/^[ \t]+/, "") }
    /^#/ || /^[\013\014\015]*$/ || key($0, "") { next }
    { q = 0; n = length($0)
      for (i = 1; i <= n; i++) { c = substr($0, i, 1); if (c == "\\" && substr($0, i + 1, 1) == "\"") i++; else if (c == "\"") q = !q; else if (!q && (c == " " || c == "\t")) break }
      s = substr($0, i); sub(/^[ \t]+/, "", s); if (!key(s, substr($0, 1, i - 1))) print "?" }' | sort -u | {
    sn=0
    while read -r kt kb ko; do
      if [ "$kt" = "?" ]; then : >"$SW/kbad"; continue; fi
      sc_cnt 300 || break
      sc_item "$KK" persist.new_ssh_key "$u: $kt SHA256:$(sc_fp "$kb")" "$u $kt $kb $ko"
    done
  }
}
sc_sshd() {   # the effective sshd settings in $SW/sshd; those of its files in $SW/sshc, after "m " in a Match block
  [ -f "$SW/sshd" ] && { [ -s "$SW/sshd" ]; return; }
  : >"$SW/sshd"; : >"$SW/sshc"
  for f in "$PR/etc/ssh/sshd_config" "$PR"/etc/ssh/sshd_config.d/*.conf; do
    sc_here "$f" && [ -f "$f" ] || continue
    if ! [ -r "$f" ]; then sc_cov partial unreadable; continue; fi
    sc_read "$f" | awk '{ sub(/^[ \t]+/, ""); sub(/[ \t]*=[ \t]*|[ \t]+/, " "); gsub(/"/, ""); k = tolower($1); sub(/^[^ ]*/, k); if (k == "match") m = "m "; print m $0 }' >>"$SW/sshc"
  done
  have sshd || return 1
  if probe 15 sshd sshd -T -C user=root,host=localhost,addr=192.0.2.1 && [ "$PRC" = 0 ]; then cp "$PO" "$SW/sshd"
  elif probe 15 sshd sshd -T && [ "$PRC" = 0 ]; then cp "$PO" "$SW/sshd"; fi
  [ -s "$SW/sshd" ]
}
sc_sshk() { cat "$SW/sshd" "$SW/sshc" | sed 's/^m //' | awk -v k="$1" '$1 == k && $2 != "none" { sub(/^[^ ]* /, ""); if (!s[$0]++) print }'; }   # KEYWORD: its values
sc_browser() {   # NAME FOLDER: the extensions of a Chromium browser of user $u
  dm=1; sc_lst "$PR$2" || return 0
  for e in "$PR$2"/*; do
    sc_here "$e" || continue; e=$e/Extensions
    [ -L "$e" ] || [ -d "$e" ] || continue; sc_lst "$e" || continue
    for f in "$e"/*; do
      x=${f##*/}; case $x in *[!a-p]*) continue ;; esac; [ "${#x}" = 32 ] || continue
      sc_here "$f" && [ -d "$f" ] || continue
      sc_cnt 150 || return 1
      sc_item "$K" persist.new_extension "$1: $x" "$u $1 $x"
    done
  done
  return 0
}
sc_persist() {
  INV_ERR=""; : >"$SW/signed"; : >"$SW/prog"; [ -s "$SW/users" ] || sc_cov partial unreadable
  sc_at "system crontabs"; sc_start; K=cron
  for f in crontab anacrontab; do sc_one sc_cron "$PR/etc/$f"; done
  for d in cron.d cron.hourly cron.daily cron.weekly cron.monthly; do sc_dir 0 sc_cron "/etc/$d" '*'; done
  sc_dir 0 sc_cron /etc/periodic '*/*'
  sc_kind cron
  if [ "$OS" = macos ]; then sc_persist_mac; else sc_persist_linux; fi
  # sshd -T needs host keys, and does not show what a Match block changes: the files are read too.
  sc_at "sshd settings"; sc_sshd
  KF="$(sc_sshk authorizedkeysfile | tr -cd 'A-Za-z0-9 ._/%\n-' | tr '\n' ' ').ssh/authorized_keys .ssh/authorized_keys2"
  sc_sshk authorizedkeyscommand >"$SW/li"
  while IFS= read -r x; do sc_item startup persist.new_startup "AuthorizedKeysCommand ${x%% *}" "$x"; printf '%s\n' "$x" | sc_progs "AuthorizedKeysCommand ${x%% *}" 1; done <"$SW/li"
  sc_start; u="any user (certificate authority)"; KK=key.ca; sc_sshk trustedusercakeys >"$SW/li"
  while IFS= read -r x; do sc_one sc_keys "$PR$x"; done <"$SW/li"
  sc_kind key.ca
  sc_probes; sc_seen; : >"$SW/sysok"
  sc_checks
  if [ -s "$SW/users" ]; then printf 'base\tpeople\n' >>"$SW/items"; fi
  sc_lim 60 sc_spool; sc_seen
  # Half of the time to note what people have, the rest to check the programs. Each may take an equal
  # part or an eighth of what is left: a Mac has some 50 accounts with a home, and a part is a second or two.
  case " $KF" in *" /"*) cat "$SW/homes" ;; *) grep -v "$SC_TAB/dev/null$SC_TAB" "$SW/homes" ;; esac >"$SW/hs"
  hm=$(wc -l <"$SW/hs" | tr -d ' '); hr=$(($(sc_left) / 2))
  while IFS=$SC_TAB read -r u h i; do
    hl=$hm; [ "$hl" -le 8 ] || hl=8; hm=$((hm - 1)); ht=$((($(sc_left) - hr) / hl))
    case $i in 0) uk=root ;; -*|[0-9]|[0-9][0-9]|[0-4][0-9][0-9]) uk="a system account" ;; *) uk="a person" ;; esac
    sc_lim "$ht" sc_home
  done <"$SW/hs"
  sc_seen      # after all: of somebody with two homes, the second is not news because the first was read
  sc_checks
}
sc_cron() {   # FILE: scheduled jobs of kind $K (a changed file is new)
  p=${1#"$PR"}; case $p in */.placeholder|*/.SEQ) return 0 ;; esac
  if ! [ -r "$1" ]; then sc_cov partial unreadable; return 0; fi
  if [ "$K" = spool ]; then case $p in /var/spool/at/*|*/jobs/*|*/atjobs/*) SC_WHO="at" ;; *) SC_WHO=$(sc_line "${p##*/}") ;; esac; fi
  sc_item "$K" persist.new_task "$p" "$p $(sc_hash "$1")"
  sys=0; r=0; case $p in /etc/crontab|/etc/cron.d/*) sys=1; r=1 ;; /etc/*) return 0 ;; */root) r=1 ;; esac
  [ "$SC_WHO" != at ] || return 0
  sc_read "$1" | awk -v s="$sys" '/^[ \t]*(SHELL|BASH_ENV|ENV|LD_PRELOAD)[ \t]*=/ { sub(/^[^=]*=/, ""); print; next }
    /^[ \t]*(#|$)/ || /^[ \t]*[A-Za-z_]+[ \t]*=/ { next } { n = ($1 ~ /^@/ ? 1 : 5) + s; for (i = 1; i <= n; i++) sub(/^[ \t]*[^ \t]+/, ""); print }' | sc_progs "$p" "$r"
}
sc_spool() {   # everybody's crontabs, then at jobs (and on a Mac the login items)
  sc_at "crontabs of people"; sc_start; sn=0; K=spool
  for d in cron/crontabs cron/tabs cron at cron/atjobs; do sc_dir 200 sc_cron "/var/spool/$d" '*' || break; done
  sc_dir 200 sc_cron /var/at/tabs '*'; sc_dir 200 sc_cron /var/at/jobs '*'
  sc_kind spool
  if [ "$OS" = macos ] && have sfltool; then
    sc_at "login items"
    if probe 20 loginitems sfltool dumpbtm && [ "$PRC" = 0 ]; then      # also what an app registers from inside itself
      awk '/^ *#[0-9]+:/ { t = "" } /^ *Type: / { t = ($0 ~ /legacy/ || !match($0, /login item|agent|daemon/)) ? "" : substr($0, RSTART, RLENGTH) } /^ *Identifier: / { if (t != "") { sub(/^ *Identifier: */, ""); print t " " $0 } }' "$PO" | sort -u >"$SW/li"
      sc_list loginitem persist.new_startup "" 100
    else pfail loginitems; fi
    sc_probes
  fi
  return 0
}
sc_list() {   # KIND CHECK PREFIX LIMIT: an item for each line of $SW/li
  sn=0; while IFS= read -r x; do sc_cnt "$4" || break; sc_item "$1" "$2" "$3$x" "$x"; done <"$SW/li"
  sc_kind "$1"
}
sc_home() {   # the keys, startup items and browser extensions of user $u with the home $h and the ID $i
  KK=key.$i; K=home.$i; SC_WHO=$(sc_line "$u"); done_k=" "; rm -f "$SW/kbad"; dm=1; sc_at "keys of $uk"; sc_start
  for k in $KF; do
    valid "$SC_NAME_RE" "$u" || case $k in *%u*) continue ;; esac
    k=$(printf '%s\n' "$k" | U="$u" H="$h" awk '{ o = ""; while ((i = index($0, "%")) > 0) { c = substr($0, i + 1, 1); o = o substr($0, 1, i - 1) (c == "u" ? ENVIRON["U"] : c == "h" ? ENVIRON["H"] : c == "%" ? "%" : ""); $0 = substr($0, i + 2) } print o $0 }')
    case $k in /*) ;; *) k="$h/$k" ;; esac
    case $done_k in *" $k "*) continue ;; esac; done_k="$done_k$k "
    if sc_lst "$PR${k%/*}"; then sc_lim 60 sc_one sc_keys "$PR$k"; fi
  done
  sc_kind "$KK"
  sc_at "startup items of $uk"; sn=0; if sc_lst "$PR$h"; then sc_hitems; fi; sc_kind "$K"
  if [ -f "$SW/kbad" ]; then sc_cov partial unreadable; fi
  sc_probes
}
sc_hitems() {
  if [ "$OS" = macos ]; then
    R=0; sc_dir 150 sc_plist "$h/Library/LaunchAgents" '*.plist' '.*.plist' || return 0
    sc_at "browser extensions of $uk"; b="$h/Library/Application Support"
    sc_browser Chrome "$b/Google/Chrome" && sc_browser Chromium "$b/Chromium" && sc_browser Edge "$b/Microsoft Edge" && sc_browser Brave "$b/BraveSoftware/Brave-Browser" &&
      sc_dir 150 sc_xpi "$b/Firefox/Profiles" '*/extensions/*.xpi'
  else
    b="$h/.config"
    for d in "$b/systemd/user" "$h/.local/share/systemd/user" "/run/user/$i/systemd/user"; do sc_dir 150 sc_unit "$d" '*.service' '*.timer' '*.socket' '*.d/*.conf' || return 0; done
    sc_dir 150 sc_startup "$b/autostart" '*.desktop' '.*.desktop' && sc_dir 150 sc_startup "$b/environment.d" '*.conf' &&
      sc_browser Chrome "$b/google-chrome" && sc_browser Chromium "$b/chromium" && sc_browser Edge "$b/microsoft-edge" && sc_browser Brave "$b/BraveSoftware/Brave-Browser" &&
      sc_browser Chromium "$h/snap/chromium/common/chromium" && sc_dir 150 sc_xpi "$h/.mozilla/firefox" '*/extensions/*.xpi' && sc_dir 150 sc_xpi "$h/snap/firefox/common/.mozilla/firefox" '*/extensions/*.xpi'
  fi
  return 0
}
sc_xpi() { x=${1##*/}; sc_item "$K" persist.new_extension "Firefox: ${x%.xpi}" "$u Firefox $x"; }
sc_cert() {
  cn=""; if have openssl; then cn=$(sc_sh openssl x509 -noout -subject -nameopt multiline -in "$1" | sed -n 's/^ *commonName *= *//p' | head -n 1); fi
  sc_item cert persist.new_root_cert "${cn:-${1##*/}}" "${1#"$PR"} $(sc_hash "$1")"
}
# Units root or an administrator added (/etc, /run, /usr/local): name and contents. One that only
# links to a package's unit is that unit, switched on.
sc_unit() {   # FILE: a unit, of the computer or (with a kind $K) of a person
  p=${1#"$PR"}; n=$p; k=$K; r=0; ck=persist.new_service
  if [ -z "$K" ]; then
    if [ -L "$1" ]; then case $(readlink "$1") in */../*) ;; /usr/lib/systemd/*|/lib/systemd/*|/dev/null) return 0 ;; esac; fi
    n=${1#"$dd/"}; k=service; case $n in *.timer|*.timer.d/*) ck=persist.new_task; k=timer ;; esac
    case $n in snap.*.service|snap.*.timer) sc_item "$k" "$ck" "$n" "$n"; return 0 ;; esac   # its contents change at every refresh
    if [ "$dd" != "$PR/etc/systemd/user" ] && ! sc_read "$1" | grep -Eq '^[[:space:]]*User[[:space:]]*=[[:space:]]*([1-9a-qs-z_]|r[^o])'; then r=1; fi
  fi
  sc_item "$k" "$ck" "$n" "$p $(sc_hash "$1")"
  sc_execs "$1" | sc_progs "$p" "$r"
}
sc_svc() { p=${1#"$PR"}; sc_item service persist.new_service "$p" "$p $(sc_hash "$1")"; echo "$p" | sc_progs "$p" 1; }   # FILE: a script root runs at the start
# Units of packages: the name only, or every update would be news.
sc_vunits() {
  for d in /usr/lib/systemd /lib/systemd; do
    [ -d "$PR$d" ] && ! [ -L "$PR${d%/systemd}" ] || continue
    for f in "$PR$d"/system/*.service "$PR$d"/system/*.timer "$PR$d"/system/*.socket "$PR$d"/system/*.d/*.conf "$PR$d"/system-generators/*; do
      [ -f "$f" ] || continue
      n=${f#"$PR$d"/*/}; case $n in *.timer|*.timer.d/*) sc_item timer persist.new_task "$n" "$n" ;; *) sc_item service persist.new_service "$n" "$n" ;; esac
    done
  done
}
sc_persist_linux() {
  sc_at "services"; sc_start; K=""
  for d in /etc/systemd /run/systemd /usr/local/lib/systemd; do
    sc_dir 0 sc_unit $d/system '*.service' '*.timer' '*.socket' '*.d/*.conf'
    for x in system user; do sc_dir 0 sc_svc $d/$x-generators '*'; done
  done
  sc_dir 0 sc_unit /etc/systemd/user '*.service' '*.timer' '*.socket' '*.d/*.conf'
  sc_vunits
  sc_dir 0 sc_svc /etc/init.d '*'
  sc_kind service; sc_kind timer
  sc_at "startup files and certificates"; sc_start; K=startup; sc_dir 0 sc_startup /etc/xdg/autostart '*.desktop'; sc_one sc_startup "$PR/etc/rc.local"; sc_dir 0 sc_startup /etc/profile.d '*'
  sc_kind startup
  sc_start; sc_dir 0 sc_cert /usr/local/share/ca-certificates '*' '*/*'
  for d in /etc/pki/ca-trust/source/anchors /etc/ca-certificates/trust-source/anchors /etc/pki/trust/anchors; do sc_dir 0 sc_cert $d '*'; done
  sc_kind cert
  if [ -s "$PR/etc/ld.so.preload" ] && grep -Eq '^[[:space:]]*[^#[:space:]]' "$PR/etc/ld.so.preload"; then sc_f persist.ld_preload /etc/ld.so.preload; fi
}
sc_startup() {   # FILE
  p=${1#"$PR"}; sc_item "$K" persist.new_startup "$p" "$p $(sc_hash "$1")"
  case $p in *.desktop) sc_execs "$1" | sc_progs "$p" 0 ;; esac
}
# Apple or Developer ID: anybody can make an ad hoc signature.
SC_SIGN='anchor apple or (anchor apple generic and (certificate leaf[field.1.2.840.113635.100.6.1.9] exists or certificate leaf[field.1.2.840.113635.100.6.1.13] exists))'
sc_pb() { sc_sh "$PB" -c "Print :$1" "$2"; }
sc_plist() {   # FILE: a launchd item of kind $K; $R: 1 when root runs it
  p=${1#"$PR"}; sc_item "$K" persist.new_startup "$p" "$p $(sc_hash "$1")"
  case $p in *.plist) ;; *) return 0 ;; esac
  if [ "$(wc -c <"$1")" -gt 1048576 ]; then sc_cov partial too_many; return 0; fi
  PB=/usr/libexec/PlistBuddy; [ "$TEST" = 1 ] && PB=PlistBuddy
  # (x: a name may end with a newline)
  a=$(sc_pb Program "$1"; echo x); if [ "$a" = x ]; then a=$(sc_pb ProgramArguments:0 "$1"; echo x); fi; a=${a%"${SC_NL}x"}
  { printf '%s ' "$a" | tr '\n' '?'; sc_pb ProgramArguments "$1" | sed '1,2d;$d' | tr '\n' ' '; echo; } | sc_progs "$p" "$R"
  case $a in /*) sc_here "$PR$a" || return 0; sc_norm "$a" ;; *) return 0 ;; esac
  case $hp in */Contents/*) b=${hp%/Contents/*} ;; *.framework/*) b=${hp%.framework/*}.framework ;; *) b="" ;; esac
  case $ql in /system/volumes/*) ;; /system/*|/usr/bin/*|/usr/sbin/*|/usr/libexec/*|/bin/*|/sbin/*) return 0 ;; esac   # Apple's, on the sealed volume
  case $q in *[!\ -~]*) ;; *) if grep -Fxq -- "$q" "$SW/signed"; then return 0; fi; printf '%s\n' "$q" >>"$SW/signed" ;; esac
  sc_prog "$p" "$a" "$R"
  [ -f "$PR$a" ] || return 0
  if [ -n "$b" ]; then      # codesign reads the whole app
    # shellcheck disable=SC2086
    sc_look 20 "$SW/cl" sc_cap "$b" $SC_DL -print -quit
    if [ "$SC_TO$SC_RC" != 00 ] || [ -s "$SW/cl" ]; then sc_cov partial unreadable; return 0; fi
  fi
  if probe 20 codesign codesign --verify "-R=$SC_SIGN" "$PR$a" && [ "$PRC" != 0 ]; then sc_f persist.unsigned_startup "$a"; fi
  sc_probes
}
sc_persist_mac() {
  sc_at "launchd items"; sc_start; K=startup
  R=1; sc_dir 0 sc_plist /Library/LaunchDaemons '*.plist' '.*.plist'
  R=0; sc_dir 0 sc_plist /Library/LaunchAgents '*.plist' '.*.plist'; sc_dir 0 sc_plist /Library/StartupItems '*/*'
  sc_at "login hooks"; for d in "" /var/root; do for x in LoginHook LogoutHook; do
    lh=$(sc_sh defaults read "$PR$d/Library/Preferences/com.apple.loginwindow" "$x"); [ -n "$lh" ] || continue
    # Its arguments may hold a secret: only the program is named.
    p=$lh; { sc_here "$PR$lh" && [ -f "$PR$lh" ]; } || p=${lh%%[[:space:]]*}; case $p in /*) sc_prog "$x $p" "$p" 1 ;; *) p="" ;; esac
    sc_item startup persist.new_startup "$x $p" "$x $lh"
  done; done
  sc_kind startup
  if have profiles; then
    sc_at "profiles"; sc_start
    if { probe 20 profiles profiles list -all && [ "$PRC" = 0 ]; } || { probe 20 profiles profiles -P && [ "$PRC" = 0 ]; }; then
      sed -n 's/^.*profileIdentifier: *//p' "$PO" | sort -u >"$SW/li"; sc_list profile persist.new_profile "" 50
    else pfail profiles; fi
  fi
  # Certificates an administrator told this Mac to trust (exit 1: there are none)
  sc_at "trusted certificates"; sc_start; if probe 20 certs security dump-trust-settings -d; then sed -n 's/^Cert [0-9]*: *//p' "$PO" | sort -u >"$SW/li"; sc_list cert persist.new_root_cert "" 200; fi
}

# ---- settings ----
# Is FACT off, as the probes of 12.13 left it?
sc_off() { case $INV_J in *"\"$1\":\"off\""*) return 0 ;; esac; return 1; }
SC_SUID=' su sudo sudoedit mount umount passwd chsh chfn newgrp gpasswd ping ping6 fusermount fusermount3 pkexec unix_chkpwd ssh-keysign dbus-daemon-launch-helper polkit-agent-helper-1 chage expiry at crontab sg mount.nfs mount.cifs snap-confine pam_timestamp_check userhelper usernetctl ntfs-3g Xorg.wrap grub2-set-bootflag pppd bwrap sudo-rs su-rs vmware-user-suid-wrapper '
sc_owned() {   # does a package own PATH? (it may name it without /usr; dpkg takes the name for a pattern)
  case $1 in *[][*?\\]*) return 1 ;; esac
  if have dpkg-query; then dpkg-query -S "$1" >/dev/null 2>&1 || dpkg-query -S "${1#/usr}" >/dev/null 2>&1
  elif have rpm; then rpm -qf "$1" >/dev/null 2>&1
  else return 1; fi
}
# "proto port program wide(1|0|-)" of each listening TCP port, and of UDP 69; "-": this computer only
sc_listen() {
  if [ "$OS" = macos ]; then
    probe 30 listeners lsof -nP -iTCP -sTCP:LISTEN || return 1
    awk 'NR > 1 { a = $9; i = match(a, /:[0-9]+$/); if (!i) next; p = substr(a, i + 1); a = substr(a, 1, i - 1); print "tcp", p, $1, (a == "*" || a == "0.0.0.0" || a == "[::]") ? 1 : (a ~ /^(127\.|\[::1\])/ ? "-" : 0) }' "$PO"
  elif have ss && probe 30 listeners ss -H -lntup && [ "$PRC" = 0 ]; then
    awk '($1 == "tcp" || $1 == "udp") { a = $5; i = match(a, /:[0-9]+$/); if (!i) next; p = substr(a, i + 1); a = substr(a, 1, i - 1); if ($1 == "udp" && p != 69) next
      g = "?"; if (match($0, /users:\(\("[^"]*"/)) g = substr($0, RSTART + 9, RLENGTH - 10); gsub(/[^A-Za-z0-9._+:@\/-]/, "_", g); if (g == "") g = "?"
      print $1, p, g, (a == "*" || a == "0.0.0.0" || a == "[::]") ? 1 : (a ~ /^(127\.|\[::1\]|\[::ffff:127\.)/ ? "-" : 0) }' "$PO"
  elif [ -r "$PR/proc/net/tcp" ]; then
    INV_ERR=""
    cat "$PR/proc/net/tcp" "$PR/proc/net/tcp6" 2>/dev/null | awk '$4 == "0A" { split($2, a, ":"); h = "0123456789ABCDEF"; p = 0; for (i = 1; i <= 4; i++) p = p * 16 + index(h, substr(a[2], i, 1)) - 1
      print "tcp", p, "?", (a[1] ~ /^0+$/) ? 1 : ((a[1] ~ /7F$/ || a[1] ~ /^0+01000000$/) ? "-" : 0) }'
  else return 1; fi
}
sc_config() {
  INV_J=""; INV_ERR=""
  if [ "$OS" = macos ]; then
    fw_mac; enc_mac
    if probe 15 gatekeeper spctl --status; then
      if grep -q 'assessments disabled' "$PO"; then sc_f config.gatekeeper_off gatekeeper; elif ! grep -q 'assessments enabled' "$PO"; then pfail gatekeeper; fi
    fi
    if probe 15 sip csrutil status; then
      if grep -Eq 'status: (disabled|unknown)' "$PO"; then sc_f config.sip_off sip; elif ! grep -q 'status: enabled' "$PO"; then pfail sip; fi
    fi
    su="$PR/Library/Preferences/com.apple.SoftwareUpdate"
    if [ "$(sc_sh defaults read "$su" AutomaticCheckEnabled)" = 0 ] || [ "$(sc_sh defaults read "$su" CriticalUpdateInstall)" = 0 ]; then sc_f config.auto_updates_off updates; fi
    al=$(sc_sh defaults read "$PR/Library/Preferences/com.apple.loginwindow" autoLoginUser); [ -z "$al" ] || sc_f config.auto_login "$al"
    on=0; if probe 15 sharing launchctl list com.openssh.sshd && [ "$PRC" = 0 ]; then on=1; fi
  else
    fw_linux; enc_linux
    sc_config_linux
  fi
  sc_off encryption && sc_f config.disk_unencrypted /
  if sc_off firewall || { [ "$OS" = linux ] && ! have ufw && ! have firewall-cmd; }; then sc_rules || sc_f config.firewall_off firewall; fi
  if [ "$on" = 1 ]; then
    if sc_sshd; then
      sv() { grep -qx "$1 yes" "$SW/sshd" || grep -qix "m $1 yes" "$SW/sshc"; }
      if sv permitrootlogin; then sc_f config.ssh_root_login yes; fi
      if sv passwordauthentication; then sc_f config.ssh_password_login yes; fi
      if sv permitemptypasswords; then sc_f config.ssh_empty_passwords yes; fi
    else pfail sshd; fi
  fi
  for f in "$PR/etc/sudoers" "$PR"/etc/sudoers.d/*; do
    sc_here "$f" && [ -f "$f" ] || continue
    case ${f##*/} in *.*|*~) continue ;; esac
    if ! [ -r "$f" ]; then sc_cov partial unreadable; continue; fi
    head -c 1048576 "$f" | tr -d '\000' | awk '
      { l = l $0; if (l ~ /\\$/) { sub(/\\$/, " ", l); next } s = l; l = ""; sub(/^[ \t]+/, "", s)
        if (s ~ /^#/ || s ~ /^@/ || s ~ /_Alias[ \t]/) next
        if (s ~ /^Defaults/) { if (s ~ /!authenticate/) { split(s, w, /[ \t]+/); print w[1] } next }
        if (!match(s, /NOPASSWD[ \t]*:/)) next
        split(s, w, /[ \t]+/); if (w[1] == "root") next
        c = substr(s, RSTART + RLENGTH); sub(/[^O]PASSWD[ \t]*:.*/, "", c); gsub(/[A-Z_]+[ \t]*:/, "", c); n = split(c, a, ",")
        for (i = 1; i <= n; i++) { gsub(/^[ \t]+|[ \t]+$/, "", a[i]); if (a[i] == "ALL") { print w[1]; break } } }' | sort -u | head -n 99 |
    while IFS= read -r x; do sc_f config.sudo_nopasswd "$x"; done
  done
  # Files root obeys that others can change. Each folder by itself: a missing one is no error.
  : >"$SW/wr"
  for d in /etc/crontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /etc/systemd/system /usr/lib/systemd/system /usr/local/lib/systemd/system /etc/init.d /etc/rc.local /etc/sudoers /etc/sudoers.d /Library/LaunchDaemons; do
    sc_here "$PR$d" && [ -e "$PR$d" ] || continue
    sc_sh find "$PR$d" \( -type f -o -type d \) \( -perm -0002 -o ! -user "$SC_ROOT" -o \( -perm -0020 ! -group 0 ! -group "$SC_RGRP" \) \) -print0 | sc_paths | head -n 99 >>"$SW/wr"
  done
  while IFS= read -r x; do sc_f config.writable_root_file "${x#"$PR"}"; done <"$SW/wr"
  if sc_listen >"$SW/listen"; then
    sort -u "$SW/listen" >"$SW/listen.s"
    while read -r pr po pg w; do
      [ "$w" = 1 ] && sc_f config.wide_listener "$pr/$po $pg"
      [ "$w" != - ] || continue
      case $pr/$po:$pg in
        tcp/23:*) sc_f config.cleartext_service telnet ;; tcp/21:*) sc_f config.cleartext_service ftp ;;
        tcp/514:*syslog*) ;; tcp/512:*|tcp/513:*|tcp/514:*) sc_f config.cleartext_service rsh ;;
        udp/69:*) sc_f config.cleartext_service tftp ;;
        tcp/59[0-9][0-9]:*[Vv][Nn][Cc]*|tcp/59[0-9][0-9]:vino*) sc_f config.cleartext_service vnc ;;
        tcp/2375:*) [ "$OS" != linux ] || sc_f config.docker_exposed "Docker API on tcp/2375" ;;
      esac
    done <"$SW/listen.s"
  else pfail listeners; fi
  if [ "$OS" = linux ]; then sc_docker; sc_setuid; fi      # last: Docker can hang, and a user can fill the disk
  sc_probes
}
sc_rules() {   # 0: the kernel's own rules turn unasked connections away, or cannot be read
  rk=0; rf=0
  if have nft; then
    if probe 15 rules nft list ruleset && [ "$PRC" = 0 ]; then
      rk=1; if awk '/hook input/ { h = 1; if ($0 ~ /policy drop/) f = 1 } h && /^[ \t]*(counter packets [0-9]+ bytes [0-9]+ )?(drop|reject)/ { f = 1 } /^[ \t]*}/ { h = 0 } END { exit !f }' "$PO"; then return 0; fi
    else rf=1; fi
  fi
  if have iptables; then
    if probe 15 rules iptables -S INPUT && [ "$PRC" = 0 ]; then
      rk=1; if grep -Eq '^-P INPUT DROP|^-A INPUT -j (DROP|REJECT)' "$PO"; then return 0; fi
    else rf=1; fi
  fi
  if [ "$rk" = 0 ] && [ "$rf" = 1 ]; then sc_cov partial unreadable; return 0; fi
  return 1
}
sc_config_linux() {
  on=0
  if grep -qsx sshd "$PR"/proc/[0-9]*/comm; then on=1; fi
  if [ "$on" = 0 ] && have "$SYSTEMCTL" && probe 15 ssh "$SYSTEMCTL" is-active ssh.service sshd.service ssh.socket sshd.socket && grep -qx active "$PO"; then on=1; fi
  if have apt-get; then
    au=0; if [ -x "$PR/usr/bin/unattended-upgrade" ] && probe 15 updates apt-config dump && grep -Eq '^APT::Periodic::Unattended-Upgrade "[1-9]' "$PO"; then au=1; fi
    [ "$au" = 1 ] || sc_f config.auto_updates_off updates
  elif have dnf && have "$SYSTEMCTL"; then
    if probe 15 updates "$SYSTEMCTL" is-enabled dnf-automatic.timer dnf-automatic-install.timer dnf5-automatic.timer rpm-ostreed-automatic.timer && ! grep -qx enabled "$PO"; then sc_f config.auto_updates_off updates; fi
  fi
  if [ -e "$REBOOT_REQ" ]; then sc_f config.reboot_required restart
  elif have needs-restarting && probe 60 reboot needs-restarting -r; then
    case $PRC in 0) ;; 1) sc_f config.reboot_required restart ;; *) pfail reboot ;; esac
  fi
  {
    for f in "$PR/etc/gdm3/custom.conf" "$PR/etc/gdm/custom.conf"; do [ -f "$f" ] && awk -F= '{ gsub(/[ \t]/, "") } tolower($1) == "automaticloginenable" { e = tolower($2) } tolower($1) == "automaticlogin" { u = $2 } END { if (e == "true" || e == "1") print u }' "$f"; done
    for f in "$PR/etc/lightdm/lightdm.conf" "$PR"/etc/lightdm/lightdm.conf.d/*.conf; do [ -f "$f" ] && sed -n 's/^[ 	]*autologin-user[ 	]*=[ 	]*//p' "$f"; done
    for f in "$PR/etc/sddm.conf" "$PR"/etc/sddm.conf.d/*.conf; do [ -f "$f" ] && awk -F= '/^\[/ { a = ($0 ~ /^\[Autologin\]/) } { gsub(/[ \t]/, "") } a && $1 == "User" { print $2 }' "$f"; done
    for f in "$PR"/etc/systemd/system/*getty@*.service.d/*.conf; do [ -f "$f" ] && sed -n 's/^[ 	]*ExecStart=.*--autologin[ =]\([^ ]*\).*/\1/p' "$f"; done
  } | sort -u | head -n 99 >"$SW/al"
  while IFS= read -r x; do [ -z "$x" ] || sc_f config.auto_login "$x"; done <"$SW/al"
}
sc_docker() {
  if have docker && { [ -S "$PR/var/run/docker.sock" ] || [ "$TEST" = 1 ]; }; then
    if probe 20 docker docker ps -q --no-trunc && [ "$PRC" = 0 ]; then
      sn=0
      for x in $(tr -cd 'a-f0-9\n' <"$PO"); do
        sc_cnt || break
        probe 15 docker docker inspect -f '{{.Name}}|{{.HostConfig.Privileged}}|{{range .Mounts}}{{.Source}} {{end}}' "$x" && [ "$PRC" = 0 ] || { pfail docker; break; }
        di=$(head -n 1 "$PO"); dn=${di%%|*}; dn=${dn#/}; di=${di#*|}
        case $di in true\|*) sc_f config.docker_exposed "$dn: privileged" ;; esac
        case " ${di#*|}" in *" /var/run/docker.sock "*|*" /run/docker.sock "*) sc_f config.docker_exposed "$dn: docker.sock" ;; esac
      done
    else pfail docker; fi
  fi
}
# Setuid programs, root's own first: anybody can make any number of others.
sc_suidf() { sc_paths | awk '/^R/ || n++ < 500 { print } END { if (n > 500) print "X" }'; }
sc_setuid() {
  sc_mnts >"$SW/mnts"
  if grep -q '^O' "$SW/mnts"; then sc_cov partial odd_mount; fi
  grep -q '^L' "$SW/mnts" || sc_cov partial unreadable
  { sed -n 's/^L.//p' "$SW/mnts"; echo /dev/shm; } >"$SW/mnt"
  sn=0; sx=0
  while IFS= read -r d; do
    [ -d "$PR$d" ] || continue
    sc_cnt 30 || break
    fd=$PR$d; [ -z "$PR" ] || fd=${fd%/}
    sc_run 120 "$SW/suid" sc_suidf find "$fd" -xdev \( -path "$PR/var/lib/docker" -o -path "$PR/var/lib/containerd" -o -path "$PR/var/lib/containers" -o -path "$PR/snap" -o -path "$PR/proc" \) -prune \
      -o -type f -perm -4000 \( -user "$SC_ROOT" -exec printf 'R%s\000' {} \; -o -print0 \)
    if [ "$SC_TO" = 1 ]; then sc_cov partial timeout; elif [ "$SC_RC" = 125 ]; then sc_cov partial failed; fi
    if grep -qx X "$SW/suid"; then sc_cov partial too_many; fi
    { grep '^R' "$SW/suid"; grep '^/' "$SW/suid"; } >"$SW/suids"
    while IFS= read -r x; do
      x=${x#R}; x=${x#"$PR"}
      case $x in
        /usr/bin/*|/usr/sbin/*|/bin/*|/sbin/*|/usr/lib/*|/usr/lib64/*|/usr/libexec/*|/lib/*) case $SC_SUID in *" ${x##*/} "*) continue ;; esac ;;
        /tmp/*|/var/tmp/*|/dev/shm/*) sc_f config.setuid_unusual "$x"; continue ;;
      esac
      sx=$((sx + 1)); [ "$sx" -le 300 ] || { sc_cov partial too_many; break; }
      sc_owned "$x" || sc_f config.setuid_unusual "$x"
    done <"$SW/suids"
  done <"$SW/mnt"
}
# "KIND<TAB>path" of each mount that can hold files: L local, F network or FUSE, O odd
# characters. Only lxcfs in its own place is left aside: anybody can name a FUSE mount so.
sc_mnts() {
  if [ "$OS" = macos ]; then
    mount 2>/dev/null | awk '{ i = index($0, " on /"); p = substr($0, i + 4); t = p; k = 0
      while ((j = index(t, " (")) > 0) { k += j + 1; t = substr(t, j + 2) }
      p = substr(p, 1, k - 2); if (!i || !k || !/\)$/ || p ~ /[[:cntrl:]]| on \//) { print "O"; next }
      if (p ~ /^\/(dev|home|net)?$/ || p ~ /^\/System\/Volumes\//) next
      print (t ~ /^(apfs|hfs|msdos|exfat|ntfs|ufs|udf|cd9660)[,)]/ ? "L" : "F") "\t" p }'
  else
    awk '{ p = $2; gsub(/\\040/, " ", p); t = $3 }
      (p ~ /^\/(proc|sys|dev|run|snap|var\/lib\/(docker|containers|containerd))(\/|$)/ && p !~ /^\/run\/(media|user)\//) || (p == "/var/lib/lxcfs" && t == "fuse.lxcfs") { next }
      t ~ /^(proc|sysfs|devpts|cgroup2?|autofs|debugfs|tracefs|bpf|devtmpfs|mqueue|securityfs|pstore|efivarfs|configfs|fusectl|hugetlbfs|binfmt_misc|rpc_pipefs|nsfs)$/ { next }
      p ~ /\\/ { print "O"; next }
      p != "/" && t !~ /^(ext[234]|xfs|btrfs|zfs|f2fs|jfs|reiserfs|bcachefs|vfat|exfat|ntfs|ntfs3|fuseblk|hfsplus|tmpfs|ramfs|iso9660|udf|ecryptfs)$/ { print "F\t" p; next }
      { s = ""; if (match($4, /subvol=[^,]*/)) s = substr($4, RSTART, RLENGTH)
        k = (t ~ /^(tmpfs|ramfs|zfs|ecryptfs)$/) ? p : $1 s; if (!(k in seen)) { seen[k] = 1; print "L\t" p } }' "$PR/proc/mounts" 2>/dev/null
  fi
}

# ---- approved tools ----
sc_allowed() {   # ID: may this run use it?
  case ",$SC_TOOLS," in *",$1,"*) return 0 ;; esac
  sc_cov unavailable not_allowed; return 1
}
sc_space() {   # MIB: is that much free where RemoteHound keeps its tools?
  sf=$(df -Pk "$DIR" 2>/dev/null | awk 'NR == 2 { print $4 }')
  valid '^[0-9]+$' "${sf:-x}" && [ "$sf" -lt $(($1 * 1024)) ] && return 1
  return 0
}
sc_used() { echo "$1=$(printf '%s' "$2" | tr -cd 'A-Za-z0-9._+~:-' | cut -c 1-48)" >>"$SW/tools"; }   # ID VERSION, for the report
# sc_sums FOLDER: the names, links and SHA-256 of everything in it, as one hash
# (the pinned archives hold no names with blanks)
# shellcheck disable=SC2086
sc_sums() {
  ( cd "$1" && { find . -type l -exec sh -c 'for l do echo "$l -> $(readlink "$l")"; done' sh {} + | sort
      find . -type f ! -name .rh-sums | sort | xargs $SC_SHA; find . ! -user "$SC_ROOT" -o ! -type l -perm -0002; } ) 2>/dev/null | sc_sha | cut -c 1-64
}
sc_get() {   # KEY FILE: the pinned download, checked; else SC_WHY
  sc_tool "$1" || { SC_WHY=unsupported_arch; return 1; }
  if ! have curl; then SC_WHY=no_curl; return 1; fi
  echo "Downloading $1 $TV."
  sc_run 900 "$SW/null" sc_cap curl -q -fsSL --proto =https --proto-redir =https --max-redirs 5 --connect-timeout 20 --max-filesize "$TS" -o "$2" "$TU"
  if [ "$SC_RC" != 0 ] || ! [ -f "$2" ]; then rm -f "$2"; SC_WHY=download_failed; return 1; fi
  if [ "$(wc -c <"$2" | tr -d ' ')" != "$TS" ] || [ "$(sha256f "$2")" != "$TH" ]; then
    rm -f "$2"; echo "The download of $1 is not the approved file: not used."; SC_WHY=verify_failed; return 1
  fi
}
# sc_install ID UNPACK MIB: the tool's folder in TDIR, checked against the hash taken
# when it was unpacked; else downloaded again. UNPACK FOLDER fills it.
SC_RECIPE=2      # one more when a sc_un_... below changes what it makes
sc_pin() { spn=""; if [ "$1" = yara ]; then sc_tool yararules && spn=+$TH; fi; sc_tool "$1" && spn=$SC_RECIPE:$TH$spn; }
# (sc_pin ID: how it was unpacked and the hash or hashes it was pinned to, kept with the tool: another one means another download)
sc_install() {
  sc_tool "$1" && sc_pin "$1" || { SC_WHY=unsupported_arch; return 1; }
  TDIR="$SC_TDIR/$1-$TV"
  if [ -d "$TDIR" ] && ! [ -L "$TDIR" ] && [ "$(cat "$TDIR/.rh-sums" 2>/dev/null)" = "$spn $(sc_sums "$TDIR")" ]; then return 0; fi
  if [ -e "$TDIR" ]; then echo "$1 on this computer is not as it was installed: installing it again."; fi
  rm -rf "$TDIR" "$SC_TDIR/new"
  sc_space "$3" || { SC_WHY=no_space; return 1; }
  mkdir -p "$SC_TDIR/new" || { SC_WHY=failed; return 1; }
  if ! "$2" "$SC_TDIR/new"; then rm -rf "$SC_TDIR/new"; return 1; fi
  sc_pin "$1"; su=$(sc_sums "$SC_TDIR/new")
  if ! echo "$spn $su" >"$SC_TDIR/new/.rh-sums" || ! mv "$SC_TDIR/new" "$TDIR"; then rm -rf "$SC_TDIR/new"; SC_WHY=failed; return 1; fi
}
sc_old() {   # ID: the new version works, so older ones go
  sc_tool "$1" || return 0
  for f in "$SC_TDIR/$1"-*; do [ -d "$f" ] && [ "$f" != "$SC_TDIR/$1-$TV" ] && rm -rf "$f"; done
  return 0
}
sc_untar() {   # KEY FOLDER MEMBER: MEMBER of the pinned archive
  SC_WHY=failed; sc_get "$1" "$SW/dl" || return 1
  SC_WHY=failed; tar -xzf "$SW/dl" -C "$2" "$3" 2>/dev/null; ur=$?; rm -f "$SW/dl"
  chown -R "$SC_ROOT" "$2" 2>/dev/null; chmod -R go-rwx "$2" 2>/dev/null
  [ "$ur" = 0 ]
}
sc_un_lynis() { sc_untar lynis "$1" lynis; }
sc_un_trivy() { sc_untar trivy "$1" trivy; }
sc_un_yara() {
  sc_untar yara "$1" yr && sc_get yararules "$SW/dl" || return 1
  # unzip is not everywhere: the zip's one file, by its fixed place, with a gzip header and trailer
  SC_WHY=failed
  if [ "$TEST" = 1 ]; then cp "$SW/dl" "$SW/core.yar"
  else { printf '\037\213\010\000\000\000\000\000\000\003'; tail -c +164 "$SW/dl" | head -c 1738162; printf '\321\110\204\166\336\364\166\000'; } | gzip -dc >"$SW/core.yar" 2>/dev/null; fi
  ur=$?; rm -f "$SW/dl"
  # ClamAV takes the source for a web shell, so only the compiled rules are kept.
  if [ "$ur" = 0 ] && [ -s "$SW/core.yar" ]; then sc_run 300 "$SW/null" sc_cap "$1/yr" compile -w -o "$1/rules" "$SW/core.yar"; else SC_RC=1; fi
  rm -f "$SW/core.yar"; [ "$SC_RC" = 0 ] && [ -s "$1/rules" ] && chmod 600 "$1/rules"
}
# RemoteHound's own tools and rules, which stay out; only while root alone can change them
sc_own() {
  for f in "$DIR" "$SC_TDIR" "$SC_DIR" "$SW"; do
    ow=0
    if [ -d "$f" ] && ! [ -L "$f" ]; then
      # shellcheck disable=SC2046 # "uid gid mode"
      set -- $(ps_owner "$f")
      if [ "${1:-x}" = "$SC_ROOT" ]; then case ${3:-7} in *[2367]|*[2367]?) ;; *) ow=1 ;; esac; fi
    fi
    if [ "$f" != "$DIR" ]; then [ "$ow" = 0 ] || printf '%s\n' "$f"; elif [ "$ow" = 0 ]; then return 0; fi
  done
}
# The package's programs look for their libraries in /usr/local/clamav/lib, which others
# may be able to create: that path becomes a relative one of the same length, and the
# files are signed again (ad hoc), since a changed file does not start. A package that still
# has such a path after that is not used (".mussels/" is in names of source files only).
sc_un_clamav() {
  SC_WHY=failed; sc_get clamav "$SW/dl" || return 1
  SC_WHY=failed; rm -rf "$SW/pkg"
  sc_sh pkgutil --expand "$SW/dl" "$SW/pkg" || { rm -rf "$SW/dl" "$SW/pkg"; return 1; }
  rm -f "$SW/dl"; ur=0
  for f in "$SW"/pkg/*-programs.pkg/Payload "$SW"/pkg/*-libraries.pkg/Payload; do
    ( cd "$SW/pkg" && gzip -dc <"$f" | cpio -idm --quiet ) 2>/dev/null || ur=1
  done
  pr="$SW/pkg/usr/local/clamav"
  mkdir "$1/bin" "$1/lib" && mv "$pr/bin/clamscan" "$pr/bin/freshclam" "$1/bin/" && mv "$pr"/lib/*.dylib "$1/lib/" && mv "$pr/etc/certs" "$1/certs" || ur=1
  rm -rf "$SW/pkg"; [ "$ur" = 0 ] || return 1
  for f in "$1"/bin/* "$1"/lib/*; do
    [ -f "$f" ] && ! [ -L "$f" ] || continue
    # OpenSSL's own folders are compiled in as /tmp/..., where anybody can put a library for root to load. Nobody can write in /System.
    sc_sh perl -0777 -pi -e 's{/usr/local/clamav/lib\0}{\@loader_path/../lib\0\0\0}g; s{/tmp/tmp_mussels_output}{/System/no-such-folder-}g; s{/usr/local/clamav/}{/System/no-clamav/}g;
      die if m{/tmp/tmp_|/usr/local/clamav|(?<!/System/no-such-folder-/)(?<!/\.)mussels|(?:OPENSSL|MODULES|ENGINES)DIR: "(?!/System/)}' "$f" && sc_sh codesign --force --sign - "$f" || return 1
  done
  chown -R "$SC_ROOT" "$1" 2>/dev/null; chmod -R go-rwx "$1"
}

# ---- Lynis ----
sc_harden() {
  sc_allowed lynis || return 0
  sc_install lynis sc_un_lynis 20 || { sc_cov unavailable "$SC_WHY"; return 0; }
  echo "Running Lynis."
  # (with PATH set, as sc_run does, Lynis looks for programs only there; without --usecwd and --plugindir
  # it would run its own scripts from /usr/local, which is a person's on some Macs. The tests left out start
  # a program there, or give a shell, aide or named-checkconf a name or a file from there)
  { printf 'skip-upgrade-test=yes\nshow-report-solution=no\n'; printf 'skip-test=%s\n' PKGS-7332 PKGS-7334 PKGS-7348 PKGS-7378 PKGS-7382 DBS-1828 FINT-4315 NAME-4206; } >"$SW/lynis.prf"; : >"$SW/lynis.dat"
  chmod 600 "$SW/lynis.prf" "$SW/lynis.dat"
  sc_run 900 "$SW/null" sc_cap /bin/sh -c 'cd "$1" && exec /bin/sh ./lynis audit system --quick --quiet --no-colors --no-plugins --usecwd --plugindir ./plugins --profile "$2" --logfile /dev/null --report-file "$3"' l "$TDIR/lynis" "$SW/lynis.prf" "$SW/lynis.dat"
  rm -f "$SW/lynis.prf"; if [ "$SC_TO" = 1 ]; then rm -f /var/run/lynis.pid; fi      # or the next run stops to ask
  x=$(sed -n 's/^hardening_index=\([0-9]*\).*/\1/p' "$SW/lynis.dat" | tail -n 1)
  if [ "$SC_TO" = 1 ]; then sc_cov partial timeout
  elif [ -z "$x" ]; then sc_cov unavailable failed; rm -f "$SW/lynis.dat"; return 0; fi
  sc_used lynis "$TV"; sc_old lynis
  if valid '^[0-9]{1,3}$' "$x" && [ "$x" -le 100 ]; then echo "lynis_index $((1$x - 1$(printf '%s' "$x" | tr '0-9' 0)))" >>"$SW/end"; fi
  tr -d '\000' <"$SW/lynis.dat" | awk -F'|' '
    /^(warning|suggestion)\[\]=[A-Z][A-Z0-9]*-[0-9]+\|/ {
      s = ($0 ~ /^w/) ? "medium" : "info"; i = $1; sub(/^.*=/, "", i); m = $2; gsub(/[^ -~]/, "?", m)
      if (n++ < 500) printf "harden.lynis\t%s\t\t\t%s\n", substr(i " " m, 1, 200), s }' >>"$SW/found"
  rm -f "$SW/lynis.dat"
}

# ---- Trivy: known CVEs of the installed packages ----
SC_TTPL='{{range .}}{{.Class}}
{{range .Vulnerabilities}}V {{.Severity}} {{.VulnerabilityID}} {{.PkgName}} {{.InstalledVersion}}
{{end}}{{end}}'
sc_vuln() {
  # The IDs in os-release that Trivy 0.77.0 has data for (none for CentOS Stream). Only the
  # system's own word makes this area "skipped"; a run that failed is a gap.
  ti=$(sed -n "s/^ID=[\"']\{0,1\}\([a-z0-9._-]*\)[\"']\{0,1\}\$/\1/p" "$PR/etc/os-release" 2>/dev/null | tail -n 1)
  if [ "$ti" = centos ] && grep -q '^NAME=.*Stream' "$PR/etc/os-release"; then ti=stream; fi
  case $ti in
    ""|almalinux|alpine|amzn|azurelinux|bottlerocket|centos|chainguard|coreos|debian|echo|mariner|minimos|ol|opensuse|opensuse-leap|opensuse-tumbleweed|photon|rhel|rocky|sl-micro|sle-micro|sle-micro-rancher|sles|ubuntu|wolfi) ;;
    *) sc_cov skipped unsupported_os; return 0 ;;
  esac
  sc_allowed trivy || return 0
  sc_install trivy sc_un_trivy 400 || { sc_cov unavailable "$SC_WHY"; return 0; }
  sc_space 3072 || { sc_cov unavailable no_space; return 0; }
  echo "Looking up known vulnerabilities of the installed packages (Trivy)."
  # Its database takes 2 GiB while it is unpacked; it is deleted afterwards.
  rm -rf "$SC_DIR/trivy"; mkdir "$SC_DIR/trivy"
  # its log comes along: only there it says that it found no packages, or has no current data for this release
  sc_run 1500 "$SW/vuln" sc_cap sh -c 'exec "$@" 2>&1' sh "$TDIR/trivy" --config "" --cache-dir "$SC_DIR/trivy" --timeout 25m rootfs --no-progress --scanners vuln --pkg-types os --ignore-unfixed --offline-scan \
    --skip-version-check --disable-telemetry --ignorefile "" --parallel 2 --skip-dirs "$DIR" --format template --template "$SC_TTPL" "$PR/"
  rm -rf "$SC_DIR/trivy"
  if [ "$SC_TO" = 1 ]; then sc_cov partial timeout
  elif [ "$SC_RC" != 0 ]; then sc_cov unavailable failed; rm -f "$SW/vuln"; return 0
  elif ! grep -qx os-pkgs "$SW/vuln" || grep -q 'No OS package is detected' "$SW/vuln"; then sc_cov unavailable failed
  elif grep -q 'Parse error' "$SW/vuln"; then sc_cov partial failed
  elif grep -Eq 'This OS version is (not on the EOL list|no longer supported)' "$SW/vuln"; then sc_cov partial unsupported_os; fi
  if [ "$(wc -c <"$SW/vuln")" -ge 4194304 ]; then sc_cov partial too_many; fi
  sc_used trivy "$TV"; sc_old trivy
  awk '$1 == "V" && NF == 5 && $3 ~ /^[A-Z][A-Za-z0-9-]+$/ {
      s = tolower($2); if (s !~ /^(low|medium|high|critical)$/) s = "info"; gsub(/[^ -~]/, "?")
      printf "vuln.package\t%s\t\t\t%s\n", substr($4 " " $5 ": " $3, 1, 200), s }' "$SW/vuln" >>"$SW/found"
  rm -f "$SW/vuln"
}

# ---- YARA-X with the YARA Forge core rules ----
# At most 3 rules of a file (the fifth field: which one) and 1000 in all. "X": there were more, or a
# line that cannot be read. "Y files rules": how many matched.
sc_yaraf() {
  awk '/^\{"path":"/ {
      s = substr($0, 10); p = ""
      while (1) {
        i = match(s, /["\\]/); if (!i) { x = 1; next }
        p = p substr(s, 1, i - 1); c = substr(s, i, 1); s = substr(s, i + 1)
        if (c == "\"") break
        c = substr(s, 1, 1); s = substr(s, 2)
        if (c == "u") { p = p "?"; s = substr(s, 5) } else p = p ((c == "\"" || c == "\\" || c == "/") ? c : "?")
      }
      gsub(/[^ -~]/, "?", p); k = 0; f++
      while (match(s, /"identifier":"[A-Za-z0-9_]+"/)) {
        m++; if (++k <= 3 && n++ < 1000) { printf "malware.yara\t%s\t\t\t%d\n", substr(substr(s, RSTART + 14, RLENGTH - 15) " in " p, 1, 200), k; fflush() }
        s = substr(s, RSTART + RLENGTH)
      }
    }
    END { if (x || n > 1000) print "X"; printf "Y\t%d\t%d\n", f, m }'
}
sc_yara() {
  sc_allowed yara || return 0
  if ! sc_tool yara; then sc_cov unavailable unsupported_arch; return 0; fi
  sc_install yara sc_un_yara 120 || { sc_cov unavailable "$SC_WHY"; return 0; }
  echo "Looking for files that match YARA rules."
  yv=$TV; sc_old yara; sc_tool yararules; sc_used yara "$yv+$TV"
  sc_places 3 >"$SW/places"; sc_out yara
  # (--exclude takes the path as it is: to yr 1.25.0 a * or [ in it is no pattern)
  set -- -r; while IFS= read -r f; do if [ -d "$f" ]; then set -- "$@" --exclude "$f"; fi; done <"$SW/out"
  yt=0
  while IFS= read -r p; do
    sc_can "$p" || continue
    if [ "$OS" = macos ]; then      # yr follows a link to a file, which may be dataless: so it gets a list
      # shellcheck disable=SC2086
      sc_look 900 "$SW/cl" sc_cap "$p" ! -fstype local -prune -o $SC_DL -print -quit
      if [ -s "$SW/cl" ]; then sc_dl; elif [ "$SC_TO" = 1 ]; then sc_cov partial timeout; elif [ "$SC_RC" != 0 ]; then sc_cov partial unreadable; fi
      : >"$SW/cloud"; sc_cloudl "$p"; [ -s "$SW/cloud" ] || continue
      p=$SW/cloud; set -- --scan-list
    fi
    sc_run 3000 "$SW/yout" sc_yaraf "$TDIR/yr" scan -C -o ndjson --disable-console-logs --threads 2 --skip-larger 52428800 "$@" "$TDIR/rules" "$p"
    awk -F '\t' -v r="$PR/" 'BEGIN { OFS = "\t" } NF < 5 { next } { i = index($2, " in " r); if (i) $2 = substr($2, 1, i + 3) substr($2, i + 3 + length(r)); $5 = ($5 - 1) * 1000000 + NR; print }' "$SW/yout" >>"$SW/found"      # first one rule of each file, by turns of the places
    grep '^Y' "$SW/yout" >>"$SW/ysum"
    if grep -qx X "$SW/yout"; then sc_cov partial too_many; fi
    if [ "$SC_TO" = 1 ]; then sc_cov partial timeout; break; elif [ "$SC_RC" != 0 ]; then sc_cov partial unreadable; echo "Not complete: yr ended with an error." >>"$SW/why"; fi
    yt=$((yt + $(wc -l <"$SW/yout"))); [ "$yt" -lt 5000 ] || { sc_cov partial too_many; break; }
  done <"$SW/places"
  awk '{ f += $2; m += $3 } END { if (f) printf "YARA: %d file(s) matched, %d rule(s) in all; at most 3 are listed for one file.\n", f, m }' "$SW/ysum" 2>/dev/null
  rm -f "$SW/yout" "$SW/ysum"
  set --; while IFS= read -r p; do set -- "$@" "$p"; done <"$SW/places"
  [ "$#" -gt 0 ] || { sc_cov partial unreadable; return 0; }
  # shellcheck disable=SC2086
  set -- "$@" -xdev ${SC_DL:+$SC_DL -prune -o}
  sc_look 300 "$SW/big" sc_cap "$@" -type f -size +52428800c -print -quit
  if [ "$SC_TO" = 1 ]; then sc_cov partial timeout; elif [ -s "$SW/big" ]; then sc_cov partial large_files; elif [ "$SC_RC" != 0 ]; then sc_cov partial unreadable; fi
  [ -f "$SW/nfs" ] || cp "$SW/nf" "$SW/nfs" 2>/dev/null
}
# sc_cloud PLACE: when something in it is dataless, the folders that hold such items stay out of the
# scan of whole folders ($SW/outc), and their files that are on this disk go on a list ($SW/cloud).
# Such a folder is one directly in a home (or in its Library), so that the rest is scanned as usual.
sc_cloudg() {   # find -print0 of the dataless items in $wp -> those folders; the place itself when there are over 200
  tr '\n\000' '\001\n' | SJ=$wp SP=$PR awk '
    BEGIN { w = ENVIRON["SJ"]; r = ENVIRON["SP"] }
    { k = split(substr($0, length(r) + 1), c, "/"); e = (c[2] == "private") ? 5 : 4; if (c[e] == "Library") e++
      g = r; for (i = 2; i <= k && i <= e; i++) g = g "/" c[i]
      while (g ~ /[\001-\037\177]/) sub(/\/[^\/]*$/, "", g)
      if (length(g) < length(w)) g = w
      if (!(g in s)) { s[g] = 1; o[++n] = g } }
    END { if (n > 200) { n = 1; o[1] = w } for (i = 1; i <= n; i++) print o[i] }'
}
sc_cloudf() {   # find -print0 -> one path per line on $SW/cloud, without $SW/out; "X": that is over 1 GiB, "U": a name that fits in no list
  # (a find that is stopped can end inside a path, and half a path may name a folder: the \001 makes that one a "U")
  { tr '\n\000' '\001\n'; printf '\001\n'; } | awk -v l="$SW/cloud" -v b="$(wc -c <"$SW/cloud")" '$0 == "\001" { next } FILENAME == ARGV[1] { o[++n] = $0 "/"; next }
    { for (i = 1; i <= n; i++) if (index($0, o[i]) == 1) next }
    /[\001-\037\177]/ || length($0) > 1000 { u = 1; next }
    (b += length($0) + 1) > 1073741824 { print "X"; exit } { print >>l } END { if (u) print "U" }' "$SW/out" -
}
sc_cloudl() {   # FOLDER: its files that are on this disk, to $SW/cloud
  # Inside a network mount nothing would be listed: a real gap, not the note for a mount further down
  if [ -n "$(sc_sh find "$1" -maxdepth 0 ! -fstype local)" ]; then sc_cov partial unreadable; return 0; fi
  sc_space 2048 || { sc_cov partial no_space; return 0; }
  # (an empty file has nothing to scan, and a Mac names a folder's icon "Icon" and a return)
  # shellcheck disable=SC2086
  sc_look 900 "$SW/cl" sc_cloudf "$1" ! -fstype local -prune -o $SC_DL -prune -o -type f -size +0c -print0
  cat "$SW/nf" >>"$SW/nfs" 2>/dev/null
  if [ "$SC_TO" = 1 ]; then sc_cov partial timeout; elif [ "$SC_RC" != 0 ] || grep -qx U "$SW/cl"; then sc_cov partial unreadable; fi
  if grep -qx X "$SW/cl"; then sc_cov partial too_many; fi
}
sc_cloud() {
  # shellcheck disable=SC2086
  wp=$1; sc_look 900 "$SW/cl" sc_cloudg "$1" ! -fstype local -prune -o $SC_DL -print0 -prune
  if [ "$SC_TO" = 1 ] || [ "$SC_RC" -gt 1 ]; then      # it may hold some: not as a whole, only the files a list can name
    if [ "$SC_TO" = 1 ]; then sc_cov partial timeout; else sc_cov partial failed; fi
    sc_cloudl "$1"; return 1      # (not in outc: that would also keep clamscan out of the good places inside it)
  fi
  [ -s "$SW/cl" ] || return 0
  sc_dl; mv "$SW/cl" "$SW/cg"      # (true at the end: only a failed look is false)
  while IFS= read -r m; do
    if ! grep -Fxq -- "$m" "$SW/outc"; then printf '%s\n' "$m" >>"$SW/outc"; sc_cloudl "$m"; fi
  done <"$SW/cg"
  return 0
}
# sc_out yara|clamav: the folders inside $SW/places that stay out, in $SW/out: our own, far
# mounts, folders with dataless items; and the gaps these leave.
sc_out() {
  sc_own >"$SW/out"; rm -f "$SW/no"; : >"$SW/outc"; : >"$SW/cloud"
  sc_mnts >"$SW/mnts"
  awk -F '\t' -v t="$1" -v r="$PR" -v lv="$LV" -v no="$SW/no" '
    NR == FNR { sub(/\/$/, ""); p[++n] = $0; next }
    { m = r $2; x = (lv == 3 && t == "clamav" && $2 ~ /^\/Volumes\//)
      if ($1 == "O") { print "odd_mount" > no; next }
      for (i = 1; i <= n; i++) { if (m == p[i] && $1 == "L") next; if (index(m "/", p[i] "/") == 1) x = 1 }
      if (!x || ($1 == "L" && t == "yara")) next
      if ($1 == "F") print m; else print "mounts_skipped" > no }' "$SW/places" "$SW/mnts" >"$SW/far"
  # On a Mac a mount with a newline in its name can forge a line of "mount", so df must say
  # that this very path is a mount point and no local one; else it is scanned, and a gap.
  sn=0
  while IFS= read -r m; do
    if [ "$OS" = macos ]; then
      sc_cnt 50 || break
      sc_run 10 "$SW/df" sc_cap df -P "$m"; sc_run 10 "$SW/dl" sc_cap df -P -l "$m"
      case $SC_TO$(cat "$SW/df") in 0*"% "*" $m") ;; *) sc_cov partial odd_mount; continue ;; esac
      if grep -q % "$SW/dl"; then sc_cov partial odd_mount; continue; fi
    fi
    sc_cov partial mounts_skipped; printf '%s\n' "$m" >>"$SW/out"
  done <"$SW/far"
  if [ "$OS:$1" = macos:clamav ]; then      # each place after its files: clamscan keeps the order of the list
    while IFS= read -r p; do if sc_cloud "$p" && ! grep -Fxq -- "$p" "$SW/outc" && sc_can "$p"; then printf '%s\n' "$p" >>"$SW/cloud"; fi; done <"$SW/places"
    cat "$SW/outc" >>"$SW/out"
  fi
  if [ -f "$SW/no" ]; then for x in $(sort -u "$SW/no"); do sc_cov partial "$x"; done; fi
}
sc_can() {   # can FOLDER be read? (a Mac keeps even root out of some)
  if [ -L "$1" ]; then sc_cov partial linked; return 1; fi
  [ -d "$1" ] || return 1
  if ls "$1" >/dev/null 2>&1; then return 0; fi
  sc_cov partial unreadable; return 1
}
# sc_places LEVEL: the folders to scan, the system's first. 3 (YARA): also homes and programs.
sc_pl() {   # PATH: root made it, so a link is followed
  sc_here "$PR$1" || return 0
  if ! [ -d "$PR$1" ]; then sc_ls "$PR$1"; return 0; fi
  if [ -L "$PR$1" ]; then ( cd -P "$PR$1" && pwd -P ); else printf '%s\n' "$PR$1"; fi
}
sc_places() {
  [ -s "$SW/users" ] || sc_cov partial unreadable
  if [ "$OS" = macos ]; then set -- "$1" /private/tmp /private/var/tmp /private/var/folders /Users/Shared /Library/LaunchAgents /Library/LaunchDaemons /Library/StartupItems
  else set -- "$1" /tmp /var/tmp /dev/shm /run/lock /etc/cron.d /etc/systemd/system /etc/init.d /var/spool/cron; fi
  if [ "$1" = 3 ]; then
    if [ "$OS" = macos ]; then set -- "$@" /Applications /Library /usr/local /opt; else set -- "$@" /opt /srv /usr/local /usr/bin /usr/sbin /etc /var/www; fi
  fi
  plv=$1; shift; for x in "$@"; do sc_pl "$x"; done
  for f in "$PR"/run/user/*; do case ${f##*/} in *[!0-9]*) ;; *) sc_pl "${f#"$PR"}" ;; esac; done
  while IFS=$SC_TAB read -r u h i; do
    if [ "$plv" = 3 ]; then case $i in 0|[5-9][0-9][0-9]|[0-9][0-9][0-9][0-9]*) sc_pl "$h" ;; esac
    else
      if [ "$OS" = macos ]; then set -- Library/LaunchAgents; else set -- .config/autostart .config/systemd/user .local/share/applications .local/share/systemd/user; fi
      sc_ls "$PR$h"
      for x in Downloads Desktop .local/bin "$@"; do sc_here "$PR$h/$x" && [ -d "$PR$h/$x" ] && printf '%s\n' "$PR$h/$x"; done
    fi
  done <"$SW/homes"
  return 0
}

# ---- ClamAV ----
# "path: Signature FOUND" -> the name (by the rules of 12.13) and its count, never the
# path. "B": something went over a limit.
sc_clamf() {
  tr -d '\000' | awk '
    / FOUND$/ { if (d[$0]++) next; if (++nd > 10000) { split("", d); nd = 0 }      # a file in two places counts once
      sub(/ FOUND$/, ""); if (index($0, ": ") == 0) next; while ((j = index($0, ": ")) > 0) $0 = substr($0, j + 2)
      sub(/\([^()]*\)$/, ""); n = $0
      if (n ~ /^Heuristics\.Limits\.Exceeded/) { big = 1; next }
      if (n !~ /^[A-Za-z0-9 ._:\/!()+-]+$/ || length(n) > 96 || n ~ /^\// || n ~ /\/.*\//) n = "unrecognised-name"
      if (!(n in c)) { if (k >= 1000) n = "unrecognised-name"; else k++ } c[n]++; next }
    /^Scanned files: [0-9]+$/ { f = $3 }
    END { for (n in c) printf "D\t%s\t%d\n", n, c[n]; if (big) print "B"; if (f != "") printf "N\t%s\n", f }'
}
# sc_crun: sc_run for a program of ClamAV. The package from the publisher gets its certificates (freshclam
# tests a new database in a process that only knows the variable), and no OpenSSL settings or libraries.
sc_crun() {
  ca=$1; cb=$2; cc=$3; shift 3
  [ -z "$CCERT" ] || set -- env "CVD_CERTS_DIR=$CCERT" OPENSSL_CONF=/dev/null OPENSSL_MODULES=/var/empty OPENSSL_ENGINES=/var/empty SSL_CERT_FILE=/etc/ssl/cert.pem SSL_CERT_DIR=/var/empty CTLOG_FILE=/dev/null "$@"
  sc_run "$ca" "$cb" "$cc" "$@"
}
sc_fresh() {   # FOLDER: signatures of the last 3 days?
  for f in "$1/main.cvd" "$1/main.cld"; do [ -s "$f" ] && break; done; [ -s "$f" ] || return 1
  for f in "$1/daily.cld" "$1/daily.cvd"; do
    m=$(ps_mtime "$f"); if [ -s "$f" ] && [ -n "$m" ] && [ $(($(date +%s) - m)) -le 259200 ]; then return 0; fi
  done
  return 1
}
sc_sigs() {   # the signatures to use, in CDB
  cs="$PR/var/lib/clamav"
  if [ "$OS" = linux ]; then
    if sc_fresh "$cs"; then CDB=$cs; return 0; fi
    # the package's own updater may be fetching them right now
    if ! [ -s "$cs/main.cvd" ] && have "$SYSTEMCTL" && [ "$(sc_sh "$SYSTEMCTL" is-active clamav-freshclam.service)" = active ]; then
      echo "Waiting for the first virus signatures."
      i=0; while [ "$i" -lt 30 ]; do sleep 10; i=$((i + 1)); if sc_fresh "$cs"; then sleep 5; CDB=$cs; return 0; fi; done
    fi
  fi
  CDB="$SC_DIR/clamav"; mkdir -p "$CDB"; chmod 700 "$CDB"
  if [ -n "$CFRESH" ] && sc_space 1024; then
    echo "Updating the virus signatures."
    printf 'DatabaseDirectory %s\nDatabaseOwner root\nDatabaseMirror database.clamav.net\n' "$CDB" >"$SW/fresh.conf"; chmod 600 "$SW/fresh.conf"
    sc_crun 900 "$SW/null" sc_cap "$CFRESH" --config-file="$SW/fresh.conf" --datadir="$CDB" --user=root ${CCERT:+"--cvdcertsdir=$CCERT"}
    if [ "$SC_RC" = 0 ] && [ "$SC_TO" = 0 ]; then return 0; fi
  fi
  # No new ones: older ones are better than none, and the report says so.
  for d in "$CDB" "$cs"; do
    for f in "$d/daily.cvd" "$d/daily.cld"; do if [ -s "$f" ]; then CDB=$d; sc_cov partial old_signatures; return 0; fi; done
  done
  sc_cov unavailable no_signatures; return 1
}
# What the packages just installed brought is not news, if all that was there before is on
# the list: units in the packages' own folder, other files only when a package owns them.
sc_adopt() {
  [ -f "$SW/sysok" ] || return 0
  : >"$SW/items"; sc_vunits
  for f in "$PR"/etc/init.d/* "$PR"/etc/cron.d/* "$PR"/etc/cron.daily/*; do
    p=${f#"$PR"}; [ -f "$f" ] && sc_owned "$p" || continue
    case $p in /etc/init.d/*) sc_item service persist.new_service "$p" "$p $(sc_hash "$f")" ;; *) sc_item cron persist.new_task "$p" "$p $(sc_hash "$f")" ;; esac
  done
  sc_seen adopt
}
sc_clam_linux() {   # clamscan from this computer's repositories
  if ! have clamscan; then
    pm=""; if have apt-get; then pm=apt; elif have dnf; then pm=dnf; fi
    if [ "$TEST" = 1 ] && [ -n "${RH_TEST_PKG_MGR:-}" ]; then pm=$RH_TEST_PKG_MGR; fi
    sc_space 1024 || { SC_WHY=no_space; return 1; }
    [ "$(sc_left)" -ge 600 ] || { SC_WHY="timeout"; return 1; }      # a package manager stopped halfway leaves a mess
    echo "Installing ClamAV from this computer's package repositories."
    case $pm in
      apt) DEBIAN_FRONTEND=noninteractive; export DEBIAN_FRONTEND
           apt-get -q update >/dev/null 2>&1; si_apt_offers clamav && si_apt_install clamav >/dev/null 2>&1 ;;
      dnf) cf=""; for x in clamav-freshclam clamav-update; do if si_dnf_offers "$x"; then cf=$x; break; fi; done
           # shellcheck disable=SC2086 # a package name from this line
           si_dnf_offers clamav && si_dnf_install clamav $cf >/dev/null 2>&1 ;;
    esac
    hash -r 2>/dev/null
    have clamscan || { SC_WHY=not_installed; return 1; }
    sc_adopt
  fi
  CLAM=clamscan; CFRESH=""; have freshclam && CFRESH=freshclam; CCERT=""
}
sc_malware() {
  sc_allowed clamav || return 0
  if [ "$OS" = macos ]; then
    mv=$(sc_sh sw_vers -productVersion); mv=${mv%%.*}
    if valid '^[0-9]{1,3}$' "${mv:-x}" && [ "$mv" -lt 14 ]; then sc_cov unavailable unsupported_os; return 0; fi
    sc_install clamav sc_un_clamav 1536 || { sc_cov unavailable "$SC_WHY"; return 0; }
    CLAM="$TDIR/bin/clamscan"; CFRESH="$TDIR/bin/freshclam"; CCERT="$TDIR/certs"
  else
    sc_clam_linux || { sc_cov unavailable "$SC_WHY"; return 0; }
    # The signatures take over 1 GiB of memory.
    mf=$(awk '$1 == "MemAvailable:" || $1 == "SwapFree:" { s += $2 } END { printf "%d", s }' "$PR/proc/meminfo" 2>/dev/null)
    if valid '^[0-9]+$' "${mf:-x}" && [ "$mf" -gt 0 ] && [ "$mf" -lt 1572864 ]; then sc_cov unavailable no_memory; return 0; fi
  fi
  sc_crun 60 "$SW/cver" sc_cap "$CLAM" --version
  cv=$(sed -n 's/^ClamAV \([0-9][0-9A-Za-z.+~-]*\).*/\1/p' "$SW/cver" | head -n 1)
  if [ -z "$cv" ]; then sc_cov unavailable failed; return 0; fi
  sc_sigs || return 0
  sc_used clamav "$cv"; [ "$OS" = linux ] || sc_old clamav
  mkdir -p "$SC_DIR/tmp"
  if [ "$LV" = 3 ]; then
    echo "Scanning this computer's disks with ClamAV."
    if [ "$OS" = macos ]; then
      for x in /Applications /Library /usr/local /opt /private /Users; do sc_pl "$x"; done >"$SW/p3"
    else
      sc_mnts >"$SW/mnts"; grep -q '^L' "$SW/mnts" || sc_cov partial unreadable
      { sed -n 's/^L.//p' "$SW/mnts" | while IFS= read -r x; do printf '%s\n' "$PR$x"; done
        for x in "$PR/dev/shm" "$PR/run/lock" "$PR"/run/user/*; do if [ -d "$x" ]; then printf '%s\n' "$x"; fi; done; } | sort -u >"$SW/p3"
    fi
    # The likely places first, and again inside the others: a scan that is cut short has seen them.
    { sc_places 2; cat "$SW/p3"; } >"$SW/p2"; awk '!s[$0]++' "$SW/p2" >"$SW/places"
  else
    echo "Scanning downloads, temporary folders and startup items with ClamAV."
    sc_places 2 >"$SW/places"
  fi
  SC_KEEP=$(($(sc_left) / 2)); sc_out clamav      # so nobody's folders can use up all of it
  # Never --remove, --move or PUA; no heuristics but for limits.
  set -- -r -i --stdout "--database=$CDB" "--tempdir=$SC_DIR/tmp" --follow-dir-symlinks=0 --follow-file-symlinks=0 --cross-fs=no --heuristic-alerts=no --alert-exceeds-max=yes \
    --max-filesize=100M --max-scansize=400M '--exclude-dir=^/(proc|sys)(/|$)'
  [ -z "$CCERT" ] || set -- "$@" "--cvdcertsdir=$CCERT"
  sed 's/[][\.*^$+?(){}|]/\\&/g' "$SW/out" >"$SW/own"; while IFS= read -r f; do set -- "$@" "--exclude-dir=^$f(/|\$)" "--exclude=^$f\$"; done <"$SW/own"
  # With a list, clamscan reads only what is in the list
  sl=$#; if [ "$OS" = macos ]; then [ ! -s "$SW/cloud" ] || set -- "$@" "--file-list=$SW/cloud"
  else while IFS= read -r p; do if sc_can "$p"; then set -- "$@" "$p"; fi; done <"$SW/places"; fi
  if [ "$#" = "$sl" ]; then sc_cov partial unreadable; return 0; fi
  sc_crun 10000 "$SW/cout" sc_clamf "$CLAM" "$@"
  cn=$(now)
  while IFS=$SC_TAB read -r a b c; do
    case $a in B) sc_cov partial large_files ;; D) sc_f malware.detected "clamav|$b|unknown" "$c" "$cn" ;; N) valid '^[0-9]{1,12}$' "$b" && echo "files $b" >>"$SW/end" ;; esac
  done <"$SW/cout"
  if [ "$SC_TO" = 1 ]; then sc_cov partial timeout
  elif [ "$SC_RC" -gt 2 ]; then sc_cov partial failed      # killed, e.g. out of memory
  elif [ "$SC_RC" = 2 ]; then if grep -q '^N' "$SW/cout"; then sc_cov partial unreadable; else sc_cov unavailable failed; fi; fi
}

# ---- the report ----
sc_report() {
  [ -z "$SC_DONE" ] || return 0
  SC_DONE=1
  # At most 60 of a check, 200 in all; an area with some left out is not ok. Of a tool's
  # only the 40 most serious are listed, which is normal: top_only, and not capped.
  : >"$SW/cut"; : >"$SW/top"
  # shellcheck disable=SC2086,SC2116 # one line: some awks take no newline in -v
  awk -F '\t' -v list="$(echo $SC_CHECKS)" '
    BEGIN { n = split(list, w, " "); for (i = 1; i <= n; i++) if (w[i] + 0) v = w[i]; else { rank[w[i]] = i; sev[w[i]] = v }
      sv["critical"] = 1; sv["high"] = 2; sv["medium"] = 3; sv["low"] = 4; sv["info"] = 5 }
    ($1 in rank) && $2 ~ /[^ ]/ {
      k = $1 "\t" $2; if (!(k in c)) { if (++pc[$1] > 2000 && $1 != "vuln.package") next; m++; ord[m] = k; c[k] = ""; l[k] = ""; s[k] = $5; o[k] = $6 }
      if ($3 ~ /^[0-9]+$/ && $3 + 0 > c[k] + 0) c[k] = $3; if ($4 ~ /^[0-9]+$/ && $4 + 0 > l[k] + 0) l[k] = $4
    }
    END { for (i = 1; i <= m; i++) { k = ord[i]; split(k, w, "\t"); print ((s[k] in sv) ? sv[s[k]] : sev[w[1]]) "\t" rank[w[1]] "\t" (o[k] != "") "\t" s[k] + 0 "\t" c[k] + 0 "\t" k "\t" l[k] "\t" s[k] "\t" o[k] "\t" i } }' "$SW/found" |
  sort -t "$SC_TAB" -k1,1n -k2,2n -k3,3n -k4,4n -k5,5nr -k11,11n |
  # Detections first. Then each area has room for its 20 worst (10 of one person), the rest goes to
  # the worst of all, at most 40 of one person while others still have some.
  awk -F '\t' -v id="$RID" -v cut="$SW/cut" -v top="$SW/top" -v x="$(tr '\n' ' ' <"$SW/end" 2>/dev/null)" '
    function q(s,   i, c, o) { gsub(/[^ -~]/, "?", s); o = ""; for (i = 1; i <= length(s); i++) { c = substr(s, i, 1); o = o ((c == "\\" || c == "\"") ? "\\" : "") c } return o }
    { f[NR] = $6; u[NR] = $10; v[NR] = $4; a = $6; if (a == "malware.yara") a = "yara"; sub(/\..*/, "", a); ar[NR] = a; tot[$6]++; tl[$6] = ($6 == "vuln.package" || $6 == "harden.lynis")
      o = "{\"t\":\"f\",\"id\":\"" $6 "\",\"sub\":\"" q(substr($7, 1, 200)) "\""
      if ($5 + 0 > 0) o = o ",\"n\":" ($5 + 0 > 1000000 ? 1000000 : $5 + 0)
      if ($8 + 0 > 946684800) o = o ",\"last_unix\":" $8
      if (tl[$6]) o = o ",\"sev\":\"" $9 "\""
      r[NR] = o "}" }
    END {
      for (z = 1; z <= 4; z++) for (i = 1; i <= NR && n < 200; i++) {
        t = f[i]; w = u[i]
        if ((i in ok) || p[t] >= (tl[t] ? 40 : 60) || (z == 1 && t != "malware.detected") || (z == 2 && (pa[ar[i]] >= 20 || (w != "" && pw[w] >= 10))) || (z == 3 && w != "" && pw[w] >= 40)) continue
        ok[i] = 1; n++; p[t]++; pa[ar[i]]++; if (w != "") pw[w]++
      }
      for (i = 1; i <= NR; i++) { t = f[i]
        if (i in ok) print "RH-SCAN-V1 " id " " r[i]
        else if (tl[t] && p[t] == 40) print ar[i], "top_only" > cut
        else if (t != "malware.yara" || v[i] < 1000000) { capped = 1; print ar[i], "too_many" > cut } }      # not for one more rule of a file
      for (t in tot) if (tl[t] && tot[t] > 40) print t ": " tot[t] " noted, at most the 40 most serious are listed." > top
      e = ""; k = split(x, w2, " "); for (i = 1; i < k; i += 2) e = e ",\"" w2[i] "\":" w2[i + 1]
      printf "RH-SCAN-V1 %s {\"t\":\"end\",\"f\":%d,\"capped\":%s%s}\n", id, n, capped ? "true" : "false", e }' >"$SW/rep"
  tl=$(sort -u "$SW/tools" 2>/dev/null | tr '\n' ',' | sed 's/,$//')
  nc=$(wc -l <"$SW/found" | tr -d ' ')
  echo "Scan finished: $nc item(s) noted. What they mean is shown on the device's Security scan page."
  cat "$SW/top"
  printf 'RH-SCAN-V1 %s {"t":"head","v":1,"level":%s,"window_days":%s,"started_unix":%s,"baseline":"%s","tools":"%s"}\n' "$RID" "$LV" "$SC_WIN" "$SC_START" "$SC_BASE" "$tl"
  for a in $SC_AREAS; do
    awk -v a="$a" -v cur="$SC_CUR" -v id="$RID" '
      FILENAME == ARGV[1] { if ($1 == a) c = $2; next }
      $1 == a && !d { d = 1; s = $2; r = $3 } END { if (!d) { s = (a == cur) ? "partial" : "unavailable"; r = "timeout" }
      if (c && (s == "ok" || r ~ /^(odd_mount|cloud_files|large_files|mounts_skipped)$/)) { s = "partial"; r = c }
      printf "RH-SCAN-V1 %s {\"t\":\"cover\",\"a\":\"%s\",\"s\":\"%s\"%s}\n", id, a, s, (s == "ok" || r == "") ? "" : ",\"r\":\"" r "\"" }' "$SW/cut" "$SW/cover"
  done
  cat "$SW/rep"
}
sc_clean() { rm -rf "$SW" "$SC_TDIR/new" "$SC_DIR/trivy" "$SC_DIR/tmp"; rm -f "$SC_SEEN.tmp" "$D/work/probe.out" "$D/work/probe.raw"; sc_unmark "$D/work/probe.to"; }
t_scan() {
  RID=$1; LV=$(pv level); SC_TOOLS=$(pv tools)
  PR=""; SC_ROOT=0; SC_RGRP=0; SC_ENV=-i; SC_DONE=""; SC_CUR=""; SC_PP=""; SC_PW=""; SC_START=$(now); INV_J=""; INV_ERR=""
  SFW=/usr/libexec/ApplicationFirewall/socketfilterfw; LGLOG=/usr/bin/log; JCTL=journalctl; SYSTEMCTL=systemctl
  if [ "$TEST" = 1 ]; then
    PR=${RH_TEST_SCAN_ROOT:-$T/test-scan}; SC_ROOT=$(id -u); SC_RGRP=$(id -g); SC_ENV=""
    SFW=${RH_TEST_SOCKETFILTERFW:-socketfilterfw}; LGLOG=${RH_TEST_LOG_SHOW:-$LGLOG}
    JCTL=${RH_TEST_JOURNALCTL:-$JCTL}; SYSTEMCTL=${RH_TEST_SYSTEMCTL:-$T/test-no-systemctl}
  fi
  case $(uname -m) in x86_64|amd64) SC_ARCH=x86_64 ;; aarch64|arm64) SC_ARCH=arm64 ;; *) SC_ARCH=other ;; esac
  SC_NICE="nice -n 19"
  if [ "$OS" = macos ]; then if have taskpolicy; then SC_NICE="taskpolicy -d utility nice -n 19"; fi
  elif have ionice; then SC_NICE="nice -n 19 ionice -c 3"; fi
  # Who may own a log file: root and syslog (the group only reads).
  PS_UIDS="0 $SC_ROOT"; PS_GIDS=0; PS_DIRGIDS=""
  for iu in $(awk -F: '$1 == "syslog" { print $3 }' "$PR/etc/passwd" 2>/dev/null); do valid '^[0-9]{1,10}$' "$iu" && PS_UIDS="$PS_UIDS $iu"; done
  for iu in $(awk -F: '$1 == "syslog" { print $3 }' "$PR/etc/group" 2>/dev/null); do valid '^[0-9]{1,10}$' "$iu" && PS_DIRGIDS="$PS_DIRGIDS $iu"; done
  tz=$(date +%z 2>/dev/null); PS_TZOFF=0
  if valid '^[+-][0-9]{4}$' "${tz:-x}"; then
    hh=$(printf '%s' "$tz" | cut -c 2-3); mm=$(printf '%s' "$tz" | cut -c 4-5); PS_TZOFF=$(((1$hh - 100) * 3600 + (1$mm - 100) * 60))
    case $tz in -*) PS_TZOFF=$((-PS_TZOFF)) ;; esac
  fi
  # A find that does not know the mark: before macOS 14 iCloud had small ".icloud" files for what is
  # not here, which may be read. Only these two folders may hold dataless ones of other services: those of a
  # home in /Users, not a folder of that name that anybody can make in /Users/Shared or a temporary folder.
  SC_OK=""; SC_DL=""; SC_KEEP=""
  if [ "$OS" = macos ]; then
    sx=$(printf '%s' "$PR" | tr -c 'A-Za-z0-9/' .)      # (empty but in the tests)
    SC_DL="-flags +dataless"; if ! sc_sh find / -maxdepth 0 $SC_DL >/dev/null; then SC_DL="( ( -iregex $sx\\(/System/Volumes/Data\\)*/Users/[^/]*/Library/CloudStorage/.* -o -iregex $sx\\(/System/Volumes/Data\\)*/Users/[^/]*/Library/Mobile.Documents/.* ) ! -iregex $sx\\(/System/Volumes/Data\\)*/Users/Shared/[^/].* )"; fi
  fi
  SC_WHO=""; SC_D=""; SC_IT=30; [ "$TEST" = 1 ] && SC_IT=${RH_TEST_SCAN_ITEM:-30}
  SC_PRP=""; [ -z "$PR" ] || SC_PRP=$(cd -P "$PR" 2>/dev/null && /bin/pwd -P); PMAX=1048576; PCUT=""
  SW="$D/work/scan"; SC_DIR="$DIR/scan"; SC_TDIR="$DIR/tools"; SC_SEEN="$SC_DIR/seen"
  for f in "$SC_DIR" "$SC_TDIR"; do if [ -L "$f" ]; then rm -f "$f"; fi; mkdir -p "$f" && chmod 700 "$f"; done
  rm -rf "$RUNS"/*/work/scan      # also what a run that was killed left
  if ! mkdir -p "$SW/tmp"; then echo "failed: no room for the scan's work folder"; return 1; fi
  : >"$SW/found"; : >"$SW/cover"; : >"$SW/end"; : >"$SW/tools"
  # Stopped (the run's time limit): say what is known, then go.
  trap 'sc_clean' EXIT
  trap 'trap "" TERM; [ -z "$SC_PP" ] || sc_kill "$SC_PP"; [ -z "$SC_PW" ] || kill -s KILL "$SC_PW" 2>/dev/null; sc_seen; sc_report; sc_clean; exit 143' TERM INT HUP
  tl=$(cat "$D/timeout" 2>/dev/null); valid '^[0-9]{1,6}$' "${tl:-x}" || tl=900
  SC_END=$(($(date +%s) + tl - (tl > 300 ? 45 : tl / 5)))      # the rest is for the report
  SC_BASE=known
  if ! [ -s "$SC_SEEN" ]; then SC_BASE=new
  elif ! ps_trusted "$SC_SEEN"; then SC_BASE=new; rm -f "$SC_SEEN"; fi
  SC_PPL=0; if grep -qs ' base\.people ' "$SC_SEEN"; then SC_PPL=1; fi
  SC_AREAS="signin account persist config"
  [ "$LV" -ge 2 ] && SC_AREAS="$SC_AREAS malware harden"
  [ "$LV" -ge 3 ] && SC_AREAS="$SC_AREAS yara" && [ "$OS" = linux ] && SC_AREAS="$SC_AREAS vuln"
  echo "Security scan, level $LV. Nothing that is found is removed or changed."
  sc_users || : >"$SW/users"; [ -f "$SW/homes" ] || : >"$SW/homes"; INV_ERR=""
  echo "Checking sign-ins.";                       sc_part signin 420 sc_signin
  echo "Checking accounts.";                       sc_part account 120 sc_account
  echo "Checking what starts by itself.";          sc_part persist 300 sc_persist
  echo "Checking settings.";                       sc_part config 300 sc_config
  # last: it may use all the time that is left
  if [ "$LV" -ge 2 ]; then sc_part harden 900 sc_harden; fi
  if [ "$LV" -ge 3 ]; then
    if [ "$OS" = linux ]; then sc_part vuln 1800 sc_vuln; fi
    sc_part yara 3000 sc_yara
  fi
  if [ "$LV" -ge 2 ]; then sc_part malware 10800 sc_malware; fi
  if [ "$SC_BASE" = new ]; then echo "First scan: what is on this computer now was noted as known. Later scans report what is new."; fi
  sc_report
  return 0
}
exec_task() {
  valid "$RUN_RE" "$1" || exit 1
  load_conf || exit 1
  D="$RUNS/$1"; KV="$D/payload.kv"
  SECRET_IN=$(head -c 512 | tr -cd 'A-Za-z0-9+/=')   # the password (user.add only), base64, from stdin
  exec </dev/null
  cd "$D/work" 2>/dev/null || exit 1
  case $(kvget "$KV" task) in
    os.patch) t_os_patch ;;
    software.update) t_software_update ;;
    software.install) t_software_install ;;
    user.add) t_user_add ;;
    power.set) t_power_set ;;
    system.restart) t_restart ;;
    system.inventory) t_inventory ;;
    logs.errors) t_logs_errors ;;
    security.posture) t_posture "$1" ;;
    security.scan) t_scan "$1" ;;
    client.update|script) t_script ;;
    client.signed) t_client_signed "$1" ;;
    *) exit 1 ;;
  esac
}

main() {
  trap 'lock_drop' EXIT
  trap 'lock_drop; exit 143' TERM INT HUP
  case ${1:-} in
    run) cmd_run "${2:-}" ;;
    flush) cmd_flush ;;
    status) cmd_status ;;
    history) cmd_history ;;
    enable|disable|pause|resume|updates) cmd_set "$@" ;;
    _updates) read_level; su_report ;;        # tunnel.sh: what the agent line says
    _stop-update) cmd_stop_update ;;          # the enrollment script and uninstall.sh
    _exec) trap - EXIT TERM INT HUP; exec_task "${2:-}" ;;
    _lock-probe)   # tests only: take the lock, hold it while $T/lock-probe.hold exists (at most 60 s)
      [ "$TEST" = 1 ] || exit 2
      if lock_take; then
        echo HOLD; i=0
        while [ -e "$T/lock-probe.hold" ] && [ "$i" -lt 60 ]; do sleep 1; i=$((i + 1)); done
      else echo BUSY; fi ;;
    *) echo "usage: sh remotehound-tasks status | history | enable catalog|custom | disable | pause | resume | updates on|off" >&2; exit 2 ;;
  esac
}

main "$@"
RH_TASKS_EOF
}

# -----------------------------------------------------------------------------
#  remotehound-login - SSH sign-in with a passkey (ADR-0012, protocol section
#  13). Written verbatim, system installs only.
# -----------------------------------------------------------------------------
rh_write_login() {
  cat <<'RH_LOGIN_EOF'
#!/bin/sh
# RemoteHound passkey sign-in (written by the RemoteHound bootstrap; protocol
# section 13). Off unless root on this computer turns it on here:
#
#   sh remotehound-login enable <account> | disable | status
#
# While it is on, the RemoteHound server can open a terminal on this computer
# as that ONE account without its password: it signs a certificate that lasts a
# few minutes, after the person confirmed with a passkey. Whoever controls the
# RemoteHound server can do the same. The server cannot turn this on or choose
# the account; root and every other account with user ID 0 are refused.
#
# What "enable" does:
#   1. Asks this computer's SSH server (sshd -T) whether it would accept such a
#      sign-in. It never changes the SSH server's settings.
#   2. Gets a public key from the RemoteHound server, over a connection of its
#      own with this device's key and the pinned server key. Only the key itself
#      is taken from the server, and only if it is one plain ed25519 key.
#   3. Adds one line, built here, to the account's ~/.ssh/authorized_keys. It is
#      written AS that account, so a link in its home cannot redirect root.
# "disable" and uninstall.sh remove that line, and so does the tunnel when the
# server says this device was revoked. Only lines that end in
# remotehound:<device ID> or name it as principal are ever changed.
#
# login.conf: the account, its home, the device ID its line was made for, and
# whether the line for the server's current key is in place (RH_LOGIN_READY).
# tunnel.sh reports the account to the server only then.
set -u
umask 077
LC_ALL=C; export LC_ALL

SELF=$0
TEST=${RH_TEST_MODE:-0}
# A fixed PATH before any other command runs (see remotehound-tasks).
if [ "$TEST" != 1 ]; then PATH=/usr/sbin:/usr/bin:/sbin:/bin; fi
export PATH
DIR=${RH_DIR:-$(cd "$(dirname "$0")" && pwd)}
CONF="$DIR/device.conf"; LCONF="$DIR/login.conf"; ERRF="$DIR/.login_err"; LOCK="$DIR/.login_lock"
LIMIT=20; [ "$TEST" != 1 ] || LIMIT=${RH_TEST_LIMIT:-20}     # seconds for anything the account or the server could hold up
ACCOUNT_RE='^[A-Za-z_][A-Za-z0-9._-]{0,31}$'; DEVICE_RE='^dev_[a-z0-9]{6,40}$'
# One ed25519 public key and nothing else: the fixed header, then 32 bytes.
KEY_RE='^ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI[A-P][A-Za-z0-9+/]{42}$'
case $(uname -s) in Darwin) OS=macos ;; *) OS=linux ;; esac
if [ "$TEST" = 1 ] && [ -n "${RH_TEST_OS:-}" ]; then OS=$RH_TEST_OS; fi
RES=""; ACCOUNT=""; LDEV=""; LHOME=""; READY=0

have() { command -v "$1" >/dev/null 2>&1; }
clean() { printf '%s' "$1" | tr -cd '\040-\176' | cut -c "1-$2"; }
valid() {
  case $2 in *'
'*) return 1 ;; esac
  printf '%s\n' "$2" | grep -Eq "$1"
}
die() { printf 'remotehound-login: %s\n' "$*" >&2; exit 1; }

need_root() {
  if [ "$TEST" = 1 ] && [ "${RH_TEST_ROOT:-0}" = 1 ]; then return 0; fi
  [ "$(id -u)" -eq 0 ] || die "run this as root: sudo sh '$SELF' $(clean "$*" 80)"
  case $DIR in
    /etc/remotehound|"/Library/Application Support/RemoteHound") ;;
    *) [ "$TEST" = 1 ] || die "this needs a system-wide install (the enroll command with '| sudo sh')" ;;
  esac
}

# lock_steal FILE SEEN: one taker for a stale lock (v16), as remotehound-tasks'.
lock_gone() { case $1 in ''|*[!0-9]*) return 1 ;; esac; ! kill -0 "$1" 2>/dev/null; }
lock_steal() {
  ls_c="$1.claim.$2"; ls_d=0; ls_h=
  while :; do
    if ( set -C; echo "$$" >"$ls_c" ) 2>/dev/null; then
      ls_r=1
      if [ "$(cat "$1" 2>/dev/null)" = "$2" ] && lock_gone "$2"; then
        if { echo "$$" >"$1.new.$$" && mv -f "$1.new.$$" "$1"; } 2>/dev/null; then ls_r=0; fi
        rm -f "$1.new.$$"
      fi
      if [ "$(cat "$1" 2>/dev/null)" != "$2" ]; then
        while [ "$ls_d" -ge 0 ]; do rm -f "$ls_c"; ls_c=${ls_c%.*}; ls_d=$((ls_d - 1)); done
      fi
      return "$ls_r"
    fi
    ls_o=$(cat "$ls_c" 2>/dev/null) || return 1
    if [ -z "$ls_o" ] && [ -n "$(find "$ls_c" -prune -mmin +1 2>/dev/null)" ]; then ls_o=none
    elif ! lock_gone "$ls_o"; then return 1; fi
    ls_d=$((ls_d + 1))
    if [ "$ls_d" -gt 3 ]; then [ -z "$ls_h" ] && [ -n "$(find "$ls_c" -prune -mmin +5 2>/dev/null)" ] || return 1; rm -f "$1".claim.*; ls_h=1; ls_c="$1.claim.$2"; ls_d=0; continue; fi
    ls_c="$ls_c.$ls_o"
  done
}

# One at a time: two "enable" could leave the line for the older key. Taking
# the line out (force) goes on without the lock after longer than "enable" takes.
lock() {
  n=0; max=45; [ "$1" != force ] || max=130
  while ! ( set -C; echo "$$" >"$LOCK" ) 2>/dev/null; do
    n=$((n + 1)); o=$(cat "$LOCK" 2>/dev/null)
    case $o in
      ''|*[!0-9]*) n=$((n + max / 3)) ;;        # being written, or the disk is full
      *) if lock_gone "$o" && lock_steal "$LOCK" "$o"; then break; fi ;;
    esac
    if [ "$n" -ge "$max" ]; then
      [ "$1" != force ] || { rm -f "$LOCK"; break; }
      die "another remotehound-login is still running (if not, delete $LOCK)"
    fi
    sleep 1
  done
  [ "$(cat "$LOCK" 2>/dev/null)" != "$$" ] || rm -f "$LOCK".claim.*
  trap '[ "$(cat "$LOCK" 2>/dev/null)" != "$$" ] || rm -f "$LOCK"' EXIT
  trap 'exit 143' INT TERM HUP
}
lock_probe() { if (set -C; :>"$DIR/.probe_in") 2>/dev/null; then sleep 0.5 || sleep 1; rm -f "$DIR/.probe_in"; echo HOLD; else echo OVERLAP; fi; }   # tests

# bounded BYTES COMMAND... 3<INPUT: at most BYTES of its output; after LIMIT
# seconds it is killed. What root waits for (the shell and head) is killed
# whatever the account does; of the account's own processes, what is found.
killtree() {
  kt=$1; kq=$1; kn=0
  while [ -n "$kq" ] && [ "$kn" -lt 40 ]; do     # never a walk the account can make long
    kp=${kq%% *}; kq=${kq#"$kp"}; kq=${kq# }; kn=$((kn + 1))
    for kc in $(pgrep -P "$kp" 2>/dev/null | head -n 40); do kt="$kc $kt"; kq="$kq${kq:+ }$kc"; done
  done
  kill -s KILL -- "-$1" 2>/dev/null
  kill -s KILL $kt 2>/dev/null
}
bounded() {
  set -- sh -c 'm=$1; shift; "$@" | head -c "$m"' sh "$@"
  if have setsid; then set -- setsid "$@"; elif ! have pgrep; then return 1; fi
  "$@" <&3 3<&- 2>/dev/null & bp=$!
  ( exec 3<&-; sleep "$LIMIT"; killtree "$bp" ) </dev/null >/dev/null 2>&1 & bk=$!
  wait "$bp" 2>/dev/null
  kill -s KILL "$bk" 2>/dev/null; wait "$bk" 2>/dev/null
  return 0
}

# device.conf: parsed, never sourced; the same rules as tunnel.sh.
load_conf() {
  DEVICE_ID=""; SSH_HOST=""; SSH_PORT=""; KEYFILE=id_ed25519
  [ -r "$CONF" ] || return 1
  while IFS='=' read -r k v || [ -n "$k" ]; do
    case $k in
      RH_DEVICE_ID) DEVICE_ID=$v ;; RH_SSH_HOST) SSH_HOST=$v ;; RH_SSH_PORT) SSH_PORT=$v ;; RH_KEYFILE) KEYFILE=$v ;;
    esac
  done <"$CONF"
  valid "$DEVICE_RE" "$DEVICE_ID" || return 1
  valid '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$' "$SSH_HOST" || return 1
  valid '^[0-9]{1,5}$' "$SSH_PORT" || return 1
  case $KEYFILE in id_ed25519|id_rsa) ;; *) return 1 ;; esac
  HOSTKEYALG=$(awk 'NR == 1 { print $2 }' "$DIR/known_hosts" 2>/dev/null)
  case $HOSTKEYALG in ssh-ed25519|ssh-rsa) ;; *) return 1 ;; esac
  [ -r "$DIR/$KEYFILE" ]
}
need_conf() { load_conf || die "device.conf, the key or known_hosts in $DIR is missing or invalid"; }

# login.conf: ACCOUNT is "" when this is off.
read_login() {
  ACCOUNT=""; LDEV=""; LHOME=""; READY=0
  [ -r "$LCONF" ] || return 0
  while IFS='=' read -r k v || [ -n "$k" ]; do
    case $k in RH_LOGIN_ACCOUNT) ACCOUNT=$v ;; RH_LOGIN_HOME) LHOME=$v ;; RH_LOGIN_DEVICE) LDEV=$v ;; RH_LOGIN_READY) READY=$v ;; esac
  done <"$LCONF"
  if ! valid "$ACCOUNT_RE" "$ACCOUNT" || ! valid "$DEVICE_RE" "$LDEV"; then ACCOUNT=""; LDEV=""; READY=0; fi
  case $READY in 1) ;; *) READY=0 ;; esac
}
write_login() {   # ACCOUNT HOME DEVICE READY
  ACCOUNT=$1; LHOME=$2; LDEV=$3; READY=$4
  { printf 'RH_LOGIN_ACCOUNT=%s\nRH_LOGIN_HOME=%s\nRH_LOGIN_DEVICE=%s\nRH_LOGIN_READY=%s\n' "$@" >"$LCONF.tmp" \
    && chmod 600 "$LCONF.tmp" && mv -f "$LCONF.tmp" "$LCONF"; } 2>/dev/null
}

# The setup login (protocol 13.1): its own connection, never the tunnel.
ssh_login() {
  bounded 1024 sh -c 'e=$1; shift; ulimit -f 64; exec "$@" 2>"$e"' sh "$ERRF" \
    ssh -T -F /dev/null -i "$DIR/$KEYFILE" -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes \
    -o "HostKeyAlgorithms=$HOSTKEYALG" -o "UserKnownHostsFile=\"$DIR/known_hosts\"" -o GlobalKnownHostsFile=/dev/null \
    -o ConnectTimeout=15 -o ServerAliveInterval=15 -o ServerAliveCountMax=3 -o LogLevel=ERROR \
    -p "$SSH_PORT" "$DEVICE_ID+login@$SSH_HOST" "$@" 3</dev/null
}
# Why the last ssh_login gave no usable answer.
server_reason() {
  e=$(clean "$(head -n 1 "$ERRF" 2>/dev/null)" 300)
  case $e in
    "RemoteHound: "*) printf 'the server refused: %s' "${e#RemoteHound: }" ;;
    *'Permission denied'*) printf 'the server does not support it, or no longer accepts this device. Fix: update the RemoteHound server, or check that this device is enabled there' ;;
    *refused*|*'timed out'*|*resolve*|*unreachable*) printf 'the server could not be reached (%s). Fix: run the command again when this device is online in RemoteHound' "$e" ;;
    *) printf 'the server gave no usable answer%s. Fix: wait a minute and run the command again' "${e:+ ($e)}" ;;
  esac
}

account_home() {   # ACCOUNT
  if [ "$TEST" = 1 ] && [ -n "${RH_TEST_HOMES:-}" ]; then printf '%s' "$RH_TEST_HOMES/$1"; return 0; fi
  if [ "$OS" = macos ]; then   # a value with spaces is on the next line
    dscl . -read "/Users/$1" NFSHomeDirectory 2>/dev/null | awk '
      NR == 1 && sub(/^NFSHomeDirectory: /, "") { print; exit }
      NR == 2 { sub(/^ +/, ""); print; exit }'
  else getent passwd "$1" 2>/dev/null | cut -d: -f6; fi
}

# What runs as the account (never as root). Reads four lines: what to do
# (check | has | put | drop), the home folder, the mark at the end of our line,
# and the line itself (check: "strict" when sshd insists on private folders).
# Its last line of output is "ok", or the reason.
inner() {
  cat <<'RH_INNER_EOF'
set -u; umask 077
PATH=/usr/bin:/bin:/usr/sbin:/sbin; LC_ALL=C; export PATH LC_ALL
IFS= read -r op; IFS= read -r home; IFS= read -r tag; IFS= read -r line
no() { echo "$*"; exit 1; }
cd "$home" 2>/dev/null || no "its home folder $home cannot be opened"
f="$home/.ssh/authorized_keys"; n=0
while [ -L "$f" ]; do            # a linked file is changed where it really is
  t=$(readlink "$f"); case $t in /*) f=$t ;; *) f="$(dirname "$f")/$t" ;; esac
  n=$((n + 1)); [ "$n" -lt 9 ] || no "$home/.ssh/authorized_keys is a link that leads nowhere"
done
if [ -e "$f" ] && [ ! -f "$f" ]; then no "$f is not a file"; fi
d=$(dirname "$f")
own='($NF == tag || index($0, "principals=\"" substr(tag, 13) "\"")) && $1 !~ /^#/'
ours() {   # 0 yes, 1 no, else it cannot tell
  if [ ! -e "$f" ]; then      # not there, unless a folder is closed or a link leads to something not mounted
    [ "$n" = 0 ] && [ ! -L "$d" ] && [ ! -e "$d" ] && return 1
    [ "$n" = 0 ] && [ -d "$d" ] && [ -x "$d" ] && return 1
    return 2
  fi
  cat "$f" >/dev/null || return 2      # busybox awk says 1 for "cannot read"
  awk -v tag="$tag" "$own"' { n = 1 } END { exit !n }' "$f"
}
new() {
  if [ -e "$f" ]; then cat "$f" >/dev/null && awk -v tag="$tag" "!($own)" "$f" || return 1; fi
  if [ "$op" = put ]; then printf '%s\n' "$line"; fi
}
case $op in
  has) ours; case $? in 0) echo ok ;; 1) echo "the line is missing from $f" ;; *) echo "it cannot read $f" ;; esac ;;
  check)
    for p in "$home" "$home/.ssh" "$f"; do
      [ "$line" = strict ] && [ -e "$p" ] || continue
      case $(ls -ldL "$p" | cut -c6,9) in *w*) no "other accounts can change $p, so the SSH server ignores the keys in it. Fix, signed in as $(id -un): chmod go-w '$p'" ;; esac
    done
    if [ -d "$d" ]; then [ -w "$d" ] || no "it cannot write to $d"
    else [ -w "$home" ] || no "it cannot write to $home"; fi
    if [ -f "$f" ] && [ ! -r "$f" ]; then no "it cannot read $f"; fi
    echo ok ;;
  put|drop)
    if [ "$op" = drop ]; then ours; case $? in 0) ;; 1) echo ok; exit 0 ;; *) no "it cannot read $f" ;; esac; fi
    [ -d "$d" ] || mkdir "$d" || no "it cannot create $d"
    t=$(mktemp "$d/.authorized_keys.XXXXXX") || no "it cannot write to $d"
    trap 'rm -f "$t"' EXIT
    new >"$t" || no "it cannot read $f or write to $d"
    # A full disk can cut the copy short without an error (busybox awk).
    [ "$(new | cksum)" = "$(cksum <"$t")" ] || no "it cannot write to $d (is the disk full?)"
    mv -f "$t" "$f" || no "it cannot replace $f"
    if command -v restorecon >/dev/null 2>&1; then restorecon "$d" "$f" >/dev/null 2>&1; fi
    if [ "$op" = put ]; then grep -qxF -- "$line" "$f" || no "the line is not in $f after writing it"; fi
    echo ok ;;
esac
RH_INNER_EOF
}
INNER=$(inner)

# account_do WHAT MARK LINE: runs INNER as $A with home $H; 0 and RES=ok, or RES
# = the reason. It gets none of root's environment, which the account could read.
account_do() {
  if [ "$TEST" = 1 ]; then set -- "$@" /bin/sh -c "${RH_TEST_INNER:-$INNER}"
  elif [ "$OS" = macos ]; then set -- "$@" sudo -u "$A" /bin/sh -c "$INNER"
  elif have runuser; then set -- "$@" runuser -u "$A" -- /bin/sh -c "$INNER"
  else set -- "$@" su -s /bin/sh "$A" -c "$INNER"; fi
  RES=$(cd / && printf '%s\n%s\n%s\n%s\n' "$1" "$H" "$2" "$3" | {
    exec 3<&0; shift 3; bounded 2000 env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C "$@"; } | tail -n 1)
  RES=$(clean "$RES" 400)
  [ "$RES" = ok ] && return 0
  [ -n "$RES" ] || RES="nothing could be run as $A, or it took too long"
  return 1
}

# find_account ACCOUNT: sets A and H, or WHY. Never an account with user ID 0.
find_account() {
  A=$1; H=""; WHY=""
  if ! valid "$ACCOUNT_RE" "$A"; then WHY="'$(clean "$A" 40)' is not an account name this can be used for"; return 1; fi
  u=$(id -u "$A" 2>/dev/null) || u=""
  case $u in ''|*[!0-9]*) WHY="there is no account '$A' on this computer"; return 1 ;; esac
  if [ "$A" = root ] || [ "$u" -eq 0 ]; then WHY="$A has user ID 0: choose an ordinary account (sudo still works there, with its password)"; return 1; fi
  if [ "$(id -un "$A" 2>/dev/null)" != "$A" ]; then WHY="'$A' is another name for the account '$(clean "$(id -un "$A" 2>/dev/null)" 40)': use that one"; return 1; fi
  H=$(account_home "$A")
  case $H in /?*) ;; *) WHY="the home folder of $A is not known"; return 1 ;; esac
  valid '^[^[:cntrl:]]+$' "$H" || { WHY="the home folder of $A has an unusable name"; return 1; }
}

# ---- would this computer's sshd accept it? ---------------------------------------
cfg() { printf '%s\n' "$SC" | awk -v k="$1" 'tolower($1) == k { sub(/^[^ ]+ */, ""); print; exit }'; }
allows() {   # LIST NAME: an empty list or one with patterns says nothing
  case $1 in ''|*'*'*|[+^-]*) return 0 ;; esac
  case ",$1," in *",$2,"*) return 0 ;; esac
  return 1
}
unfit() { die "the SSH server $1, so this cannot work. Its settings were not changed"; }
# shellcheck disable=SC2194,SC2254
listed() {   # KEY NAMES: 0 when a pattern in sshd's list KEY fits one, 2 when there is no such list
  l=$(printf '%s\n' "$SC" | awk -v k="$1" 'tolower($1) == k { $1 = ""; gsub(/\\/, "&&"); print }')   # DOMAIN\group
  [ -n "$l" ] || return 2
  set -f; lr=1
  for p in $l; do
    case $1:$p in *users:*@*)      # user@address
      h=${p##*@}; p=${p%@*}
      case $h in 127.*/*|::1/*|0.0.0.0/0|::/0) h='*' ;; esac
      case $a in $h) ;; *) case localhost in $h) ;; *) continue ;; esac ;; esac ;;
    esac
    for x in $2; do case $x in $p) lr=0 ;; esac; done
  done
  set +f; return "$lr"
}
check_sshd() {   # for $A, $H
  SSHD=$(command -v sshd) || die "no OpenSSH server (sshd) was found on this computer"
  v=$("$SSHD" -V 2>&1 </dev/null | sed -n 's/.*OpenSSH_\([0-9][0-9]*\)\.\([0-9][0-9]*\).*/\1 \2/p' | head -n 1)
  if [ -n "$v" ] && { [ "${v% *}" -lt 7 ] || { [ "${v% *}" -eq 7 ] && [ "${v#* }" -lt 2 ]; }; }; then
    die "this computer's OpenSSH is too old (${v% *}.${v#* }; 7.2 or newer is needed)"
  fi
  for a in 127.0.0.1 ::1; do             # where the tunnel's connections come from
    if ! SC=$("$SSHD" -T -C "user=$A,host=localhost,addr=$a" 2>"$ERRF" </dev/null); then
      # sshd makes this folder itself when it starts; with socket activation it may not have yet.
      if grep -q 'Missing privilege separation directory: /run/sshd' "$ERRF" && mkdir -m 755 /run/sshd 2>/dev/null; then
        SC=$("$SSHD" -T -C "user=$A,host=localhost,addr=$a" 2>"$ERRF" </dev/null) || SC=""
      else SC=""; fi
    fi
    if [ -z "$SC" ]; then
      e=$(clean "$(tail -n 1 "$ERRF")" 200)
      case $e in *hostkeys*) die "the SSH server has not been set up yet. Fix: turn it on (macOS: Sharing settings > Remote Login), then run this again" ;; esac
      die "could not read the SSH server's settings (sshd -T): ${e:-no answer}"
    fi
    [ "$(cfg pubkeyauthentication)" != no ] || unfit "does not accept keys for $A (PubkeyAuthentication no)"
    m=$(cfg authenticationmethods)
    case " ${m:-any} " in *' any '*|*' publickey '*) ;; *) unfit "asks $A for more than a key (AuthenticationMethods $(clean "$m" 80))" ;; esac
    found=0
    set -f
    for p in $(cfg authorizedkeysfile); do
      p=$(printf '%s' "$p" | awk -v h="$H" -v u="$A" '{
        out = ""
        while ((i = index($0, "%")) > 0) {
          c = substr($0, i + 1, 1); out = out substr($0, 1, i - 1) (c == "h" ? h : c == "u" ? u : c == "%" ? "%" : "%" c); $0 = substr($0, i + 2)
        }
        print out $0 }')
      case $p in /*) ;; *) p="$H/$p" ;; esac
      [ "$p" = "$H/.ssh/authorized_keys" ] && found=1
    done
    set +f
    [ "$found" = 1 ] || unfit "does not read $H/.ssh/authorized_keys (AuthorizedKeysFile $(clean "$(cfg authorizedkeysfile)" 120))"
    k=$(cfg pubkeyacceptedalgorithms); [ -n "$k" ] || k=$(cfg pubkeyacceptedkeytypes)
    if ! allows "$k" ssh-ed25519-cert-v01@openssh.com || ! allows "$(cfg casignaturealgorithms)" ssh-ed25519; then
      unfit "does not accept ed25519 certificates (a FIPS or other crypto policy?)"
    fi
    for k in denyusers denygroups allowusers allowgroups; do
      case $k in *users) x=$A ;; *) x=$(id -Gn "$A" 2>/dev/null) ;; esac
      listed "$k" "$x"; case $k:$? in deny*:0|allow*:1) unfit "does not let $A sign in ($k)" ;; esac
    done
  done
  # A Mac's Remote Login can be limited to some people.
  if [ "$OS" = macos ] && dseditgroup -o read com.apple.access_ssh >/dev/null 2>&1 \
     && ! dseditgroup -o checkmember -m "$A" com.apple.access_ssh >/dev/null 2>&1; then
    die "Remote Login on this Mac does not allow $A. Fix: Sharing settings > Remote Login > Allow access for, add $A, then run this again"
  fi
}

reconnect() {
  if [ "$TEST" = 1 ]; then echo "(test mode) would reconnect the tunnel"; return 0; fi
  tp=$(cat "$DIR/tunnel.pid" 2>/dev/null || :)
  case $tp in ''|*[!0-9]*) echo "RemoteHound sees the change the next time the tunnel connects."; return 0 ;; esac
  echo "The tunnel reconnects now. RemoteHound sees the change once it is back: usually in"
  echo "seconds, up to a few minutes after several changes in a row."
  pkill -P "$tp" -x ssh 2>/dev/null || :
}

# drop_line: removes our line from the account login.conf names. 0 when it is
# not there (any more), else 1 and says what to delete by hand.
drop_line() {
  if ! id -u "$ACCOUNT" >/dev/null 2>&1; then
    [ -d "$LHOME" ] || { echo "The account $ACCOUNT and its home are gone, so there was nothing to remove."; return 0; }
    WHY="the account cannot be looked up now, but its home $LHOME is there (if it was deleted, delete $LCONF too)"
  elif find_account "$ACCOUNT"; then
    account_do drop "remotehound:$LDEV" "" && return 0
    WHY=$RES
  fi
  echo "Could not remove RemoteHound's line for $ACCOUNT: $WHY." >&2
  echo "Delete it by hand: in $ACCOUNT's .ssh/authorized_keys, the line ending in remotehound:$LDEV" >&2
  return 1
}

# ---- commands --------------------------------------------------------------------
# not_on WHY: "enable" failed, so nothing stays trusted: an earlier line goes too.
not_on() {
  rm -f "$ERRF"
  if drop_line; then rm -f "$LCONF"; fi
  if [ "$was" = 1 ]; then reconnect; fi
  die "passkey sign-in is not on: $1"
}
cmd_enable() {
  need_root enable "$1"; need_conf
  lock enable
  find_account "$1" || die "$WHY"
  check_sshd
  strict=strict; [ "$(cfg strictmodes)" != no ] || strict=""
  account_do check "remotehound:$DEVICE_ID" "$strict" || die "$A cannot be used: $RES"
  read_login
  was=$READY
  if [ -n "$ACCOUNT" ] && { [ "$ACCOUNT" != "$A" ] || [ "$LDEV" != "$DEVICE_ID" ]; }; then
    new=$A
    drop_line || die "nothing else was changed"
    find_account "$new" || die "$WHY"
  fi
  # From here until the new line is written the tunnel must not say "ready": the
  # server may already have replaced its key when an answer gets lost.
  write_login "$A" "$H" "$DEVICE_ID" 0 || die "could not write $LCONF"
  key=$(ssh_login login-ca v1 enable "$A")
  if ! valid "$KEY_RE" "$key"; then
    why=$(server_reason)
    [ -z "$key" ] || why="the server's answer is not a plain ed25519 key"
    not_on "$why"
  fi
  line="cert-authority,restrict,pty,from=\"127.0.0.1,::1\",principals=\"$DEVICE_ID\" $key remotehound:$DEVICE_ID"
  if ! account_do put "remotehound:$DEVICE_ID" "$line"; then
    why=$RES
    ssh_login login-ca v1 disable >/dev/null
    not_on "as $A, $why"
  fi
  rm -f "$ERRF"
  write_login "$A" "$H" "$DEVICE_ID" 1 || not_on "could not write $LCONF"
  echo "Passkey sign-in is on for $A."
  echo "RemoteHound admins can open a terminal on this computer as $A after confirming"
  echo "with a passkey, without $A's password. To turn it off:"
  echo "  sudo sh '$SELF' disable"
  reconnect
}

cmd_disable() {
  need_root disable
  lock force
  read_login
  rc=0
  if [ -n "$ACCOUNT" ]; then
    write_login "$ACCOUNT" "$LHOME" "$LDEV" 0 || :
    if drop_line; then rm -f "$LCONF"; else rc=1; fi
  fi
  why=""
  if ! load_conf; then why="device.conf, the key or known_hosts in $DIR is missing or invalid"
  elif [ "$(ssh_login login-ca v1 disable)" != ok ]; then why=$(server_reason); fi
  if [ -n "$why" ] && [ -n "$ACCOUNT" ]; then
    echo "The server was not told: $why."
    [ "$rc" = 1 ] || echo "That changes nothing here: without the line, nobody can sign in this way."
  fi
  rm -f "$ERRF"
  if [ "$rc" = 0 ]; then echo "Passkey sign-in is off on this computer."; fi
  if [ -n "$ACCOUNT" ]; then reconnect; fi
  return "$rc"
}

cmd_status() {
  need_root status
  read_login
  if [ -z "$ACCOUNT" ]; then
    echo "Passkey sign-in: off"
    echo "To turn it on:  sudo sh '$SELF' enable <account>"
    return 0
  fi
  if ! load_conf || [ "$LDEV" != "$DEVICE_ID" ]; then READY=0; fi
  if ! find_account "$ACCOUNT"; then echo "Passkey sign-in: not working for $ACCOUNT ($WHY)"
  elif [ "$READY" != 1 ]; then echo "Passkey sign-in: not finished for $ACCOUNT. Run 'enable $ACCOUNT' again, or 'disable'."
  elif ! account_do has "remotehound:$LDEV" ""; then echo "Passkey sign-in: not working for $ACCOUNT ($RES). Run 'enable $ACCOUNT' again."
  else echo "Passkey sign-in: on for $ACCOUNT"; fi
  echo "To turn it off:  sudo sh '$SELF' disable"
}

# Used by uninstall.sh, by tunnel.sh when this device was revoked, and by the
# bootstrap when it is enrolled again as another device.
cmd_forget() {
  need_root _forget
  lock force
  read_login
  if [ -n "$ACCOUNT" ]; then
    write_login "$ACCOUNT" "$LHOME" "$LDEV" 0 || :
    drop_line || return 1
    echo "Passkey sign-in for $ACCOUNT was removed."
  fi
  rm -f "$LCONF"
}

main() {
  case ${1:-}:$# in
    enable:2) cmd_enable "$2" ;;
    disable:1) cmd_disable ;;
    status:1) cmd_status ;;
    _forget:1) cmd_forget ;;
    _check:1) need_root _check; read_login; [ "$READY" = 1 ] && find_account "$ACCOUNT" && account_do has "remotehound:$LDEV" "" ;;   # tunnel.sh, before it says login=
    _lock-probe:1) [ "$TEST" = 1 ] || exit 2; lock enable; lock_probe ;;   # tests only
    *) echo "usage: sh remotehound-login enable <account> | disable | status" >&2; exit 2 ;;
  esac
}

main "$@"
RH_LOGIN_EOF
}

# =============================================================================
#  remotehound-services - more services, added by root here (ADR-0020, protocol
#  section 14). Written verbatim, system installs only.
# -----------------------------------------------------------------------------
rh_write_services() {
  cat <<'RH_SERVICES_EOF'
#!/bin/sh
# RemoteHound: more services (written by the RemoteHound bootstrap; protocol
# section 14). Besides SSH, Screen Sharing / VNC and RDP on this computer, root
# can let RemoteHound reach up to 16 more: another port here, or a machine on
# this computer's own network. Nothing is reachable until a person approves it
# in the RemoteHound console; the server can never add one or change where it
# leads.
#
#   sh remotehound-services add <ssh|rdp|vnc|http|https> <host>:<port> [--public]
#   sh remotehound-services public <identity> on|off
#   sh remotehound-services remove <identity>
#   sh remotehound-services list
#
# --public (http and https only): root allows public links for this web page,
# links anyone can open without signing in. Without it the console can never
# make one; "public <identity> off" withdraws it, which ends every public link
# of that service at once.
#
# <host> is localhost, a private IPv4 address (10.x, 172.16-31.x, 192.168.x,
# 169.254.x) or a name that resolves here only to such addresses. Public
# addresses and IPv6 are refused, so this computer never becomes a way into the
# internet. Web pages (http, https) are never at 169.254.x: link-local
# addresses include cloud metadata (169.254.169.254). services.conf holds one line per service: <identity> <kind> <host> <port>,
# then "public <identity>" for each web page that allows public links (clients before v15 skip those lines).
set -u
umask 077
LC_ALL=C; export LC_ALL

SELF=$0
TEST=${RH_TEST_MODE:-0}
# A fixed PATH before any other command runs (see remotehound-tasks).
if [ "$TEST" != 1 ]; then PATH=/usr/sbin:/usr/bin:/sbin:/bin; fi
export PATH
DIR=${RH_DIR:-$(cd "$(dirname "$0")" && pwd)}
SCONF="$DIR/services.conf"; LOCK="$DIR/.services_lock"
MAX=16
NAME_RE='^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$'
case $(uname -s) in Darwin) OS=macos ;; *) OS=linux ;; esac
if [ "$TEST" = 1 ] && [ -n "${RH_TEST_OS:-}" ]; then OS=$RH_TEST_OS; fi

clean() { printf '%s' "$1" | tr -cd '\040-\176' | cut -c "1-$2"; }
valid() {
  case $2 in *'
'*) return 1 ;; esac
  printf '%s\n' "$2" | grep -Eq "$1"
}
die() { printf 'remotehound-services: %s\n' "$*" >&2; exit 1; }

need_root() {
  if [ "$TEST" = 1 ] && [ "${RH_TEST_ROOT:-0}" = 1 ]; then
    [ "${RH_TEST_SCOPE:-system}" = system ] || die "this needs a system-wide install (the enroll command with '| sudo sh')"
    return 0
  fi
  [ "$(id -u)" -eq 0 ] || die "run this as root: sudo sh '$SELF' $(clean "$*" 80)"
  case $DIR in
    /etc/remotehound|"/Library/Application Support/RemoteHound") ;;
    *) die "this needs a system-wide install (the enroll command with '| sudo sh')" ;;
  esac
}

# lock_steal FILE SEEN: one taker for a stale lock (v16), as remotehound-tasks'.
lock_gone() { case $1 in ''|*[!0-9]*) return 1 ;; esac; ! kill -0 "$1" 2>/dev/null; }
lock_steal() {
  ls_c="$1.claim.$2"; ls_d=0; ls_h=
  while :; do
    if ( set -C; echo "$$" >"$ls_c" ) 2>/dev/null; then
      ls_r=1
      if [ "$(cat "$1" 2>/dev/null)" = "$2" ] && lock_gone "$2"; then
        if { echo "$$" >"$1.new.$$" && mv -f "$1.new.$$" "$1"; } 2>/dev/null; then ls_r=0; fi
        rm -f "$1.new.$$"
      fi
      if [ "$(cat "$1" 2>/dev/null)" != "$2" ]; then
        while [ "$ls_d" -ge 0 ]; do rm -f "$ls_c"; ls_c=${ls_c%.*}; ls_d=$((ls_d - 1)); done
      fi
      return "$ls_r"
    fi
    ls_o=$(cat "$ls_c" 2>/dev/null) || return 1
    if [ -z "$ls_o" ] && [ -n "$(find "$ls_c" -prune -mmin +1 2>/dev/null)" ]; then ls_o=none
    elif ! lock_gone "$ls_o"; then return 1; fi
    ls_d=$((ls_d + 1))
    if [ "$ls_d" -gt 3 ]; then [ -z "$ls_h" ] && [ -n "$(find "$ls_c" -prune -mmin +5 2>/dev/null)" ] || return 1; rm -f "$1".claim.*; ls_h=1; ls_c="$1.claim.$2"; ls_d=0; continue; fi
    ls_c="$ls_c.$ls_o"
  done
}

# One change at a time: two "add" could take the same identity.
lock() {
  n=0
  while ! ( set -C; echo "$$" >"$LOCK" ) 2>/dev/null; do
    n=$((n + 1)); o=$(cat "$LOCK" 2>/dev/null)
    case $o in
      ''|*[!0-9]*) n=$((n + 5)) ;;
      *) if lock_gone "$o" && lock_steal "$LOCK" "$o"; then break; fi ;;
    esac
    [ "$n" -lt 15 ] || die "another remotehound-services is still running (if not, delete $LOCK)"
    sleep 1
  done
  [ "$(cat "$LOCK" 2>/dev/null)" != "$$" ] || rm -f "$LOCK".claim.*
  trap '[ "$(cat "$LOCK" 2>/dev/null)" != "$$" ] || rm -f "$LOCK"' EXIT
  trap 'exit 143' INT TERM HUP
}
lock_probe() { if (set -C; :>"$DIR/.probe_in") 2>/dev/null; then sleep 0.5 || sleep 1; rm -f "$DIR/.probe_in"; echo HOLD; else echo OVERLAP; fi; }   # tests

v4() {     # v4 ADDR: 0 a private IPv4 address, 2 loopback, 1 anything else
  case $1 in ''|*[!0-9.]*|.*|*.|*..*) return 1 ;; esac
  o=$IFS; IFS=.; set -- $1; IFS=$o
  [ $# = 4 ] || return 1
  for q in "$@"; do case $q in 0) ;; 0*|????*) return 1 ;; esac; [ "$q" -le 255 ] || return 1; done
  case $1 in
    127) return 2 ;;
    10) return 0 ;;
    172) [ "$2" -ge 16 ] && [ "$2" -le 31 ] && return 0 ;;
    192) [ "$2" = 168 ] && return 0 ;;
    169) [ "$2" = 254 ] && return 0 ;;
  esac
  return 1
}
shape() {  # shape HOST: a target services.conf may hold (no lookup)
  [ "$1" = localhost ] && return 0
  case $1 in *[!0-9.]*) ;; *) v4 "$1"; return $? ;; esac
  [ "${#1}" -le 63 ] && valid "$NAME_RE" "$1"
}
# addrs NAME: the IPv4 addresses NAME resolves to here, one per line.
addrs() {
  if [ "$OS" = macos ]; then dscacheutil -q host -a name "$1" 2>/dev/null | sed -n 's/^ip_address: *//p'
  else getent ahostsv4 "$1" 2>/dev/null | awk '{ print $1 }'; fi
}
# target HOST [web]: sets HOST to what services.conf holds, or stops with the reason.
# web (http, https): 169.254.x is refused, also as one of a name's addresses.
LINKLOCAL="web pages cannot be reached at 169.254.x (link-local addresses include cloud metadata)"
target() {
  HOST=$1
  case $HOST in *:*|*'['*|*']'*) die "IPv6 targets are not offered in this version: use an IPv4 address or a name" ;; esac
  if [ "$HOST" = localhost ]; then return 0; fi
  case $HOST in
    *[!0-9.]*) ;;
    *) v4 "$HOST"; r=$?
       case $r in
         0) case $HOST in 169.254.*) [ "${2:-}" != web ] || die "$LINKLOCAL" ;; esac; return 0 ;;
         2) HOST=localhost; return 0 ;;
         *) die "$(clean "$HOST" 64) is not a private IPv4 address (10.x, 172.16-31.x, 192.168.x, 169.254.x or 127.x)" ;;
       esac ;;
  esac
  [ "${#HOST}" -le 63 ] && valid "$NAME_RE" "$HOST" || die "'$(clean "$HOST" 64)' is not a host name or IPv4 address this accepts"
  case .$HOST in *.0[xX]*) die "'$(clean "$HOST" 64)' is not a host name or IPv4 address this accepts" ;; esac   # 0x… is read as a number
  found=0
  for a in $(addrs "$HOST" | sort -u | head -n 32); do
    v4 "$a"; r=$?
    [ "$r" != 1 ] || die "$HOST resolves to $(clean "$a" 40), which is not on this computer's own network"
    case $a in 169.254.*) [ "${2:-}" != web ] || die "$HOST resolves to $a: $LINKLOCAL" ;; esac
    found=1
  done
  [ "$found" = 1 ] || die "$HOST does not resolve to an IPv4 address on this computer"
}

# The entries of services.conf that are valid, as "<identity> <kind> <host> <port>".
entries() {
  [ -r "$SCONF" ] || return 0
  while read -r ei ek eh ep ex || [ -n "$ei" ]; do
    [ -n "$ei" ] && [ -z "$ex" ] || continue
    valid '^1[0-9]{4}$' "$ei" && [ "$ei" -le 10999 ] && valid '^(ssh|rdp|vnc|http|https)$' "$ek" && valid '^[0-9]{1,5}$' "$ep" \
      && [ "$ep" -ge 1 ] && [ "$ep" -le 65535 ] && shape "$eh" || continue
    printf '%s %s %s %s\n' "$ei" "$ek" "$eh" "$ep"
  done <"$SCONF"
}
# The identities of the web pages (http, https) root allowed public links for,
# one per line: the "public <identity>" lines that name such an entry.
pubs() {
  [ -r "$SCONF" ] || return 0
  pe=$(entries)
  while read -r pk pi px || [ -n "$pk" ]; do
    [ "$pk" = public ] && [ -z "$px" ] && valid '^1[0-9]{4}$' "$pi" || continue
    printf '%s\n' "$pe" | grep -Eq "^$pi https? " && printf '%s\n' "$pi"
  done <"$SCONF" | awk '!seen[$0]++'
}
ispub() { case " $(pubs | tr '\n' ' ') " in *" $1 "*) return 0 ;; esac; return 1; }
save() {   # save FILE: services.conf becomes FILE (600)
  chmod 600 "$1" && mv -f "$1" "$SCONF" || die "could not write $SCONF"
}
# write ENTRIES PUBLIC: services.conf becomes the entry lines ENTRIES, then a
# line "public <identity>" for each identity in PUBLIC.
write() {
  { [ -z "$1" ] || printf '%s\n' "$1"; for wp in $2; do printf 'public %s\n' "$wp"; done; } >"$SCONF.tmp" || die "could not write $SCONF"
  save "$SCONF.tmp"
}
NOTWEB="public links are only for web pages (http, https)"

reconnect() {
  if [ "$TEST" = 1 ]; then echo "(test mode) would reconnect the tunnel"; return 0; fi
  tp=$(cat "$DIR/tunnel.pid" 2>/dev/null || :)
  case $tp in ''|*[!0-9]*) echo "RemoteHound sees the change the next time the tunnel connects."; return 0 ;; esac
  if pkill -P "$tp" -x ssh 2>/dev/null; then echo "The tunnel reconnects now, so RemoteHound sees the change in a few seconds."
  else echo "RemoteHound sees the change the next time the tunnel connects."; fi
}

cmd_add() {   # cmd_add KIND TARGET PUBLIC(0|1)
  if [ "$3" = 1 ]; then need_root add "$1" "$2" --public; else need_root add "$1" "$2"; fi
  valid '^(ssh|rdp|vnc|http|https)$' "$1" || die "the kind is ssh, rdp, vnc, http or https, not '$(clean "$1" 20)'"
  case $1:$3 in ssh:1|rdp:1|vnc:1) die "$NOTWEB, not $1: add it without --public" ;; esac
  case $2 in *:*) ;; *) die "give the target as <host>:<port>, for example 192.168.1.20:3389" ;; esac
  port=${2##*:}; h=${2%:*}
  valid '^[1-9][0-9]{0,4}$' "$port" && [ "$port" -le 65535 ] || die "the port must be a number from 1 to 65535"
  case $1 in http|https) target "$h" web ;; *) target "$h" ;; esac
  lock
  ids=" "; n=0
  for l in $(entries | awk '{ print $1 "|" $2 "|" $3 "|" $4 }'); do
    ids="$ids${l%%|*} "; n=$((n + 1))
    [ "${l#*|}" != "$1|$HOST|$port" ] || die "$1 to $HOST:$port is already service ${l%%|*}"
  done
  [ "$n" -lt "$MAX" ] || die "there are already $MAX services; remove one first"
  id=10000
  while case $ids in *" $id "*) true ;; *) false ;; esac; do id=$((id + 1)); done
  p=$(pubs)
  if [ "$3" = 1 ]; then p="$p $id"; fi
  write "$(entries; printf '%s %s %s %s\n' "$id" "$1" "$HOST" "$port")" "$p"
  echo "Added service $id: $1 to $HOST:$port."
  echo "It is waiting for approval in the RemoteHound console; nothing can reach it until then."
  if [ "$3" = 1 ]; then echo "Public links are allowed for it: once approved, the console may share it with a link that needs no sign-in (an admin must turn public links on too)."; fi
  reconnect
}

cmd_public() {   # cmd_public IDENTITY on|off
  need_root public "$1" "$2"
  valid '^1[0-9]{4}$' "$1" || die "give the identity of a service (see 'list')"
  lock
  k=$(entries | awk -v i="$1" '$1 == i { print $2; exit }')
  [ -n "$k" ] || die "there is no service $1 (see 'list')"
  case $k in http|https) ;; *) die "$NOTWEB; service $1 is $k" ;; esac
  p=$(pubs)
  if [ "$2" = on ]; then
    if ispub "$1"; then echo "Service $1 already allows public links."; return 0; fi
    write "$(entries)" "$p $1"
    echo "Service $1 now allows public links: the console may share it with a link that needs no sign-in (an admin must turn public links on too)."
  else
    ispub "$1" || { echo "Service $1 already does not allow public links."; return 0; }
    write "$(entries)" "$(printf '%s\n' "$p" | grep -vx "$1")"
    echo "Service $1 no longer allows public links: every public link to it ends once the tunnel reconnects."
  fi
  reconnect
}

cmd_remove() {
  need_root remove "$1"
  valid '^1[0-9]{4}$' "$1" || die "give the identity of a service (see 'list')"
  lock
  entries | grep -q "^$1 " || die "there is no service $1 (see 'list')"
  write "$(entries | grep -v "^$1 ")" "$(pubs | grep -vx "$1")"
  echo "Removed service $1."
  reconnect
}

cmd_list() {
  if [ -e "$SCONF" ] && [ ! -r "$SCONF" ]; then die "cannot read $SCONF: run this with sudo"; fi
  if [ -z "$(entries)" ]; then echo "No more services. To add one:  sudo sh '$SELF' add <ssh|rdp|vnc|http|https> <host>:<port> [--public]"; return 0; fi
  lp=" $(pubs | tr '\n' ' ') "
  printf '%-9s %-5s %s\n' IDENTITY KIND TARGET
  entries | while read -r i k h p; do
    case $lp in *" $i "*) printf '%-9s %-5s %s   (public links allowed)\n' "$i" "$k" "$h:$p" ;;
      *) printf '%-9s %-5s %s\n' "$i" "$k" "$h:$p" ;; esac
  done
}

usage() {
  echo "usage: sh remotehound-services add <ssh|rdp|vnc|http|https> <host>:<port> [--public] | public <identity> on|off | remove <identity> | list" >&2
  exit 2
}

main() {
  case ${1:-} in
    add)
      shift; ap=0; a1=""; a2=""; an=0
      for x in "$@"; do
        case $x in
          --public) [ "$ap" = 0 ] || usage; ap=1 ;;
          *) an=$((an + 1)); case $an in 1) a1=$x ;; 2) a2=$x ;; esac ;;
        esac
      done
      [ "$an" = 2 ] || usage
      cmd_add "$a1" "$a2" "$ap" ;;
    public) [ $# = 3 ] || usage; case $3 in on|off) ;; *) usage ;; esac; cmd_public "$2" "$3" ;;
    remove) [ $# = 2 ] || usage; cmd_remove "$2" ;;
    list) [ $# = 1 ] || usage; cmd_list ;;
    _lock-probe) [ "$TEST" = 1 ] || usage; lock; lock_probe ;;   # tests only
    *) usage ;;
  esac
}

main "$@"
RH_SERVICES_EOF
}

# =============================================================================
#  Stage 6: wait for the server to see the tunnel (every 2 s, up to 60 s).
# =============================================================================
stage6() {
  if [ "$RH_ADOPT" = 1 ]; then stage6_adopt; return; fi
  step 6 "Waiting for the tunnel to come up"
  rh_fq=$(printf '%s' "$RH_FPR" | sed 's/%/%25/g; s/+/%2B/g; s/\//%2F/g; s/=/%3D/g; s/:/%3A/g')
  RH_KV="$RH_TMP/status.kv"
  rh_i=0
  if [ "$RH_SUP" = launchd-daemon ] || [ "$RH_SUP" = systemd-system ]; then rh_sudo="sudo "; else rh_sudo=""; fi
  while [ "$rh_i" -lt 30 ]; do
    rh_http GET "$RH_BASE_URL/api/v1/enroll/status?device_id=$RH_DEVICE_ID&fingerprint=$rh_fq" "" "$RH_TMP/status.json"
    if [ "$RH_STATUS" = 200 ] && rh_json_flatten <"$RH_TMP/status.json" >"$RH_KV" 2>/dev/null \
       && [ "$(rh_jget data.online)" = true ]; then
      printf '\n  Connected as %s \342\234\223\n\n' "$RH_DEVICE_NAME"
      if [ "$RH_OS" = macos ]; then
        info "While plugged in, this Mac will not go to sleep, so it stays reachable"
        info "(the screen still turns off and locks; on battery it sleeps as usual)."
      fi
      info "Log file:   $RH_DIR/tunnel.log"
      info "To remove:  ${rh_sudo}sh '$RH_DIR/uninstall.sh'"
      rh_tasks_hint
      rh_login_enable
      rh_sharing_check
      return 0
    fi
    # ssh failed twice with an error we recognize: say so now, not after 60 s.
    rh_newlog
    rh_n=$(grep -c ' INFO ssh exited rc=' "$RH_TMP/newlog" 2>/dev/null || :)
    case $rh_n in ''|*[!0-9]*) rh_n=0 ;; esac
    if [ "$rh_n" -ge 2 ] && rh_ssh_diagnose "$RH_TMP/newlog"; then break; fi
    sleep 2; rh_i=$((rh_i + 1))
  done
  rh_newlog
  [ -n "$RH_WHY" ] || rh_ssh_diagnose "$RH_TMP/newlog" || :
  info "Last lines of $RH_DIR/tunnel.log:"
  tail -n 6 "$RH_DIR/tunnel.log" 2>/dev/null | while IFS= read -r rh_l; do info "  $(rh_clean "$rh_l" '[:print:]' 200)"; done
  rh_login_later
  info "The device is registered and keeps retrying in the background: once the"
  info "problem is fixed it connects by itself. To remove:  ${rh_sudo}sh '$RH_DIR/uninstall.sh'"
  rh_fail 2 "${RH_WHY:-the server has not seen the tunnel within 60 s}. Fix: ${RH_FIX:-read the log lines above to the person helping you; they also appear on the device page in RemoteHound once it connects}."
}

# rh_tasks_hint: after "Connected" on a system install, the task level and how
# someone at this computer changes it (protocol section 12.1).
rh_tasks_hint() {
  [ "$RH_ROOT" = 1 ] || [ "$RH_TEST" = 1 ] || return 0
  rh_tl=$(sed -n 's/^RH_TASKS=//p' "$RH_DIR/tasks.conf" 2>/dev/null | head -n 1)
  case $rh_tl in catalog|custom) ;; *) rh_tl=off ;; esac
  info "Device tasks: $rh_tl. To change it (as root):  sh '$RH_DIR/remotehound-tasks' enable catalog|custom | disable"
}

# rh_login_enable: --ssh-login, once connected. A failure leaves the rest working.
rh_login_enable() {
  [ -n "$RH_LOGIN_ACCT" ] || return 0
  info ""
  /bin/sh "$RH_DIR/remotehound-login" enable "$RH_LOGIN_ACCT" </dev/null >"$RH_TMP/login" 2>&1 && rh_lrc=0 || rh_lrc=1
  while IFS= read -r rh_l; do
    if [ "$rh_lrc" = 0 ]; then info "$rh_l"; else warn "$rh_l"; fi
  done <"$RH_TMP/login"
  [ "$rh_lrc" = 0 ] || rh_login_later
}
rh_login_later() {
  [ -n "$RH_LOGIN_ACCT" ] || return 0
  warn "Passkey sign-in was not turned on. To do it later:"
  info "  sudo sh '$RH_DIR/remotehound-login' enable $RH_LOGIN_ACCT"
}

# rh_newlog: the lines tunnel.log gained since stage 5, in $RH_TMP/newlog.
rh_newlog() { tail -n "+$((${RH_LOGSTART:-0} + 1))" "$RH_DIR/tunnel.log" >"$RH_TMP/newlog" 2>/dev/null || : >"$RH_TMP/newlog"; }

# rh_ssh_diagnose FILE: turns ssh's own errors, as the watchdog logs them
# ("WARN ssh: ..."), into RH_WHY (what failed) and RH_FIX (what to do).
# Returns 1 if none is recognized.
rh_ssh_diagnose() {
  # Only the watchdog's own "WARN ssh:" lines (server lines are "INFO server: ...").
  rh_e=$(grep -E '^[^ ]+ WARN ssh: ' "$1" 2>/dev/null | tail -n 5 || :)
  rh_p=${RH_SSH_PORT:-2222}; rh_a="$RH_SSH_HOST:$rh_p"
  case $rh_e in
    *'Host key verification failed'*|*'IDENTIFICATION HAS CHANGED'*|*'host key is known'*)
      RH_WHY="the server at $rh_a answered with a different SSH host key than the one pinned when this device registered (host key mismatch)"
      RH_FIX="do not work around this. Something on this network may be intercepting the connection, or the server's key changed; tell the person helping you" ;;
    *'remote port forwarding failed'*)
      rh_fp=$(printf '%s\n' "$rh_e" | sed -n 's/.*remote port forwarding failed for listen port \([0-9]*\).*/\1/p' | head -n 1)
      RH_WHY="the server refused to forward port ${rh_fp:-?} from this computer (forward refused)"
      RH_FIX="the person helping you adds that service to this device in RemoteHound (or removes it); the tunnel then connects by itself" ;;
    *'Connection refused'*)
      RH_WHY="the server's SSH port $rh_a refused the connection"
      RH_FIX="the RemoteHound SSH service is down, or the SSH port in its Settings is wrong; tell the person helping you" ;;
    *'timed out'*|*'No route to host'*|*'Network is unreachable'*|*'Operation not permitted'*)
      RH_WHY="could not reach the server's SSH port $rh_a (timed out or blocked)"
      RH_FIX="a firewall on this network probably blocks outgoing TCP port $rh_p. Try another network (for example a phone hotspot) or ask the network's admin to allow it" ;;
    *'Could not resolve hostname'*|*'not known'*|*'nodename nor servname'*)
      RH_WHY="could not look up the SSH host $RH_SSH_HOST (DNS)"
      RH_FIX="check this computer's internet connection and DNS settings" ;;
    *'Permission denied'*)
      RH_WHY="the server refused this device's key"
      RH_FIX="the device may have been deleted or disabled in RemoteHound; ask for a new code and run the command again" ;;
    *'Unable to negotiate'*|*'no matching'*)
      RH_WHY="this computer's ssh and the server found no encryption method in common"
      RH_FIX="update the OpenSSH client; on OS X 10.9 or 10.10 use the Older Mac command from the Enroll page instead" ;;
    *) return 1 ;;
  esac
  return 0
}

# rh_sharing_check: after "Connected" on a Mac, is there anything the person
# helping can use? Screen Sharing cannot be switched on by a script, so stage 4
# opened the Sharing pane; give the person a minute to flip it. Nothing at all
# (no Screen Sharing, no Remote Login) is a failure: exit 3.
rh_sharing_check() {
  if [ "$RH_TEST" = 1 ]; then          # tests: RH_TEST_SHARING=off | ssh (unset: skip)
    case ${RH_TEST_SHARING:-} in off) rh_vnc=1; rh_ssh=1 ;; ssh) rh_vnc=1; rh_ssh=0 ;; *) return 0 ;; esac
  else
    [ "$RH_OS" = macos ] || return 0
    rh_vnc=0; rh_port_open 5900 || rh_vnc=$?
    if [ "$rh_vnc" = 1 ]; then case " $RH_ENABLE " in *" mac-screen "*)
      info ""
      info "Waiting up to a minute for Screen Sharing to be switched on ($RH_SHARING)..."
      rh_w=0
      while [ "$rh_w" -lt 30 ] && [ "$rh_vnc" = 1 ]; do sleep 2; rh_w=$((rh_w + 1)); rh_vnc=0; rh_port_open 5900 || rh_vnc=$?; done ;;
    esac; fi
    rh_ssh=0; rh_port_open 22 || rh_ssh=$?
  fi
  [ "$rh_vnc" = 1 ] || { [ "$rh_vnc" = 0 ] && ok "Screen Sharing is on"; return 0; }   # 2 = cannot tell: say nothing
  RH_STAGE_NAME="checking Screen Sharing"
  if [ "$rh_ssh" = 1 ]; then
    rh_fail 3 "connected, but Screen Sharing and Remote Login are both off, so the person helping you cannot reach this Mac. Fix: turn on Screen Sharing in $RH_SHARING; it works at once, without running this again."
  fi
  warn "Screen Sharing is off: the person helping you gets a terminal only. To share"
  info "the screen, turn on Screen Sharing in $RH_SHARING (no need to run this again)."
}

# Adopt mode: no HTTPS to ask, so wait for the watchdog's own "ok" in its log
# (every 2 s, up to 60 s). A typed tunnel of this device is replaced by it:
# a session that came in through that tunnel drops here and can reconnect.
stage6_adopt() {
  step 6 "Waiting for the tunnel to come up"
  if [ "$RH_SUP" = launchd-daemon ] || [ "$RH_SUP" = systemd-system ]; then rh_sudo="sudo "; else rh_sudo=""; fi
  if [ "$RH_TEST" = 1 ]; then info "(test mode) would wait for 'server: ok $RH_DEVICE_ID' in tunnel.log"; return 0; fi
  rh_i=0
  while [ "$rh_i" -lt 30 ]; do
    if tail -n "+$((${RH_LOGSTART:-0} + 1))" "$RH_DIR/tunnel.log" 2>/dev/null | grep -q " server: ok $RH_DEVICE_ID\$"; then
      printf '\n  Connected as %s \342\234\223 (it now reconnects by itself, also after a restart)\n\n' "$RH_DEVICE_ID"
      info "Log file:   $RH_DIR/tunnel.log"
      info "To remove:  ${rh_sudo}sh '$RH_DIR/uninstall.sh'"
      rh_tasks_hint
      rh_login_enable
      rh_sharing_check
      return 0
    fi
    sleep 2; rh_i=$((rh_i + 1))
  done
  rh_newlog
  rh_ssh_diagnose "$RH_TMP/newlog" || :
  info "Last lines of $RH_DIR/tunnel.log:"
  tail -n 6 "$RH_DIR/tunnel.log" 2>/dev/null | while IFS= read -r rh_l; do info "  $(rh_clean "$rh_l" '[:print:]' 200)"; done
  rh_login_later
  info "It keeps retrying in the background. To remove:  ${rh_sudo}sh '$RH_DIR/uninstall.sh'"
  rh_fail 2 "${RH_WHY:-the tunnel has not connected within 60 s}. Fix: ${RH_FIX:-read the log lines above to the person helping you}."
}

# Update mode (client.update, protocol section 12.6): run by the task runner
# as root, from the server over the pinned SSH connection, hash-checked.
# Rewrites tunnel.sh, knock.sh, remotehound-tasks, remotehound-login,
# remotehound-services and uninstall.sh in the existing system install, keeps the
# key, known_hosts, device.conf, tasks.conf, login.conf and services.conf, and restarts the tunnel. No HTTPS, no prompts, nothing else is changed.
# update-keys is written only if there is none.
# With --signed-update (client.signed, section 12.12) it only writes the new files
# into next/, which the runner made: the runner checks them, puts them in place
# and goes back if the new version does not connect.
rh_write_scripts() {     # PREFIX SUFFIX
  rh_write_tunnel >"$1/tunnel.sh$2" && chmod 700 "$1/tunnel.sh$2" \
    && rh_write_knock >"$1/knock.sh$2" && chmod 700 "$1/knock.sh$2" \
    && rh_write_tasks >"$1/remotehound-tasks$2" && chmod 700 "$1/remotehound-tasks$2" \
    && rh_write_login >"$1/remotehound-login$2" && chmod 700 "$1/remotehound-login$2" \
    && rh_write_services >"$1/remotehound-services$2" && chmod 700 "$1/remotehound-services$2" \
    && rh_write_uninstall >"$1/uninstall.sh$2" && chmod 700 "$1/uninstall.sh$2"
}
update_main() {
  case $(uname -s) in Linux) RH_OS=linux ;; Darwin) RH_OS=macos ;; *) echo "RemoteHound update: unsupported OS" >&2; exit 1 ;; esac
  if [ "$RH_TEST" = 1 ]; then
    [ -n "${RH_TEST_DIR:-}" ] || { echo "RemoteHound update: RH_TEST_DIR must be set in test mode" >&2; exit 1; }
    RH_DIR="$RH_TEST_DIR/remotehound"
  else
    [ "$(id -u)" -eq 0 ] || { echo "RemoteHound update: must run as root (it is run by remotehound-tasks)" >&2; exit 1; }
    if [ "$RH_OS" = linux ]; then RH_DIR=/etc/remotehound; else RH_DIR="/Library/Application Support/RemoteHound"; fi
  fi
  [ -r "$RH_DIR/device.conf" ] || { echo "RemoteHound update: no system install in $RH_DIR" >&2; exit 1; }
  rh_uid=""; rh_uhost=""; rh_uport=""; rh_ukey=id_ed25519; rh_uver=1
  while IFS='=' read -r k v || [ -n "$k" ]; do
    case $k in
      RH_DEVICE_ID) rh_uid=$v ;; RH_SSH_HOST) rh_uhost=$v ;; RH_SSH_PORT) rh_uport=$v ;;
      RH_KEYFILE) rh_ukey=$v ;; RH_CLIENT_VERSION) rh_uver=$v ;;
    esac
  done <"$RH_DIR/device.conf"
  rh_match '^dev_[a-z0-9]{6,40}$' "$rh_uid" && rh_match '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$' "$rh_uhost" \
    && rh_match '^[0-9]{1,5}$' "$rh_uport" && { [ "$rh_ukey" = id_ed25519 ] || [ "$rh_ukey" = id_rsa ]; } \
    && [ -r "$RH_DIR/$rh_ukey" ] && [ -r "$RH_DIR/known_hosts" ] \
    || { echo "RemoteHound update: device.conf, the key or known_hosts in $RH_DIR is invalid; nothing changed" >&2; exit 1; }
  if [ "$RH_SIGNED" = 1 ]; then
    [ -d "$RH_DIR/next" ] && rh_write_scripts "$RH_DIR/next" "" \
      || { echo "RemoteHound update: could not write to $RH_DIR/next" >&2; exit 1; }
    exit 0
  fi
  rh_write_scripts "$RH_DIR" .tmp \
    || { rm -f "$RH_DIR"/*.tmp; echo "RemoteHound update: could not write to $RH_DIR; nothing changed" >&2; exit 1; }
  mv -f "$RH_DIR/knock.sh.tmp" "$RH_DIR/knock.sh"
  mv -f "$RH_DIR/tunnel.sh.tmp" "$RH_DIR/tunnel.sh"
  mv -f "$RH_DIR/remotehound-tasks.tmp" "$RH_DIR/remotehound-tasks"
  mv -f "$RH_DIR/remotehound-login.tmp" "$RH_DIR/remotehound-login"
  mv -f "$RH_DIR/remotehound-services.tmp" "$RH_DIR/remotehound-services"
  mv -f "$RH_DIR/uninstall.sh.tmp" "$RH_DIR/uninstall.sh"
  [ -f "$RH_DIR/update-keys" ] || rh_write_keys
  if rh_match '^[0-9]{1,6}$' "$rh_uver" && [ "$RH_CLIENT_VERSION" -gt "$rh_uver" ]; then
    sed "s/^RH_CLIENT_VERSION=.*/RH_CLIENT_VERSION=$RH_CLIENT_VERSION/" "$RH_DIR/device.conf" >"$RH_DIR/device.conf.tmp" \
      && chmod 600 "$RH_DIR/device.conf.tmp" && mv -f "$RH_DIR/device.conf.tmp" "$RH_DIR/device.conf"
    rh_uver=$RH_CLIENT_VERSION
  fi
  printf '%s INFO client updated (script v%s)\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$rh_uver" >>"$RH_DIR/tunnel.log"
  rh_how="the tunnel restarted"
  if [ "$RH_TEST" = 1 ]; then rh_how="(test mode) would restart the tunnel"
  elif [ -f "/etc/systemd/system/$RH_UNIT" ]; then
    systemctl restart "$RH_UNIT" >/dev/null 2>&1 || rh_how="the tunnel did not restart (systemctl status $RH_UNIT)"
  elif [ -f "/Library/LaunchDaemons/$RH_LABEL.plist" ]; then
    if ! launchctl kickstart -k "system/$RH_LABEL" >/dev/null 2>&1; then   # OS X < 10.10
      launchctl unload "/Library/LaunchDaemons/$RH_LABEL.plist" >/dev/null 2>&1 || :
      launchctl load -w "/Library/LaunchDaemons/$RH_LABEL.plist" >/dev/null 2>&1 || rh_how="restart the computer to use it"
    fi
  else
    rh_kill_pidfile "$RH_DIR/tunnel.pid"
    nohup /bin/sh "$RH_DIR/tunnel.sh" </dev/null >/dev/null 2>&1 &
    rh_how="the tunnel restarted in the background"
  fi
  printf 'RemoteHound client updated in %s (script v%s); %s.\n' "$RH_DIR" "$rh_uver" "$rh_how"
  exit 0
}

main() {
  for rh_a in "$@"; do
    case $rh_a in
      --tasks=off|--tasks=catalog|--tasks=custom) RH_TASKS_LEVEL=${rh_a#--tasks=}; RH_TASKS_SET=1 ;;
      --ssh-login=*)
        RH_LOGIN_ACCT=${rh_a#--ssh-login=}
        rh_match '^[A-Za-z_][A-Za-z0-9._-]{0,31}$' "$RH_LOGIN_ACCT" && [ "$RH_LOGIN_ACCT" != root ] \
          || die "--ssh-login needs the name of an ordinary account on this computer (not root), for example --ssh-login=ada." ;;
      --signed-update) RH_SIGNED=1 ;;
      *) die "Unknown option '$(rh_clean "$rh_a" 'A-Za-z0-9=._-' 40)'. The options are --tasks=off|catalog|custom and --ssh-login=<account>." ;;
    esac
  done
  if [ "$RH_SIGNED" = 1 ]; then update_main; fi
  if [ "$RH_UPDATE" = 1 ]; then
    case $RH_BASE_URL in *__RH_*) echo "RemoteHound update: this script has to come from your RemoteHound server" >&2; exit 1 ;; esac
    update_main
  fi
  printf 'RemoteHound: connecting this computer for remote support\n'
  # Adopt mode when the server filled the RH_ADOPT_ values at the top (install over SSH).
  case $RH_ADOPT_ID$RH_ADOPT_HOST$RH_ADOPT_PORT$RH_ADOPT_KH$RH_ADOPT_FWD$RH_ADOPT_KEY in *__RH_*) ;; *) RH_ADOPT=1 ;; esac
  if [ "$RH_ADOPT" = 1 ]; then
    case $RH_BASE_URL in *__RH_*) die "This script has to come from your RemoteHound server (its settings are not filled in)." ;; esac
    case $RH_ADOPT_REINSTALL in 1) ;; *) RH_ADOPT_REINSTALL=0 ;; esac
    case $RH_ADOPT_KEY in id_ed25519|id_rsa) ;; *) die "The key name in this script looks wrong." ;; esac
    rh_match '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$' "$RH_ADOPT_HOST" && rh_match '^[0-9]{1,5}$' "$RH_ADOPT_PORT" \
      || die "The tunnel address in this script looks wrong."
  else
    case $RH_BASE_URL$RH_CODE in *__RH_*)
      die "This script has to be downloaded from your RemoteHound server (its settings are not filled in)." ;;
    esac
  fi
  RH_BASE_URL=${RH_BASE_URL%/}
  rh_match '^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$' "$RH_BASE_URL" || die "The server address in this script looks wrong."
  RH_DIAG_URL=$RH_BASE_URL
  [ "$RH_ADOPT" = 1 ] || rh_match '^([a-hjkmnp-z2-9]{6}|rhp_[a-hjkmnp-z2-9]{32})$' "$RH_CODE" || die "The enrollment code in this script looks wrong."
  # Diagnostics only: anything but an IP literal / host:port is ignored.
  if rh_valid_ip "$RH_SEEN_IP"; then RH_DIAG_IP=$RH_SEEN_IP; fi
  if [ "$RH_ADOPT" = 1 ]; then :           # adopt mode: set by stage3_adopt once checked
  elif rh_match '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}:[0-9]{1,5}$' "$RH_SSH_ADDR"; then RH_DIAG_SSH=$RH_SSH_ADDR; fi
  RH_TMP=$(mktemp -d 2>/dev/null || mktemp -d -t remotehound) || die "Could not create a temporary folder. Fix: free some disk space in /tmp and run the command again."
  trap rh_cleanup EXIT
  trap 'exit 130' INT TERM HUP
  stage1
  rh_diag
  stage2
  stage3
  stage4
  stage5
  stage6
}

main "$@"
