# Passkey sign-in tests (@feature:passkeys), sourced by client/test/run.sh.
# Exercises remotehound-login (ADR-0012, protocol section 13) with a stub ssh that
# answers `login-ca v1`, a stub sshd that prints chosen settings, and made-up
# accounts whose homes are folders in the work folder. No real account, sshd or
# authorized_keys file on this computer is read or changed. (Running as the
# account, and a real sshd accepting the line, need root: not covered here.)
#
# login_setup_stubs     once: writes the stubs into $WORK/lstub
# login_suite SHELL     every check, with the scripts run by SHELL

lpass() { PASSES=$((PASSES + 1)); echo "PASS @feature:passkeys $*"; }
lfail() { FAILS=$((FAILS + 1)); echo "FAIL @feature:passkeys $*"; }
lcheck() { ln=$1; shift; if "$@"; then lpass "$ln"; else lfail "$ln"; fi; }

LSTUB="$WORK/lstub"
# Public keys only (fixtures: the fixed ed25519 header and made-up bytes).
LHEAD=AAAAC3NzaC1lZDI1NTE5AAAAI
LKEY1="ssh-ed25519 ${LHEAD}Abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"
LKEY2="ssh-ed25519 ${LHEAD}BBcdefghijklmnopqrstuvwxyz0123456789ABCDEFG"

login_setup_stubs() {
  mkdir -p "$LSTUB"
  cat >"$LSTUB/ssh" <<'EOF'
#!/bin/sh
# login-ca v1 enable|disable: answers with $LS/answer (or a failure by $LS/mode),
# and records the command and what login.conf said at that moment.
case ${1:-} in -V) echo "OpenSSH_9.9p1 stub, LibreSSL 3.3.6" >&2; exit 0 ;; esac
printf '%s\n' "$@" >"$LS/args"
cmd=""
for a in "$@"; do
  if [ -n "$cmd" ]; then cmd="$cmd $a"; fi
  case $a in login-ca) cmd=$a ;; esac
done
printf '%s\n' "$cmd" >>"$LS/calls"
sed -n 's/^RH_LOGIN_READY=/ready-during-call=/p' "$LS_DIR/login.conf" >>"$LS/calls" 2>/dev/null
case $(cat "$LS/mode" 2>/dev/null) in
  denied) echo "dev@rh.test.invalid: Permission denied (publickey)." >&2; exit 255 ;;
  down)   echo "ssh: connect to host rh.test.invalid port 2222: Connection refused" >&2; exit 255 ;;
  no)     printf 'RemoteHound: this device is disabled\033[31m\n' >&2; exit 1 ;;
  lost)   exit 255 ;;
esac
case $cmd in
  "login-ca v1 enable "*) cat "$LS/answer" ;;
  "login-ca v1 disable") echo ok ;;
  *) exit 1 ;;
esac
EOF
  cat >"$LSTUB/sshd" <<'EOF'
#!/bin/sh
# sshd -V and sshd -T -C user=…: the settings in $LS/sshd, else good ones.
case $1 in -V) echo "OpenSSH_${LS_SSHD_VER:-9.6p1}, OpenSSL" >&2; exit 0 ;; esac
printf '%s\n' "$*" >>"$LS/sshd.args"
[ ! -f "$LS/sshd.err" ] || { cat "$LS/sshd.err" >&2; exit 255; }
[ ! -f "$LS/sshd" ] || cat "$LS/sshd"        # sshd prints each setting once; the first one counts here
cat <<'CFG'
port 22
pubkeyauthentication yes
strictmodes yes
authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2
authenticationmethods any
casignaturealgorithms ssh-ed25519,ecdsa-sha2-nistp256
pubkeyacceptedalgorithms ssh-ed25519-cert-v01@openssh.com,ssh-ed25519
CFG
EOF
  cat >"$LSTUB/id" <<'EOF'
#!/bin/sh
# ada and bob are ordinary accounts, toor has user ID 0, Ada is another name for ada.
if [ $# = 2 ]; then
  case $1:$2 in
    -u:ada|-u:Ada) [ ! -f "$LS/ada.gone" ] || exit 1; echo 501 ;; -u:bob) echo 502 ;; -u:toor|-u:root) echo 0 ;;
    -un:ada|-un:Ada) echo ada ;; -un:bob) echo bob ;; -un:toor|-un:root) echo root ;;
    *) echo "id: no such user" >&2; exit 1 ;;
  esac
  exit 0
fi
exec /usr/bin/id "$@"
EOF
  cat >"$LSTUB/dseditgroup" <<'EOF'
#!/bin/sh
# Remote Login limited to some people: only when $LS/acl exists, then to those in it.
case "$1 $2" in
  "-o read") [ -f "$LS/acl" ] ;;
  "-o checkmember") grep -qx "$4" "$LS/acl" ;;
  *) exit 64 ;;
esac
EOF
  chmod 755 "$LSTUB"/*
}

login_suite() {
  s=$1
  LT="$WORK/$s login"; L="$LT/remotehound"; LO="$LT/out"; HM="$LT/homes"; AKF="$HM/ada/.ssh/authorized_keys"
  DID=dev_login01
  lreset() {   # a fresh device and empty homes
    rm -rf "$LT"; mkdir -p "$L" "$LO" "$HM/ada" "$HM/bob"; chmod 755 "$HM/ada" "$HM/bob"
    cp "$WORK/remotehound-login" "$L/remotehound-login"; chmod 700 "$L/remotehound-login"
    printf 'RH_DEVICE_ID=%s\nRH_SSH_HOST=rh.test.invalid\nRH_SSH_PORT=2222\nRH_FORWARDS=22:localhost:22\nRH_CLIENT_VERSION=6\nRH_OS=linux\nRH_SERVICES=ssh:22\nRH_KEYFILE=id_ed25519\n' "$DID" >"$L/device.conf"
    printf '[rh.test.invalid]:2222 ssh-ed25519 %sAbcdefghijklmnopqrstuvwxyz0123456789ABCDEFG\n' "$LHEAD" >"$L/known_hosts"
    printf 'not a real key\n' >"$L/id_ed25519"; chmod 600 "$L/id_ed25519"
    printf '%s\n' "$LKEY1" >"$LO/answer"; : >"$LO/calls"
  }
  lrun() {   # lrun ARGS...: remotehound-login as root (unless LR_ROOT=0), sets RC, output in $LO/last
    env PATH="$LSTUB:$PATH" RH_TEST_MODE=1 RH_TEST_ROOT="${LR_ROOT:-1}" RH_TEST_OS="${LR_OS:-linux}" RH_TEST_HOMES="$HM" \
      LS="$LO" LS_DIR="$L" LS_SSHD_VER="${LR_VER:-9.6p1}" $(shcmd "$s") "$L/remotehound-login" "$@" >"$LO/last" 2>&1
    RC=$?
  }
  aline() { printf 'cert-authority,restrict,pty,from="127.0.0.1,::1",principals="%s" %s remotehound:%s\n' "$2" "$1" "$2"; }
  ready() { grep -qx "RH_LOGIN_READY=$1" "$L/login.conf" && grep -qx "RH_LOGIN_ACCOUNT=$2" "$L/login.conf"; }
  says() { grep -qF -- "$1" "$LO/last"; }
  ncalls() { grep -c '^login-ca' "$LO/calls" | tr -d ' '; }
  untouched() { [ "$(ncalls)" = 0 ] && [ ! -e "$L/login.conf" ] && [ ! -e "$AKF" ]; }

  # -- enable: the line, the file, the order, the login ---------------------------------
  lreset
  lrun enable ada
  lcheck "[$s] enable: exit 0, says what it means and how to undo it" sh -c "
    test $RC = 0 && grep -q '^Passkey sign-in is on for ada' '$LO/last' && grep -q 'without ada.s password' '$LO/last' && grep -q 'disable' '$LO/last' &&
    tail -n 1 '$LO/last' | grep -q 'would reconnect the tunnel'"
  aline "$LKEY1" "$DID" >"$LO/want"
  lcheck "[$s] enable: authorized_keys holds exactly our line" cmp -s "$LO/want" "$AKF"
  lcheck "[$s] enable: .ssh is 700, the file 600, nothing left behind" sh -c "
    test \"\$(ls -ld '$HM/ada/.ssh' | cut -c1-10)\" = drwx------ && test \"\$(ls -l '$AKF' | cut -c1-10)\" = -rw------- &&
    test \"\$(ls -A '$HM/ada/.ssh')\" = authorized_keys && test ! -e '$L/.login_err' && test ! -e '$L/login.conf.tmp'"
  lcheck "[$s] enable: login.conf (600) names the account and is ready" sh -c "
    grep -qx 'RH_LOGIN_ACCOUNT=ada' '$L/login.conf' && grep -qx 'RH_LOGIN_DEVICE=$DID' '$L/login.conf' && grep -qx 'RH_LOGIN_READY=1' '$L/login.conf' &&
    test \"\$(ls -l '$L/login.conf' | cut -c1-10)\" = -rw-------"
  lcheck "[$s] enable: not ready while the server makes the key" test "$(cat "$LO/calls")" = "login-ca v1 enable ada
ready-during-call=0"
  lcheck "[$s] enable: its own login with the pinned key options, no forwards" sh -c "
    a='$LO/args'; grep -qx '$DID+login@rh.test.invalid' \"\$a\" && grep -qx 'StrictHostKeyChecking=yes' \"\$a\" && grep -qx 'BatchMode=yes' \"\$a\" &&
    grep -qx 'IdentitiesOnly=yes' \"\$a\" && grep -qx 'HostKeyAlgorithms=ssh-ed25519' \"\$a\" && grep -qxF 'UserKnownHostsFile=\"$L/known_hosts\"' \"\$a\" && ! grep -qx -- '-R' \"\$a\""
  lcheck "[$s] enable: sshd was asked about this account from both loopback addresses" sh -c "
    grep -qx -- '-T -C user=ada,host=localhost,addr=127.0.0.1' '$LO/sshd.args' && grep -qx -- '-T -C user=ada,host=localhost,addr=::1' '$LO/sshd.args'"
  lrun status
  lcheck "[$s] status: on for ada" says "Passkey sign-in: on for ada"

  # -- the person's own keys stay, and only our line is replaced -------------------------
  { printf '# my keys\nssh-rsa AAAAB3Nza ada@laptop\n'; aline "$LKEY1" dev_other01; printf '# remotehound:%s\n' "$DID"; printf 'ssh-rsa AAAAB3Nzb note remotehound:%s ada@home' "$DID"; } >"$LO/mine"
  { cat "$LO/mine"; printf '\n'; } >"$LO/mine.nl"
  cp "$LO/mine" "$AKF"
  lrun status
  lcheck "[$s] status: says so when the line is gone" says "not working for ada (the line is missing"
  printf '%s\n' "$LKEY2" >"$LO/answer"
  lrun enable ada; lrun enable ada
  { cat "$LO/mine.nl"; aline "$LKEY2" "$DID"; } >"$LO/want"
  lcheck "[$s] enable again: own keys, comments and another device's line kept, one line of ours with the new key" cmp -s "$LO/want" "$AKF"
  : >"$LO/calls"
  lrun disable
  lcheck "[$s] disable: exit 0, only our line removed, login.conf gone, server told" sh -c "
    test $RC = 0 && cmp -s '$LO/mine.nl' '$AKF' && test ! -e '$L/login.conf' && grep -qx 'login-ca v1 disable' '$LO/calls' && grep -q '^Passkey sign-in is off' '$LO/last'"
  lrun disable
  lcheck "[$s] disable when off: exit 0" test "$RC" = 0
  lrun status
  lcheck "[$s] status: off, and how to turn it on" sh -c "grep -q '^Passkey sign-in: off' '$LO/last' && grep -q 'enable <account>' '$LO/last'"

  # -- a linked file (dotfiles) is changed where it is; the link stays --------------------
  lreset; mkdir -p "$HM/ada/dot" "$HM/ada/.ssh"; printf 'ssh-rsa AAAAB3Nza ada@laptop\n' >"$HM/ada/dot/keys"; ln -s ../dot/keys "$AKF"
  lrun enable ada
  lcheck "[$s] enable: a linked authorized_keys stays a link, its file gets the line" sh -c "
    test $RC = 0 && test -L '$AKF' && test \$(wc -l <'$HM/ada/dot/keys') -eq 2 && grep -q ' remotehound:$DID\$' '$HM/ada/dot/keys'"
  rm "$AKF"; ln -s authorized_keys "$AKF"
  lrun enable ada
  lcheck "[$s] enable: a link that leads nowhere is refused before the server is asked" sh -c "test $RC = 1 && grep -q 'leads nowhere' '$LO/last' && test \$(grep -c '^login-ca' '$LO/calls') = 1"

  # -- another account: the old line goes first -------------------------------------------
  lreset; lrun enable ada; lrun enable bob
  lcheck "[$s] enable for another account: the first one's line is removed" sh -c "
    test $RC = 0 && ! grep -q remotehound '$AKF' && grep -q ' remotehound:$DID\$' '$HM/bob/.ssh/authorized_keys' && grep -qx 'RH_LOGIN_ACCOUNT=bob' '$L/login.conf'"

  # -- refused accounts: nothing is asked of the server, nothing written ---------------------
  for c in "root|user ID 0" "toor|user ID 0" "nobodyhere|there is no account" "Ada|another name for the account 'ada'" \
           "-oProxyCommand=x|not an account name" 'ada;id|not an account name' "../ada|not an account name" "|not an account name"; do
    lreset; lrun enable "${c%%|*}"
    lcheck "[$s] enable '${c%%|*}': refused, nothing changed" sh -c "test $RC = 1 && grep -qF \"\$1\" '$LO/last'" rh "${c#*|}"
    lcheck "[$s] enable '${c%%|*}': no server call, no file" untouched
  done
  lreset; LR_ROOT=0; lrun enable ada; LR_ROOT=1
  lcheck "[$s] enable without root: refused" sh -c "test $RC = 1 && grep -q 'run this as root' '$LO/last'"
  lcheck "[$s] enable without root: nothing changed" untouched
  for c in "" "enable" "enable ada bob" "frob"; do
    lrun $c
    lcheck "[$s] usage for '$c': exit 2" test "$RC" = 2
  done

  # -- sshd would not accept it: said why, settings never changed ----------------------------
  while IFS='|' read -r cf want; do
    lreset; printf '%s\n' "$cf" >"$LO/sshd"; lrun enable ada
    lcheck "[$s] sshd '$cf': refused" sh -c "test $RC = 1 && grep -qF \"\$1\" '$LO/last'" rh "$want"
    lcheck "[$s] sshd '$cf': nothing changed" untouched
  done <<'EOF'
pubkeyauthentication no|does not accept keys for ada
authenticationmethods publickey,keyboard-interactive|asks ada for more than a key
authorizedkeysfile /etc/ssh/keys/%u|does not read
authorizedkeysfile none|does not read
casignaturealgorithms rsa-sha2-512,ecdsa-sha2-nistp256|does not accept ed25519 certificates
pubkeyacceptedalgorithms rsa-sha2-512,ssh-ed25519|does not accept ed25519 certificates
EOF
  while IFS= read -r cf; do
    lreset; printf '%s\n' "$cf" >"$LO/sshd"; lrun enable ada
    lcheck "[$s] sshd '$cf': fine" test "$RC" = 0
  done <<'EOF'
authorizedkeysfile /etc/ssh/keys/%u %h/.ssh/authorized_keys
authenticationmethods publickey password
pubkeyacceptedalgorithms ssh-*
EOF
  for v in 6.6p1 7.1p2; do
    lreset; LR_VER=$v; lrun enable ada
    lcheck "[$s] OpenSSH $v: too old, refused" sh -c "test $RC = 1 && grep -q 'too old' '$LO/last'"
  done
  for v in 7.2p2 10.3p1; do
    lreset; LR_VER=$v; lrun enable ada
    lcheck "[$s] OpenSSH $v: fine" test "$RC" = 0
  done
  LR_VER=""
  lreset; echo 'sshd: no hostkeys available -- exiting.' >"$LO/sshd.err"; lrun enable ada
  lcheck "[$s] SSH server never turned on: says how" sh -c "test $RC = 1 && grep -q 'has not been set up yet' '$LO/last'"
  lcheck "[$s] SSH server never turned on: nothing changed" untouched
  LR_OS=macos
  lreset; echo bob >"$LO/acl"; lrun enable ada
  lcheck "[$s] macOS: Remote Login limited to others: refused, says where to add the account" sh -c "test $RC = 1 && grep -q 'does not allow ada. Fix:' '$LO/last'"
  echo ada >"$LO/acl"; lrun enable ada
  lcheck "[$s] macOS: Remote Login limited to people including ada: fine" test "$RC" = 0
  LR_OS=linux
  lreset; chmod 775 "$HM/ada"; lrun enable ada
  lcheck "[$s] a home others can change: refused with the fix" sh -c "test $RC = 1 && grep -q 'Fix: chmod go-w' '$LO/last'"
  lcheck "[$s] a home others can change: nothing changed" untouched
  echo 'strictmodes no' >"$LO/sshd"; lrun enable ada
  lcheck "[$s] a home others can change, StrictModes off: fine" test "$RC" = 0

  # -- the server's answer: one plain ed25519 key or nothing ----------------------------------
  na=0
  while IFS= read -r ans; do
    na=$((na + 1))
    lreset; printf "$ans" | sed "s#KEY#$LKEY1#g; s#HEAD#$LHEAD#g" >"$LO/answer"; lrun enable ada
    lcheck "[$s] unusable server answer $na of 10: refused, no line, not ready" sh -c "
      test $RC = 1 && grep -q 'passkey sign-in is not on' '$LO/last' && test ! -e '$AKF' && grep -qx 'RH_LOGIN_READY=0' '$L/login.conf'"
  done <<'EOF'
KEY comment\n
KEY\nKEY\n
KEY\nssh-rsa AAAAB3Nza evil\n
command="id" KEY\n
from="*" KEY\n
ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC\n
ssh-ed25519 HEADshort\n
ssh-ed25519 HEADzbcdefghijklmnopqrstuvwxyz0123456789ABCDEFG\n
KEYA\n

EOF
  for c in "denied|the server does not support it" "down|could not be reached" "no|the server refused: this device is disabled" "lost|no usable answer"; do
    lreset; echo "${c%%|*}" >"$LO/mode"; lrun enable ada
    lcheck "[$s] server ${c%%|*}: exit 1, says why, no line" sh -c "test $RC = 1 && grep -qF \"\$1\" '$LO/last' && test ! -e '$AKF'" rh "${c#*|}"
    lcheck "[$s] server ${c%%|*}: no control characters reach the terminal" sh -c "! tr -d '\n' <'$LO/last' | LC_ALL=C grep -q '[[:cntrl:]]'"
  done
  # the answer got lost while it was on: no longer reported, and the tunnel reconnects to say so
  lreset; lrun enable ada; echo lost >"$LO/mode"; lrun enable ada
  lcheck "[$s] a lost answer while on: not ready any more, the tunnel reconnects" sh -c "
    test $RC = 1 && grep -qx 'RH_LOGIN_READY=0' '$L/login.conf' && grep -q 'would reconnect' '$LO/last'"
  lrun status
  lcheck "[$s] status after that: not finished" says "not finished for ada"
  # disable works without the server
  lrun disable
  lcheck "[$s] disable while the server is away: the line is gone all the same" sh -c "
    test $RC = 0 && ! grep -q remotehound '$AKF' && test ! -e '$L/login.conf' && grep -q 'The server was not told' '$LO/last'"

  # -- it cannot be written: the server's new key is thrown away ---------------------------------
  if [ "$(id -u)" != 0 ]; then
    lreset; mkdir "$HM/ada/.ssh"; chmod 500 "$HM/ada/.ssh"; lrun enable ada
    lcheck "[$s] .ssh not writable: refused before the server is asked" sh -c "test $RC = 1 && grep -q 'cannot write to' '$LO/last' && test ! -s '$LO/calls'"
    chmod 700 "$HM/ada/.ssh"; lrun enable ada; chmod 500 "$HM/ada/.ssh"
    lrun disable
    lcheck "[$s] disable that cannot remove the line: exit 1, says what to delete, not ready, server told" sh -c "
      test $RC = 1 && grep -q 'the line ending in remotehound:$DID' '$LO/last' && grep -qx 'RH_LOGIN_READY=0' '$L/login.conf' &&
      ! grep -q 'is off on this computer' '$LO/last' && tail -n 2 '$LO/calls' | grep -qx 'login-ca v1 disable'"
    chmod 700 "$HM/ada/.ssh"
  fi
  # the account was deleted
  lreset; lrun enable ada; : >"$LO/ada.gone"; lrun disable
  lcheck "[$s] disable after the account was deleted: exit 0" sh -c "test $RC = 0 && test ! -e '$L/login.conf'"

  # -- the watchdog: login= only when ready, for this device, as root; revoked removes it ----------
  extract "$BS" RH_TUNNEL_EOF >"$WORK/lt-tunnel.sh"
  lwd() {   # lwd MODE ROOT: one connection of tunnel.sh; ssh's arguments in $LO/args
    rm -f "$L/state" "$LO/args"; cp "$WORK/lt-tunnel.sh" "$L/tunnel.sh"
    mkdir -p "$LT/bin"; cp "$STUB/ssh" "$LT/bin/ssh"; cp "$STUB/caffeinate" "$LT/bin/caffeinate"; cp "$LSTUB/id" "$LT/bin/id"
    env PATH="$LT/bin:$PATH" RH_TEST_MODE=1 RH_TEST_FAST=1 RH_TEST_ROOT="$2" RH_TEST_HOMES="$HM" RH_TEST_OS=linux RH_TEST_TASKS_LOG="$LO/tasks.log" \
      RH_TEST_MAX_LOOPS=1 LS="$LO" LS_DIR="$L" STUB_OUT="$LO" STUB_MODE="$1" STUB_DEV="$DID" $(shcmd "$s") "$L/tunnel.sh" 2>/dev/null & WPID=$!
    wait_pid "$WPID" 100
  }
  lreset; lwd fail 1
  lcheck "[$s] watchdog, off: no login=" sh -c "grep -qx v2 '$LO/args' && ! grep -q '^login=' '$LO/args'"
  lrun enable ada; lwd fail 1
  lcheck "[$s] watchdog, on: login=ada" grep -qx 'login=ada' "$LO/args"
  lwd fail 0
  lcheck "[$s] watchdog, not root: no login=" sh -c "grep -qx v2 '$LO/args' && ! grep -q '^login=' '$LO/args'"
  cp "$L/login.conf" "$LO/lc"
  for e in 's/READY=1/READY=0/' 's/DEVICE=.*/DEVICE=dev_another/' 's/ACCOUNT=ada/ACCOUNT=ada tasks=custom/' 's/ACCOUNT=ada/ACCOUNT=*/'; do
    sed "$e" "$LO/lc" >"$L/login.conf"; lwd fail 1
    lcheck "[$s] watchdog, login.conf $e: no login=" sh -c "grep -qx v2 '$LO/args' && ! grep -q '^login=' '$LO/args' && grep -qx 'tasks=off' '$LO/args'"
  done
  cp "$LO/lc" "$L/login.conf"; printf 'ssh-rsa AAAAB3Nza ada@laptop\n' >>"$AKF"; lwd revoke 1
  lcheck "[$s] watchdog, revoked: our line and login.conf are removed, logged, other keys stay" sh -c "
    test ! -e '$L/login.conf' && test \"\$(cat '$AKF')\" = 'ssh-rsa AAAAB3Nza ada@laptop' && grep -q 'Passkey sign-in for ada was removed' '$L/tunnel.log' && test \"\$(cat '$L/state')\" = revoked"

  # -- uninstall, enrolment and update ---------------------------------------------------------------
  lreset; lrun enable ada; extract "$BS" RH_UNINSTALL_EOF >"$L/uninstall.sh"
  RH_TEST_MODE=1 $(shcmd "$s") "$L/uninstall.sh" >"$LO/last" 2>&1
  lcheck "[$s] uninstall: removes the line before the folder" sh -c "
    awk '/remotehound-login _forget/ { f = NR } /would run: rm -rf/ { r = NR } END { exit !(f && r && f < r) }' '$LO/last'"
  lbs() {   # lbs CODE ROOT ARGS...: the bootstrap against the fake server, in $LT/enr
    mkbs "$1"; lc=$1; lr=$2; shift 2
    env PATH="$LSTUB:$PATH" RH_TEST_MODE=1 RH_TEST_ROOT="$lr" RH_TEST_HOMES="$HM" RH_TEST_OS=linux RH_TEST_DIR="$LT/enr" RH_TEST_SERVICES=ssh:22 \
      LS="$LO" LS_DIR="$LT/enr/remotehound" $(shcmd "$s") "$WORK/bs-$lc.sh" "$@" >"$LO/last" 2>&1
    RC=$?
  }
  E="$LT/enr/remotehound"
  lreset; lbs k7q2mx 1
  lcheck "[$s] enrol as root: remotehound-login written (700), off, nothing asked" sh -c "
    test $RC = 0 && cmp -s '$E/remotehound-login' '$WORK/remotehound-login' && test \"\$(ls -l '$E/remotehound-login' | cut -c1-10)\" = -rwx------ &&
    test ! -e '$E/login.conf' && test ! -s '$LO/calls'"
  lreset; lbs k7q2mx 0 --ssh-login=ada
  lcheck "[$s] --ssh-login without root: warns, enrols, stays off" sh -c "
    test $RC = 0 && grep -q 'ssh-login needs a system-wide install' '$LO/last' && test ! -e '$E/remotehound-login' && test ! -s '$LO/calls'"
  lreset; lbs k7q2mx 1 --ssh-login=ada
  ED=$(sed -n 's/^RH_DEVICE_ID=//p' "$E/device.conf")
  lcheck "[$s] --ssh-login=ada: turned on after Connected" sh -c "
    test $RC = 0 && awk '/Connected as/ { c = NR } /Passkey sign-in is on for ada/ { p = NR } END { exit !(c && p && c < p) }' '$LO/last' &&
    grep -q ' remotehound:$ED\$' '$AKF' && grep -qx 'RH_LOGIN_READY=1' '$E/login.conf'"
  lbs k7q2my 1
  lcheck "[$s] enrolled again as another device: the old line is removed and it is off" sh -c "
    test $RC = 0 && grep -q 'Passkey sign-in of the earlier enrolment turned off' '$LO/last' && ! grep -q remotehound '$AKF' && test ! -e '$E/login.conf'"
  lreset; echo denied >"$LO/mode"; lbs k7q2mx 1 --ssh-login=ada
  lcheck "[$s] --ssh-login with a server that does not support it: enrolled, says how to do it later" sh -c "
    test $RC = 0 && grep -q 'the server does not support it' '$LO/last' && grep -q \"remotehound-login' enable ada\" '$LO/last' && test ! -e '$AKF'"
  lreset; lbs rhp_k7q2mxk7q2mxk7q2mxk7q2mxk7q2mxab 1 --ssh-login=ada
  lcheck "[$s] --ssh-login with a provisioning code: warns, enrols, stays off" sh -c "
    test $RC = 0 && grep -q 'does not work with a provisioning code' '$LO/last' && test ! -s '$LO/calls' && test ! -e '$AKF'"
  for a in root toor nobodyhere 'ada;id' '' '-x'; do
    lreset; REQS=$(wc -l <"$WORK/requests.jsonl" | tr -d ' '); lbs k7q2mx 1 "--ssh-login=$a"
    lcheck "[$s] --ssh-login='$a': exit 1 before anything changes" sh -c "
      test $RC = 1 && test ! -e '$E' && test ! -s '$LO/calls' && test \"\$(wc -l <'$WORK/requests.jsonl' | tr -d ' ')\" = '$REQS'"
  done
  lreset; lrun enable ada; cp "$L/login.conf" "$LO/lc"; printf 'old\n' >"$L/remotehound-login"
  sed -e "s#__RH_BASE_URL__#$BASE#" -e "s#__RH_UPDATE__#1#" "$BS" >"$WORK/lupdate-$s.sh"
  RH_TEST_MODE=1 RH_TEST_DIR="$LT" $(shcmd "$s") "$WORK/lupdate-$s.sh" >"$LO/last" 2>&1; RC=$?
  lcheck "[$s] update mode: remotehound-login rewritten (700), login.conf and the line kept" sh -c "
    test $RC = 0 && cmp -s '$L/remotehound-login' '$WORK/remotehound-login' && test \"\$(ls -l '$L/remotehound-login' | cut -c1-10)\" = -rwx------ &&
    cmp -s '$L/login.conf' '$LO/lc' && grep -q ' remotehound:$DID\$' '$AKF'"
}
