#!/bin/sh
# RemoteHound client test harness  (@feature:enroll)
#
#   sh client/test/run.sh            run everything with every shell found
#   RH_SHELLS="sh dash" sh client/test/run.sh
#   RH_PART=scan | RH_PART=rest      only the security scan's tests (about half of the time) | all but those.
#                                    Together they are everything; CI runs them side by side.
# Copies can run side by side, e.g. one for each shell (RH_SHELLS=sh, RH_SHELLS=bash, ...): each has its own
# folder and ports. To stop one, kill its PID; a pkill by name stops the others too.
#
# (a) syntax: sh -n / dash -n / bash -n / zsh-as-sh -n on bootstrap.sh and the
#     tunnel.sh / uninstall.sh it writes (extracted from their heredocs)
# (b) PowerShell: parses bootstrap.ps1 and its embedded tunnel.ps1 / uninstall.ps1 /
#     remotehound-tasks.ps1 with the real parser (pwsh), checks the file is pure
#     ASCII and uses no PowerShell 7-only syntax (PS 5.1 safe), and runs the
#     Windows task runner's tests (tasks_ps1.ps1: parameters, package map, state
#     machine, recovery, output cap, timeout, lock, the agent v2 line) and the
#     Windows more-services tests (services_ps1.ps1: remotehound-services.ps1,
#     tunnel.ps1's -R and svc=, the services.conf ACL refusal)
# (c) functional: bootstrap.sh in RH_TEST_MODE against fake_server.py: files,
#     permissions, the JSON it sent, hostile hostname, hostile server answers,
#     refused code, re-enrollment, uninstall dry run; the diagnostics block and
#     the failure lines (code refused, server unreachable, SSH port refused or
#     blocked, host key mismatch, forward refused, key refused, Mac with
#     Screen Sharing off)
# (d) watchdog: tunnel.sh with a stub `ssh`: revoked handling, state file,
#     backoff sequence, SIGTERM, log rotation, bad config, the agent v2 line
#     with tasks=<level>, the `task <run-id>` line starting the runner;
#     auto-knock (protocol section 11): knocks on start and after a refused
#     connect, not after the key was refused, once per window, real datagrams
#     checked against the HMAC, never logs the secret, carries on without
#     bash/openssl
# (e) adopt mode (install over SSH); update mode (client.update)
# (f) device tasks (tasks.sh): the remotehound-tasks runner's state machine
# (f1) signed client versions (updates.sh): what is refused, what is installed, the way back;
#      for Windows (updates_ps1.ps1, under pwsh): the same, with the RSA check done in .NET
# (f2) passkey sign-in (login.sh): remotehound-login, the option, the watchdog, uninstall
# (g) device health (inventory.sh): the read-only system.inventory task
# (h) error log summary (logs.sh): the read-only logs.errors task
# (i2) security scan (scan.sh): the security.scan task at levels 1, 2 and 3
# (j) more services (services.sh): remotehound-services (with --public), the watchdog's svc= and -R,
#     and the same inputs as the Windows client giving the same services.conf, svc= and -R
# Result lines are "PASS @feature:enroll <name>" / "FAIL ..." (tasks: @feature:tasks).
set -u
LC_ALL=C; export LC_ALL
HERE=$(cd "$(dirname "$0")" && pwd)
CLIENT=$(dirname "$HERE")
WORK=$(mktemp -d "${TMPDIR:-/tmp}/rh test.XXXXXX")     # the space is deliberate
WORK=$(cd "$WORK" && pwd)                              # canonical, as the scripts see it
# What is tested is a copy made now, so an edit during the run cannot make half the checks see other files.
mkdir "$WORK/client" && cp "$CLIENT/bootstrap.sh" "$CLIENT/bootstrap.ps1" "$CLIENT/update-unpack.sh" "$WORK/client/" || exit 1
CLIENT="$WORK/client"; BS="$CLIENT/bootstrap.sh"; PS="$CLIENT/bootstrap.ps1"
SERVER_PID=""; KNOCK_PID=""
PASSES=0; FAILS=0; ENDED=0

cleanup() {
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null
  [ -n "$KNOCK_PID" ] && kill "$KNOCK_PID" 2>/dev/null
  # The power-loss tests kill a runner with -9. On macOS its awk sometimes never sees the end of its pipe and stays.
  pkill -f "$WORK/" 2>/dev/null
  [ -n "${KEEP:-}" ] || rm -rf "$WORK"; [ -n "${KEEP:-}" ] && echo "kept $WORK"
}
# A shell that stops halfway (an error in a test) can still exit 0: only a run that
# reached its last line passes.
trap 'rc=$?; cleanup; if [ "$ENDED" = 0 ]; then echo "FAIL the tests stopped before the end"; [ "$rc" != 0 ] || rc=1; fi; exit "$rc"' EXIT
trap 'exit 130' INT TERM

pass() { PASSES=$((PASSES + 1)); echo "PASS @feature:enroll $*"; }
fail() { FAILS=$((FAILS + 1)); echo "FAIL @feature:enroll $*"; }
check() { name=$1; shift; if "$@"; then pass "$name"; else fail "$name"; fi; }
has()    { grep -F -q -- "$2" "$1" 2>/dev/null; }      # has FILE STRING
hasnt()  { ! grep -F -q -- "$2" "$1" 2>/dev/null; }
perm()   { [ "$(ls -ld "$1" | cut -c1-10)" = "$2" ]; }
shcmd()  { case $1 in zsh-sh) echo "zsh --emulate sh" ;; *) echo "$1" ;; esac; }
shabs()  { case $1 in zsh-sh) echo "$(command -v zsh) --emulate sh" ;; *) command -v "$1" ;; esac; }   # for a reduced PATH
extract() { sed -n "/<<'$2'/,/^$2\$/p" "$1" | sed '1d;$d'; }
. "$HERE/tasks.sh"                                     # tpass/tfail/tcheck, tasks_setup, tasks_suite
. "$HERE/updates.sh"                                   # updates_setup, updates_suite (signed client versions)
. "$HERE/login.sh"                                     # login_setup_stubs, login_suite (@feature:passkeys)
. "$HERE/inventory.sh"                                 # inventory_setup, inventory_suite (@feature:health)
. "$HERE/logs.sh"                                      # logs_setup, logs_suite (logs.errors)
. "$HERE/posture.sh"                                   # posture_setup, posture_suite (security.posture)
. "$HERE/scan.sh"                                      # scan_setup, scan_suite (security.scan)
. "$HERE/services.sh"                                  # services_setup_stubs, services_suite (@feature:services)

# wait_pid PID TENTHS: wait for a background job with a timeout; returns its status
wait_pid() {
  wp=0
  while kill -0 "$1" 2>/dev/null; do
    wp=$((wp + 1))
    if [ "$wp" -gt "$2" ]; then kill -9 "$1" 2>/dev/null; wait "$1" 2>/dev/null; return 124; fi
    sleep 0.1
  done
  wait "$1"
}

# SHELLS check the syntax, RUNSHELLS run the scripts. On a Mac dash only checks the syntax (owner's decision, 2026-12-04):
# macOS 26's /bin/dash itself crashes now and then when it starts a program, so a random check failed. Macs run the
# client with bash, and CI runs everything with dash on Linux, where it does not crash.
case ${RH_PART:-} in ''|scan|rest) ;; *) echo "RH_PART: scan, rest or nothing, not '$RH_PART'" >&2; ENDED=1; exit 2 ;; esac
if [ -n "${RH_SHELLS:-}" ]; then SHELLS=$RH_SHELLS; RUNSHELLS=$SHELLS
else
  SHELLS=sh; RUNSHELLS=sh
  for s in dash bash zsh-sh; do
    command -v "${s%-sh}" >/dev/null 2>&1 || continue
    SHELLS="$SHELLS $s"
    if [ "$s" != dash ] || [ "$(uname -s)" != Darwin ]; then RUNSHELLS="$RUNSHELLS $s"; fi
  done
fi
echo "shells: $RUNSHELLS (syntax: $SHELLS)"

# ---------------------------------------------------------------------------
# (a) syntax
# ---------------------------------------------------------------------------
extract "$BS" RH_TUNNEL_EOF >"$WORK/tunnel.sh"
extract "$BS" RH_UNINSTALL_EOF >"$WORK/uninstall.sh"
extract "$BS" RH_KNOCK_EOF >"$WORK/knock.sh"
extract "$BS" RH_TASKS_EOF >"$WORK/remotehound-tasks"
extract "$BS" RH_LOGIN_EOF >"$WORK/remotehound-login"
extract "$BS" RH_SERVICES_EOF >"$WORK/remotehound-services"
check "syntax: tunnel.sh heredoc extracted" test -s "$WORK/tunnel.sh"
check "syntax: knock.sh heredoc extracted" test -s "$WORK/knock.sh"
for b in bash /bin/bash; do   # /bin/bash is 3.2 on macOS (as on OS X 10.9)
  if command -v "$b" >/dev/null 2>&1; then check "syntax: $b -n knock.sh" "$b" -n "$WORK/knock.sh"; fi
done
check "syntax: uninstall.sh heredoc extracted" test -s "$WORK/uninstall.sh"
tcheck "syntax: remotehound-tasks heredoc extracted" test -s "$WORK/remotehound-tasks"
lcheck "syntax: remotehound-login heredoc extracted" test -s "$WORK/remotehound-login"
scheck "syntax: remotehound-services heredoc extracted" test -s "$WORK/remotehound-services"
for s in $SHELLS; do
  for f in "$BS" "$CLIENT/update-unpack.sh" "$WORK/tunnel.sh" "$WORK/uninstall.sh" "$WORK/remotehound-tasks" "$WORK/remotehound-login" "$WORK/remotehound-services"; do
    check "syntax: $s -n $(basename "$f")" $(shcmd "$s") -n "$f"
  done
done
check "placeholders: bootstrap.sh has each placeholder exactly once" \
  test "$(grep -c '__RH_BASE_URL__' "$BS")" = 1 -a "$(grep -c '__RH_CODE__' "$BS")" = 1 \
    -a "$(grep -c '__RH_SEEN_IP__' "$BS")" = 1 -a "$(grep -c '__RH_SSH_ADDR__' "$BS")" = 1 \
    -a "$(grep -c '__RH_KNOCK_ID__' "$BS")" = 1 -a "$(grep -c '__RH_KNOCK_SECRET__' "$BS")" = 1 \
    -a "$(grep -c '__RH_KNOCK_BASE__' "$BS")" = 1 -a "$(grep -c '__RH_KNOCK_RANGE__' "$BS")" = 1 \
    -a "$(grep -c '__RH_KNOCK_HOST__' "$BS")" = 1 \
    -a "$(grep -c '__RH_UPDATE__' "$BS")" = 1 -a "$(grep -c '__RH_UPDATE_KEYS__' "$BS")" = 1
# Enrolled devices refuse a client.update over 196608 bytes (MAX_UPDATE). The server sends it packed (update-unpack.sh,
# enroll.UpdateScript); packupd does the same here.
packupd() { cat "$CLIENT/update-unpack.sh"; gzip -9c "$1" | base64 | tr -d '\n' | fold -w 64; echo; }   # packupd FILE
packupd "$BS" >"$WORK/packed.sh"
check "size: the packed client.update fits enrolled devices ($(wc -c <"$WORK/packed.sh" | tr -d ' ') of 196608 bytes; the tests stop at 90%)" \
  test "$(wc -c <"$WORK/packed.sh")" -le 176947
check "safety: bootstrap.sh never uses eval" sh -c "! grep -En '(^|[;&|[:space:]])eval[[:space:]]' '$BS'"
if command -v shellcheck >/dev/null 2>&1; then
  check "shellcheck: bootstrap.sh" shellcheck -s sh -S warning "$BS"
  check "shellcheck: update-unpack.sh" shellcheck -s sh -S warning "$CLIENT/update-unpack.sh"
  check "shellcheck: tunnel.sh" shellcheck -s sh -S warning "$WORK/tunnel.sh"
  check "shellcheck: knock.sh" shellcheck -s bash -S warning "$WORK/knock.sh"
  tcheck "shellcheck: remotehound-tasks" shellcheck -s sh -S warning "$WORK/remotehound-tasks"
  lcheck "shellcheck: remotehound-login" shellcheck -s sh -S warning "$WORK/remotehound-login"
  scheck "shellcheck: remotehound-services" shellcheck -s sh -S warning "$WORK/remotehound-services"
fi

# The knock receiver (stands in for rh-firewall's UDP listener) and the test
# secret, used by (b) and (d).
KREC="$WORK/knocks.txt"; KSECRET=$(printf '5eed%.0s' 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16)
printf '%s\n' "$KSECRET" >"$WORK/ksecret"; PWNK="$WORK/rh-knock-pwned"
python3 -I "$HERE/knock_listener.py" listen --port-file "$WORK/kport" --record "$KREC" &
KNOCK_PID=$!
i=0; while [ ! -s "$WORK/kport" ] && [ "$i" -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
KBASE=$(cat "$WORK/kport" 2>/dev/null)
check "knock listener started" test -n "$KBASE"
knockconf() {  # knockconf FILE: a knock.conf for the local listener
  { printf 'RH_KNOCK_ID=kn_adatest0001\nRH_KNOCK_SECRET=%s\nRH_KNOCK_HOST=127.0.0.1\n' "$KSECRET"
    printf 'RH_KNOCK_BASE=%s\nRH_KNOCK_RANGE=64\n' "$KBASE"; } >"$1"
}
knocks() { python3 -I "$HERE/knock_listener.py" check --record "$KREC" --base "$KBASE" --id kn_adatest0001 --secret-file "$WORK/ksecret"; }
for b in /bin/bash bash; do   # /bin/bash: 3.2 on macOS, as on OS X 10.9
  command -v "$b" >/dev/null 2>&1 || continue
  knockconf "$WORK/kc.conf"; : >"$KREC"
  kout=$("$b" "$WORK/knock.sh" "$WORK/kc.conf" 2>&1); sleep 0.3
  check "knock.sh under $b: prints '<host> <id>' and sends the HMAC sequence (checked independently)" \
    sh -c "test \"\$1\" = '127.0.0.1 kn_adatest0001' && test \"\$2\" = 1" rh "$kout" "$(knocks)"
done

# ---------------------------------------------------------------------------
# (b) PowerShell parse
# ---------------------------------------------------------------------------
PWSH=$(command -v pwsh 2>/dev/null || echo /usr/local/bin/pwsh)
if [ -f "$PS" ]; then
  check "ps1: bootstrap.ps1 is pure ASCII (safe for PS 5.1 and irm|iex)" \
    sh -c "! LC_ALL=C grep -n '[^ -~	]' '$PS' | grep -q ."
  check "placeholders: bootstrap.ps1 has each placeholder exactly once" \
    test "$(grep -c '__RH_BASE_URL__' "$PS")" = 1 -a "$(grep -c '__RH_CODE__' "$PS")" = 1 \
      -a "$(grep -c '__RH_SEEN_IP__' "$PS")" = 1 -a "$(grep -c '__RH_SSH_ADDR__' "$PS")" = 1 \
      -a "$(grep -c '__RH_UPDATE_KEYS__' "$PS")" = 1
  check "ps1: classifies the same ssh errors as bootstrap.sh" sh -c "
    for p in 'Host key verification failed' 'remote port forwarding failed' 'Connection refused' 'timed out' \
             'Could not resolve hostname' 'Permission denied' 'Unable to negotiate'; do
      grep -qF \"\$p\" '$PS' && grep -qF \"\$p\" '$BS' || exit 1
    done"
  if [ -x "$PWSH" ]; then
    mkdir -p "$WORK/psknock"; knockconf "$WORK/psknock/knock.conf"; : >"$KREC"
    RH_KNOCK_TEST_DIR="$WORK/psknock" "$PWSH" -NoProfile -NonInteractive -File "$HERE/parse_ps1.ps1" "$PS" >"$WORK/ps.out" 2>&1
    ps_rc=$?
    while IFS= read -r l; do
      case $l in OK*) pass "ps1 parse: ${l#OK }" ;; SKIP*) echo "SKIP @feature:enroll ps1 parse: ${l#SKIP }" ;; *) fail "ps1 parse: $l" ;; esac
    done <"$WORK/ps.out"
    check "ps1 parse: parser exit status 0" test "$ps_rc" = 0
    sleep 0.3
    check "ps1 knock: tunnel.ps1 sends the HMAC sequence, once per window (checked independently)" test "$(knocks)" = 1
    check "ps1 knock: logged 'knocked', never the secret" sh -c "
      test \$(grep -c ' INFO knocked 127.0.0.1 kn_adatest0001\$' '$WORK/psknock/tunnel.log') = 1 && ! grep -qF '$KSECRET' '$WORK/psknock/tunnel.log'"
    # Windows device tasks (protocol 12.9): remotehound-tasks.ps1, tunnel.ps1's
    # agent v2 line and control lines, RH_TASKS (tasks_ps1.ps1, stubbed ssh).
    mkdir -p "$WORK/pstasks"
    "$PWSH" -NoProfile -NonInteractive -File "$HERE/tasks_ps1.ps1" "$PS" "$WORK/pstasks" >"$WORK/pstasks.out" 2>&1
    pst_rc=$?
    while IFS= read -r l; do
      case $l in OK*) tpass "ps1 tasks: ${l#OK }" ;; SKIP*) echo "SKIP @feature:tasks ps1 tasks: ${l#SKIP }" ;; *) tfail "ps1 tasks: $l" ;; esac
    done <"$WORK/pstasks.out"
    tcheck "ps1 tasks: test exit status 0" test "$pst_rc" = 0
    # Windows more services (ADR-0021 5e, protocol 14): remotehound-services.ps1 and
    # tunnel.ps1's -R and svc= (services_ps1.ps1); it leaves parity cases that
    # services.sh (section j) runs through the sh client too.
    mkdir -p "$WORK/psservices"
    "$PWSH" -NoProfile -NonInteractive -File "$HERE/services_ps1.ps1" "$PS" "$WORK/psservices" >"$WORK/psservices.out" 2>&1
    pss_rc=$?
    while IFS= read -r l; do
      case $l in OK*) spass "ps1 services: ${l#OK }" ;; SKIP*) echo "SKIP @feature:services ps1 services: ${l#SKIP }" ;; *) sfail "ps1 services: $l" ;; esac
    done <"$WORK/psservices.out"
    scheck "ps1 services: test exit status 0" test "$pss_rc" = 0
    # Windows signed client updates (ADR-0024, protocol 12.14): the update mode of
    # remotehound-tasks.ps1, tunnel.ps1's updates= and .connected (updates_ps1.ps1).
    mkdir -p "$WORK/psupdates"
    "$PWSH" -NoProfile -NonInteractive -File "$HERE/updates_ps1.ps1" "$PS" "$WORK/psupdates" >"$WORK/psupdates.out" 2>&1
    psu_rc=$?
    while IFS= read -r l; do
      case $l in OK*) tpass "ps1 updates: ${l#OK }" ;; SKIP*) echo "SKIP @feature:tasks ps1 updates: ${l#SKIP }" ;; *) tfail "ps1 updates: $l" ;; esac
    done <"$WORK/psupdates.out"
    tcheck "ps1 updates: test exit status 0" test "$psu_rc" = 0
  else
    echo "SKIP ps1 parse (pwsh not found)"
  fi
else
  fail "ps1: client/bootstrap.ps1 missing"
fi

# ---------------------------------------------------------------------------
# (c) functional: bootstrap.sh against the fake server
# ---------------------------------------------------------------------------
python3 -I "$HERE/fake_server.py" --port-file "$WORK/port" --record "$WORK/requests.jsonl" &
SERVER_PID=$!
i=0; while [ ! -s "$WORK/port" ] && [ "$i" -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
PORT=$(cat "$WORK/port" 2>/dev/null)
check "fake server started" test -n "$PORT"
BASE="http://127.0.0.1:$PORT"
# A PATH without bash and openssl (every other tool kept), for the fallback test.
NOBIN="$WORK/nobin"; mkdir -p "$NOBIN"
for f in /bin/* /usr/bin/* /usr/sbin/*; do
  case ${f##*/} in bash|openssl) ;; *) [ -e "$NOBIN/${f##*/}" ] || ln -s "$f" "$NOBIN/${f##*/}" 2>/dev/null ;; esac
done
# The same without setsid (as on a Mac), and without setsid and perl: how the watchdog starts the task runner there.
NOSETSID="$WORK/nosetsid"; NOPERL="$WORK/noperl"; mkdir -p "$NOSETSID" "$NOPERL"
for f in /bin/* /usr/bin/* /usr/sbin/*; do
  n=${f##*/}; [ "$n" != setsid ] || continue
  [ -e "$NOSETSID/$n" ] || ln -s "$f" "$NOSETSID/$n" 2>/dev/null
  [ "$n" = perl ] || [ -e "$NOPERL/$n" ] || ln -s "$f" "$NOPERL/$n" 2>/dev/null
done

# The server fills the diagnostics values too: the address that fetched the
# script (a documentation address here, so the redeem's 127.0.0.1 differs) and
# the SSH tunnel address from settings. MKBS_IP overrides the first.
mkbs() {
  sed -e "s#__RH_BASE_URL__#${MKBS_BASE:-$BASE}#" -e "s#__RH_CODE__#$1#" \
    -e "s#__RH_SEEN_IP__#${MKBS_IP:-203.0.113.7}#" -e "s#__RH_SSH_ADDR__#rh.test.invalid:2222#" "$BS" >"$WORK/bs-$1.sh"
}
# runbs SHELL CODE TESTDIR OUT [hostname]: sets RC
runbs() {
  mkbs "$2"
  if [ $# -ge 5 ]; then
    RH_TEST_MODE=1 RH_TEST_DIR="$3" RH_TEST_SERVICES="ssh:22 vnc:5900" RH_TEST_HOSTNAME="$5" \
      $(shcmd "$1") "$WORK/bs-$2.sh" >"$4" 2>&1
  else
    RH_TEST_MODE=1 RH_TEST_DIR="$3" RH_TEST_SERVICES="ssh:22 vnc:5900" \
      $(shcmd "$1") "$WORK/bs-$2.sh" >"$4" 2>&1
  fi
  RC=$?
}
# json_ok CODE EXPECTED_HOSTNAME PUBFILE: the last POST for CODE was valid JSON with these values
json_ok() {
  python3 -I - "$WORK/requests.jsonl" "$1" "$2" "$3" <<'PY'
import json, sys
rec, code, host, pubf = sys.argv[1:]
posts = [json.loads(l) for l in open(rec) if '"POST"' in l]
mine = [p for p in posts if json.loads(p["raw"]).get("code") == code]
assert mine, "no request for code"
p = mine[-1]
assert p["content_type"] == "application/json", p["content_type"]
assert not p["errors"], p["errors"]
b = json.loads(p["raw"])
assert b["hostname"] == host, (b["hostname"], host)
assert b["public_key"] == open(pubf).read().strip(), "public key differs from id_ed25519.pub"
assert b["services"] == [{"kind": "ssh", "remote_port": 22}, {"kind": "vnc", "remote_port": 5900}], b["services"]
assert b["client_version"] == "18" and b["os"] in ("macos", "linux")
# Tests run unprivileged: a per-user install, reported with this account's name.
import getpass
assert b["install_scope"] == "user" and b["install_user"] == getpass.getuser(), (b["install_scope"], b["install_user"])
PY
}
fp_of() { ssh-keygen -l -f "$1" | awk '{print $2}'; }
no_secret() {   # no_secret KEYFILE FILE...: no private key material in any FILE
  k=$1; shift
  body=$(sed -n '2p' "$k")
  for f in "$@"; do hasnt "$f" "PRIVATE KEY" && hasnt "$f" "$body" || return 1; done
}

STUB="$WORK/stub"; mkdir -p "$STUB"
cat >"$STUB/ssh" <<'STUB_EOF'
#!/bin/sh
# Stub ssh for the watchdog tests. STUB_MODE: revoke | fail | hang
# (-V: the version the bootstrap shows in its diagnostics; not a connection)
case ${1:-} in -V) echo "OpenSSH_9.9p1 stub, LibreSSL 3.3.6" >&2; exit 0 ;; esac
printf '%s\n' "$@" >"$STUB_OUT/args"
cat >"$STUB_OUT/stdin"
case ${STUB_MODE:-revoke} in
  revoke) echo "ok ${STUB_DEV:-dev_stub}"; echo ping; printf 'revoked\n'; exit 0 ;;
  fail)   echo "ssh: connect to host rh.test.invalid port 2222: Connection refused" >&2; exit 255 ;;
  hang)   echo "ok ${STUB_DEV:-dev_stub}"; echo "$$" >"$STUB_OUT/pid"; exec sleep 30 ;;
  # real OpenSSH resolves the options without connecting (-G): proves they parse
  config) "$REAL_SSH" -G "$@" >"$STUB_OUT/config" 2>&1; echo revoked; exit 0 ;;
  # device tasks: a good and a hostile task line (protocol section 12.3)
  tasks)  echo "ok ${STUB_DEV:-dev_stub}"; echo "task run_abcdefgh2345"; echo 'task run_X;touch /tmp/rh-pwned'
          echo "task run_ab"; printf 'revoked\n'; exit 0 ;;
  # adopt mode's `rekey v1` login (install over SSH)
  rekey)     echo ok; exit 0 ;;
  # the server refused the key (an auth failure: the watchdog must not knock for it)
  denied)    echo "$1@rh.test.invalid: Permission denied (publickey)." >&2; exit 255 ;;
  rekeyfail) echo "RemoteHound: fetch the install script first (run the install command again)." >&2; exit 1 ;;
esac
STUB_EOF
chmod 755 "$STUB/ssh"
cat >"$STUB/caffeinate" <<'STUB_EOF'
#!/bin/sh
# Stub caffeinate: records its arguments, holds nothing.
printf '%s\n' "$@" >"$STUB_OUT/caffeinate"
STUB_EOF
chmod 755 "$STUB/caffeinate"
REAL_SSH=$(command -v ssh); export REAL_SSH
tasks_setup
updates_setup
login_setup_stubs
services_setup_stubs
inventory_setup
logs_setup
posture_setup
scan_setup

for s in $RUNSHELLS; do
  if [ "${RH_PART:-}" = scan ]; then tasks_suite "$s"; scan_suite "$s"; continue; fi      # (tasks_suite: only its setup)
  T="$WORK/$s home"; D="$T/remotehound"; O="$WORK/$s.out"
  # -- happy path, with a hostile hostname --------------------------------
  EVIL=$(printf 'evil"host\\name$(id)`x`;\nline2\033[31m')
  runbs "$s" k7q2mx "$T" "$O" "$EVIL"
  check "[$s] enrol: exit 0" test "$RC" = 0
  check "[$s] enrol: prints Connected as <name>" has "$O" 'Connected as Test ? "evilhostnameidxline231m"'
  check "[$s] enrol: all six steps shown" sh -c "grep -c '^\[[1-6]/6\]' '$O' | grep -qx 6"
  check "[$s] enrol: request JSON well-formed, hostname sanitised" \
    json_ok k7q2mx evilhostnameidxline231m "$D/id_ed25519.pub"
  DEV=$(sed -n 's/^RH_DEVICE_ID=//p' "$D/device.conf" 2>/dev/null)
  check "[$s] files: device.conf contents" sh -c "
    grep -qx 'RH_BASE_URL=$BASE' '$D/device.conf' &&
    grep -Eqx 'RH_DEVICE_ID=dev_[a-f0-9]{12}' '$D/device.conf' &&
    grep -qx 'RH_SSH_HOST=rh.test.invalid' '$D/device.conf' &&
    grep -qx 'RH_SSH_PORT=2222' '$D/device.conf' &&
    grep -qx 'RH_FORWARDS=22:localhost:22 5900:localhost:5900' '$D/device.conf' &&
    grep -qx 'RH_CLIENT_VERSION=18' '$D/device.conf'"
  check "[$s] files: known_hosts holds the pinned line" \
    sh -c "grep -Eqx '\[rh\.test\.invalid\]:2222 ssh-ed25519 AAAA[A-Za-z0-9+/]+' '$D/known_hosts' && test \$(wc -l <'$D/known_hosts') -eq 1"
  check "[$s] files: private key mode 600" perm "$D/id_ed25519" "-rw-------"
  check "[$s] files: folder mode 700" perm "$D" "drwx------"
  check "[$s] files: device.conf mode 600" perm "$D/device.conf" "-rw-------"
  check "[$s] files: no leftover .new key" sh -c "! ls '$D' | grep -q '\.new'"
  check "[$s] files: tunnel.sh syntax" $(shcmd "$s") -n "$D/tunnel.sh"
  check "[$s] files: uninstall.sh syntax" $(shcmd "$s") -n "$D/uninstall.sh"
  check "[$s] files: tunnel.sh identical to the heredoc" cmp -s "$D/tunnel.sh" "$WORK/tunnel.sh"
  check "[$s] files: tunnel.log has the enrol line" has "$D/tunnel.log" "INFO enrolled as $DEV"
  check "[$s] files: knock.sh mode 700, identical to the heredoc" sh -c "
    test \"\$(ls -l '$D/knock.sh' | cut -c1-10)\" = -rwx------ && cmp -s '$D/knock.sh' '$WORK/knock.sh'"
  check "[$s] old server (no knock field): enrols, no knock.conf, says nothing about knocking" sh -c "
    test ! -e '$D/knock.conf' && ! grep -q 'knock' '$O'"
  tcheck "[$s] files: remotehound-tasks (700, identical to the heredoc) and tasks.conf (600, level off)" sh -c "
    cmp -s '$D/remotehound-tasks' '$WORK/remotehound-tasks' && test \"\$(ls -l '$D/remotehound-tasks' | cut -c1-10)\" = -rwx------ &&
    grep -qx 'RH_TASKS=off' '$D/tasks.conf' && grep -qx 'RH_TASKS_PAUSED=0' '$D/tasks.conf' &&
    test \"\$(ls -l '$D/tasks.conf' | cut -c1-10)\" = -rw-------"
  check "[$s] security: private key never printed" no_secret "$D/id_ed25519" "$O" "$D/tunnel.log" "$WORK/requests.jsonl"
  # -- diagnostics block after step 1 ---------------------------------------
  check "[$s] diagnostics: block shown once, after step 1 and before step 2" sh -c "
    awk '/^\[1\/6\]/ { s1 = NR } /Diagnostics \(read these out/ { d = NR; n++ } /^\[2\/6\]/ { s2 = NR }
         END { exit !(n == 1 && s1 < d && d < s2) }' '$O'"
  check "[$s] diagnostics: computer, public IP as the server saw it, server, SSH tunnel, client, install" sh -c "
    grep -Eq '^    Computer:    evilhostnameidxline231m, (macOS|Linux) ' '$O' &&
    grep -qxF '    Public IP:   203.0.113.7 (as the server sees it)' '$O' &&
    grep -qxF '    Server:      $BASE' '$O' && grep -qxF '    SSH tunnel:  rh.test.invalid:2222' '$O' &&
    grep -Eq '^    Client:      RemoteHound script v18, OpenSSH_' '$O' &&
    grep -qF '    Install:     this user only (not root' '$O'"
  check "[$s] diagnostics: a different address at redeem is shown" has "$O" "Public IP as the server sees it now: 127.0.0.1 (the script was fetched from 203.0.113.7)"
  check "[$s] diagnostics: the code is never printed" hasnt "$O" k7q2mx
  check "[$s] diagnostics: at most 8 lines" sh -c "
    awk '/Diagnostics \(read these out/ { on = 1; n = 0 } on && /^$/ && n > 0 { on = 0 } on { n++ } END { exit !(n >= 6 && n <= 8) }' '$O'"
  check "[$s] status poll sent the URL-encoded local fingerprint" python3 -I -c "
import json,sys
gets=[json.loads(l) for l in open(sys.argv[1]) if '\"GET\"' in l]
q=[g['query'] for g in gets if g['query'].get('device_id')==sys.argv[2]]
assert q and q[-1]['fingerprint']==sys.argv[3], q" "$WORK/requests.jsonl" "$DEV" "$(fp_of "$D/id_ed25519.pub")"

  # -- re-enrollment with a new code: same folder, new key, new device ----------
  FP1=$(fp_of "$D/id_ed25519.pub")
  runbs "$s" k7q2my "$T" "$O.2"
  FP2=$(fp_of "$D/id_ed25519.pub")
  DEV2=$(sed -n 's/^RH_DEVICE_ID=//p' "$D/device.conf")
  check "[$s] re-enrol: exit 0" test "$RC" = 0
  check "[$s] re-enrol: key regenerated" test -n "$FP2" -a "$FP1" != "$FP2"
  check "[$s] re-enrol: device.conf replaced" test -n "$DEV2" -a "$DEV" != "$DEV2"
  check "[$s] re-enrol: key still mode 600" perm "$D/id_ed25519" "-rw-------"

  # -- device tasks: --tasks=off|catalog|custom (protocol section 12.1) ---------------
  TF="$WORK/$s tflag"; mkbs k7q2mx
  RH_TEST_MODE=1 RH_TEST_DIR="$TF" RH_TEST_SERVICES="ssh:22" $(shcmd "$s") "$WORK/bs-k7q2mx.sh" --tasks=catalog >"$O.tf1" 2>&1; RC=$?
  tcheck "[$s] --tasks=catalog without root: warns, enrols with tasks off" sh -c "
    test $RC = 0 && grep -q 'needs a system-wide install (root): device tasks stay off' '$O.tf1' && grep -qx 'RH_TASKS=off' '$TF/remotehound/tasks.conf'"
  RH_TEST_MODE=1 RH_TEST_ROOT=1 RH_TEST_DIR="$TF" RH_TEST_SERVICES="ssh:22" $(shcmd "$s") "$WORK/bs-k7q2mx.sh" --tasks=catalog >"$O.tf2" 2>&1; RC=$?
  tcheck "[$s] --tasks=catalog as root: tasks.conf catalog, said in step 1 and at the end" sh -c "
    test $RC = 0 && grep -qx 'RH_TASKS=catalog' '$TF/remotehound/tasks.conf' && grep -q 'Device tasks: catalog (RemoteHound may run' '$O.tf2' &&
    grep -q \"Device tasks: catalog. To change it (as root):  sh '$TF/remotehound/remotehound-tasks' enable\" '$O.tf2'"
  RH_TEST_MODE=1 RH_TEST_ROOT=1 RH_TEST_DIR="$TF" RH_TEST_SERVICES="ssh:22" $(shcmd "$s") "$WORK/bs-k7q2mx.sh" >"$O.tf3" 2>&1; RC=$?
  tcheck "[$s] re-enrol without --tasks keeps the level chosen at the computer" sh -c "test $RC = 0 && grep -qx 'RH_TASKS=catalog' '$TF/remotehound/tasks.conf'"
  updates_enrol "$s"                                   # the public keys in the script (updates.sh)
  for bad in --tasks=root '--evil;id' --tasks; do
    RH_TEST_MODE=1 RH_TEST_DIR="$WORK/$s tflag2" $(shcmd "$s") "$WORK/bs-k7q2mx.sh" "$bad" >"$O.tf4" 2>&1; RC=$?
    tcheck "[$s] unknown option $bad: exit 1 before anything changes" sh -c "
      test $RC = 1 && grep -q 'Could not start: Unknown option' '$O.tf4' && test ! -e '$WORK/$s tflag2' && ! grep -q ';id' '$O.tf4'"
  done

  # -- failures must leave the working enrollment untouched ----------------------
  cp "$D/device.conf" "$WORK/conf.before"; cp "$D/id_ed25519" "$WORK/key.before"
  runbs "$s" usedzz "$T" "$O.used"
  check "[$s] used code: exit 1" test "$RC" = 1
  check "[$s] used code: one line with the step, the server's reason and the fix" has "$O.used" \
    "Step 3 of 6 (registering) failed: The server refused the enrollment: This code has already been used (ENROLL_CODE_USED). Fix: ask whoever gave you the command for a new code."
  check "[$s] used code: diagnostics block follows the error" sh -c "
    awk '/failed: The server refused/ { e = NR } /Diagnostics \(read these out/ { d = NR }
         END { exit !(e && d > e) }' '$O.used' && grep -qxF '    SSH tunnel:  rh.test.invalid:2222' '$O.used'"
  # -- server unreachable (nothing listens on port 1) ---------------------------
  MKBS_BASE="http://127.0.0.1:1"; export MKBS_BASE
  runbs "$s" k7q2mx "$WORK/$s unreach" "$O.unreach"
  unset MKBS_BASE
  check "[$s] server unreachable: exit 1, says so with a fix, then diagnostics" sh -c "
    test $RC = 1 && grep -qF 'Step 3 of 6 (registering) failed: Could not reach the server at http://127.0.0.1:1 (no answer' '$O.unreach' &&
    grep -qF 'Fix: check that this computer is online' '$O.unreach' && grep -qxF '    Server:      http://127.0.0.1:1' '$O.unreach' &&
    test \$(grep -c 'Diagnostics (read these out' '$O.unreach') = 2"
  # -- the value the server put in for the public IP is checked too ---------------
  MKBS_IP='not-an-ip$(id)'; export MKBS_IP
  runbs "$s" usedzz "$T" "$O.badip"
  unset MKBS_IP
  check "[$s] diagnostics: a public IP that is not an IP literal is not shown" sh -c "
    grep -qxF '    Public IP:   not known' '$O.badip' && ! grep -q 'not-an-ip' '$O.badip'"
  # -- stage 6: ssh errors the watchdog logged become one clear line (exit 2) ------
  for case in "refused|ssh: connect to host rh.test.invalid port 2222: Connection refused|the server's SSH port rh.test.invalid:2222 refused the connection" \
              "timeout|ssh: connect to host rh.test.invalid port 2222: Operation timed out|could not reach the server's SSH port rh.test.invalid:2222 (timed out or blocked). Fix: a firewall on this network probably blocks outgoing TCP port 2222" \
              "hostkey|Host key verification failed.|(host key mismatch). Fix: do not work around this" \
              "forward|Error: remote port forwarding failed for listen port 5900|the server refused to forward port 5900 from this computer (forward refused)" \
              "denied|dwnzzz@rh.test.invalid: Permission denied (publickey).|the server refused this device's key"; do
    what=${case%%|*}; rest=${case#*|}; err=${rest%%|*}; want=${rest#*|}
    RH_TEST_SSH_ERR=$err; export RH_TEST_SSH_ERR
    runbs "$s" dwnzzz "$WORK/$s down $what" "$O.down"
    unset RH_TEST_SSH_ERR
    check "[$s] tunnel $what: exit 2, step 6, reason and fix, then diagnostics" sh -c "
      test $RC = 2 && grep -qF 'Step 6 of 6 (connecting the tunnel) failed: ' '$O.down' && grep -qF \"\$1\" '$O.down' &&
      awk '/Step 6 of 6/ { e = NR } /Diagnostics \(read these out/ { d = NR } END { exit !(e && d > e) }' '$O.down' &&
      grep -qF 'keeps retrying in the background' '$O.down'" rh "$want"
  done
  # -- macOS: connected, but Screen Sharing (and Remote Login) off -----------------
  RH_TEST_SHARING=off; export RH_TEST_SHARING
  runbs "$s" k7q2mx "$WORK/$s share" "$O.share"
  check "[$s] sharing off: exit 3, says nobody can reach the Mac and how to fix it" sh -c "
    test $RC = 3 && grep -qF 'Connected as' '$O.share' &&
    grep -qF 'Step 6 of 6 (checking Screen Sharing) failed: connected, but Screen Sharing and Remote Login are both off' '$O.share' &&
    grep -qF 'Fix: turn on Screen Sharing in System' '$O.share' && grep -qF 'Diagnostics (read these out' '$O.share'"
  RH_TEST_SHARING=ssh
  runbs "$s" k7q2mx "$WORK/$s share" "$O.share2"
  check "[$s] sharing off, Remote Login on: exit 0 with a warning" sh -c "
    test $RC = 0 && grep -qF 'Screen Sharing is off: the person helping you gets a terminal only' '$O.share2'"
  unset RH_TEST_SHARING
  # -- a hostile client_ip in the redeem answer is ignored -------------------------
  runbs "$s" badxpz "$WORK/$s badxpz" "$O.badxpz"
  check "[$s] hostile client_ip: ignored, enrollment still works" sh -c "
    test $RC = 0 && ! grep -q 'touch' '$O.badxpz' && grep -qxF '    Public IP:   203.0.113.7 (as the server sees it)' '$O.badxpz'"
  # -- a provisioning code (ADR-0011, @feature:provisioning): the long reusable
  # code is accepted and sent, and never printed or written anywhere ------------
  PCODE=rhp_k7q2mxk7q2mxk7q2mxk7q2mxk7q2mxab
  runbs "$s" "$PCODE" "$WORK/$s prov" "$O.prov" prov-host-1
  check "[$s] provisioning code: enrol exit 0" test "$RC" = 0
  check "[$s] provisioning code: sent in the request JSON" json_ok "$PCODE" prov-host-1 "$WORK/$s prov/remotehound/id_ed25519.pub"
  check "[$s] provisioning code: never printed, logged or stored" sh -c "
    ! grep -rqF '${PCODE#rhp_}' '$O.prov' '$WORK/$s prov/remotehound'"
  for badc in rhp_zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz rhp_zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz0 RHP_k7q2mxk7q2mxk7q2mxk7q2mxk7q2mxab rhq_k7q2mxk7q2mxk7q2mxk7q2mxk7q2mxab; do
    runbs "$s" "$badc" "$WORK/$s provbad" "$O.provbad"
    check "[$s] malformed provisioning code ${badc%"${badc#????????}"}…: refused before anything is sent" sh -c "
      test $RC = 1 && grep -qF 'The enrollment code in this script looks wrong' '$O.provbad' &&
      ! grep -qF '$badc' '$WORK/requests.jsonl'"
  done
  for bad in badzzz badfwd badhst; do
    runbs "$s" "$bad" "$T" "$O.$bad"
    check "[$s] hostile answer $bad: refused (exit 1)" test "$RC" = 1
    check "[$s] hostile answer $bad: says invalid" has "$O.$bad" "The server sent an invalid"
  done
  # -- auto-knock: the redeem answer carries this device's knock credential ------
  runbs "$s" kncka2 "$WORK/$s knock" "$O.knock"
  KD="$WORK/$s knock/remotehound"
  check "[$s] knock: enrol exit 0, says the tunnel knocks by itself" sh -c "
    test $RC = 0 && grep -qF 'the tunnel knocks by itself when it cannot connect' '$O.knock' && grep -qF 'knock.conf' '$O.knock'"
  check "[$s] knock: knock.conf mode 600 with the five values" sh -c "
    test \"\$(ls -l '$KD/knock.conf' | cut -c1-10)\" = -rw------- &&
    grep -qx 'RH_KNOCK_ID=kn_adatest0001' '$KD/knock.conf' && grep -qx 'RH_KNOCK_SECRET=$KSECRET' '$KD/knock.conf' &&
    grep -qx 'RH_KNOCK_HOST=rh.test.invalid' '$KD/knock.conf' && grep -qx 'RH_KNOCK_BASE=40000' '$KD/knock.conf' &&
    grep -qx 'RH_KNOCK_RANGE=1024' '$KD/knock.conf' && test \$(wc -l <'$KD/knock.conf') -eq 5"
  check "[$s] knock: the secret is never printed or logged (screen, diagnostics, tunnel.log)" sh -c "
    ! grep -qF '$KSECRET' '$O.knock' && ! grep -qF '$KSECRET' '$KD/tunnel.log' && ! grep -qF '$KSECRET' '$KD/device.conf'"
  runbs "$s" knbad2 "$WORK/$s knockbad" "$O.knockbad"
  check "[$s] knock: a hostile credential is dropped, enrollment still works, nothing injected" sh -c "
    test $RC = 0 && test ! -e '$WORK/$s knockbad/remotehound/knock.conf' && test ! -e /tmp/rh-pwned &&
    grep -qF 'unusable knock credential; this device will not knock by itself' '$O.knockbad' && ! grep -qF 'touch' '$O.knockbad'"
  # re-enrollment with an older server's answer removes the old credential
  runbs "$s" k7q2mz "$WORK/$s knock" "$O.knock2"
  check "[$s] knock: re-enrolling without a credential removes knock.conf" sh -c "test $RC = 0 && test ! -e '$KD/knock.conf'"

  check "[$s] failures: device.conf untouched" cmp -s "$D/device.conf" "$WORK/conf.before"
  check "[$s] failures: key untouched" cmp -s "$D/id_ed25519" "$WORK/key.before"
  check "[$s] failures: no leftover .new key" sh -c "! ls '$D' | grep -q '\.new'"
  check "[$s] failures: nothing injected" test ! -e /tmp/rh-pwned

  # -- not substituted / not served by the server ------------------------------
  RH_TEST_MODE=1 RH_TEST_DIR="$WORK/raw" $(shcmd "$s") "$BS" >"$O.raw" 2>&1; RC=$?
  check "[$s] raw script refuses to run" test "$RC" = 1
  check "[$s] raw script explains why" has "$O.raw" "Could not start: This script has to be downloaded from your RemoteHound server"
  check "[$s] raw script: diagnostics say what is not known" sh -c "
    grep -qxF '    Server:      not set (this script did not come from a RemoteHound server)' '$O.raw' &&
    grep -qxF '    Public IP:   not known' '$O.raw' && grep -qxF '    Computer:    not checked yet' '$O.raw'"

  # -- wget instead of curl (also keeps the problem+json body of a 410) -----------
  if [ "$s" = sh ] && command -v wget >/dev/null 2>&1; then
    RH_TEST_NO_CURL=1; export RH_TEST_NO_CURL
    runbs "$s" k7q2mz "$WORK/wget home" "$O.wget" wget-host.1
    check "[$s] wget: enrol exit 0" test "$RC" = 0
    check "[$s] wget: connected" has "$O.wget" "Connected as"
    check "[$s] wget: request JSON well-formed" json_ok k7q2mz wget-host.1 "$WORK/wget home/remotehound/id_ed25519.pub"
    runbs "$s" usedzz "$WORK/wget home" "$O.wget2"
    check "[$s] wget: used code detail shown" has "$O.wget2" "This code has already been used (ENROLL_CODE_USED). Fix:"
    unset RH_TEST_NO_CURL
  fi

  # -- uninstall dry run ---------------------------------------------------------
  RH_TEST_MODE=1 $(shcmd "$s") "$D/uninstall.sh" >"$O.un" 2>&1; RC=$?
  check "[$s] uninstall: dry run exit 0" test "$RC" = 0
  check "[$s] uninstall: would remove the folder" has "$O.un" "would run: rm -rf $D"
  check "[$s] uninstall: dry run kept the folder" test -f "$D/device.conf"
  # -- uninstall for real (client v16): a per-user install in a test home, with stub
  #    launchctl/systemctl, so nothing on this computer is touched. A step that fails is
  #    reported, the others are still tried, and only a complete removal says "removed".
  UN="$WORK/$s unreal"; UB="$UN/bin"; mkdir -p "$UB"
  cat >"$UB/launchctl" <<'EOF'
#!/bin/sh
echo "launchctl $*" >>"$UN_CALLS"
case $1 in
  print) if [ -n "${UN_SWVERS:-}" ]; then echo "Unrecognized subcommand: print" >&2; exit 1; fi; exit 113 ;;   # OS X 10.9 has no print
  list) exit "${UN_LIST_RC:-113}" ;;   # 113: nothing loaded
esac
exit 0
EOF
  printf '#!/bin/sh\necho "$UN_SWVERS"\n' >"$UB/sw_vers"
  printf '#!/bin/sh\nif [ "$*" = -s ] && [ -n "${UN_UNAME:-}" ]; then echo "$UN_UNAME"; exit 0; fi\nexec %s "$@"\n' "$(command -v uname)" >"$UB/uname"
  cat >"$UB/systemctl" <<'EOF'
#!/bin/sh
echo "systemctl $*" >>"$UN_CALLS"
case " $* " in *" is-active "*) exit 3 ;; esac   # not running
exit 0
EOF
  cat >"$UB/rm" <<'EOF'
#!/bin/sh
for a in "$@"; do
  echo "rm $a" >>"$UN_CALLS"
  if [ -n "${UN_FAIL1:-}" ] && [ "$a" = "$UN_FAIL1" ]; then exit 1; fi
  if [ -n "${UN_FAIL2:-}" ] && [ "$a" = "$UN_FAIL2" ]; then exit 1; fi
done
exec /bin/rm "$@"
EOF
  chmod 755 "$UB"/*
  # unreal FAIL1 FAIL2: a fresh install in $UN, uninstall.sh run for real; sets RC, UO, UDIR, USVC
  unreal() {
    UH="$UN/home"; UDIR="$UN/x/remotehound"; UO="$UN.out"
    /bin/rm -rf "$UH" "$UN/x" "$UN.calls"; mkdir -p "$UDIR" "$UH/.config/systemd/user" "$UH/Library/LaunchAgents"
    extract "$BS" RH_UNINSTALL_EOF >"$UDIR/uninstall.sh"; : >"$UDIR/device.conf"
    case ${UN_UNAME:-$(uname -s)} in
      Darwin) USVC="$UH/Library/LaunchAgents/net.remotehound.tunnel.plist" ;;
      *)      USVC="$UH/.config/systemd/user/remotehound-tunnel.service" ;;
    esac
    : >"$USVC"; USURV=""
    # UN_SURVIVOR=1: a process using the folder that ignores SIGTERM (an ssh -R left behind)
    if [ "${UN_SURVIVOR:-}" = 1 ]; then sh -c 'trap "" TERM; while :; do sleep 1; done' "$UDIR/ssh" & USURV=$!; fi
    env HOME="$UH" PATH="$UB:$PATH" UN_CALLS="$UN.calls" UN_FAIL1="$1" UN_FAIL2="$2" \
      UN_UNAME="${UN_UNAME:-}" UN_SWVERS="${UN_SWVERS:-}" UN_LIST_RC="${UN_LIST_RC:-}" \
      $(shcmd "$s") "$UDIR/uninstall.sh" >"$UO" 2>&1; RC=$?
    if [ -n "$USURV" ]; then kill -9 "$USURV" 2>/dev/null; wait "$USURV" 2>/dev/null; fi
  }
  UN_UNAME=""; UN_SWVERS=""; UN_LIST_RC=""; UN_SURVIVOR=""
  unreal "" ""
  check "[$s] uninstall (real, stubs): everything removed -> exit 0, says removed" sh -c "
    test $RC = 0 && grep -q '^RemoteHound has been removed from this computer.\$' '$UO' &&
    test ! -e '$UDIR' && test ! -e '$USVC'"
  unreal "/dev/null/none" "$UN/x/remotehound"; UFUL=$UDIR
  check "[$s] uninstall (real, stubs): the folder cannot be deleted -> exit 1, never says removed, names it" sh -c "
    test $RC = 1 && ! grep -q 'has been removed' '$UO' && grep -q 'could not be removed completely' '$UO' &&
    grep -qF '$UFUL' '$UO' && test -d '$UFUL'"
  unreal "$USVC" ""
  check "[$s] uninstall (real, stubs): the service entry cannot be deleted -> exit 1, the folder is still deleted" sh -c "
    test $RC = 1 && ! grep -q 'has been removed' '$UO' && grep -q 'could not be removed completely' '$UO' &&
    grep -qF '$USVC' '$UO' && test -e '$USVC' && test ! -e '$UDIR' && grep -qxF 'rm $UDIR' '$UN.calls'"
  # OS X 10.9 has no launchctl print: launchctl list says whether the job is still loaded.
  UN_UNAME=Darwin; UN_SWVERS=10.9.5; UN_LIST_RC=0; unreal "" ""; UN_UNAME=""; UN_SWVERS=""; UN_LIST_RC=""
  check "[$s] uninstall (real, stubs): OS X 10.9 with the job still loaded (launchctl list) -> exit 1, says so" sh -c "
    test $RC = 1 && ! grep -q 'has been removed' '$UO' && grep -q 'net.remotehound.tunnel is still loaded' '$UO'"
  UN_UNAME=Darwin; UN_SWVERS=10.9.5; unreal "" ""; UN_UNAME=""; UN_SWVERS=""
  check "[$s] uninstall (real, stubs): OS X 10.9 with the job unloaded -> exit 0" sh -c "test $RC = 0 && grep -q 'has been removed' '$UO'"
  # A process still using the folder (an ssh -R that outlived the watchdog) and ignores SIGTERM.
  UN_SURVIVOR=1; unreal "" ""; UN_SURVIVOR=""
  check "[$s] uninstall (real, stubs): a process still using the folder -> exit 1, names it" sh -c "
    test $RC = 1 && ! grep -q 'has been removed' '$UO' && grep -q 'still using $UDIR' '$UO'"

  # ---------------------------------------------------------------------------
  # (d) watchdog
  # ---------------------------------------------------------------------------
  W="$WORK/$s wd/remotehound"; mkdir -p "$(dirname "$W")"; cp -R "$D" "$W"
  SO="$WORK/$s stub"; mkdir -p "$SO"
  wd() {  # wd MODE [extra env...]: run the watchdog in the background, sets WPID
    md=$1; shift
    env PATH="$STUB:$PATH" RH_TEST_MODE=1 RH_TEST_FAST=1 STUB_OUT="$SO" STUB_MODE="$md" STUB_DEV="$DEV2" "$@" \
      $(shcmd "$s") "$W/tunnel.sh" 2>>"$SO/watchdog.stderr" &
    WPID=$!
  }
  # revoked: control lines logged, state written, exit 0
  wd revoke; wait_pid "$WPID" 100; RC=$?
  check "[$s] watchdog revoked: exits 0" test "$RC" = 0
  check "[$s] watchdog revoked: state=revoked" sh -c "test \"\$(cat '$W/state')\" = revoked"
  check "[$s] watchdog revoked: control lines in log" sh -c "
    grep -Eq '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z INFO server: ok $DEV2\$' '$W/tunnel.log' &&
    grep -q 'INFO server: ping\$' '$W/tunnel.log' && grep -q 'INFO server: revoked\$' '$W/tunnel.log' &&
    grep -q 'INFO ssh exited rc=0\$' '$W/tunnel.log'"
  check "[$s] watchdog: ssh arguments per protocol" sh -c "
    a='$SO/args'
    grep -qx -- '-T' \"\$a\" && grep -qx 'StrictHostKeyChecking=yes' \"\$a\" && grep -qx 'BatchMode=yes' \"\$a\" &&
    grep -qx 'IdentitiesOnly=yes' \"\$a\" && grep -qx 'ExitOnForwardFailure=yes' \"\$a\" &&
    grep -qx 'ServerAliveInterval=15' \"\$a\" && grep -qx 'ServerAliveCountMax=3' \"\$a\" &&
    grep -qx 'ConnectTimeout=15' \"\$a\" && grep -qx '2222' \"\$a\" &&
    grep -qxF 'UserKnownHostsFile=\"$W/known_hosts\"' \"\$a\" && grep -qxF '$W/id_ed25519' \"\$a\" &&
    grep -qx '22:localhost:22' \"\$a\" && grep -qx '5900:localhost:5900' \"\$a\" &&
    grep -qx '$DEV2@rh.test.invalid' \"\$a\" && grep -qx 'agent' \"\$a\" && grep -qx 'v2' \"\$a\" &&
    grep -Eqx 'os=(macos|linux)' \"\$a\" && grep -qx 'ver=18' \"\$a\" && grep -Eqx 'host=[A-Za-z0-9._-]+' \"\$a\" &&
    grep -qx 'services=ssh:22,vnc:5900' \"\$a\" && grep -qx 'tasks=off' \"\$a\""
  if [ "$(uname -s)" = Darwin ]; then
    check "[$s] watchdog (macOS): model, console user and macOS version facts" sh -c "
      a='$SO/args'
      grep -Eqx 'model=[A-Za-z0-9,.]+' \"\$a\" && grep -Eqx 'user=[A-Za-z0-9._-]+' \"\$a\" && grep -Eqx 'osver=[0-9.]+' \"\$a\""
    check "[$s] watchdog (macOS): keeps the Mac awake for its own lifetime" sh -c "
      c='$SO/caffeinate'; grep -qx -- '-s' \"\$c\" && grep -qx -- '-w' \"\$c\" && grep -Eqx '[0-9]+' \"\$c\""
    check "[$s] watchdog (macOS): product name and serial from ioreg" sh -c "
      a='$SO/args'; grep -Eqx 'product=[A-Za-z0-9._,~-]{1,80}' \"\$a\" && grep -Eqx 'serial=[A-Za-z0-9._-]{1,64}' \"\$a\""
  else
    check "[$s] watchdog (Linux): no Mac facts, no caffeinate" sh -c "
      ! grep -Eq '^(model|user|osver)=' '$SO/args' && test ! -e '$SO/caffeinate'"
  fi
  # hardware facts (client 9): encoded for a space-split line, hostile bytes dropped, empty left out
  HW="$WORK/$s hw"; mkdir -p "$HW"
  # (each run starts unrevoked and without the last run's arguments, so a stale file cannot pass)
  printf 'Test Board (Rev 2)\n' >"$HW/product"; printf 'C02X;$(reboot) 12\t5\n' >"$HW/serial"
  rm -f "$W/state" "$SO/args"; wd revoke RH_TEST_HW_DIR="$HW"; wait_pid "$WPID" 100
  check "[$s] watchdog: product= writes spaces as _ and brackets as ~" grep -qx 'product=Test_Board_~Rev_2~' "$SO/args"
  check "[$s] watchdog: serial= keeps only [A-Za-z0-9._-]" grep -qx 'serial=C02Xreboot125' "$SO/args"
  : >"$HW/product"; : >"$HW/serial"
  rm -f "$W/state" "$SO/args"; wd revoke RH_TEST_HW_DIR="$HW"; wait_pid "$WPID" 100
  check "[$s] watchdog: no product= or serial= when there is none" sh -c "test -s '$SO/args' && ! grep -Eq '^(product|serial)=' '$SO/args'"
  check "[$s] watchdog: stdin carried the log tail" has "$SO/stdin" "INFO connecting to rh.test.invalid:2222 as $DEV2"
  check "[$s] watchdog: no private key in log or upload" no_secret "$W/id_ed25519" "$W/tunnel.log" "$SO/stdin"
  # device tasks: the level in the agent line, the runner started on "task" and "ok"
  rm -f "$W/state" /tmp/rh-pwned; printf 'RH_TASKS=catalog\nRH_TASKS_PAUSED=0\n' >"$W/tasks.conf"; : >"$SO/tasks.log"
  wd tasks RH_TEST_ROOT=1 RH_TEST_TASKS_LOG="$SO/tasks.log"; wait_pid "$WPID" 100
  tcheck "[$s] watchdog (root, catalog): agent v2 … tasks=catalog" sh -c "grep -qx 'v2' '$SO/args' && grep -qx 'tasks=catalog' '$SO/args'"
  tcheck "[$s] watchdog (root, catalog): updates=none without keys; after ok, .connected holds its version" sh -c "
    grep -qx 'updates=none' '$SO/args' && test \"\$(cat '$W/.connected')\" = \"\$(sed -n 's/^RH_CLIENT_VERSION=//p' '$W/device.conf')\""
  tcheck "[$s] watchdog: 'ok' starts flush, a valid 'task' line starts the runner, bad ones nothing" sh -c "
    test \"\$(cat '$SO/tasks.log')\" = \"\$(printf 'flush\nrun run_abcdefgh2345')\" && test ! -e /tmp/rh-pwned &&
    grep -q 'INFO server: task run_abcdefgh2345\$' '$W/tunnel.log'"
  rm -f "$W/state"; : >"$SO/tasks.log"; printf 'RH_TASKS=custom\nRH_TASKS_PAUSED=1\n' >"$W/tasks.conf"
  wd tasks RH_TEST_ROOT=1 RH_TEST_TASKS_LOG="$SO/tasks.log"; wait_pid "$WPID" 100
  tcheck "[$s] watchdog (paused): reports tasks=off, still lets the runner answer" sh -c "
    grep -qx 'tasks=off' '$SO/args' && grep -qx 'run run_abcdefgh2345' '$SO/tasks.log'"
  rm -f "$W/state"; : >"$SO/tasks.log"; printf 'RH_TASKS=catalog\nRH_TASKS_PAUSED=0\n' >"$W/tasks.conf"
  wd tasks RH_TEST_TASKS_LOG="$SO/tasks.log"; wait_pid "$WPID" 100
  tcheck "[$s] watchdog (not root): tasks=off and the runner is never started" sh -c "grep -qx 'tasks=off' '$SO/args' && test ! -s '$SO/tasks.log'"
  # The runner is really started here, not just noted. macOS 26's nohup gives up in a system service ("can't detach
  # from console"), so the stub does too; systemd-run is refused so that the fallbacks are what is tested.
  mkdir -p "$SO/nobin"; mv "$W/remotehound-tasks" "$SO/runner.real"
  printf '#!/bin/sh\nexit 127\n' >"$SO/nobin/nohup"; cp "$SO/nobin/nohup" "$SO/nobin/systemd-run"; chmod 755 "$SO/nobin/"*
  cat >"$W/remotehound-tasks" <<EOF
g=\$(ps -o pgid= -p \$\$ | tr -d ' ')
[ "\$g" = \$\$ ] && g=own || g=shared
kill -HUP \$\$
echo "\$* group=\$g hup=ignored" >>'$SO/started'
EOF
  for v in all nosetsid noperl; do
    case $v in all) vp=$PATH; g=own ;; nosetsid) vp=$NOSETSID; g=own ;; noperl) vp=$NOPERL; g=shared ;; esac
    rm -f "$W/state"; : >"$SO/started"
    wd tasks PATH="$SO/nobin:$STUB:$vp" RH_TEST_ROOT=1; wait_pid "$WPID" 100
    i=0; while [ "$(wc -l <"$SO/started")" -lt 2 ] && [ "$i" -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
    tcheck "[$s] watchdog ($v): the runner starts without nohup and ignores a hang-up (process group: $g)" sh -c "
      test \"\$(sort '$SO/started')\" = \"\$(printf 'flush group=$g hup=ignored\nrun run_abcdefgh2345 group=$g hup=ignored')\""
  done
  mv -f "$SO/runner.real" "$W/remotehound-tasks"
  printf 'RH_TASKS=off\nRH_TASKS_PAUSED=0\n' >"$W/tasks.conf"
  rm -f "$W/state"
  wd config; wait_pid "$WPID" 100
  check "[$s] watchdog: real ssh -G accepts the options (paths with spaces)" sh -c "
    c='$SO/config'
    grep -qixF 'userknownhostsfile $W/known_hosts' \"\$c\" && grep -qixF 'identityfile $W/id_ed25519' \"\$c\" &&
    grep -qix 'stricthostkeychecking true' \"\$c\" && grep -qix 'exitonforwardfailure yes' \"\$c\" &&
    grep -qix 'batchmode yes' \"\$c\" && grep -qix 'port 2222' \"\$c\" && grep -qix 'user $DEV2' \"\$c\" &&
    grep -qix 'serveraliveinterval 15' \"\$c\" && grep -Eqi '^remoteforward 22 \\[?localhost\\]?:22\$' \"\$c\""
  # stays down once revoked
  rm -f "$SO/args"
  wd revoke; wait_pid "$WPID" 100; RC=$?
  check "[$s] watchdog revoked: re-start exits 0 without connecting" sh -c "test $RC = 0 && test ! -e '$SO/args'"
  check "[$s] watchdog revoked: says so in the log" has "$W/tunnel.log" "device is revoked; not connecting"
  # backoff: 255 every time -> 4 8 16 ... 300 300, jitter within 0..b/2
  rm -f "$W/state"; : >"$W/tunnel.log"
  wd fail RH_TEST_MAX_LOOPS=9; wait_pid "$WPID" 200; RC=$?
  SEQ=$(sed -n 's/.* retrying in \([0-9]*\)s (+[0-9]*s jitter)$/\1/p' "$W/tunnel.log" | tr '\n' ' ')
  check "[$s] watchdog backoff: sequence 4 8 16 32 64 128 256 300 300 (got: $SEQ)" \
    test "$SEQ" = "4 8 16 32 64 128 256 300 300 "
  check "[$s] watchdog backoff: jitter within 0..backoff/2" sh -c "
    sed -n 's/.* retrying in \([0-9]*\)s (+\([0-9]*\)s jitter)\$/\1 \2/p' '$W/tunnel.log' |
    awk '{ if (\$2 < 0 || \$2 > int(\$1 / 2)) bad = 1; n++ } END { exit (bad || n != 9) }'"
  check "[$s] watchdog backoff: rc and ssh error logged" sh -c "
    grep -q 'INFO ssh exited rc=255\$' '$W/tunnel.log' && grep -q 'WARN ssh: ssh: connect to host' '$W/tunnel.log'"
  # SIGTERM while connected: ssh is stopped, watchdog leaves cleanly
  rm -f "$SO/pid"
  wd hang; i=0; while [ ! -s "$SO/pid" ] && [ "$i" -lt 50 ]; do sleep 0.1; i=$((i + 1)); done
  SPID=$(cat "$SO/pid" 2>/dev/null); sleep 0.3
  kill -TERM "$WPID" 2>/dev/null; wait_pid "$WPID" 50; RC=$?
  check "[$s] watchdog SIGTERM: exits promptly (rc=$RC)" test "$RC" != 124
  check "[$s] watchdog SIGTERM: ssh child stopped" sh -c "test -n '$SPID' && ! kill -0 '$SPID' 2>/dev/null"
  check "[$s] watchdog SIGTERM: logged and cleaned up" sh -c "
    grep -q 'INFO stopping (SIGTERM)\$' '$W/tunnel.log' && test ! -e '$W/.control' && test ! -e '$W/tunnel.pid'"
  [ -n "$SPID" ] && kill "$SPID" 2>/dev/null
  # log rotation at 1 MB, keep 1; upload is at most 50 lines
  awk 'BEGIN { for (i = 0; i < 12000; i++) printf "2026-01-01T00:00:00Z INFO filler %06d xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n", i }' >"$W/tunnel.log"
  rm -f "$W/state" "$W/tunnel.log.1"
  wd revoke; wait_pid "$WPID" 100
  check "[$s] watchdog log rotation: tunnel.log.1 kept, tunnel.log fresh" sh -c "
    test \$(wc -c <'$W/tunnel.log.1') -gt 1048576 && test \$(wc -c <'$W/tunnel.log') -lt 4096 &&
    grep -q 'server: revoked' '$W/tunnel.log'"
  check "[$s] watchdog: uploads at most 50 log lines" test "$(wc -l <"$SO/stdin")" -le 50
  # invalid device.conf: refuses to connect
  rm -f "$W/state" "$SO/args"
  sed 's/^RH_DEVICE_ID=.*/RH_DEVICE_ID=dev_X;rm/' "$W/device.conf" >"$W/device.conf.x" && mv "$W/device.conf.x" "$W/device.conf"
  wd revoke; wait_pid "$WPID" 100; RC=$?
  check "[$s] watchdog bad config: exit 1, no ssh, error logged" sh -c "
    test $RC = 1 && test ! -e '$SO/args' && grep -q 'ERROR device.conf' '$W/tunnel.log'"

  # -- auto-knock (protocol section 11): real datagrams to a local listener ------
  K="$WORK/$s kwd/remotehound"; mkdir -p "$(dirname "$K")"; cp -R "$D" "$K"
  knockconf "$K/knock.conf"
  kwd() {  # kwd MODE WINDOW STEP: three attempts, sets RC; datagrams go to $KREC
    : >"$KREC"; : >"$K/tunnel.log"; rm -f "$K/state" "$K/.knock_window"
    env PATH="$STUB:$PATH" RH_TEST_MODE=1 RH_TEST_FAST=1 STUB_OUT="$SO" STUB_MODE="$1" STUB_DEV="$DEV2" RH_TEST_MAX_LOOPS=3 \
      RH_TEST_KNOCK_WINDOW="$2" RH_TEST_KNOCK_STEP="$3" $(shcmd "$s") "$K/tunnel.sh" 2>>"$SO/watchdog.stderr" & WPID=$!
    wait_pid "$WPID" 200; RC=$?
    sleep 0.3   # the listener writes what it got
  }
  kwd fail 1000 1
  check "[$s] knock: on start and after every refused connect (3 attempts, 3 knocks)" sh -c "
    test \$(grep -c ' INFO knocked 127.0.0.1 kn_adatest0001\$' '$K/tunnel.log') = 3"
  check "[$s] knock: the datagrams are the HMAC sequence (checked independently)" test "$(knocks)" = 3
  check "[$s] knock: each knock comes before its connect" sh -c "
    awk '/ INFO knocked / { k++ } / INFO connecting to / { c++; if (c > k) bad = 1 } END { exit (bad || c != 3) }' '$K/tunnel.log'"
  kwd denied 2000 1
  check "[$s] knock: an auth failure (key refused) knocks only on start, never after" sh -c "
    test \$(grep -c ' INFO knocked ' '$K/tunnel.log') = 1 && test \$(grep -c ' INFO connecting to ' '$K/tunnel.log') = 3"
  check "[$s] knock: one knock's datagrams after an auth failure" test "$(knocks)" = 1
  kwd fail 3000 0
  check "[$s] knock: at most once per 30 s window (3 refused connects in one window, 1 knock)" sh -c "
    test \$(grep -c ' INFO knocked ' '$K/tunnel.log') = 1"
  check "[$s] knock: one knock's datagrams in one window" test "$(knocks)" = 1
  check "[$s] knock: the secret is never logged or uploaded" sh -c "
    ! grep -qF '$KSECRET' '$K/tunnel.log' '$SO/stdin' '$SO/args' '$SO/watchdog.stderr'"
  # without bash or openssl it says so once and connects anyway
  if [ "$s" != bash ] && [ -n "$NOBIN" ]; then
    : >"$K/tunnel.log"; rm -f "$K/.knock_window"
    env PATH="$STUB:$NOBIN" RH_TEST_MODE=1 RH_TEST_FAST=1 STUB_OUT="$SO" STUB_MODE=fail STUB_DEV="$DEV2" RH_TEST_MAX_LOOPS=3 \
      RH_TEST_KNOCK_WINDOW=4000 RH_TEST_KNOCK_STEP=1 $(shabs "$s") "$K/tunnel.sh" 2>>"$SO/watchdog.stderr" & WPID=$!
    wait_pid "$WPID" 200
    check "[$s] knock: no bash/openssl -> logged once, no knock, still connects" sh -c "
      test \$(grep -c 'not knocking: bash or openssl is not installed' '$K/tunnel.log') = 1 &&
      ! grep -q ' knocked ' '$K/tunnel.log' && test \$(grep -c ' INFO connecting to ' '$K/tunnel.log') = 3"
  fi
  # a damaged knock.conf: knock.sh refuses it, the watchdog logs and carries on
  sed "s#^RH_KNOCK_HOST=.*#RH_KNOCK_HOST=127.0.0.1;touch $PWNK#" "$K/knock.conf" >"$K/knock.conf.x" && mv "$K/knock.conf.x" "$K/knock.conf"
  kwd fail 5000 0
  check "[$s] knock: invalid knock.conf -> knock refused (rc=2), nothing sent, still connects" sh -c "
    grep -q 'WARN knock failed (rc=2)' '$K/tunnel.log' && test ! -s '$KREC' && test ! -e '$PWNK' &&
    test \$(grep -c ' INFO connecting to ' '$K/tunnel.log') = 3"
  check "[$s] knock: a failed knock does not use up its window (3 tries in one window)" sh -c "
    test \$(grep -c 'WARN knock failed (rc=2)' '$K/tunnel.log') = 3"

  # ---------------------------------------------------------------------------
  # (e) adopt mode: the install script a typed device fetches over SSH
  #     (protocol section 10). No code, no HTTP; a fresh key, bound over ssh
  #     with the typed key (`rekey v1`), and the typed pin.
  # ---------------------------------------------------------------------------
  AH="$WORK/$s adopthome"; AK="$AH/.remotehound/rh.test.invalid-2222"; mkdir -p "$AK"
  ssh-keygen -q -t rsa -b 3072 -m PEM -N '' -C remotehound -f "$AK/id_rsa" </dev/null >/dev/null 2>&1
  AKH="[rh.test.invalid]:2222 ssh-rsa $(awk '{ print $2 }' "$AK/id_rsa.pub")"
  mkadopt() {  # mkadopt OUT DEVICE_ID [FORWARDS] [KNOWN_HOSTS] [KEY]
    sed -e "s#__RH_BASE_URL__#$BASE#" -e "s#__RH_ADOPT_ID__#$2#" -e "s#__RH_ADOPT_HOST__#rh.test.invalid#" \
      -e "s#__RH_ADOPT_PORT__#2222#" -e "s#__RH_ADOPT_KH__#${4:-$AKH}#" -e "s#__RH_ADOPT_FWD__#${3:-22:localhost:22 5900:localhost:5900}#" \
      -e "s#__RH_ADOPT_KEY__#${5:-id_rsa}#" "$BS" >"$1"
  }
  # runadopt SCRIPT DIR OUT STUBMODE [HOME]: sets RC; the stub ssh records the rekey login in DIR.stub
  runadopt() {
    mkdir -p "$2.stub"
    env PATH="${RA_PATH:+$RA_PATH:}$STUB:$PATH" STUB_OUT="$2.stub" STUB_MODE="$4" RH_TEST_MODE=1 RH_TEST_DIR="$2" RH_TEST_SERVICES="ssh:22 vnc:5900" \
      RH_TEST_ADOPT_HOME="${5:-$AH}" $(shcmd "$s") "$1" >"$3" 2>&1; RC=$?
  }
  AD="$WORK/$s adopt/remotehound"; AO="$WORK/$s.adopt.out"
  # with a knock credential filled in by the server (install over SSH, section 11)
  mkadopt "$WORK/adopt-k-$s.sh" dev_adopt02
  sed -e "s#__RH_KNOCK_ID__#kn_adatest0002#" -e "s#__RH_KNOCK_SECRET__#$KSECRET#" -e "s#__RH_KNOCK_BASE__#40000#" \
    -e "s#__RH_KNOCK_RANGE__#1024#" -e "s#__RH_KNOCK_HOST__#rh.test.invalid#" "$WORK/adopt-k-$s.sh" >"$WORK/adopt-k2-$s.sh"
  runadopt "$WORK/adopt-k2-$s.sh" "$WORK/$s adoptk" "$AO.k" rekey
  check "[$s] adopt: the script's knock credential lands in knock.conf (600), never on screen" sh -c "
    test $RC = 0 && grep -qx 'RH_KNOCK_ID=kn_adatest0002' '$WORK/$s adoptk/remotehound/knock.conf' &&
    test \"\$(ls -l '$WORK/$s adoptk/remotehound/knock.conf' | cut -c1-10)\" = -rw------- && ! grep -qF '$KSECRET' '$AO.k'"
  mkadopt "$WORK/adopt-$s.sh" dev_adopt01
  REQS=$(wc -l <"$WORK/requests.jsonl" | tr -d ' ')
  runadopt "$WORK/adopt-$s.sh" "$WORK/$s adopt" "$AO" rekey
  check "[$s] adopt: exit 0" test "$RC" = 0
  check "[$s] adopt: unfilled knock placeholders mean no knocking" test ! -e "$AD/knock.conf"
  check "[$s] adopt: no HTTP request at all" test "$(wc -l <"$WORK/requests.jsonl" | tr -d ' ')" = "$REQS"
  NK=$(ls "$AD" 2>/dev/null | grep -E '^id_(ed25519|rsa)$' | head -1)
  check "[$s] adopt: a fresh key of its own (600), not the typed key" sh -c "
    test -n '$NK' && ! cmp -s '$AK/id_rsa' '$AD/$NK' && test \"\$(ls -l '$AD/$NK' | cut -c1-10)\" = -rw-------"
  check "[$s] adopt: rekey login with the typed key binds the new public key" sh -c "
    a='$WORK/$s adopt.stub/args'
    grep -qxF '$AK/id_rsa' \"\$a\" && grep -qx 'dev_adopt01+install@rh.test.invalid' \"\$a\" &&
    grep -qx 'HostKeyAlgorithms=ssh-rsa' \"\$a\" && grep -qx 'rekey' \"\$a\" && grep -qx 'v1' \"\$a\" &&
    grep -qxF \"\$(awk '{ print \$2 }' '$AD/$NK.pub')\" \"\$a\" && ! grep -q 'PRIVATE' \"\$a\""
  check "[$s] adopt: the rekey comes after stage 4's prompts (nothing can interrupt it before the key is in place)" sh -c "
    awk '/^\[4\/6\]/ { s4 = NR } /The server now knows only this new key/ { rk = NR } /^\[5\/6\]/ { s5 = NR }
         END { exit !(s4 && rk && s5 && s4 < s5 && s5 < rk) }' '$AO'"
  check "[$s] adopt: device.conf names the new key; the RSA pin is kept" sh -c "
    grep -qx 'RH_DEVICE_ID=dev_adopt01' '$AD/device.conf' && grep -qx 'RH_KEYFILE=$NK' '$AD/device.conf' &&
    grep -qx 'RH_FORWARDS=22:localhost:22 5900:localhost:5900' '$AD/device.conf' &&
    test \"\$(cat '$AD/known_hosts')\" = '$AKH'"
  SA="$WORK/$s adopt wd"; mkdir -p "$SA"
  env PATH="$STUB:$PATH" RH_TEST_MODE=1 RH_TEST_FAST=1 STUB_OUT="$SA" STUB_MODE=revoke STUB_DEV=dev_adopt01 \
    $(shcmd "$s") "$AD/tunnel.sh" 2>/dev/null & WPID=$!; wait_pid "$WPID" 100
  check "[$s] adopt watchdog: uses the new key and names the pinned (RSA) host key type" sh -c "
    grep -qxF '$AD/$NK' '$SA/args' && grep -qx 'HostKeyAlgorithms=ssh-rsa' '$SA/args' &&
    grep -qx 'dev_adopt01@rh.test.invalid' '$SA/args' && grep -qx 'agent' '$SA/args'"
  # -- the new key replaces an earlier install's without ever leaving none (client v16): a move
  #    that fails (a full disk) keeps the old pair in place and the new one whole, never deleted.
  MVB="$WORK/$s mvbin"; mkdir -p "$MVB"; RA_PATH=""
  cat >"$MVB/mv" <<'EOF'
#!/bin/sh
for a in "$@"; do last=$a; done
if [ "$last" = "$MV_FAIL" ]; then echo "mv: cannot move to $last (test)" >&2; exit 1; fi
exec /bin/mv "$@"
EOF
  chmod 755 "$MVB/mv"
  for mvf in pub key; do
    AM="$WORK/$s adoptmv-$mvf"; AMD="$AM/remotehound"; rm -rf "$AM" "$AM.stub"; mkdir -p "$AMD"
    ssh-keygen -q -t ed25519 -N '' -C old -f "$AMD/id_ed25519" </dev/null >/dev/null 2>&1   # an earlier install's key
    cp "$AMD/id_ed25519" "$AM/old.key"; cp "$AMD/id_ed25519.pub" "$AM/old.pub"
    case $mvf in pub) MV_FAIL="$AMD/id_ed25519.pub" ;; *) MV_FAIL="$AMD/id_ed25519" ;; esac
    export MV_FAIL; RA_PATH=$MVB
    runadopt "$WORK/adopt-$s.sh" "$AM" "$AO.mv" rekey
    RA_PATH=""; unset MV_FAIL
    check "[$s] adopt: moving the new key fails ($mvf) -> exit 1, says so, the earlier key pair untouched" sh -c "
      test $RC = 1 && grep -q 'new key could not be put in place' '$AO.mv' &&
      cmp -s '$AM/old.key' '$AMD/id_ed25519' && cmp -s '$AM/old.pub' '$AMD/id_ed25519.pub'"
    check "[$s] adopt: moving the new key fails ($mvf) -> the key the server now knows is kept whole, key and .pub" sh -c "
      b=\$(ssh-keygen -y -f '$AMD/id_ed25519.new' 2>/dev/null | awk '{ print \$2 }') && test -n \"\$b\" &&
      grep -qxF \"\$b\" '$AM.stub/args' && test \"\$(awk '{ print \$2 }' '$AMD/id_ed25519.new.pub')\" = \"\$b\""
  done
  # A swap that works also clears another type's leftovers (one key per install), .new included.
  AM="$WORK/$s adoptmv-ok"; AMD="$AM/remotehound"; rm -rf "$AM" "$AM.stub"; mkdir -p "$AMD"
  for f in id_rsa id_rsa.pub id_rsa.new id_rsa.new.pub; do : >"$AMD/$f"; done
  runadopt "$WORK/adopt-$s.sh" "$AM" "$AO.mvok" rekey
  check "[$s] adopt: after the swap no other key is left, not even a .new" sh -c "
    test $RC = 0 && test -s '$AMD/id_ed25519' && test -s '$AMD/id_ed25519.pub' && ! ls '$AMD' | grep -Eq '^id_rsa|\\.new|\\.old|\\.tmp'"
  # First enrollment: a swap that fails stops before the running tunnel (or an update) is stopped.
  FE="$WORK/$s firstmv"; FED="$FE/remotehound"; rm -rf "$FE"; mkdir -p "$FED"
  ssh-keygen -q -t ed25519 -N '' -C old -f "$FED/id_ed25519" </dev/null >/dev/null 2>&1
  cp "$FED/id_ed25519" "$FE.old.key"
  printf 'echo "$*" >"%s"\n' "$FE.hold" >"$FED/remotehound-tasks"
  ( MV_FAIL="$FED/id_ed25519"; PATH="$MVB:$PATH"; export MV_FAIL PATH; runbs "$s" k7q2mx "$FE" "$AO.fe"; echo "$RC" >"$FE.rc" )
  check "[$s] enroll: moving the new key fails -> exit 1 before anything running is stopped; old key in place, new one kept" sh -c "
    test \"\$(cat '$FE.rc')\" = 1 && grep -q 'new key could not be put in place' '$AO.fe' && test ! -e '$FE.hold' &&
    cmp -s '$FE.old.key' '$FED/id_ed25519' && test -s '$FED/id_ed25519.new' && test -s '$FED/id_ed25519.new.pub'"
  # -- reinstall in place (section 10a): the device's own key stays, nothing is bound
  RI="$WORK/$s reinst"; RD="$RI/remotehound"; mkdir -p "$RD"
  ssh-keygen -q -t ed25519 -N '' -C remotehound -f "$RD/id_ed25519" </dev/null >/dev/null 2>&1
  cp "$RD/id_ed25519" "$RI/key.before"; rm -f "$RD/id_ed25519.pub"
  printf 'broken\n' >"$RD/tunnel.sh"; printf 'broken\n' >"$RD/device.conf"
  printf 'RH_TASKS=catalog\nRH_TASKS_PAUSED=1\nRH_UPDATES=off\n' >"$RD/tasks.conf"; cp "$RD/tasks.conf" "$RI/tasks.before"
  printf 'RH_KNOCK_ID=kn_kept00001\n' >"$RD/knock.conf"
  mkadopt "$WORK/reinst-$s.0" dev_adopt01 "" "" id_ed25519
  RP=$(ssh-keygen -y -f "$RD/id_ed25519" | cut -d' ' -f1,2)
  sed -e "s#__RH_ADOPT_REINSTALL__#1#" -e "s#__RH_ADOPT_PUB__#$RP#" "$WORK/reinst-$s.0" >"$WORK/reinst-$s.sh"
  runadopt "$WORK/reinst-$s.sh" "$RI" "$AO.r" rekeyfail
  check "[$s] reinstall: exit 0, no login to bind a key" sh -c "test $RC = 0 && test ! -e '$RI.stub/args' && grep -q 'Keeping this device.s key SHA256:' '$AO.r'"
  check "[$s] reinstall: same key (600), its .pub made again, no other key" sh -c "
    cmp -s '$RI/key.before' '$RD/id_ed25519' && test \"\$(ls -l '$RD/id_ed25519' | cut -c1-10)\" = -rw------- &&
    test \"\$(ssh-keygen -y -f '$RD/id_ed25519' | cut -d' ' -f1,2)\" = \"\$(cut -d' ' -f1,2 '$RD/id_ed25519.pub')\" && test ! -e '$RD/id_rsa' && test ! -e '$RD/id_ed25519.new'"
  check "[$s] reinstall: broken files are rewritten, the task level chosen here stays" sh -c "
    grep -qx 'RH_DEVICE_ID=dev_adopt01' '$RD/device.conf' && grep -qx 'RH_KEYFILE=id_ed25519' '$RD/device.conf' &&
    test \"\$(head -n 1 '$RD/tunnel.sh')\" = '#!/bin/sh' && cmp -s '$RI/tasks.before' '$RD/tasks.conf'"
  check "[$s] reinstall: the server's forwards are the services; a knock credential here is kept when none came" sh -c "
    grep -qx 'RH_SERVICES=ssh:22 vnc:5900' '$RD/device.conf' && grep -qx 'RH_KNOCK_ID=kn_kept00001' '$RD/knock.conf'"
  # denied: no key, an unreadable one, or another device's -> nothing changed
  for bad in missing garbage other; do
    RB="$WORK/$s reinst-$bad"; mkdir -p "$RB/remotehound"; printf 'broken\n' >"$RB/remotehound/device.conf"
    case $bad in
      garbage) printf 'not a key\n' >"$RB/remotehound/id_ed25519" ;;
      other) ssh-keygen -q -t ed25519 -N '' -f "$RB/remotehound/id_ed25519" </dev/null >/dev/null 2>&1 ;;   # another device's
    esac
    runadopt "$WORK/reinst-$s.sh" "$RB" "$AO.rb" rekeyfail
    check "[$s] reinstall: $bad key -> exit 1, nothing changed" sh -c "
      test $RC = 1 && grep -q 'Nothing was changed' '$AO.rb' && test \"\$(cat '$RB/remotehound/device.conf')\" = broken && test ! -e '$RB/remotehound/tunnel.sh'"
  done
  # denied: the server refuses the rekey -> nothing installed
  mkdir -p "$WORK/$s adopt1/remotehound"; printf 'echo "$*" >"%s"\n' "$AO.hold" >"$WORK/$s adopt1/remotehound/remotehound-tasks"
  runadopt "$WORK/adopt-$s.sh" "$WORK/$s adopt1" "$AO.1" rekeyfail
  check "[$s] adopt: rekey refused -> a signed update that is being tried is left alone" test ! -e "$AO.hold"
  check "[$s] adopt: rekey refused -> exit 1, server's reason shown, nothing installed" sh -c "
    test $RC = 1 && grep -q 'did not take this device.s new key: RemoteHound: fetch the install script first' '$AO.1' &&
    test ! -e '$WORK/$s adopt1/remotehound/device.conf' && ! ls '$WORK/$s adopt1/remotehound/' 2>/dev/null | grep -q '^id_'"
  # denied: no typed key where it should be
  runadopt "$WORK/adopt-$s.sh" "$WORK/$s adopt2" "$AO.2" rekey "$WORK/nowhere"
  check "[$s] adopt: no typed key -> exit 1, says where it looked" sh -c "test $RC = 1 && grep -q 'is not in $WORK/nowhere/.remotehound/rh.test.invalid-2222/id_rsa' '$AO.2'"
  # denied: hostile or malformed values in the script; nothing is run or installed
  PWN="$WORK/rhpwn-$s"
  for bad in "id|dev_X;touch $PWN" "fwd|22:localhost:22;touch $PWN" "kh|[rh.test.invalid]:2222 ecdsa-sha2-nistp256 AAAA" "key|../id_rsa"; do
    what=${bad%%|*}; val=${bad#*|}
    case $what in
      id)  mkadopt "$WORK/adopt-bad-$s.sh" "$val" ;;
      fwd) mkadopt "$WORK/adopt-bad-$s.sh" dev_adopt01 "$val" ;;
      kh)  mkadopt "$WORK/adopt-bad-$s.sh" dev_adopt01 "" "$val" ;;
      key) mkadopt "$WORK/adopt-bad-$s.sh" dev_adopt01 "" "" "$val" ;;
    esac
    rm -rf "$WORK/$s adopt3"
    runadopt "$WORK/adopt-bad-$s.sh" "$WORK/$s adopt3" "$AO.3" rekey
    check "[$s] adopt: bad $what in the script -> exit 1, no rekey, nothing installed" sh -c "
      test $RC = 1 && test ! -e '$WORK/$s adopt3/remotehound/device.conf' && test ! -e '$WORK/$s adopt3.stub/args' && test ! -e '$PWN'"
  done

  # -- update mode (client.update, protocol section 12.6): scripts rewritten, nothing else
  UD="$WORK/$s update"; U="$UD/remotehound"; rm -rf "$UD"; mkdir -p "$UD"; cp -R "$D" "$U"
  printf 'tampered\n' >"$U/tunnel.sh"; printf 'old\n' >"$U/remotehound-tasks"; rm -f "$U/knock.sh"
  printf 'RH_TASKS=catalog\nRH_TASKS_PAUSED=1\n' >"$U/tasks.conf"
  mkdir -p "$UD.before"; for f in id_ed25519 known_hosts device.conf tasks.conf; do cp "$U/$f" "$UD.before/$f"; done
  sed -e "s#__RH_BASE_URL__#$BASE#" -e "s#__RH_UPDATE__#1#" "$BS" >"$WORK/update-$s.full"
  packupd "$WORK/update-$s.full" >"$WORK/update-$s.sh"
  REQS=$(wc -l <"$WORK/requests.jsonl" | tr -d ' ')
  RH_TEST_MODE=1 RH_TEST_DIR="$UD" $(shcmd "$s") "$WORK/update-$s.full" >"$O.upd" 2>&1; RC=$?
  tcheck "[$s] update mode: exit 0, one line, no HTTP, no enrollment steps" sh -c "
    test $RC = 0 && grep -q '^RemoteHound client updated in $U (script v18); (test mode) would restart the tunnel.\$' '$O.upd' &&
    test \$(wc -l <'$O.upd') -eq 1 && test \"\$(wc -l <'$WORK/requests.jsonl' | tr -d ' ')\" = '$REQS'"
  tcheck "[$s] update mode: tunnel.sh, knock.sh, remotehound-tasks and uninstall.sh rewritten (700)" sh -c "
    cmp -s '$U/tunnel.sh' '$WORK/tunnel.sh' && cmp -s '$U/remotehound-tasks' '$WORK/remotehound-tasks' && cmp -s '$U/uninstall.sh' '$WORK/uninstall.sh' &&
    cmp -s '$U/knock.sh' '$WORK/knock.sh' && test \"\$(ls -l '$U/knock.sh' | cut -c1-10)\" = -rwx------ &&
    test \"\$(ls -l '$U/remotehound-tasks' | cut -c1-10)\" = -rwx------"
  tcheck "[$s] update mode: key, known_hosts, device.conf and tasks.conf untouched" sh -c "
    for f in id_ed25519 known_hosts device.conf tasks.conf; do cmp -s '$U/'\$f '$UD.before/'\$f || exit 1; done"
  # As the server sends it: packed. That runs the script under /bin/sh, so the other runs here start it directly.
  printf 'tampered\n' >"$U/tunnel.sh"
  RH_TEST_MODE=1 RH_TEST_DIR="$UD" $(shcmd "$s") "$WORK/update-$s.sh" >"$O.updp" 2>&1; RC=$?
  tcheck "[$s] update mode: the packed script does the same and leaves nothing behind" sh -c "
    test $RC = 0 && cmp -s '$O.updp' '$O.upd' && cmp -s '$U/tunnel.sh' '$WORK/tunnel.sh' && test ! -e '$WORK/update-$s.sh.full'"
  sed 's/^RH_DEVICE_ID=.*/RH_DEVICE_ID=dev_X;rm/' "$UD.before/device.conf" >"$U/device.conf"; printf 'tampered\n' >"$U/tunnel.sh"
  RH_TEST_MODE=1 RH_TEST_DIR="$UD" $(shcmd "$s") "$WORK/update-$s.full" >"$O.upd2" 2>&1; RC=$?
  tcheck "[$s] update mode: an invalid device.conf -> exit 1, nothing changed" sh -c "
    test $RC = 1 && grep -q 'is invalid; nothing changed' '$O.upd2' && test \"\$(cat '$U/tunnel.sh')\" = tampered"
  sed -e "s#__RH_UPDATE__#1#" "$BS" >"$WORK/update-raw-$s.sh"
  RH_TEST_MODE=1 RH_TEST_DIR="$UD" $(shcmd "$s") "$WORK/update-raw-$s.sh" >"$O.upd3" 2>&1; RC=$?
  tcheck "[$s] update mode: refuses without the server's address filled in" sh -c "test $RC = 1 && test \"\$(cat '$U/tunnel.sh')\" = tampered"

  # -- one stale lock, six at once (client v16): remotehound-login and remotehound-services.
  #    The rm stub is slow to delete a lock that still names its dead holder, as a busy machine
  #    can be between looking at a lock and acting on it: a client that deletes a stale lock and
  #    creates its own lets a second one delete that new lock too, and both hold it.
  LKB="$WORK/$s lkbin"; mkdir -p "$LKB"
  cat >"$LKB/rm" <<'EOF'
#!/bin/sh
for a in "$@"; do
  if [ "$a" = "$LK_FILE" ] && [ "$(cat "$a" 2>/dev/null)" = "$LK_DEAD" ]; then sleep "0.$LK_I" 2>/dev/null || sleep 1; fi
done
exec /bin/rm "$@"
EOF
  chmod 755 "$LKB/rm"
  for lkt in login services; do
    LKD="$WORK/$s lk $lkt"; rm -rf "$LKD"; mkdir -p "$LKD"
    case $lkt in
      login) extract "$BS" RH_LOGIN_EOF >"$LKD/remotehound-$lkt"; LKF="$LKD/.login_lock" ;;
      *)     extract "$BS" RH_SERVICES_EOF >"$LKD/remotehound-$lkt"; LKF="$LKD/.services_lock" ;;
    esac
    lkdead=$(sh -c 'echo $$'); while ps -p "$lkdead" >/dev/null 2>&1; do lkdead=$(sh -c 'echo $$'); done
    printf '%s\n' "$lkdead" >"$LKF"
    lkpids=""
    for i in 1 2 3 4 5 6; do
      env RH_TEST_MODE=1 RH_DIR="$LKD" PATH="$LKB:$PATH" LK_FILE="$LKF" LK_DEAD="$lkdead" LK_I="$i" \
        $(shcmd "$s") "$LKD/remotehound-$lkt" _lock-probe >"$LKD/probe$i" 2>&1 &
      lkpids="$lkpids $!"
    done
    for p in $lkpids; do wait_pid "$p" 600; done
    [ "$(cat "$LKD"/probe[1-6] | grep -cx HOLD)" = 6 ] || { echo "  $lkt lock probes answered:"; cat "$LKD"/probe[1-6] | sed 's/^/    /'; }
    check "[$s] $lkt lock: six at once on a stale lock -> never two holders, each gets it in turn, nothing left behind" sh -c "
      test \$(cat '$LKD'/probe[1-6] | grep -cx HOLD) = 6 && test ! -e '$LKF' && ! ls -A '$LKD' | grep -q 'lock\\.'"
    # Claims 4 deep whose makers are all gone, the newest minutes old: cleared, the lock taken at once.
    printf '%s\n' "$lkdead" >"$LKF"; lkc="$LKF.claim.$lkdead"
    for i in 1 2 3 4; do printf '%s\n' "$lkdead" >"$lkc"; touch -t 202001010000 "$lkc"; lkc="$lkc.$lkdead"; done
    env RH_TEST_MODE=1 RH_DIR="$LKD" $(shcmd "$s") "$LKD/remotehound-$lkt" _lock-probe >"$LKD/probe1" 2>&1
    check "[$s] $lkt lock: a 4-deep chain of claims whose makers are gone no longer jams it" sh -c "
      test \"\$(cat '$LKD/probe1')\" = HOLD && test ! -e '$LKF' && ! ls -A '$LKD' | grep -q 'lock\\.'"
  done

  # ---------------------------------------------------------------------------
  # (f) device tasks: the runner's state machine (tasks.sh)
  # ---------------------------------------------------------------------------
  tasks_suite "$s"

  # ---------------------------------------------------------------------------
  # (f1) signed client versions (updates.sh): what is refused, what is installed, the way back
  # ---------------------------------------------------------------------------
  updates_suite "$s"

  # ---------------------------------------------------------------------------
  # (f2) passkey sign-in over SSH (login.sh)
  # ---------------------------------------------------------------------------
  login_suite "$s"

  # ---------------------------------------------------------------------------
  # (g) device health: the read-only system.inventory task (inventory.sh)
  # ---------------------------------------------------------------------------
  inventory_suite "$s"

  # ---------------------------------------------------------------------------
  # (h) error log summary: the read-only logs.errors task (logs.sh)
  # ---------------------------------------------------------------------------
  logs_suite "$s"

  # ---------------------------------------------------------------------------
  # (i) security posture: the read-only security.posture task (posture.sh)
  # ---------------------------------------------------------------------------
  posture_suite "$s"

  # ---------------------------------------------------------------------------
  # (i2) security scan: the security.scan task (scan.sh)
  # ---------------------------------------------------------------------------
  [ "${RH_PART:-}" = rest ] || scan_suite "$s"

  # ---------------------------------------------------------------------------
  # (j) more services: remotehound-services and the watchdog's svc= (services.sh)
  # ---------------------------------------------------------------------------
  services_suite "$s"
done

echo
echo "passed: $PASSES  failed: $FAILS${RH_PART:+  (only the part \"$RH_PART\")}"; ENDED=1
[ "$FAILS" -eq 0 ]
