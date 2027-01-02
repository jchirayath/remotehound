# Device task runner tests (@feature:tasks), sourced by client/test/run.sh.
# Exercises remotehound-tasks (protocol section 12) with a stub ssh that serves
# task-fetch payloads from files and records task-result calls and their
# stdin, and stub OS commands (pmset, apt-get, shutdown, useradd, ...) that
# only record their arguments. Nothing on this computer is changed.
#
# tasks_setup            once: writes the stubs into $WORK/tstub
# tasks_suite SHELL      every check, with the runner run by SHELL
# Uses run.sh's WORK, shcmd, has, hasnt, wait_pid; reports with tpass/tfail.

tpass() { PASSES=$((PASSES + 1)); echo "PASS @feature:tasks $*"; }
tfail() { FAILS=$((FAILS + 1)); echo "FAIL @feature:tasks $*"; }
tcheck() { tn=$1; shift; if "$@"; then tpass "$tn"; else tfail "$tn"; fi; }

TSTUB="$WORK/tstub"
SISTUB="$WORK/sistub"   # software.install package managers (only on PATH for those runs)
LSSTUB="$WORK/lsstub"   # a stub ls that shows a chosen macOS listing (ACLs, groups, owners)

tasks_setup() {
  mkdir -p "$TSTUB"
  cat >"$TSTUB/ssh" <<'EOF'
#!/bin/sh
# Stub ssh for the runner: task-fetch serves $TS_PAY/<id>.json (else
# not-found); task-result records stdin and answers per $TS_PAY/<id>.once
# (ok | fail | notfound | down; default ok, used once).
cmd=""
for a in "$@"; do
  if [ -n "$cmd" ]; then cmd="$cmd $a"; fi
  case $a in task-fetch|task-result) cmd=$a ;; *+task@*) printf '%s\n' "$a" >"$TS_OUT/login" ;; esac
done
printf '%s\n' "$@" >"$TS_OUT/args"
set -- $cmd
case ${1:-} in
  task-fetch)
    printf 'fetch %s\n' "$3" >>"$TS_OUT/calls"
    if [ -f "$TS_PAY/$3.json" ]; then cat "$TS_PAY/$3.json"; exit 0; fi
    echo not-found >&2; exit 1 ;;
  task-result)
    cat >"$TS_OUT/result-$3.out"
    printf 'result %s %s %s\n' "$3" "$4" "$5" >>"$TS_OUT/calls"
    mode=ok
    if [ -f "$TS_PAY/$3.once" ]; then mode=$(cat "$TS_PAY/$3.once"); rm -f "$TS_PAY/$3.once"; fi
    case $mode in
      ok) echo ok ;;
      fail) echo garbage; exit 1 ;;
      notfound) echo not-found >&2; exit 1 ;;
      down) echo "ssh: connect to host rh.test.invalid port 2222: Connection refused" >&2; exit 255 ;;
    esac ;;
  *) exit 2 ;;
esac
EOF
  cat >"$TSTUB/rec" <<'EOF'
#!/bin/sh
# Records "<command> <args>" and succeeds.
printf '%s %s\n' "$(basename "$0")" "$*" >>"$TS_OUT/os.log"
EOF
  for c in pmset softwareupdate apt-get shutdown systemctl useradd usermod sysadminctl; do
    cp "$TSTUB/rec" "$TSTUB/$c"
  done
  # softwareupdate records its arguments; -l prints $TS_SU_LIST (a file) if set.
  cat >"$TSTUB/softwareupdate" <<'EOF'
#!/bin/sh
printf 'softwareupdate %s\n' "$*" >>"$TS_OUT/os.log"
if [ "${1:-}" = -l ] && [ -n "${TS_SU_LIST:-}" ]; then cat "$TS_SU_LIST"; fi
exit 0
EOF
  cat >"$TSTUB/sw_vers" <<'EOF'
#!/bin/sh
[ "${TS_SWVERS:-}" = none ] && exit 1
[ "${1:-}" = -productVersion ] && { echo "${TS_SWVERS:-15.8.5}"; exit 0; }
echo "ProductVersion:	${TS_SWVERS:-15.8.5}"
EOF
  cat >"$TSTUB/chpasswd" <<'EOF'
#!/bin/sh
cat >"$TS_OUT/chpasswd.in"; printf 'chpasswd\n' >>"$TS_OUT/os.log"
EOF
  cat >"$TSTUB/df" <<'EOF'
#!/bin/sh
printf 'Filesystem 1024-blocks Used Available Capacity Mounted\n/dev/x 100000000 1 %s 1%% /\n' "${TS_DF:-50000000}"
EOF
  cat >"$TSTUB/who" <<'EOF'
#!/bin/sh
[ -n "${TS_WHO:-}" ] && printf '%s\n' "$TS_WHO"; exit 0
EOF
  cat >"$TSTUB/id" <<'EOF'
#!/bin/sh
case ${1:-} in -*) exec /usr/bin/id "$@" ;; esac
case " ${TS_USERS:-} " in *" $1 "*) echo "uid=501($1)"; exit 0 ;; esac
exit 1
EOF
  cat >"$TSTUB/dseditgroup" <<'EOF'
#!/bin/sh
# dseditgroup -o checkmember -m USER admin: a member unless USER is in TS_NOTADMIN
[ "$1 $2 $3 $5" = "-o checkmember -m admin" ] || exit 64
printf '%s\n' "$4" >>"$TS_OUT/admincheck.log"
case " ${TS_NOTADMIN:-} " in *" $4 "*) echo "no $4 is NOT a member of admin"; exit 67 ;; esac
echo "yes $4 is a member of admin"
EOF
  cat >"$TSTUB/getent" <<'EOF'
#!/bin/sh
[ "$1 $2" = "group sudo" ] && { echo "sudo:x:27:"; exit 0; }; exit 2
EOF
  chmod 755 "$TSTUB"/*

  # software.install (protocol 12.8): package managers that keep a fake package
  # database in $TS_OUT/pkgdb. TS_PKG_FAIL = packages whose install fails (the
  # whole call fails, as with apt/dnf/brew), TS_PKG_MISSING = packages the
  # repositories do not offer. Nothing real is installed.
  mkdir -p "$SISTUB"
  cat >"$SISTUB/pm" <<'EOF'
#!/bin/sh
me=$(basename "$0")
printf '%s %s\n' "$me" "$*" >>"$TS_OUT/os.log"
db="$TS_OUT/pkgdb"; touch "$db"
indb() { grep -qx "$1" "$db"; }
missing() { case " ${TS_PKG_MISSING:-} " in *" $1 "*) return 0 ;; esac; return 1; }
last=""; for a in "$@"; do last=$a; done
case $me in
  dpkg-query) indb "$last" && { printf 'install ok installed'; exit 0; }; exit 1 ;;
  rpm) indb "$last"; exit ;;
  apt-cache) missing "$last" && exit 100; exit 0 ;;
esac
case " $* " in
  *" list --available "*) missing "$last" && exit 1; exit 0 ;;
  *" list --cask "*) indb "cask:$last"; exit ;;
  *" list --formula "*) indb "$last"; exit ;;
esac
[ "$me" = apt-get ] && printf 'DEBIAN_FRONTEND=%s\n' "${DEBIAN_FRONTEND:-}" >"$TS_OUT/apt.env"
inst=0; pre=""; pk=""; skip=0
for a in "$@"; do
  if [ "$skip" = 1 ]; then skip=0; continue; fi
  case $a in
    install) inst=1 ;;
    --cask) pre=cask: ;;
    -o) skip=1 ;;
    -*) ;;
    *) [ "$inst" = 1 ] && pk="$pk $pre$a" ;;
  esac
done
[ "$inst" = 1 ] || exit 0
for p in $pk; do case " ${TS_PKG_FAIL:-} " in *" ${p#cask:} "*) echo "E: $p could not be installed" >&2; exit 100 ;; esac; done
for p in $pk; do echo "$p" >>"$db"; done
EOF
  for c in apt-get apt-cache dpkg-query dnf rpm brew; do cp "$SISTUB/pm" "$SISTUB/$c"; done
  cat >"$SISTUB/sudo" <<'EOF'
#!/bin/sh
# sudo -u USER -H CMD...: records the user, runs CMD.
printf 'sudo %s %s %s %s\n' "$1" "$2" "$3" "$(basename "$4")" >>"$TS_OUT/sudo.log"
shift 3; exec "$@"
EOF
  # RemoteHound never downloads or installs Homebrew: these are tripwires that
  # record any call (a test checks tripwire.log stays absent) and fail.
  cat >"$SISTUB/tripwire" <<'EOF'
#!/bin/sh
printf '%s %s\n' "$(basename "$0")" "$*" >>"$TS_OUT/tripwire.log"
exit 1
EOF
  for c in curl pkgutil installer; do cp "$SISTUB/tripwire" "$SISTUB/$c"; done
  chmod 755 "$SISTUB"/*
  # ls: a macOS listing ($TS_LS_OUT) for the path ending in $TS_LS_SUFFIX, the real ls for
  # everything else (only on PATH for the runs that ask for it)
  mkdir -p "$LSSTUB"
  cat >"$LSSTUB/ls" <<'EOF'
#!/bin/sh
last=""; for a in "$@"; do last=$a; done
if [ -n "${TS_LS_SUFFIX:-}" ]; then case $last in *"$TS_LS_SUFFIX") cat "$TS_LS_OUT"; exit 0 ;; esac; fi
for l in /bin/ls /usr/bin/ls; do [ -x "$l" ] && exec "$l" "$@"; done
exit 127
EOF
  chmod 755 "$LSSTUB/ls"
}

tb64() { base64 | tr -d '\n'; }
tsha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum | awk '{print $1}'; else shasum -a 256 | awk '{print $1}'; fi; }

tasks_suite() {
  s=$1
  TR="$WORK/$s tasks"; R="$TR/remotehound"; TO="$TR/out"; TP="$TR/pay"
  rm -rf "$TR"; mkdir -p "$R" "$TO" "$TP" "$TR/power"
  extract "$BS" RH_TASKS_EOF >"$R/remotehound-tasks"; chmod 700 "$R/remotehound-tasks"
  printf 'RH_BASE_URL=https://rh.test.invalid\nRH_DEVICE_ID=dev_tasks01\nRH_SSH_HOST=rh.test.invalid\nRH_SSH_PORT=2222\nRH_FORWARDS=22:localhost:22\nRH_CLIENT_VERSION=1\nRH_OS=linux\nRH_SERVICES=ssh:22\nRH_KEYFILE=id_ed25519\n' >"$R/device.conf"
  printf '[rh.test.invalid]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAbcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH\n' >"$R/known_hosts"
  printf 'not a real key\n' >"$R/id_ed25519"; chmod 600 "$R/id_ed25519"
  : >"$TO/calls"; : >"$TO/os.log"

  lvl() { printf 'RH_TASKS=%s\nRH_TASKS_PAUSED=%s\n' "$1" "${2:-0}" >"$R/tasks.conf"; }
  # trun ARGS...: the runner as root (unless TR_ROOT=0), sets RC
  trun() {
    env PATH="${TR_PRE:+$TR_PRE:}$TSTUB:$PATH" RH_TEST_MODE=1 RH_TEST_ROOT="${TR_ROOT:-1}" RH_TEST_BOOT_ID="${TR_BOOT:-boot1}" \
      RH_TEST_OS="${TR_OS:-linux}" RH_TEST_NOW="${TR_NOW:-1000}" RH_TEST_KILL_GRACE=1 RH_TEST_NOGROUP="${TR_NOGROUP:-0}" \
      RH_TEST_LOGIND_DIR="$TR/logind" RH_TEST_POWER_SUPPLY="$TR/power" RH_TEST_REBOOT_REQUIRED="$TR/reboot-required" \
      RH_TEST_DIR="$TR" RH_TEST_KILL_AFTER_FETCH="${TR_KILL:-0}" TS_OUT="$TO" TS_PAY="$TP" TS_USERS="${TS_USERS:-}" TS_WHO="${TS_WHO:-}" TS_DF="${TS_DF:-50000000}" \
      $(shcmd "$s") "$R/remotehound-tasks" "$@" >"$TO/last.out" 2>&1
    RC=$?
  }
  # mkpay ID TASK PARAMS [DEADLINE] [TIMEOUT] [SECRET_B64] [SCRIPT_B64] [SHA256]
  mkpay() {
    printf '{"run_id":"%s","task":"%s","params":{%s},"deadline_unix":%s,"deadline":"2026-11-29T12:00:00Z","timeout_seconds":%s,"secret_b64":"%s","script_b64":"%s","script_sha256":"%s"}\n' \
      "$1" "$2" "$3" "${4:-2000}" "${5:-60}" "${6:-}" "${7:-}" "${8:-}" >"$TP/$1.json"
  }
  [ "${RH_PART:-}" != scan ] || return 0      # the scan's tests need only what is above (run.sh)
  mkscript() {  # mkscript ID FILE [TIMEOUT] [SHA]
    sb=$(tb64 <"$2"); sh=${4:-$(tsha <"$2")}
    mkpay "$1" script '' 2000 "${3:-60}" '' "$sb" "$sh"
  }
  got() { grep -qx "result $1 $2 $3" "$TO/calls"; }
  nfetch() { grep -c "^fetch $1\$" "$TO/calls" | tr -d ' '; }
  nresult() { grep -c "^result $1 " "$TO/calls" | tr -d ' '; }
  st() { cat "$R/tasks/runs/$1/state" 2>/dev/null; }
  out() { cat "$TO/result-$1.out" 2>/dev/null; }

  # -- power.set, Linux and macOS -------------------------------------------------
  lvl catalog
  mkpay run_pwrlnx1 power.set '"on":"ac","sleep_minutes":"10","display_sleep_minutes":"5"'
  trun run run_pwrlnx1
  tcheck "[$s] runner power.set (Linux): fetched over the task login, done 0" sh -c "
    test $RC = 0 && grep -qx 'fetch run_pwrlnx1' '$TO/calls' && grep -qx 'result run_pwrlnx1 done 0' '$TO/calls' &&
    grep -qx 'dev_tasks01+task@rh.test.invalid' '$TO/login' && test \"\$(cat '$R/tasks/runs/run_pwrlnx1/state')\" = done"
  tcheck "[$s] runner power.set (Linux): logind drop-in written, logind reloaded" sh -c "
    grep -qx 'IdleAction=suspend' '$TR/logind/remotehound-power.conf' && grep -qx 'IdleActionSec=10min' '$TR/logind/remotehound-power.conf' &&
    grep -q 'systemctl kill -s HUP systemd-logind' '$TO/os.log'"
  tcheck "[$s] runner: the task login uses the pinned key options and no forwards" sh -c "
    a='$TO/args'; grep -qx 'StrictHostKeyChecking=yes' \"\$a\" && grep -qx 'BatchMode=yes' \"\$a\" && grep -qx 'HostKeyAlgorithms=ssh-ed25519' \"\$a\" &&
    grep -qxF 'UserKnownHostsFile=\"$R/known_hosts\"' \"\$a\" && ! grep -qx -- '-R' \"\$a\""
  tcheck "[$s] runner: lock released, outbox empty after delivery" sh -c "test ! -d '$R/tasks/lock' && test -z \"\$(ls '$R/tasks/outbox')\""
  TR_OS=macos; export TR_OS
  mkpay run_pwrmac1 power.set '"on":"battery","sleep_minutes":"0","disk_sleep_minutes":"30"'
  trun run run_pwrmac1
  unset TR_OS
  tcheck "[$s] runner power.set (macOS): pmset -b sleep 0 disksleep 30, done 0" sh -c "
    grep -qx 'pmset -b sleep 0 disksleep 30' '$TO/os.log' && grep -qx 'result run_pwrmac1 done 0' '$TO/calls'"
  # a repeated "task" line for a run it already has does nothing
  trun run run_pwrlnx1
  tcheck "[$s] runner: a run ID it already has is not fetched or run again" test "$(nfetch run_pwrlnx1)" = 1

  # -- parameters are checked by the client's own schema ---------------------------
  SECRET=$(printf 'S3cret-Ada-pw' | tb64)
  for c in "run_badenum1|power.set|\"on\":\"dc\",\"sleep_minutes\":\"5\"|parameter 'on' must be one of" \
           "run_badrng01|power.set|\"on\":\"ac\",\"sleep_minutes\":\"181\"|parameter 'sleep_minutes' must be a whole number from 0 to 180" \
           "run_badint01|power.set|\"on\":\"ac\",\"sleep_minutes\":\"5;reboot\"|parameter 'sleep_minutes' must be a whole number" \
           "run_badusr01|user.add|\"username\":\"Root\$(id)\"|parameter 'username' is not valid" \
           "run_badmis01|user.add|\"admin\":\"true\"|parameter 'username' is required" \
           "run_badunk01|power.set|\"on\":\"ac\",\"sleep_minutes\":\"5\",\"foo\":\"1\"|unknown parameter 'foo'" \
           "run_badnon01|power.set|\"on\":\"ac\"|at least one of" \
           "run_badrst01|system.restart|\"delay_minutes\":\"0\"|parameter 'delay_minutes' must be a whole number from 1 to 60" \
           "run_sibad01|software.install|\"packages\":\"git,rm-rf\"|parameter 'packages': unknown ID 'rm-rf'" \
           "run_sibad02|software.install|\"packages\":\"git,mtr,git\"|parameter 'packages': 'git' is listed twice" \
           "run_sibad03|software.install|\"bundles\":\"\",\"packages\":\"\"|give at least one of bundles, packages" \
           "run_sibad04|software.install||give at least one of bundles, packages" \
           "run_sibad05|software.install|\"bundles\":\"office-tools\"|parameter 'bundles': unknown ID 'office-tools'" \
           "run_sibad06|software.install|\"bundles\":\"admin-tools,admin-tools\"|parameter 'bundles': 'admin-tools' is listed twice" \
           "run_sibad07|software.install|\"packages\":\"Git;reboot\"|parameter 'packages' must be a comma-separated list of at most 64 IDs" \
           "run_sibad08|software.install|\"packages\":\"git,\"|parameter 'packages' must be a comma-separated list" \
           "run_sibad09|software.install|\"packages\":\"$(awk 'BEGIN { for (i = 0; i < 65; i++) printf "%sp%02d", (i ? "," : ""), i }')\"|at most 64 IDs" \
           "run_sibad10|software.install|\"packages\":\"git\",\"repo\":\"ppa:x\"|unknown parameter 'repo'"; do
    bid=${c%%|*}; rest=${c#*|}; btask=${rest%%|*}; rest=${rest#*|}; bparams=${rest%%|*}; want=${rest#*|}
    : >"$TO/os.log"
    mkpay "$bid" "$btask" "$bparams" 2000 60 "$SECRET"
    trun run "$bid"
    tcheck "[$s] runner refuses bad input ($bid): refused -1, says which parameter, runs nothing" sh -c "
      grep -qx 'result $bid refused -1' '$TO/calls' && grep -qF \"\$1\" '$TO/result-$bid.out' && test ! -s '$TO/os.log'" rh "$want"
  done

  # -- level and pause: refused without fetching ------------------------------------
  lvl off
  mkpay run_lvloff1 power.set '"on":"ac","sleep_minutes":"5"'
  trun run run_lvloff1
  tcheck "[$s] runner level off: refused -1 without fetching, says how to turn tasks on" sh -c "
    grep -qx 'result run_lvloff1 refused -1' '$TO/calls' && ! grep -q 'fetch run_lvloff1' '$TO/calls' &&
    grep -q 'level off' '$TO/result-run_lvloff1.out' && grep -q 'remotehound-tasks enable catalog' '$TO/result-run_lvloff1.out'"
  lvl catalog 1
  mkpay run_paused1 power.set '"on":"ac","sleep_minutes":"5"'
  trun run run_paused1
  tcheck "[$s] runner paused: refused -1 without fetching" sh -c "
    grep -qx 'result run_paused1 refused -1' '$TO/calls' && ! grep -q 'fetch run_paused1' '$TO/calls' && grep -q 'paused' '$TO/result-run_paused1.out'"
  lvl catalog
  mkpay run_unknwn1 rm.rf ''
  trun run run_unknwn1
  tcheck "[$s] runner: an unknown task is refused" sh -c "grep -qx 'result run_unknwn1 refused -1' '$TO/calls' && grep -q 'unknown task' '$TO/result-run_unknwn1.out'"
  mkpay run_other01 power.set '"on":"ac","sleep_minutes":"5"'
  sed 's/"run_id":"run_other01"/"run_id":"run_victim1"/' "$TP/run_other01.json" >"$TP/x" && mv "$TP/x" "$TP/run_other01.json"
  : >"$TO/os.log"
  trun run run_other01
  tcheck "[$s] runner: a payload naming another run is dropped, nothing runs" sh -c "
    test \"\$(cat '$R/tasks/runs/run_other01/state')\" = dropped && ! grep -q 'result run_other01' '$TO/calls' && test ! -s '$TO/os.log'"
  trun run run_nosuch1
  tcheck "[$s] runner: not-found at fetch is dropped, not retried" sh -c "
    test \"\$(cat '$R/tasks/runs/run_nosuch1/state')\" = dropped && test ! -e '$R/tasks/inbox/run_nosuch1'"

  # -- custom scripts: level, hash, size ---------------------------------------------
  printf '#!/bin/sh\necho hello-from-script\n' >"$TR/hello.sh"
  mkscript run_scrcat1 "$TR/hello.sh"
  trun run run_scrcat1
  tcheck "[$s] runner: a custom script at level catalog is refused" sh -c "
    grep -qx 'result run_scrcat1 refused -1' '$TO/calls' && grep -q 'needs task level custom' '$TO/result-run_scrcat1.out'"
  lvl custom
  mkscript run_scrok01 "$TR/hello.sh"
  trun run run_scrok01
  tcheck "[$s] runner: a custom script with the right SHA-256 runs (done 0, output)" sh -c "
    grep -qx 'result run_scrok01 done 0' '$TO/calls' && grep -q 'hello-from-script' '$TO/result-run_scrok01.out'"
  mkscript run_scrbad1 "$TR/hello.sh" 60 "$(printf 'other' | tsha)"
  trun run run_scrbad1
  tcheck "[$s] runner: a script whose SHA-256 does not match is refused" sh -c "
    grep -qx 'result run_scrbad1 refused -1' '$TO/calls' && grep -q 'does not match' '$TO/result-run_scrbad1.out' && ! grep -q hello-from-script '$TO/result-run_scrbad1.out'"
  awk 'BEGIN { print "#!/bin/sh"; for (i = 0; i < 1300; i++) print "# padding padding padding padding padding padding padding"; print "echo too-big" }' >"$TR/big.sh"
  mkscript run_scrbig1 "$TR/big.sh"
  trun run run_scrbig1
  tcheck "[$s] runner: a script over 64 KiB is refused" sh -c "
    grep -qx 'result run_scrbig1 refused -1' '$TO/calls' && grep -q 'larger than 64 KiB' '$TO/result-run_scrbig1.out'"

  # -- deadline ----------------------------------------------------------------------
  : >"$TO/os.log"
  mkpay run_expire1 power.set '"on":"ac","sleep_minutes":"5"' 500
  trun run run_expire1
  tcheck "[$s] runner: deadline passed -> expired -1, not run" sh -c "
    grep -qx 'result run_expire1 expired -1' '$TO/calls' && test ! -s '$TO/os.log'"

  # -- timeout kills the whole process group ------------------------------------------
  printf '#!/bin/sh\nsleep 30 &\necho $! >../child\necho $$ >../self\necho started\nsleep 30\n' >"$TR/hang.sh"
  for g in 0 1; do
    tid=run_tmout0$g
    TR_NOGROUP=$g; export TR_NOGROUP
    mkscript "$tid" "$TR/hang.sh" 2
    t0=$(date +%s); trun run "$tid"; t1=$(date +%s)
    unset TR_NOGROUP
    cp_=$(cat "$R/tasks/runs/$tid/child" 2>/dev/null); sp_=$(cat "$R/tasks/runs/$tid/self" 2>/dev/null)
    sleep 1
    tcheck "[$s] runner timeout (no group fallback=$g): timed_out, task and its child stopped, within seconds ($((t1 - t0))s)" sh -c "
      grep -q '^result $tid timed_out ' '$TO/calls' && test \"\$(cat '$R/tasks/runs/$tid/state')\" = timed_out &&
      test -n '$cp_' && test -n '$sp_' && ! kill -0 '$cp_' 2>/dev/null && ! kill -0 '$sp_' 2>/dev/null &&
      test $((t1 - t0)) -le 12 && grep -q 'timed out after 2s' '$TO/result-$tid.out'"
    [ -n "$cp_" ] && kill "$cp_" 2>/dev/null
  done

  # -- output: capped on disk, tail sent -----------------------------------------------
  printf '#!/bin/sh\nawk '"'"'BEGIN { for (i = 0; i < 15000; i++) printf "line %%05d xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\\n", i; print "LAST-LINE" }'"'"'\n' >"$TR/loud.sh"
  mkscript run_loud001 "$TR/loud.sh"
  trun run run_loud001
  tcheck "[$s] runner output: at most 1 MiB on disk, the last 256 KiB sent, tail kept" sh -c "
    grep -qx 'result run_loud001 done 0' '$TO/calls' &&
    test \$(wc -c <'$R/tasks/runs/run_loud001/output.log') -le 1048576 && test \$(wc -c <'$TO/result-run_loud001.out') -le 262144 &&
    test \$(wc -c <'$TO/result-run_loud001.out') -ge 200000 && tail -n 1 '$TO/result-run_loud001.out' | grep -qx LAST-LINE"

  # -- crash mid-run: interrupted, re-run only if idempotent ------------------------------
  lvl catalog
  dead=$(sh -c 'echo $$')
  mkcrash() {  # mkcrash ID TASK PARAMS_OK_LINES
    cd_="$R/tasks/runs/$1"; mkdir -p "$cd_/work"
    printf 'running\n' >"$cd_/state"; printf 'boot1' >"$cd_/boot"; printf '%s\n' "$dead" >"$cd_/pid"; printf '60\n' >"$cd_/timeout"
    printf 'run_id=%s\ntask=%s\ndeadline_unix=2000\n' "$1" "$2" >"$cd_/payload.kv"; printf '%b' "$3" >"$cd_/params.ok"
    printf 'partial output before the crash\n' >"$cd_/out.0"
  }
  : >"$TO/os.log"
  mkcrash run_crshnid1 system.restart 'delay_minutes=1\nforce=false\n'
  mkcrash run_crshidm1 power.set 'on=ac\nsleep_minutes=7\n'
  trun flush
  tcheck "[$s] runner crash: a non-idempotent run is reported interrupted and NOT run again" sh -c "
    grep -qx 'result run_crshnid1 interrupted -1' '$TO/calls' && ! grep -q shutdown '$TO/os.log' &&
    grep -q 'partial output before the crash' '$TO/result-run_crshnid1.out' && grep -q 'not run again' '$TO/result-run_crshnid1.out'"
  tcheck "[$s] runner crash: an idempotent run (power.set) runs again and reports done" sh -c "
    grep -qx 'result run_crshidm1 done 0' '$TO/calls' && grep -qx 'IdleActionSec=7min' '$TR/logind/remotehound-power.conf' &&
    grep -q 'runs again' '$TO/result-run_crshidm1.out'"
  # consent is read again before a re-run: lowered to off, or paused, meanwhile -> refused, not run
  for cs in "off|0|run_crshoff1|level off" "catalog|1|run_crshpau1|paused"; do
    clv=${cs%%|*}; r1=${cs#*|}; cpz=${r1%%|*}; r2=${r1#*|}; cid=${r2%%|*}; cwhy=${r2#*|}
    lvl "$clv" "$cpz"; : >"$TO/os.log"; rm -f "$TR/logind/remotehound-power.conf"
    mkcrash "$cid" power.set 'on=ac\nsleep_minutes=9\n'
    TR_BOOT=boot3; export TR_BOOT; trun flush; unset TR_BOOT
    tcheck "[$s] runner crash + restart, tasks now $cwhy: the idempotent run is refused, not run again" sh -c "
      grep -qx 'result $cid refused -1' '$TO/calls' && grep -q '$cwhy' '$TO/result-$cid.out' &&
      test ! -e '$TR/logind/remotehound-power.conf' && test ! -s '$TO/os.log'"
  done
  lvl catalog

  # -- a task that restarts the computer: reported after the reboot ------------------------
  : >"$TO/os.log"
  mkpay run_reboot1 system.restart '"delay_minutes":"2"'
  trun run run_reboot1
  tcheck "[$s] runner restart: shutdown -r +2, state reboot_pending, no result before the reboot" sh -c "
    grep -q '^shutdown -r +2 ' '$TO/os.log' && test \"\$(cat '$R/tasks/runs/run_reboot1/state')\" = reboot_pending && ! grep -q 'result run_reboot1' '$TO/calls'"
  trun flush
  tcheck "[$s] runner restart: a flush before the reboot still waits" sh -c "! grep -q 'result run_reboot1' '$TO/calls'"
  TR_BOOT=boot2; export TR_BOOT
  trun flush
  unset TR_BOOT
  tcheck "[$s] runner restart: after the reboot (new boot ID) flush reports done 0" sh -c "
    grep -qx 'result run_reboot1 done 0' '$TO/calls' && grep -q 'restarted' '$TO/result-run_reboot1.out'"
  TS_WHO="ada console 2026-11-29 08:00"; export TS_WHO
  mkpay run_rbskip1 system.restart '"delay_minutes":"2"'
  trun run run_rbskip1
  unset TS_WHO
  tcheck "[$s] runner restart pre-check: someone signed in -> skipped -1 with the reason" sh -c "
    grep -qx 'result run_rbskip1 skipped -1' '$TO/calls' && grep -q 'skipped: someone is signed in (ada)' '$TO/result-run_rbskip1.out'"

  # -- results: re-sent until acknowledged; not-found dropped ---------------------------
  echo fail >"$TP/run_resend1.once"
  mkpay run_resend1 power.set '"on":"ac","sleep_minutes":"5"'
  trun run run_resend1
  tcheck "[$s] runner result not acknowledged: stays queued in the outbox" sh -c "
    test \$(grep -c '^result run_resend1 ' '$TO/calls') = 1 && test -f '$R/tasks/outbox/run_resend1'"
  echo down >"$TP/run_resend1.once"
  trun flush
  tcheck "[$s] runner result: no connection -> still queued" sh -c "test \$(grep -c '^result run_resend1 ' '$TO/calls') = 2 && test -f '$R/tasks/outbox/run_resend1'"
  trun flush
  tcheck "[$s] runner result: the next flush re-sends it once; acknowledged -> removed, task not re-run" sh -c "
    test \$(grep -c '^result run_resend1 ' '$TO/calls') = 3 && test ! -e '$R/tasks/outbox/run_resend1' && test \$(grep -c '^fetch run_resend1\$' '$TO/calls') = 1"
  echo notfound >"$TP/run_rsnf001.once"
  mkpay run_rsnf001 power.set '"on":"ac","sleep_minutes":"5"'
  trun run run_rsnf001
  tcheck "[$s] runner result: not-found -> dropped from the outbox" sh -c "
    test ! -e '$R/tasks/outbox/run_rsnf001' && grep -q 'run_rsnf001: the server does not expect this result' '$R/tasks/tasks.log'"

  # -- the lock: stale taken over, live respected ------------------------------------------
  mkdir -p "$R/tasks/lock"; printf '%s\n' "$dead" >"$R/tasks/lock/pid"
  mkpay run_stale01 power.set '"on":"ac","sleep_minutes":"5"'
  trun run run_stale01
  tcheck "[$s] runner lock: a stale lock (dead pid) is taken over" sh -c "
    grep -qx 'result run_stale01 done 0' '$TO/calls' && grep -q 'stale lock' '$R/tasks/tasks.log' && test ! -d '$R/tasks/lock'"
  sleep 30 & nonrunner=$!
  mkdir -p "$R/tasks/lock"; printf '%s\n' "$nonrunner" >"$R/tasks/lock/pid"
  mkpay run_stale02 power.set '"on":"ac","sleep_minutes":"5"'
  trun run run_stale02
  kill "$nonrunner" 2>/dev/null; wait "$nonrunner" 2>/dev/null
  tcheck "[$s] runner lock: a live pid that is not a runner is stale too" grep -qx 'result run_stale02 done 0' "$TO/calls"
  mkdir -p "$TR/hold"; printf 'sleep 30\n' >"$TR/hold/remotehound-tasks-hold"
  sh "$TR/hold/remotehound-tasks-hold" & holder=$!
  sleep 0.3
  mkdir -p "$R/tasks/lock"; printf '%s\n' "$holder" >"$R/tasks/lock/pid"
  mkpay run_queued1 power.set '"on":"ac","sleep_minutes":"5"'
  trun run run_queued1
  tcheck "[$s] runner lock: busy -> the run waits in the inbox, not fetched" sh -c "
    test -e '$R/tasks/inbox/run_queued1' && ! grep -q 'fetch run_queued1' '$TO/calls'"
  kill "$holder" 2>/dev/null; wait "$holder" 2>/dev/null
  trun flush
  tcheck "[$s] runner lock: once free, flush runs the queued run" sh -c "
    grep -qx 'result run_queued1 done 0' '$TO/calls' && test ! -e '$R/tasks/inbox/run_queued1'"

  # -- user.add: the password only on stdin, never on disk or in logs -------------------
  : >"$TO/os.log"
  mkpay run_usradd1 user.add '"username":"ada","full_name":"Ada Lovelace","admin":"true"' 2000 60 "$SECRET"
  trun run run_usradd1
  tcheck "[$s] runner user.add (Linux): useradd, chpasswd on stdin, sudo group" sh -c "
    grep -qx 'result run_usradd1 done 0' '$TO/calls' && grep -qx 'useradd -m -c Ada Lovelace ada' '$TO/os.log' &&
    test \"\$(cat '$TO/chpasswd.in')\" = 'ada:S3cret-Ada-pw' && grep -qx 'usermod -aG sudo ada' '$TO/os.log'"
  tcheck "[$s] runner user.add: useradd never gets -p" sh -c "! grep -q '^useradd .*-p' '$TO/os.log'"
  tcheck "[$s] runner user.add: the password is in no argv (recorded by every stub), log, result, payload or file under the install folder" sh -c "
    ! grep -qF 'S3cret-Ada-pw' '$TO/os.log' && ! grep -qF 'S3cret-Ada-pw' '$TO/args' &&
    ! grep -rqF 'S3cret-Ada-pw' '$R' && ! grep -rqF '$SECRET' '$R' && ! grep -qF 'S3cret-Ada-pw' '$TO/result-run_usradd1.out'"
  TR_OS=macos; export TR_OS; : >"$TO/os.log"
  mkpay run_usrmac1 user.add '"username":"ada","admin":"true"' 2000 60 "$SECRET"
  trun run run_usrmac1
  unset TR_OS
  tcheck "[$s] runner user.add (macOS): skipped, never passes the password to sysadminctl" sh -c "
    grep -qx 'result run_usrmac1 skipped -1' '$TO/calls' && grep -q 'macOS: the password cannot be set without exposing it' '$TO/result-run_usrmac1.out' &&
    test ! -s '$TO/os.log' && ! grep -rqF 'S3cret-Ada-pw' '$R'"
  TS_USERS=ada; export TS_USERS
  mkpay run_usrexs1 user.add '"username":"ada"' 2000 60 "$SECRET"
  trun run run_usrexs1
  unset TS_USERS
  tcheck "[$s] runner user.add: an existing user -> skipped" sh -c "
    grep -qx 'result run_usrexs1 skipped -1' '$TO/calls' && grep -q 'already exists' '$TO/result-run_usrexs1.out'"
  mkpay run_usrpw01 user.add '"username":"bob"' 2000 60 "$(printf 'abc' | tb64)"
  trun run run_usrpw01
  tcheck "[$s] runner user.add: a short password is refused" grep -qx 'result run_usrpw01 refused -1' "$TO/calls"

  # -- os.patch: pre-checks and restart -------------------------------------------------
  : >"$TO/os.log"; : >"$TR/reboot-required"
  mkpay run_patch01 os.patch '"restart":"if-required"'
  trun run run_patch01
  tcheck "[$s] runner os.patch (apt): update + dist-upgrade, restart when required -> reboot_pending" sh -c "
    grep -qx 'apt-get -q update' '$TO/os.log' && grep -q '^apt-get .*--force-confold dist-upgrade\$' '$TO/os.log' &&
    grep -q '^shutdown -r +1 ' '$TO/os.log' && test \"\$(cat '$R/tasks/runs/run_patch01/state')\" = reboot_pending"
  rm -f "$TR/reboot-required"
  TS_DF=1000; export TS_DF
  mkpay run_patchlw os.patch ''
  trun run run_patchlw
  unset TS_DF
  tcheck "[$s] runner os.patch pre-check: low disk -> skipped" sh -c "
    grep -qx 'result run_patchlw skipped -1' '$TO/calls' && grep -q 'less than 2 GiB free' '$TO/result-run_patchlw.out'"
  mkdir -p "$TR/power/BAT0" "$TR/power/AC"; echo Battery >"$TR/power/BAT0/type"; echo Mains >"$TR/power/AC/type"; echo 0 >"$TR/power/AC/online"
  mkpay run_patchbt os.patch ''
  trun run run_patchbt
  tcheck "[$s] runner os.patch pre-check: laptop on battery -> skipped" sh -c "
    grep -qx 'result run_patchbt skipped -1' '$TO/calls' && grep -q 'on battery' '$TO/result-run_patchbt.out'"
  mkpay run_patchb2 os.patch '"allow_battery":"true"'
  trun run run_patchb2
  tcheck "[$s] runner os.patch: allow_battery=true runs anyway, restart=never -> done 0" grep -qx 'result run_patchb2 done 0' "$TO/calls"
  rm -rf "$TR/power"

  # -- os.patch (macOS, client v17): updates by name, never a newer major macOS -------
  # A Sequoia Mac offered Tahoe (an upgrade), a Sequoia point release and Safari.
  printf '%s\n' 'Software Update Tool' '' 'Finding available software' 'Software Update found the following new or updated software:' \
    '* Label: macOS Tahoe 26.7.5-25G450' '	Title: macOS Tahoe 26.7.5, Version: 26.7.5, Size: 17931401KiB, Recommended: YES, Action: restart,' \
    '* Label: macOS Sequoia 15.8.6-24H400' '	Title: macOS Sequoia 15.8.6, Version: 15.8.6, Size: 3000000KiB, Recommended: YES, Action: restart,' \
    '* Label: Safari27.3.2-27.3.2' '	Title: Safari, Version: 27.3.2, Size: 200000KiB, Recommended: YES,' >"$TR/su-mixed"
  printf '%s\n' 'Software Update Tool' '' 'Finding available software' 'Software Update found the following new or updated software:' \
    '* Label: macOS Tahoe 26.7.5-25G450' '	Title: macOS Tahoe 26.7.5, Version: 26.7.5, Size: 17931401KiB, Recommended: YES, Action: restart,' >"$TR/su-major"
  printf '%s\n' 'Software Update Tool' '' 'Finding available software' 'Software Update found the following new or updated software:' \
    '   * macOS Mojave 10.14.6 Supplemental Update-' '	macOS Mojave 10.14.6 Supplemental Update ( ), 1000K [recommended] [restart]' \
    '   * Safari13.1.2MojaveAuto-13.1.2' '	Safari (13.1.2), 68183K [recommended]' \
    '   * Security Update 2020-004-10.14.6' '	Security Update 2020-004 (10.14.6), 1628186K [recommended] [restart]' \
    '   * macOS Catalina-10.15.6' '	macOS Catalina (10.15.6), 8248324K [recommended] [restart]' >"$TR/su-old"
  # Real output (2027-01-01) of a Mac on Tahoe 26.6.2: a Tahoe point release, Safari, and macOS 27 (no name).
  printf '%s\n' 'Software Update Tool' '' 'Finding available software' 'Software Update found the following new or updated software:' \
    '* Label: Safari27.3.1TahoeAuto-27.3.1' '	Title: Safari, Version: 27.3.1, Size: 254666KiB, Recommended: YES, ' \
    '* Label: macOS Tahoe 26.7.5-25G450' '	Title: macOS Tahoe 26.7.5, Version: 26.7.5, Size: 3164810KiB, Recommended: YES, Action: restart, ' \
    '* Label: macOS 27.3.1-26C91' '	Title: macOS 27.3.1, Version: 27.3.1, Size: 11493406KiB, Recommended: YES, Action: restart,' >"$TR/su-tahoe"
  TR_OS=macos; export TR_OS
  : >"$TO/os.log"; TS_SU_LIST="$TR/su-mixed"; export TS_SU_LIST
  mkpay run_patchm1 os.patch '"restart":"if-required"'
  trun run run_patchm1
  tcheck "[$s] runner os.patch (macOS): installs the point release and Safari by name, with --restart" \
    grep -qx 'softwareupdate -i macOS Sequoia 15.8.6-24H400 Safari27.3.2-27.3.2 --restart' "$TO/os.log"
  tcheck "[$s] runner os.patch (macOS): never installs a newer major macOS, never -ia, says it skipped it" sh -c "
    ! grep -q '^softwareupdate -i.*Tahoe' '$TO/os.log' && ! grep -q '^softwareupdate -ia' '$TO/os.log' &&
    grep -q 'Skipped macOS Tahoe 26.7.5' '$TO/result-run_patchm1.out'"
  : >"$TO/os.log"; TS_SU_LIST="$TR/su-major"
  mkpay run_patchm2 os.patch ''
  trun run run_patchm2
  tcheck "[$s] runner os.patch (macOS): only a major upgrade on offer -> nothing installed, done 0" sh -c "
    grep -qx 'result run_patchm2 done 0' '$TO/calls' && ! grep -q '^softwareupdate -i' '$TO/os.log' &&
    grep -q 'Skipped macOS Tahoe 26.7.5' '$TO/result-run_patchm2.out' && grep -q 'No updates to install' '$TO/result-run_patchm2.out'"
  : >"$TO/os.log"; TS_SU_LIST="$TR/su-old"; TS_SWVERS=10.14.6; export TS_SWVERS
  mkpay run_patchm3 os.patch ''
  trun run run_patchm3
  tcheck "[$s] runner os.patch (macOS 10.14, the old list): installs by name, skips Catalina (10.15 is a major on 10.x), never -ia" sh -c "
    grep -qx 'softwareupdate -i macOS Mojave 10.14.6 Supplemental Update- Safari13.1.2MojaveAuto-13.1.2 Security Update 2020-004-10.14.6' '$TO/os.log' &&
    ! grep -q '^softwareupdate -ia' '$TO/os.log' && grep -q 'Skipped macOS Catalina' '$TO/result-run_patchm3.out'"
  : >"$TO/os.log"; TS_SU_LIST="$TR/su-tahoe"; TS_SWVERS=26.6.2
  mkpay run_patchm8 os.patch ''
  trun run run_patchm8
  tcheck "[$s] runner os.patch (macOS, real Tahoe 26.6.2 list): installs Safari and Tahoe 26.7.5, skips macOS 27" sh -c "
    grep -qx 'softwareupdate -i Safari27.3.1TahoeAuto-27.3.1 macOS Tahoe 26.7.5-25G450' '$TO/os.log' &&
    grep -q 'Skipped macOS 27.3.1: a newer major' '$TO/result-run_patchm8.out'"
  TS_SU_LIST="$TR/su-old"
  : >"$TO/os.log"; TS_SWVERS=15.8.5
  mkpay run_patchm4 os.patch ''
  trun run run_patchm4
  tcheck "[$s] runner os.patch (macOS 11+, a list with no Label: lines): nothing installed, failed 1 (never -ia)" sh -c "
    grep -qx 'result run_patchm4 failed 1' '$TO/calls' && ! grep -q '^softwareupdate -i' '$TO/os.log'"
  # Fail closed: no sw_vers, a macOS title with no Version:, a label that looks like an option.
  printf '%s\n' 'Software Update found the following new or updated software:' \
    '* Label: macOS Tahoe 26.1-25B' '	Title: macOS Tahoe 26.1, Size: 1KiB, Recommended: YES,' \
    '* Label: -ia' '	Title: Safari, Version: 27.3.2, Size: 1KiB,' \
    '* Label: Install macOS Tahoe-26' '	Title: Install Tahoe, Version: 26.0, Size: 1KiB,' \
    '* Label: Safari27.3.2-27.3.2' '	Title: Safari, Version: 27.3.2, Size: 1KiB,' >"$TR/su-odd"
  : >"$TO/os.log"; TS_SU_LIST="$TR/su-odd"
  mkpay run_patchm5 os.patch ''
  trun run run_patchm5
  tcheck "[$s] runner os.patch (macOS): a versionless macOS title, a -label and a macOS label are skipped; Safari installs" sh -c "
    grep -qx 'softwareupdate -i Safari27.3.2-27.3.2' '$TO/os.log' && grep -q 'Skipped -ia' '$TO/result-run_patchm5.out' &&
    grep -q 'Skipped macOS Tahoe 26.1' '$TO/result-run_patchm5.out' && grep -q 'Skipped Install Tahoe' '$TO/result-run_patchm5.out'"
  : >"$TO/os.log"; TS_SU_LIST="$TR/su-mixed"; TS_SWVERS=none
  mkpay run_patchm6 os.patch ''
  trun run run_patchm6
  tcheck "[$s] runner os.patch (macOS): sw_vers unreadable -> no macOS item installed, only Safari" sh -c "
    grep -qx 'softwareupdate -i Safari27.3.2-27.3.2' '$TO/os.log' && grep -q 'could not be read' '$TO/result-run_patchm6.out'"
  : >"$TO/os.log"; TS_SWVERS=15.8.5; mkdir -p "$TR/oclp"; RH_TEST_OCLP_DIR="$TR/oclp"; export RH_TEST_OCLP_DIR
  mkpay run_patchm7 os.patch '"restart":"if-required"'
  trun run run_patchm7
  unset RH_TEST_OCLP_DIR
  tcheck "[$s] runner os.patch (macOS with OpenCore Legacy Patcher): no macOS update at all, not even a point release" sh -c "
    grep -qx 'softwareupdate -i Safari27.3.2-27.3.2 --restart' '$TO/os.log' && ! grep -q '^softwareupdate -i.*macOS' '$TO/os.log' &&
    grep -q 'Skipped macOS Sequoia 15.8.6: this Mac runs OpenCore Legacy Patcher' '$TO/result-run_patchm7.out'"
  unset TR_OS TS_SU_LIST TS_SWVERS

  # -- software.install (protocol 12.8): allowlist IDs, mapped per package manager --------
  # sirun ID [VAR=VALUE...]: the run with the package-manager stubs first on PATH;
  # results go to calls/result-*.out as for every run, the stubs log to os.log.
  sirun() {
    sid=$1; shift
    rm -f "$TO/pkgdb.tmp" "$TO/tripwire.log" "$TO/sudo.log" "$TO/apt.env"; : >"$TO/os.log"
    ( TR_PRE=$SISTUB; export TR_PRE; for kv in "$@"; do export "${kv?}"; done; trun run "$sid" )
  }
  : >"$TO/pkgdb"; printf 'git\n' >"$TO/pkgdb"
  mkpay run_siapt01 software.install '"packages":"git,mtr,dig,netcat,chrome,sysinternals"' 2000 7200
  sirun run_siapt01 RH_TEST_PKG_MGR=apt
  tcheck "[$s] software.install (apt): done 0; installed / already present / not available listed by ID" sh -c "
    grep -qx 'result run_siapt01 done 0' '$TO/calls' && o='$TO/result-run_siapt01.out' &&
    grep -qx 'installed: mtr dig netcat' \"\$o\" && grep -qx 'already present: git' \"\$o\" &&
    grep -qx 'not available on linux: chrome sysinternals' \"\$o\" && ! grep -q '^failed:' \"\$o\""
  tcheck "[$s] software.install (apt): update, then ONE non-interactive install --no-install-recommends of the mapped names" sh -c "
    grep -qx 'apt-get -q update' '$TO/os.log' &&
    test \$(grep -c '^apt-get .* install ' '$TO/os.log') = 1 &&
    grep -qx 'apt-get -q -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install --no-install-recommends mtr-tiny bind9-dnsutils netcat-openbsd' '$TO/os.log' &&
    grep -qx 'DEBIAN_FRONTEND=noninteractive' '$TO/apt.env'"
  tcheck "[$s] software.install: the runner's ceiling is 3600 s (the payload asked 7200)" test "$(cat "$R/tasks/runs/run_siapt01/timeout")" = 3600
  # one failing package: the others are still installed, exit 1
  : >"$TO/pkgdb"
  mkpay run_siapt02 software.install '"packages":"iperf3,nmap,httpie"'
  sirun run_siapt02 RH_TEST_PKG_MGR=apt TS_PKG_FAIL=nmap
  tcheck "[$s] software.install (apt): one package fails -> one at a time, the others installed, failed 1" sh -c "
    grep -qx 'result run_siapt02 failed 1' '$TO/calls' && o='$TO/result-run_siapt02.out' &&
    grep -qx 'installed: iperf3 httpie' \"\$o\" && grep -qx 'failed: nmap' \"\$o\" && grep -q 'trying one at a time' \"\$o\" &&
    grep -q 'install --no-install-recommends iperf3\$' '$TO/os.log' && grep -q 'install --no-install-recommends httpie\$' '$TO/os.log'"
  # what the repositories do not offer: the next alternative, else not available (not a failure)
  : >"$TO/pkgdb"
  mkpay run_siapt03 software.install '"packages":"dig,speedtest"'
  sirun run_siapt03 RH_TEST_PKG_MGR=apt "TS_PKG_MISSING=bind9-dnsutils speedtest-cli"
  tcheck "[$s] software.install (apt): repositories without a package -> the alternative, else not available; done 0" sh -c "
    grep -qx 'result run_siapt03 done 0' '$TO/calls' && o='$TO/result-run_siapt03.out' &&
    grep -qx 'installed: dig' \"\$o\" && grep -qx 'not available on linux: speedtest' \"\$o\" &&
    grep -q 'install --no-install-recommends dnsutils\$' '$TO/os.log' && grep -q 'do not offer speedtest-cli' \"\$o\""
  : >"$TO/pkgdb"
  mkpay run_sidnf01 software.install '"bundles":"network-tools","packages":"git"'
  sirun run_sidnf01 RH_TEST_PKG_MGR=dnf
  tcheck "[$s] software.install (dnf): the bundle + git in one dnf -y install, Fedora names, done 0" sh -c "
    grep -qx 'result run_sidnf01 done 0' '$TO/calls' && test \$(grep -c '^dnf -y install ' '$TO/os.log') = 1 &&
    grep -q '^dnf -y install mtr traceroute iputils iperf3 speedtest-cli .* conntrack-tools .* ldns-utils .* bind-utils whois nmap-ncat git\$' '$TO/os.log' &&
    test \$(grep '^dnf -y install ' '$TO/os.log' | tr ' ' '\n' | grep -cx iputils) = 1 &&
    o='$TO/result-run_sidnf01.out' && grep -qx 'not available on linux: tcptraceroute termshark' \"\$o\" &&
    grep -q '^installed: mtr traceroute tracepath arping ' \"\$o\" && ! grep -q 'apt-get' '$TO/os.log'"
  mkpay run_sinone1 software.install '"packages":"git,winscp"'
  sirun run_sinone1 RH_TEST_PKG_MGR=none
  tcheck "[$s] software.install: no apt-get or dnf -> failed 1, says so" sh -c "
    grep -qx 'result run_sinone1 failed 1' '$TO/calls' && grep -q 'No supported package manager' '$TO/result-run_sinone1.out' &&
    grep -qx 'failed: git' '$TO/result-run_sinone1.out' && grep -qx 'not available on linux: winscp' '$TO/result-run_sinone1.out'"
  # macOS with Homebrew: brew as the console user, casks with --cask
  mkdir -p "$TR/hb1"; cp "$SISTUB/pm" "$TR/hb1/brew"; printf 'git\n' >"$TO/pkgdb"
  mkpay run_simac01 software.install '"packages":"wireshark,7zip,chrome,git,sysinternals,tracepath"'
  sirun run_simac01 TR_OS=macos RH_TEST_CONSOLE_USER=ada "RH_TEST_BREW=$TR/hb1/brew"
  tcheck "[$s] software.install (macOS, brew): formula and casks as the console user, done 0" sh -c "
    grep -qx 'result run_simac01 done 0' '$TO/calls' &&
    grep -qx 'brew install --formula sevenzip' '$TO/os.log' && grep -qx 'brew install --cask wireshark-app google-chrome' '$TO/os.log' &&
    ! grep -v '^sudo -u ada -H brew\$' '$TO/sudo.log' | grep -q . && test ! -e '$TO/tripwire.log' &&
    o='$TO/result-run_simac01.out' && grep -qx 'installed: wireshark 7zip chrome' \"\$o\" && grep -qx 'already present: git' \"\$o\" &&
    grep -qx 'not available on macos: sysinternals tracepath' \"\$o\""
  # a brew another account could have planted (its folder writable by others) is never run
  mkdir -p "$TR/hbw"; cp "$SISTUB/pm" "$TR/hbw/brew"; chmod 777 "$TR/hbw"
  mkpay run_simacw software.install '"packages":"git"'
  sirun run_simacw TR_OS=macos RH_TEST_CONSOLE_USER=ada "RH_TEST_BREW=$TR/hbw/brew"
  tcheck "[$s] software.install (macOS): a brew in a folder others can write is refused, not run" sh -c "
    grep -qx 'result run_simacw failed 1' '$TO/calls' && grep -q 'Homebrew: refused to run' '$TO/result-run_simacw.out' &&
    grep -q 'writable by other accounts' '$TO/result-run_simacw.out' && grep -qx 'failed: git' '$TO/result-run_simacw.out'"
  chmod 755 "$TR/hbw"
  mkpay run_simac02 software.install '"packages":"mtr"'
  sirun run_simac02 TR_OS=macos RH_TEST_CONSOLE_USER= "RH_TEST_BREW=$TR/hb1/brew"
  mkpay run_simac03 software.install '"packages":"mtr"'
  sirun run_simac03 TR_OS=macos RH_TEST_CONSOLE_USER=root "RH_TEST_BREW=$TR/hb1/brew"
  tcheck "[$s] software.install (macOS): nobody signed in (or the login window) -> skipped -1, brew not run" sh -c "
    grep -qx 'result run_simac02 skipped -1' '$TO/calls' && grep -qx 'result run_simac03 skipped -1' '$TO/calls' &&
    grep -q 'skipped: nobody is signed in at the screen' '$TO/result-run_simac02.out' && ! grep -q brew '$TO/os.log'"
  # macOS without Homebrew: RemoteHound never installs it (no download, no package, no installer)
  : >"$TO/pkgdb"; rm -rf "$TR/hb2"
  mkpay run_sinob01 software.install '"packages":"mtr,whatsapp,sysinternals"'
  sirun run_sinob01 TR_OS=macos RH_TEST_CONSOLE_USER=ada "RH_TEST_BREW=$TR/hb2/brew"
  tcheck "[$s] software.install (macOS, no brew, only Homebrew packages): skipped -1, says an administrator can install it; nothing downloaded or run" sh -c "
    grep -qx 'result run_sinob01 skipped -1' '$TO/calls' &&
    grep -qx 'skipped: Homebrew is not installed on this Mac (an administrator can install it from brew.sh); RemoteHound does not install Homebrew, so nothing was installed' '$TO/result-run_sinob01.out' &&
    test ! -e '$TO/tripwire.log' && ! grep -q '^brew' '$TO/os.log' && test ! -e '$TR/hb2'"
  mkpay run_sinob02 software.install '"packages":"mtr,traceroute,lsof,sysinternals,chrome"'
  sirun run_sinob02 TR_OS=macos RH_TEST_CONSOLE_USER=ada "RH_TEST_BREW=$TR/hb2/brew"
  tcheck "[$s] software.install (macOS, no brew, with tools macOS ships): runs, those checked, Homebrew ones 'not available (Homebrew is not installed)', done 0, nothing downloaded" sh -c "
    grep -qx 'result run_sinob02 done 0' '$TO/calls' && o='$TO/result-run_sinob02.out' &&
    grep -qx 'not available on macos (Homebrew is not installed): mtr chrome' \"\$o\" &&
    grep -q '^not available on macos: .*sysinternals' \"\$o\" && grep -q 'an administrator can install it from brew.sh' \"\$o\" &&
    grep -Eq '^(already present|not available on macos): .*traceroute' \"\$o\" && ! grep -q '^failed:' \"\$o\" &&
    test ! -e '$TO/tripwire.log' && ! grep -q '^brew' '$TO/os.log'"
  mkpay run_sinob03 software.install '"packages":"traceroute,sysinternals"'
  sirun run_sinob03 TR_OS=macos RH_TEST_CONSOLE_USER=ada "RH_TEST_BREW=$TR/hb2/brew"
  tcheck "[$s] software.install (macOS, no brew): nothing that needs Homebrew -> not skipped, done 0, no Homebrew line" sh -c "
    grep -qx 'result run_sinob03 done 0' '$TO/calls' && ! grep -q 'Homebrew' '$TO/result-run_sinob03.out' &&
    grep -q '^not available on macos: .*sysinternals' '$TO/result-run_sinob03.out' && test ! -e '$TO/tripwire.log'"
  # a brew behind more symbolic links than the runner follows (8) is refused, not run
  rm -rf "$TR/hbl"; mkdir -p "$TR/hbl"; cp "$SISTUB/pm" "$TR/hbl/brewfile"
  ( cd "$TR/hbl" && ln -s brewfile l1 && for i in 2 3 4 5 6 7 8; do ln -s "l$((i - 1))" "l$i"; done && ln -s l8 brew )
  mkpay run_sisym01 software.install '"packages":"git"'
  sirun run_sisym01 TR_OS=macos RH_TEST_CONSOLE_USER=ada "RH_TEST_BREW=$TR/hbl/brew"
  rm -f "$TR/hbl/brew"; ln -s l7 "$TR/hbl/brew"
  mkpay run_sisym02 software.install '"packages":"git"'
  sirun run_sisym02 TR_OS=macos RH_TEST_CONSOLE_USER=ada "RH_TEST_BREW=$TR/hbl/brew"
  tcheck "[$s] software.install (macOS): brew behind 9 symbolic links -> refused (failed 1, not run); behind 8 -> used" sh -c "
    grep -qx 'result run_sisym01 failed 1' '$TO/calls' && grep -q 'is a chain of more than 8 symbolic links' '$TO/result-run_sisym01.out' &&
    grep -qx 'failed: git' '$TO/result-run_sisym01.out' && grep -qx 'result run_sisym02 done 0' '$TO/calls'"
  # Homebrew only for an administrator at the screen (pre-check: skipped, nothing downloaded or run)
  : >"$TO/pkgdb"; rm -rf "$TR/hb7"
  mkpay run_sinadm1 software.install '"packages":"mtr"'
  sirun run_sinadm1 TR_OS=macos RH_TEST_CONSOLE_USER=ada "RH_TEST_BREW=$TR/hb7/brew" TS_NOTADMIN=ada
  mkpay run_sinadm2 software.install '"packages":"git"'
  sirun run_sinadm2 TR_OS=macos RH_TEST_CONSOLE_USER=ada "RH_TEST_BREW=$TR/hb1/brew" TS_NOTADMIN=ada
  tcheck "[$s] software.install (macOS): a console user who is not an administrator -> skipped -1, Homebrew neither installed nor run" sh -c "
    grep -qx 'result run_sinadm1 skipped -1' '$TO/calls' && grep -qx 'result run_sinadm2 skipped -1' '$TO/calls' &&
    grep -q '^skipped: ada, signed in at the screen, is not an administrator' '$TO/result-run_sinadm2.out' &&
    test ! -e '$TO/tripwire.log' && ! grep -q '^brew' '$TO/os.log' && test ! -e '$TR/hb7/brew'"
  mkpay run_sinadm3 software.install '"packages":"traceroute,lsof"'
  sirun run_sinadm3 TR_OS=macos RH_TEST_CONSOLE_USER=ada "RH_TEST_BREW=$TR/hb7/brew" TS_NOTADMIN=ada
  tcheck "[$s] software.install (macOS): not an administrator but nothing needs Homebrew -> not skipped, done 0" \
    grep -qx 'result run_sinadm3 done 0' "$TO/calls"
  # the trust check on macOS listings: group admin may write, other groups not; ACL entries are
  # read with ls -le even when the mode shows "@" (extended attributes) instead of "+"
  mkdir -p "$TR/hbacl"; cp "$SISTUB/pm" "$TR/hbacl/brew"
  for c in "run_sigadm1|done 0|drwxrwxr-x  3 ada  admin  96 Nov 30 11:00 hbacl|" \
           "run_sigstf1|failed 1|drwxrwxr-x  3 ada  staff  96 Nov 30 11:00 hbacl|writable by other accounts (group staff" \
           "run_siacl01|failed 1|drwxr-xr-x@ 3 ada  admin  96 Nov 30 11:00 hbacl\\n 0: group:everyone allow add_file,add_subdirectory,delete_child|access control entry that lets group:everyone change it" \
           "run_siacl02|failed 1|drwxr-xr-x+ 3 ada  admin  96 Nov 30 11:00 hbacl\\n 0: user:mallory inherited allow write,append|access control entry that lets user:mallory" \
           "run_siacl03|done 0|drwxr-xr-x+ 3 ada  admin  96 Nov 30 11:00 hbacl\\n 0: group:everyone deny delete\\n 1: user:ada allow add_file,delete_child|"; do
    cid=${c%%|*}; rest=${c#*|}; cwant=${rest%%|*}; rest=${rest#*|}; clist=${rest%%|*}; cwhy=${rest#*|}
    printf "$clist\\n" >"$TR/ls.out"; : >"$TO/pkgdb"
    mkpay "$cid" software.install '"packages":"git"'
    sirun "$cid" TR_OS=macos RH_TEST_CONSOLE_USER=ada "RH_TEST_BREW=$TR/hbacl/brew" "TR_PRE=$LSSTUB:$SISTUB" TS_LS_SUFFIX=/hbacl "TS_LS_OUT=$TR/ls.out"
    tcheck "[$s] software.install (macOS) trust check: '$(head -n 1 "$TR/ls.out" | cut -c1-30)'$(sed -n 2p "$TR/ls.out") -> $cwant" sh -c "
      grep -qx 'result $cid $cwant' '$TO/calls' && { test -z '$cwhy' || grep -qF '$cwhy' '$TO/result-$cid.out'; } &&
      if [ '$cwant' = 'done 0' ]; then grep -qx 'brew install --formula git' '$TO/os.log'; else ! grep -q '^brew install' '$TO/os.log'; fi"
  done
  # software.update on macOS: the same rules; mas only from inside the checked Homebrew prefix
  mkdir -p "$TR/hbu/bin"; cp "$SISTUB/pm" "$TR/hbu/brew"; cp "$SISTUB/pm" "$TR/hbu/bin/mas"
  mkpay run_suupd01 software.update ''
  sirun run_suupd01 TR_OS=macos RH_TEST_CONSOLE_USER=ada "RH_TEST_BREW=$TR/hbu/brew"
  tcheck "[$s] software.update (macOS): brew update + upgrade and the prefix's mas, as the admin console user, done 0" sh -c "
    grep -qx 'result run_suupd01 done 0' '$TO/calls' && grep -qx 'brew update' '$TO/os.log' && grep -qx 'brew upgrade' '$TO/os.log' &&
    grep -qx 'mas upgrade' '$TO/os.log' && grep -qx 'sudo -u ada -H mas' '$TO/sudo.log' && ! grep -Ev '^sudo -u ada -H (brew|mas)\$' '$TO/sudo.log' | grep -q ."
  mkpay run_suupd02 software.update ''
  sirun run_suupd02 TR_OS=macos RH_TEST_CONSOLE_USER=ada "RH_TEST_BREW=$TR/hbu/brew" TS_NOTADMIN=ada
  tcheck "[$s] software.update (macOS): a console user who is not an administrator -> brew and mas not run, says why" sh -c "
    grep -qx 'result run_suupd02 done 0' '$TO/calls' && grep -q 'ada, signed in at the screen, is not an administrator' '$TO/result-run_suupd02.out' &&
    ! grep -Eq '^(brew|mas)' '$TO/os.log'"
  chmod 777 "$TR/hbu"
  mkpay run_suupd03 software.update ''
  sirun run_suupd03 TR_OS=macos RH_TEST_CONSOLE_USER=ada "RH_TEST_BREW=$TR/hbu/brew"
  chmod 755 "$TR/hbu"
  tcheck "[$s] software.update (macOS): a brew others could have planted is refused (failed 1), nothing run" sh -c "
    grep -qx 'result run_suupd03 failed 1' '$TO/calls' && grep -q 'Homebrew: refused to run' '$TO/result-run_suupd03.out' && ! grep -Eq '^(brew|mas)' '$TO/os.log'"
  mkdir -p "$TR/elsewhere"; cp "$SISTUB/pm" "$TR/elsewhere/mas"; rm -f "$TR/hbu/bin/mas"; ln -s "$TR/elsewhere/mas" "$TR/hbu/bin/mas"
  mkpay run_suupd04 software.update ''
  sirun run_suupd04 TR_OS=macos RH_TEST_CONSOLE_USER=ada "RH_TEST_BREW=$TR/hbu/brew"
  tcheck "[$s] software.update (macOS): a mas leading outside the Homebrew prefix is not run (failed 1); brew still updates" sh -c "
    grep -qx 'result run_suupd04 failed 1' '$TO/calls' && grep -q 'outside the Homebrew prefix' '$TO/result-run_suupd04.out' &&
    grep -qx 'brew upgrade' '$TO/os.log' && ! grep -q '^mas' '$TO/os.log'"
  rm -f "$TR/hbu/bin/mas"; cp "$SISTUB/pm" "$TR/hbu/bin/masfile"
  ( cd "$TR/hbu/bin" && rm -f m1 m2 m3 m4 m5 m6 m7 m8 && ln -s masfile m1 && for i in 2 3 4 5 6 7 8; do ln -s "m$((i - 1))" "m$i"; done && ln -s m8 mas )
  mkpay run_suupd05 software.update ''
  sirun run_suupd05 TR_OS=macos RH_TEST_CONSOLE_USER=ada "RH_TEST_BREW=$TR/hbu/brew"
  tcheck "[$s] software.update (macOS): a mas behind 9 symbolic links is refused (failed 1), not run; brew still updates" sh -c "
    grep -qx 'result run_suupd05 failed 1' '$TO/calls' && grep -q 'mas is a chain of more than 8 symbolic links' '$TO/result-run_suupd05.out' &&
    grep -qx 'brew upgrade' '$TO/os.log' && ! grep -q '^mas' '$TO/os.log'"
  mkpay run_suupd06 software.update ''
  sirun run_suupd06 TR_OS=macos
  tcheck "[$s] software.update (macOS, no brew): nothing to update with, done 0, nothing downloaded" sh -c "
    grep -qx 'result run_suupd06 done 0' '$TO/calls' && grep -q 'Nothing to update with' '$TO/result-run_suupd06.out' && test ! -e '$TO/tripwire.log'"
  tcheck "[$s] runner: a fixed PATH as root outside test mode (no folder another account can write)" \
    grep -qx 'if \[ "\$TEST" != 1 \]; then PATH=/usr/sbin:/usr/bin:/sbin:/bin; fi' "$R/remotehound-tasks"
  # ... set right after TEST and before DIR (whose dirname is the first external command)
  path_first() {
    pf=$1
    pt=$(grep -n -m1 -F 'TEST=${RH_TEST_MODE:-0}' "$pf" | cut -d: -f1)
    pp=$(grep -n -m1 -F 'then PATH=/usr/sbin:/usr/bin:/sbin:/bin; fi' "$pf" | cut -d: -f1)
    pd=$(grep -n -m1 -F 'DIR=${RH_DIR:-$(cd "$(dirname "$0")" && pwd)}' "$pf" | cut -d: -f1)
    [ -n "$pt" ] && [ -n "$pp" ] && [ -n "$pd" ] && [ "$pt" -lt "$pp" ] && [ "$pp" -lt "$pd" ] &&
      [ -z "$(sed -n "1,${pt}p" "$pf" | grep -v '^#' | grep -E '\$\(|`')" ]
  }
  tcheck "[$s] runner: the fixed PATH is set before any external command (after TEST, before DIR)" path_first "$R/remotehound-tasks"
  : >"$TO/pkgdb"
  mkpay run_simac05 software.install '"packages":"mtr,whatsapp"'
  sirun run_simac05 TR_OS=macos RH_TEST_CONSOLE_USER=ada "RH_TEST_BREW=$TR/hb1/brew"
  tcheck "[$s] software.install (macOS with brew): whatsapp is the cask whatsapp" sh -c "
    grep -qx 'result run_simac05 done 0' '$TO/calls' && grep -qx 'brew install --formula mtr' '$TO/os.log' &&
    grep -qx 'brew install --cask whatsapp' '$TO/os.log' && grep -qx 'installed: mtr whatsapp' '$TO/result-run_simac05.out'"
  # every allowlisted ID at once (41: both bundles + whatsapp) is accepted
  : >"$TO/pkgdb"
  allids=$(grep -E '^SI_(ADMIN|NET|OTHER)="' "$R/remotehound-tasks" | cut -d'"' -f2 | tr '\n' ' ' | sed 's/ *$//; s/ /,/g')
  mkpay run_siall01 software.install "\"packages\":\"$allids\""
  sirun run_siall01 RH_TEST_PKG_MGR=apt
  tcheck "[$s] software.install: all $(printf '%s\n' "$allids" | awk -F, '{ print NF }') allowlisted IDs in one set are accepted; whatsapp is not available on Linux" sh -c "
    test \$(printf '%s\n' '$allids' | awk -F, '{ print NF }') -eq 41 && grep -qx 'result run_siall01 done 0' '$TO/calls' &&
    grep -q '^not available on linux: chrome sysinternals powershell vscode notepadplusplus winscp whatsapp\$' '$TO/result-run_siall01.out'"
  # idempotent: a run interrupted by a crash runs again
  : >"$TO/pkgdb"
  mkcrash run_sicrsh1 software.install 'packages=iperf3\n'
  ( TR_PRE=$SISTUB RH_TEST_PKG_MGR=apt; export TR_PRE RH_TEST_PKG_MGR; trun flush )
  tcheck "[$s] software.install crash: idempotent, runs again and reports done" sh -c "
    grep -qx 'result run_sicrsh1 done 0' '$TO/calls' && grep -qx 'installed: iperf3' '$TO/result-run_sicrsh1.out'"

  # -- the CLI for someone at the device ---------------------------------------------------
  trun status
  tcheck "[$s] runner status: level and queue" sh -c "test $RC = 0 && grep -q '^Device tasks: level catalog' '$TO/last.out' && grep -q 'Results waiting to be sent: 0' '$TO/last.out'"
  trun history
  tcheck "[$s] runner history: lists runs with task and state" sh -c "test $RC = 0 && grep -q 'run_sicrsh1  software.install' '$TO/last.out'"
  TR_ROOT=0; export TR_ROOT
  trun enable custom
  tcheck "[$s] runner enable: refused without root, level unchanged" sh -c "test $RC = 1 && grep -q 'run this as root' '$TO/last.out' && grep -qx 'RH_TASKS=catalog' '$R/tasks.conf'"
  trun run run_notroot
  tcheck "[$s] runner run: refused without root" test "$RC" = 1
  unset TR_ROOT
  trun enable custom
  tcheck "[$s] runner enable custom: written, tunnel asked to reconnect" sh -c "
    test $RC = 0 && grep -qx 'RH_TASKS=custom' '$R/tasks.conf' && grep -qx 'RH_TASKS_PAUSED=0' '$R/tasks.conf' && grep -q 'would reconnect' '$TO/last.out' &&
    test \"\$(ls -l '$R/tasks.conf' | cut -c1-10)\" = -rw-------"
  trun pause
  tcheck "[$s] runner pause / resume / disable" sh -c "grep -qx 'RH_TASKS_PAUSED=1' '$R/tasks.conf'"
  trun resume; trun disable
  tcheck "[$s] runner disable: back to off" sh -c "grep -qx 'RH_TASKS=off' '$R/tasks.conf' && grep -qx 'RH_TASKS_PAUSED=0' '$R/tasks.conf'"
  trun enable root
  tcheck "[$s] runner enable: only catalog or custom" test "$RC" = 1
  trun run 'run_X;touch /tmp/rh-pwned'
  tcheck "[$s] runner: a malformed run ID is refused" sh -c "test $RC = 1 && test ! -e /tmp/rh-pwned"

  # -- client.update: the real bootstrap in update mode (> 64 KiB) runs through the runner --
  lvl custom
  sed -e "s#__RH_BASE_URL__#https://rh.test.invalid#" -e "s#__RH_UPDATE__#1#" "$BS" >"$TR/update.full"
  packupd "$TR/update.full" >"$TR/update.sh"
  printf 'tampered\n' >"$R/tunnel.sh"; printf 'old\n' >"$R/uninstall.sh"
  mkdir -p "$TR/before"; for f in id_ed25519 device.conf tasks.conf known_hosts; do cp "$R/$f" "$TR/before/$f"; done
  mkpay run_cliupd1 client.update '' 2000 120 '' "$(tb64 <"$TR/update.sh")" "$(tsha <"$TR/update.sh")"
  trun run run_cliupd1
  tcheck "[$s] runner client.update: the packed update script ($(wc -c <"$TR/update.sh" | tr -d ' ') bytes, over 64 KiB) runs: done 0" sh -c "
    test \$(wc -c <'$TR/update.sh') -gt 65536 && grep -qx 'result run_cliupd1 done 0' '$TO/calls' &&
    grep -q 'RemoteHound client updated in $R' '$TO/result-run_cliupd1.out'"
  tcheck "[$s] runner client.update: scripts rewritten; key, tasks.conf, known_hosts kept; device.conf only raises the version (1 -> 7)" sh -c "
    cmp -s '$R/tunnel.sh' '$WORK/tunnel.sh' && cmp -s '$R/uninstall.sh' '$WORK/uninstall.sh' && cmp -s '$R/remotehound-tasks' '$WORK/remotehound-tasks' &&
    cmp -s '$R/knock.sh' '$WORK/knock.sh' &&
    for f in id_ed25519 tasks.conf known_hosts; do cmp -s '$R/'\$f '$TR/before/'\$f || exit 1; done &&
    grep -qx 'RH_CLIENT_VERSION=18' '$R/device.conf' &&
    test \"\$(grep -v '^RH_CLIENT_VERSION=' '$R/device.conf')\" = \"\$(grep -v '^RH_CLIENT_VERSION=' '$TR/before/device.conf')\""
  head -c 70000 "$TR/update.sh" >"$TR/cut.sh"; printf 'tampered\n' >"$R/tunnel.sh"
  mkpay run_cliupd3 client.update '' 2000 120 '' "$(tb64 <"$TR/cut.sh")" "$(tsha <"$TR/cut.sh")"
  trun run run_cliupd3
  tcheck "[$s] runner client.update: an update that does not unpack fails and changes nothing" sh -c "
    grep -qx 'result run_cliupd3 failed 1' '$TO/calls' && grep -q 'could not be unpacked; nothing changed' '$TO/result-run_cliupd3.out' &&
    test \"\$(cat '$R/tunnel.sh')\" = tampered && ! ls '$R'/tasks/runs/run_cliupd*/ | grep -q full"
  cp "$WORK/tunnel.sh" "$R/tunnel.sh"
  lvl catalog
  mkpay run_cliupd2 client.update '' 2000 120 '' "$(tb64 <"$TR/update.sh")" "$(tsha <"$TR/update.sh")"
  trun run run_cliupd2
  tcheck "[$s] runner client.update at level catalog: refused" grep -qx 'result run_cliupd2 refused -1' "$TO/calls"

  # -- the password is never written: not even when the runner dies right after the fetch --
  mkdir -p "$R/tasks/runs/run_legacy1"; printf 'done\n' >"$R/tasks/runs/run_legacy1/state"
  printf '{"secret_b64":"%s"}\n' "$SECRET" >"$R/tasks/runs/run_legacy1/payload.raw"
  mkpay run_kill001 user.add '"username":"carol"' 2000 60 "$SECRET"
  TR_KILL=1; export TR_KILL; ( trun run run_kill001 ) 2>/dev/null; unset TR_KILL   # (no "Killed" job notice)
  tcheck "[$s] runner killed right after the fetch: no file holds the password" sh -c "
    test \"\$(cat '$R/tasks/runs/run_kill001/state')\" = received &&
    ! grep -rqF 'S3cret-Ada-pw' '$R' && ! grep -rlF '$SECRET' '$R' | grep -v run_legacy1 | grep -q ."
  trun flush
  tcheck "[$s] runner after the kill: flush takes the stale lock, reports interrupted, removes a leftover payload.raw" sh -c "
    grep -qx 'result run_kill001 interrupted -1' '$TO/calls' && test ! -e '$R/tasks/runs/run_legacy1/payload.raw' &&
    ! grep -rqF '$SECRET' '$R' && ! grep -q 'useradd -m -c  carol' '$TO/os.log'"

  # -- output without newlines is cut into lines: memory and disk stay bounded --------------
  lvl custom
  printf '#!/bin/sh\nhead -c 3000000 /dev/zero | tr "\\000" x\necho\necho END-MARK\n' >"$TR/flood.sh"
  mkscript run_flood01 "$TR/flood.sh"
  trun run run_flood01
  tcheck "[$s] runner output: 3 MB without a newline -> done, at most 1 MiB on disk, the tail sent" sh -c "
    grep -qx 'result run_flood01 done 0' '$TO/calls' && test \$(wc -c <'$R/tasks/runs/run_flood01/output.log') -le 1048576 &&
    test \$(wc -c <'$TO/result-run_flood01.out') -le 262144 && tail -n 1 '$TO/result-run_flood01.out' | grep -qx END-MARK"
  lvl catalog

  # -- one lock, several runners at once: exactly one holds it ------------------------------
  # The holder keeps the lock until all six have answered (not a fixed time: on a
  # slow CI runner a probe started late found the lock already released, and
  # rightly took it — two holders, a false failure).
  # racy-mkdir: a mkdir that looks first and creates later, as uutils coreutils'
  # does (Ubuntu 26.04); with it several callers "create" one folder at once.
  mkdir -p "$TR/racy"
  printf '#!/bin/sh\ncase $1 in -*) exec /bin/mkdir "$@" ;; esac\n[ ! -e "$1" ] || exit 1\nsleep 0.3 2>/dev/null || sleep 1\nexec /bin/mkdir -p "$1"\n' >"$TR/racy/mkdir"
  chmod 755 "$TR/racy/mkdir"
  for lkcase in stale free stale-racy-mkdir free-racy-mkdir; do
    rm -rf "$R/tasks/lock" "$R/tasks/lock.takeover"
    case $lkcase in
      stale*)
        # A fresh dead pid: $dead was taken minutes ago, and on a busy CI runner its
        # number can belong to a live runner by now (all six then saw a live holder
        # and answered BUSY — a false failure in about a second).
        dead6=$(sh -c 'echo $$'); while ps -p "$dead6" >/dev/null 2>&1; do dead6=$(sh -c 'echo $$'); done
        mkdir -p "$R/tasks/lock"; printf '%s\n' "$dead6" >"$R/tasks/lock/pid" ;;
    esac
    case $lkcase in *racy*) lkpath="$TR/racy:$PATH" ;; *) lkpath=$PATH ;; esac
    rm -f "$TO"/probe[1-6]; : >"$R/tasks/lock-probe.hold"
    ppids=""
    for i in 1 2 3 4 5 6; do
      env RH_TEST_MODE=1 PATH="$lkpath" $(shcmd "$s") "$R/remotehound-tasks" _lock-probe >"$TO/probe$i" 2>&1 &
      ppids="$ppids $!"
    done
    i=0
    while [ "$(cat "$TO"/probe[1-6] 2>/dev/null | grep -cxE 'HOLD|BUSY')" -lt 6 ] && [ "$i" -lt 600 ]; do sleep 0.1 2>/dev/null || sleep 1; i=$((i + 1)); done
    rm -f "$R/tasks/lock-probe.hold"
    for p in $ppids; do wait "$p"; done
    [ "$(cat "$TO"/probe[1-6] | grep -cx HOLD)" = 1 ] || { echo "  lock probes answered:"; cat "$TO"/probe[1-6] | sed 's/^/    /'; }
    tcheck "[$s] runner lock: six runners at once, $lkcase lock -> exactly one holder" sh -c "
      test \$(cat '$TO'/probe[1-6] | grep -cx HOLD) = 1 && test \$(cat '$TO'/probe[1-6] | grep -cx BUSY) = 5 &&
      test ! -e '$R/tasks/lock' && test ! -e '$R/tasks/lock.takeover'"
  done
  # A pid file created but never written (its writer died there): respected for a minute, then stale.
  mkdir -p "$R/tasks/lock"; : >"$R/tasks/lock/pid"; rm -f "$R/tasks/lock-probe.hold"
  lk1=$(env RH_TEST_MODE=1 $(shcmd "$s") "$R/remotehound-tasks" _lock-probe 2>&1)
  touch -t 202001010000 "$R/tasks/lock/pid"
  lk2=$(env RH_TEST_MODE=1 $(shcmd "$s") "$R/remotehound-tasks" _lock-probe 2>&1)
  tcheck "[$s] runner lock: an empty pid file is busy for a minute, then taken over" test "$lk1 $lk2" = "BUSY HOLD"
  # A signal while the lock is being let go must not remove the next runner's lock: an rm
  # that, once lock/pid is gone, puts another runner's pid there and signals the first one.
  mkdir -p "$TR/sigrm"
  cat >"$TR/sigrm/rm" <<'EOF'
#!/bin/sh
/bin/rm "$@"; rc=$?
for a in "$@"; do
  case $a in */lock/pid) if [ ! -e "$SIGRM_ONCE" ]; then : >"$SIGRM_ONCE"; echo 999999 >"$a"; kill -TERM "$PPID"; fi ;; esac
done
exit $rc
EOF
  chmod 755 "$TR/sigrm/rm"; rm -rf "$R/tasks/lock" "$TR/sigrm.once"
  env RH_TEST_MODE=1 SIGRM_ONCE="$TR/sigrm.once" PATH="$TR/sigrm:$PATH" $(shcmd "$s") "$R/remotehound-tasks" _lock-probe >/dev/null 2>&1
  tcheck "[$s] runner lock: a signal while letting go leaves the next runner's lock alone" sh -c "
    test -e '$TR/sigrm.once' && grep -qx 999999 '$R/tasks/lock/pid'"
  rm -rf "$R/tasks/lock"
  # A takeover marker of an earlier client (a folder, client v4) decides nothing since v16; an old one is cleared.
  mkdir -p "$R/tasks/lock" "$R/tasks/lock.takeover"; printf '%s\n' "$dead6" >"$R/tasks/lock/pid"; touch -t 202001010000 "$R/tasks/lock.takeover"
  lk1=$(env RH_TEST_MODE=1 $(shcmd "$s") "$R/remotehound-tasks" _lock-probe 2>&1)
  lk2=$(env RH_TEST_MODE=1 $(shcmd "$s") "$R/remotehound-tasks" _lock-probe 2>&1)
  tcheck "[$s] runner lock: an old takeover folder (client v4) is cleared, the stale lock is taken over" sh -c "
    test '$lk1 $lk2' = 'HOLD HOLD' && test ! -e '$R/tasks/lock.takeover' && test ! -e '$R/tasks/lock'"
  # A takeover claim whose maker died (v16): claimed in turn, and every claim goes with the takeover.
  mkdir -p "$R/tasks/lock"; printf '%s\n' "$dead6" >"$R/tasks/lock/pid"
  dead7=$(sh -c 'echo $$'); while ps -p "$dead7" >/dev/null 2>&1; do dead7=$(sh -c 'echo $$'); done
  printf '%s\n' "$dead7" >"$R/tasks/lock/pid.claim.$dead6"
  lk1=$(env RH_TEST_MODE=1 $(shcmd "$s") "$R/remotehound-tasks" _lock-probe 2>&1)
  tcheck "[$s] runner lock: a claim left by a runner that died is claimed in turn; nothing is left behind" sh -c "
    test '$lk1' = HOLD && test ! -e '$R/tasks/lock'"
  # A full disk leaves empty claims, one deeper each run: 4 deep, all old -> cleared, taken over at once.
  mkdir -p "$R/tasks/lock"; printf '%s\n' "$dead6" >"$R/tasks/lock/pid"
  lkc="$R/tasks/lock/pid.claim.$dead6"
  for i in 1 2 3 4; do : >"$lkc"; touch -t 202001010000 "$lkc"; lkc="$lkc.none"; done
  lk1=$(env RH_TEST_MODE=1 $(shcmd "$s") "$R/remotehound-tasks" _lock-probe 2>&1)
  tcheck "[$s] runner lock: a 4-deep chain of old empty claims (full disk) no longer jams it" sh -c "
    test '$lk1' = HOLD && test ! -e '$R/tasks/lock'"
  # Claims of an earlier stale lock go once the lock is held.
  mkdir -p "$R/tasks/lock"; : >"$R/tasks/lock/pid.claim.999999"
  lk1=$(env RH_TEST_MODE=1 $(shcmd "$s") "$R/remotehound-tasks" _lock-probe 2>&1)
  tcheck "[$s] runner lock: leftover claims are deleted once the lock is held" sh -c "
    test '$lk1' = HOLD && test ! -e '$R/tasks/lock'"

  # -- run folders a hostile server could pile up are pruned --------------------------------
  mkdir -p "$R/tasks/runs/run_olddrop1"; printf 'dropped\n' >"$R/tasks/runs/run_olddrop1/state"; touch -t 202001010000 "$R/tasks/runs/run_olddrop1"
  i=0; while [ "$i" -lt 520 ]; do d="$R/tasks/runs/run_spam$(printf '%04d' "$i")"; mkdir -p "$d"; printf 'dropped\n' >"$d/state"; i=$((i + 1)); done
  trun flush
  tcheck "[$s] runner prune: a day-old dropped run is deleted, at most 500 run folders are kept" sh -c "
    test ! -d '$R/tasks/runs/run_olddrop1' && test \$(ls '$R/tasks/runs' | wc -l) -le 500"
}
