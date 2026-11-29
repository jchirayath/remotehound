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
  cat >"$TSTUB/getent" <<'EOF'
#!/bin/sh
[ "$1 $2" = "group sudo" ] && { echo "sudo:x:27:"; exit 0; }; exit 2
EOF
  chmod 755 "$TSTUB"/*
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
    env PATH="$TSTUB:$PATH" RH_TEST_MODE=1 RH_TEST_ROOT="${TR_ROOT:-1}" RH_TEST_BOOT_ID="${TR_BOOT:-boot1}" \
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
           "run_badrst01|system.restart|\"delay_minutes\":\"0\"|parameter 'delay_minutes' must be a whole number from 1 to 60"; do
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

  # -- the CLI for someone at the device ---------------------------------------------------
  trun status
  tcheck "[$s] runner status: level and queue" sh -c "test $RC = 0 && grep -q '^Device tasks: level catalog' '$TO/last.out' && grep -q 'Results waiting to be sent: 0' '$TO/last.out'"
  trun history
  tcheck "[$s] runner history: lists runs with task and state" sh -c "test $RC = 0 && grep -q 'run_patchb2  os.patch' '$TO/last.out'"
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
  sed -e "s#__RH_BASE_URL__#https://rh.test.invalid#" -e "s#__RH_UPDATE__#1#" "$BS" >"$TR/update.sh"
  printf 'tampered\n' >"$R/tunnel.sh"; printf 'old\n' >"$R/uninstall.sh"
  mkdir -p "$TR/before"; for f in id_ed25519 device.conf tasks.conf known_hosts; do cp "$R/$f" "$TR/before/$f"; done
  mkpay run_cliupd1 client.update '' 2000 120 '' "$(tb64 <"$TR/update.sh")" "$(tsha <"$TR/update.sh")"
  trun run run_cliupd1
  tcheck "[$s] runner client.update: the update script ($(wc -c <"$TR/update.sh" | tr -d ' ') bytes, over 64 KiB) runs: done 0" sh -c "
    test \$(wc -c <'$TR/update.sh') -gt 65536 && grep -qx 'result run_cliupd1 done 0' '$TO/calls' &&
    grep -q 'RemoteHound client updated in $R' '$TO/result-run_cliupd1.out'"
  tcheck "[$s] runner client.update: scripts rewritten; key, tasks.conf, known_hosts kept; device.conf only raises the version (1 -> 2)" sh -c "
    cmp -s '$R/tunnel.sh' '$WORK/tunnel.sh' && cmp -s '$R/uninstall.sh' '$WORK/uninstall.sh' && cmp -s '$R/remotehound-tasks' '$WORK/remotehound-tasks' &&
    cmp -s '$R/knock.sh' '$WORK/knock.sh' &&
    for f in id_ed25519 tasks.conf known_hosts; do cmp -s '$R/'\$f '$TR/before/'\$f || exit 1; done &&
    grep -qx 'RH_CLIENT_VERSION=2' '$R/device.conf' &&
    test \"\$(grep -v '^RH_CLIENT_VERSION=' '$R/device.conf')\" = \"\$(grep -v '^RH_CLIENT_VERSION=' '$TR/before/device.conf')\""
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

  # -- a stale lock taken over by several runners at once: exactly one holds it --------------
  mkdir -p "$R/tasks/lock"; printf '%s\n' "$dead" >"$R/tasks/lock/pid"; rm -rf "$R/tasks/lock.takeover"
  ppids=""
  for i in 1 2 3 4 5 6; do
    env RH_TEST_MODE=1 $(shcmd "$s") "$R/remotehound-tasks" _lock-probe >"$TO/probe$i" 2>&1 &
    ppids="$ppids $!"
  done
  for p in $ppids; do wait "$p"; done
  tcheck "[$s] runner lock: six concurrent takeovers of one stale lock -> exactly one holder" sh -c "
    test \$(cat '$TO'/probe[1-6] | grep -cx HOLD) = 1 && test \$(cat '$TO'/probe[1-6] | grep -cx BUSY) = 5 &&
    test ! -d '$R/tasks/lock' && test ! -d '$R/tasks/lock.takeover'"

  # -- run folders a hostile server could pile up are pruned --------------------------------
  mkdir -p "$R/tasks/runs/run_olddrop1"; printf 'dropped\n' >"$R/tasks/runs/run_olddrop1/state"; touch -t 202001010000 "$R/tasks/runs/run_olddrop1"
  i=0; while [ "$i" -lt 520 ]; do d="$R/tasks/runs/run_spam$(printf '%04d' "$i")"; mkdir -p "$d"; printf 'dropped\n' >"$d/state"; i=$((i + 1)); done
  trun flush
  tcheck "[$s] runner prune: a day-old dropped run is deleted, at most 500 run folders are kept" sh -c "
    test ! -d '$R/tasks/runs/run_olddrop1' && test \$(ls '$R/tasks/runs' | wc -l) -le 500"
}
