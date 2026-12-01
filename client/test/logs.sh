# logs.errors tests (@feature:tasks), sourced by client/test/run.sh after
# inventory.sh. Runs the read-only error log summary (protocol 12.11) through
# remotehound-tasks with stub `log` (macOS) and `journalctl` (Linux) commands
# that print canned entries, hang (the time limit), fail, print nothing, print
# more than the runner reads, or print hostile lines; and with syslog files
# for the Linux fallback. Records every call, so the suite can check that
# nothing but the read-only commands ran. Nothing on this computer is changed.
#
# logs_setup          once: writes the stubs into $WORK/lstub
# logs_suite SHELL    every check, with the runner run by SHELL; call it right
#                     after inventory_suite (it reuses TR, R, TO, TP, mkpay and
#                     lvl from tasks_suite)

LSTUB="$WORK/lstub"
LG_NOW=1796032800   # 2026-11-30 10:00:00 UTC

logs_setup() {
  mkdir -p "$LSTUB"
  # One stub for log and journalctl: records "<cmd> <args>" to $TS_OUT/lg.log,
  # then behaves per $TL_MODE (ok | fail | empty | hang | many | hostile).
  cat >"$LSTUB/_stub" <<'EOF'
#!/bin/sh
c=$(basename "$0")
printf '%s %s\n' "$c" "$*" >>"$TS_OUT/lg.log"
case ${TL_MODE:-ok} in
  fail) echo "$c: cannot read the log" >&2; exit 1 ;;
  empty) exit 0 ;;
  hang) echo $$ >"$TS_OUT/lg-hang.pid"; exec sleep 30 ;;
  many)
    awk 'BEGIN { for (i = 1; i <= 12000; i++) printf "2026-11-30T09:%02d:%02d+0000 ada-laptop app%d[%d]: unique failure number %d in module m%d\n", (i / 60) % 60, i % 60, i % 40, i, i, i }'
    exit 0 ;;
  hostile)
    printf '2026-11-30T09:00:00+0000 ada-laptop evil[1]: \033[2J\033]0;title\007clear screen\ttab\n'
    head -c 5000 /dev/zero | tr '\000' 'A'; printf '\n'
    printf '2026-11-30T09:00:01+0000 ada-laptop big[2]: '; head -c 3000 /dev/zero | tr '\000' 'B'; printf '\n'
    printf '"},{"x":"\n2026-11-30T09:00:02+0000 ada-laptop $(id)[3]: `reboot`; rm -rf /\n'
    printf '2026-11-30T09:00:03+0000 ada-laptop uni[4]: C1\302\2332J bidi\342\200\256desrever\342\200\250sep\342\201\247iso caf\303\251\n'
    exit 0 ;;
esac
case $c in
  log)
    printf 'Timestamp               Ty Process[PID:TID]\n'
    printf '2026-11-30 08:00:01.100 E  softwareupdated[412:1a2b] [com.apple.SoftwareUpdate:SUOSU] Failed to download update 0x1f3a from https://swscan.apple.com/a: error 22\n'
    printf '2026-11-30 08:05:01.200 E  softwareupdated[412:1a2c] [com.apple.SoftwareUpdate:SUOSU] Failed to download update 0x2b40 from https://swscan.apple.com/b: error 22\n'
    printf '2026-11-30 08:10:01.300 Fa kernel[0:99] (IOUSBHostFamily) USB device 3 not responding at /dev/usb3\n'
    printf '2026-11-30 09:20:01.400 E  WindowServer[150:3f] invalid display 69733382 identifier 5D1A8C2E-1F00-4B2A-9C3D-0123456789AB\n'
    printf '2026-11-30 09:59:59.500 E  softwareupdated[412:1a2d] [com.apple.SoftwareUpdate:SUOSU] Failed to download update 0x3c55 from https://swscan.apple.com/c: error 22\n'
    ;;
  journalctl)
    printf '2026-11-30T08:00:01+0000 ada-laptop kernel: usb 1-1: device descriptor read/64, error -71\n'
    printf '2026-11-30T08:00:05+0000 ada-laptop kernel: usb 1-1: device descriptor read/64, error -71\n'
    printf '2026-11-30T08:30:00+0000 ada-laptop systemd[1]: Failed to start backup.service - Nightly backup.\n'
    printf '2026-11-30T09:00:00+0000 ada-laptop sshd[4242]: error: kex_exchange_identification: Connection closed by remote host\n'
    printf '2026-11-30T09:30:00+0000 ada-laptop kernel: usb 2-4: device descriptor read/8, error -110\n'
    ;;
esac
exit 0
EOF
  chmod 755 "$LSTUB/_stub"
  for c in log journalctl; do ln -sf _stub "$LSTUB/$c"; done
}

logs_suite() {
  s=$1
  lvl catalog
  LGV="$TR/varlog"; mkdir -p "$LGV"
  lpay() { mkpay "$1" logs.errors "${2:-}" 1900000000 600; }
  # lrun ID: the runner with the stubs first on PATH (TL_OS, TL_MODE, TL_JCTL), sets RC
  lrun() {
    : >"$TO/lg.log"
    env PATH="$LSTUB:$TSTUB:$PATH" TZ=UTC RH_TEST_MODE=1 RH_TEST_ROOT=1 RH_TEST_BOOT_ID=boot1 RH_TEST_OS="${TL_OS:-linux}" RH_TEST_NOW="$LG_NOW" \
      RH_TEST_KILL_GRACE=1 RH_TEST_DIR="$TR" RH_TEST_LOG_SHOW="$LSTUB/log" RH_TEST_JOURNALCTL="${TL_JCTL:-journalctl}" \
      RH_TEST_SYSLOG_DIR="$LGV" RH_TEST_PROBE_TIMEOUT="${TL_TIMEOUT:-}" TS_OUT="$TO" TS_PAY="$TP" TL_MODE="${TL_MODE:-ok}" \
      $(shcmd "$s") "$R/remotehound-tasks" run "$1" >"$TO/last.out" 2>&1
    RC=$?
  }
  lout() { cat "$TO/result-$1.out" 2>/dev/null; }
  lhas() {   # lhas ID STATUS EXIT FRAGMENT...: the result, and every fragment in its output
    lh_id=$1; grep -qx "result $1 $2 $3" "$TO/calls" || { echo "  $1: not $2 $3"; return 1; }
    shift 3
    for lh_f in "$@"; do lout "$lh_id" | grep -qF -- "$lh_f" || { echo "  $lh_id: missing '$lh_f' in:"; lout "$lh_id"; return 1; }; done
  }
  llacks() { ll_id=$1; shift; for ll_f in "$@"; do if lout "$ll_id" | grep -qF -- "$ll_f"; then echo "  $ll_id: unexpected '$ll_f'"; return 1; fi; done; }
  lreadonly() {   # only the read-only log readers ran, with exactly these arguments; no recorded OS change
    if grep -Ev "^(log show --style compact --predicate messageType == error OR messageType == fault --last [0-9]+h|journalctl -q -p err --since -[0-9]+h -o short-iso --no-pager -n 10000)\$" "$TO/lg.log" | grep -q .; then
      echo "  other commands ran:"; cat "$TO/lg.log"; return 1
    fi
    ! grep -q . "$TO/os.log"
  }
  : >"$TO/os.log"

  # -- Linux: the journal ------------------------------------------------------------
  lpay run_lgjrn01; lrun run_lgjrn01
  tcheck "[$s] logs.errors (Linux): journalctl -p err for the last 24 hours (the default), done 0" sh -c "
    grep -qx 'result run_lgjrn01 done 0' '$TO/calls' && grep -qx 'journalctl -q -p err --since -24h -o short-iso --no-pager -n 10000' '$TO/lg.log'"
  tcheck "[$s] logs.errors (Linux): counts, time span and top sources" lhas run_lgjrn01 done 0 \
    'Error log summary: the last 24 hours on this computer (from journalctl -p err).' 'Entries: 5 (2026-11-30 08:00:01 to 2026-11-30 09:30:00)' \
    '      3  kernel' '      1  sshd' '      1  systemd'
  tcheck "[$s] logs.errors (Linux): repeats grouped after numbers are replaced, with first and last seen" lhas run_lgjrn01 done 0 \
    '      3  2026-11-30 08:00:01 .. 2026-11-30 09:30:00  kernel: usb <n>-<n>: device descriptor read/<n>, error -<n>' \
    '      1  2026-11-30 08:30:00 .. 2026-11-30 08:30:00  systemd: Failed to start backup.service - Nightly backup.'
  tcheck "[$s] logs.errors (Linux): the latest entries, as written" lhas run_lgjrn01 done 0 \
    'Latest 5 entries (oldest first' '2026-11-30 09:00:00 sshd: error: kex_exchange_identification: Connection closed by remote host'
  tcheck "[$s] logs.errors (Linux): only journalctl ran, nothing changed" lreadonly
  tcheck "[$s] logs.errors: the raw entries are not left in the run folder" sh -c "! ls '$R/tasks/runs/run_lgjrn01/work/' | grep -q '^lg\\.'"
  lpay run_lgjrn02 '"hours":"6"'; lrun run_lgjrn02
  tcheck "[$s] logs.errors: hours=6 -> --since -6h" sh -c "grep -qx 'journalctl -q -p err --since -6h -o short-iso --no-pager -n 10000' '$TO/lg.log' &&
    grep -q 'the last 6 hours' '$TO/result-run_lgjrn02.out'"

  # -- macOS: log show ------------------------------------------------------------------
  TL_OS=macos; lpay run_lgmac01 '"hours":"168"'; lrun run_lgmac01
  tcheck "[$s] logs.errors (macOS): log show of error and fault entries for --last 168h" sh -c "
    grep -qx 'log show --style compact --predicate messageType == error OR messageType == fault --last 168h' '$TO/lg.log'"
  tcheck "[$s] logs.errors (macOS): header skipped; process names, subsystem and library dropped from the message" lhas run_lgmac01 done 0 \
    'Entries: 5 (2026-11-30 08:00:01 to 2026-11-30 09:59:59)' '      3  softwareupdated' '      1  kernel' '      1  WindowServer' \
    '      3  2026-11-30 08:00:01 .. 2026-11-30 09:59:59  softwareupdated: Failed to download update <hex> from <url> error <n>' \
    'kernel: USB device <n> not responding at <path>' 'WindowServer: invalid display <id> identifier <id>'
  tcheck "[$s] logs.errors (macOS): no header line counted as a source" llacks run_lgmac01 'Timestamp' '  Process'
  tcheck "[$s] logs.errors (macOS): only log show ran" lreadonly
  TL_MODE=fail; lpay run_lgmac02; lrun run_lgmac02; unset TL_MODE
  tcheck "[$s] logs.errors (macOS): log show fails -> failed 1, says why" lhas run_lgmac02 failed 1 'failed: log show could not read the log (exit 1)'
  TL_MODE=empty; lpay run_lgmac03; lrun run_lgmac03; unset TL_MODE
  tcheck "[$s] logs.errors (macOS): no entries -> done 0, says so" lhas run_lgmac03 done 0 'No error or fault entries in the last 24 hours.'
  tcheck "[$s] logs.errors: ... and no empty sections" llacks run_lgmac03 'Top sources' 'Latest'
  unset TL_OS

  # -- the time limit: a reader that hangs is stopped, the run still reports --------------
  TL_MODE=hang; TL_TIMEOUT=2; rm -f "$TO/lg-hang.pid"
  lpay run_lghng01; t0=$(date +%s); lrun run_lghng01; t1=$(date +%s); unset TL_MODE TL_TIMEOUT
  tcheck "[$s] logs.errors: a hanging journalctl is stopped at the time limit, done in $((t1 - t0))s" test "$((t1 - t0))" -le 30
  tcheck "[$s] logs.errors: ... done 0, the summary says reading stopped" lhas run_lghng01 done 0 'reading the log stopped after 2 seconds' 'No error or fault entries'
  sleep 1
  tcheck "[$s] logs.errors: ... the hanging process was killed" sh -c "p=\$(cat '$TO/lg-hang.pid' 2>/dev/null); test -n \"\$p\" && ! kill -0 \"\$p\" 2>/dev/null"

  # -- bounded: more entries than read, many different messages -----------------------------
  TL_MODE=many; lpay run_lgmny01; lrun run_lgmny01; unset TL_MODE
  tcheck "[$s] logs.errors: 12000 entries -> the newest 10000 counted, said so" lhas run_lgmny01 done 0 \
    'Entries: 10000' 'Note: only the newest 10000 entries were read'
  tcheck "[$s] logs.errors: ... top 15 sources, top 15 messages, 20 latest entries; output under 32 KiB" sh -c "
    o='$TO/result-run_lgmny01.out'; test \$(wc -c <\"\$o\") -le 32768 &&
    test \$(sed -n '/^Top sources/,/^\$/p' \"\$o\" | grep -c '^ *[0-9]') = 15 &&
    test \$(sed -n '/^Most frequent/,/^\$/p' \"\$o\" | grep -c '^ *[0-9]') = 15 &&
    test \$(sed -n '/^Latest/,\$p' \"\$o\" | grep -c '^2026-') = 20"
  tcheck "[$s] logs.errors: ... unique numbers collapse into one pattern" lhas run_lgmny01 done 0 'unique failure number <n> in module m<n>'

  # -- hostile lines: control characters stripped, long lines cut, nothing run -----------------
  TL_MODE=hostile; lpay run_lghst01; lrun run_lghst01; unset TL_MODE
  tcheck "[$s] logs.errors: hostile lines -> done 0, no escape or bell characters, no line over 300 bytes" sh -c "
    grep -qx 'result run_lghst01 done 0' '$TO/calls' && ! LC_ALL=C grep -q \"\$(printf '[\\033\\007]')\" '$TO/result-run_lghst01.out' &&
    ! awk 'length(\$0) > 300 { bad = 1 } END { exit !bad }' '$TO/result-run_lghst01.out'"
  tcheck "[$s] logs.errors: ... the shell text in a log line is only printed" sh -c "
    grep -qx 'result run_lghst01 done 0' '$TO/calls' && ! grep -q . '$TO/os.log'"
  tcheck "[$s] logs.errors: ... C1 controls, line separators and bidi overrides removed, other UTF-8 kept" sh -c "
    o='$TO/result-run_lghst01.out'; LC_ALL=C grep -q \"uni: C12J bididesreversepiso caf\$(printf '\\303\\251')\" \"\$o\" &&
    ! LC_ALL=C grep -q \"\$(printf '\\302\\233')\" \"\$o\" && ! LC_ALL=C grep -q \"\$(printf '\\342\\200\\256')\" \"\$o\""

  # -- Linux without a journal: the syslog file, error lines in the window only ---------------
  printf '%s\n' 'Nov 28 23:00:00 ada-laptop cron[10]: error: too old to count' \
    'Nov 30 08:00:00 ada-laptop cron[10]: (root) error: bad minute' 'Nov 30 08:30:00 ada-laptop CRON[11]: pam_unix(cron:session): session opened' \
    'Nov 30 09:00:00 ada-laptop kernel: [ 12.345] ata1: SError: { PHYRdyChg }' 'Dec 25 10:00:00 ada-laptop cron[10]: error: last year' \
    '2026-11-30T09:15:00.123456+00:00 ada-laptop backupd[77]: backup failed: disk full' \
    '2026-11-28T09:15:00.123456+00:00 ada-laptop backupd[77]: backup failed: too old' >"$LGV/syslog"
  TL_JCTL=rh-no-journalctl; lpay run_lgsys01; lrun run_lgsys01
  tcheck "[$s] logs.errors (Linux, no journalctl): /var/log/syslog, error lines of the last 24 hours (both timestamp forms)" lhas run_lgsys01 done 0 \
    "lines that mention an error or failure" 'Entries: 3 (2026-11-30 08:00:00 to 2026-11-30 09:15:00)' '      1  cron' '      1  kernel' '      1  backupd'
  tcheck "[$s] logs.errors (Linux, no journalctl): older lines and lines without an error left out" llacks run_lgsys01 'too old' 'last year' 'session opened'
  TL_MODE=fail; TL_JCTL=journalctl; lpay run_lgsys02; lrun run_lgsys02; unset TL_MODE
  tcheck "[$s] logs.errors (Linux): journalctl fails -> says so and reads the syslog file instead" lhas run_lgsys02 done 0 \
    'journalctl could not read the journal (exit 1); reading the syslog file instead.' 'Entries: 3'
  rm -f "$LGV/syslog"; printf '%s\n' 'Nov 30 09:30:00 rhel9 systemd[1]: Failed to start x.service.' >"$LGV/messages"
  TL_JCTL=rh-no-journalctl; lpay run_lgsys03; lrun run_lgsys03
  tcheck "[$s] logs.errors (Linux, no journalctl): /var/log/messages when there is no syslog" lhas run_lgsys03 done 0 '/messages' 'Entries: 1'
  rm -f "$LGV/messages"; lpay run_lgsys04; lrun run_lgsys04; unset TL_JCTL
  tcheck "[$s] logs.errors (Linux): no journal and no syslog file -> failed 1, says why" lhas run_lgsys04 failed 1 'failed: no journal (journalctl) and no readable'
  TL_MODE=fail; lpay run_lgsys05; lrun run_lgsys05; unset TL_MODE
  tcheck "[$s] logs.errors (Linux): journalctl fails and there is no syslog file -> failed 1, never a false all-clear" lhas run_lgsys05 failed 1 \
    'journalctl could not read the journal (exit 1)' 'failed: no journal (journalctl) and no readable'
  tcheck "[$s] logs.errors (Linux): ... and no 'No error' summary" llacks run_lgsys05 'No error or fault entries'

  # -- stopped at the task's own time limit: no raw entries left behind -------------------------
  TL_MODE=hang; TL_TIMEOUT=60
  mkpay run_lgkil01 logs.errors '' 1900000000 3; lrun run_lgkil01; unset TL_MODE TL_TIMEOUT
  tcheck "[$s] logs.errors: stopped at the task's time limit -> timed_out, the raw entries deleted" sh -c "
    grep -q '^result run_lgkil01 timed_out ' '$TO/calls' && ! ls '$R/tasks/runs/run_lgkil01/work/' | grep -q '^lg\\.'"
  sleep 1
  tcheck "[$s] logs.errors: ... the hanging reader was killed with the task" sh -c "p=\$(cat '$TO/lg-hang.pid' 2>/dev/null); test -n \"\$p\" && ! kill -0 \"\$p\" 2>/dev/null"
  lpay run_lgzer01 '"hours":"007"'; lrun run_lgzer01
  tcheck "[$s] logs.errors: hours=007 -> 7 (leading zeros dropped, never octal)" sh -c "
    grep -qx 'journalctl -q -p err --since -7h -o short-iso --no-pager -n 10000' '$TO/lg.log' && grep -q 'the last 7 hours' '$TO/result-run_lgzer01.out'"

  # -- parameters and consent, as for every catalog task ---------------------------------------
  for bad in '"hours":"0"' '"hours":"169"' '"hours":"24h"' '"hours":"-1"' '"hours":"1;id"'; do
    lpay run_lgprm01 "$bad"; rm -rf "$R/tasks/runs/run_lgprm01"; lrun run_lgprm01
    tcheck "[$s] logs.errors: {$bad} refused before anything runs" sh -c "
      grep -qx 'result run_lgprm01 refused -1' '$TO/calls' && grep -q \"parameter 'hours' must be a whole number from 1 to 168\" '$TO/result-run_lgprm01.out' &&
      ! grep -q . '$TO/lg.log'"
    sed -i.bak '/run_lgprm01/d' "$TO/calls" && rm -f "$TO/calls.bak"
  done
  lpay run_lgprm02 '"pattern":"password"'; lrun run_lgprm02
  tcheck "[$s] logs.errors: an unknown parameter is refused" sh -c "
    grep -qx 'result run_lgprm02 refused -1' '$TO/calls' && grep -q \"unknown parameter 'pattern'\" '$TO/result-run_lgprm02.out'"
  lvl off
  lpay run_lgoff01; lrun run_lgoff01
  tcheck "[$s] logs.errors at level off: refused without fetching" sh -c "
    grep -qx 'result run_lgoff01 refused -1' '$TO/calls' && ! grep -q 'fetch run_lgoff01' '$TO/calls'"
  lvl catalog
}
