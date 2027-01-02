# system.inventory tests (@feature:health), sourced by client/test/run.sh after
# tasks.sh. Runs the read-only inventory task through remotehound-tasks with
# stub OS commands that print canned output (macOS and Linux), hang (the
# per-probe timeout), fail, or print garbage (facts left out, never a broken
# line), and records every call so the suite can check that nothing but
# read-only commands ran. Nothing on this computer is changed.
#
# inventory_setup         once: writes the stubs into $WORK/istub
# inventory_suite SHELL   every check, with the runner run by SHELL; call it
#                         right after tasks_suite (it reuses TR, R, TO, TP,
#                         mkpay and lvl from there)

ipass() { PASSES=$((PASSES + 1)); echo "PASS @feature:health $*"; }
ifail() { FAILS=$((FAILS + 1)); echo "FAIL @feature:health $*"; }
icheck() { in_=$1; shift; if "$@"; then ipass "$in_"; else ifail "$in_"; fi; }

ISTUB="$WORK/istub"

inventory_setup() {
  mkdir -p "$ISTUB"
  # One stub for every command the inventory runs: records "<cmd> <args>" to
  # $TS_OUT/inv.log, then behaves per $TI_MODE (ok | garbage), $TI_HANG and
  # $TI_FAIL (space-separated command names).
  cat >"$ISTUB/_stub" <<'EOF'
#!/bin/sh
c=$(basename "$0")
printf '%s %s\n' "$c" "$*" >>"$TS_OUT/inv.log"
case " ${TI_HANG:-} " in *" $c "*) echo $$ >"$TS_OUT/hang.pid"; exec sleep 30 ;; esac
case " ${TI_FAIL:-} " in *" $c "*) echo "error: $c failed" >&2; exit 3 ;; esac
if [ "${TI_MODE:-ok}" = garbage ]; then
  printf '"},{"evil":"\\\n* Label: "evil\nInst x"y\nCycle Count: 9;rm\nCondition: "x\n%s\n' "$(head -c 300 /dev/zero | tr '\000' '%')"; exit 0
fi
case "$c $*" in
  "sw_vers ") printf 'ProductName:\tmacOS\nProductVersion:\t%s\nBuildVersion:\t23G93\n' "${TI_SWVERS:-14.6.1}" ;;
  "softwareupdate -l") if [ -n "${TI_SU:-}" ]; then cat "$TI_SU"; exit 0; fi; printf 'Software Update Tool\n\nFinding available software\nSoftware Update found the following new or updated software:\n* Label: macOS Sequoia 15.0-24A335\n\tTitle: macOS Sequoia 15.0, Version: 15.0, Size: 15000000K, Recommended: YES, Action: restart,\n* Label: macOS Sonoma 14.7-23H124\n\tTitle: macOS Sonoma 14.7, Version: 14.7, Size: 1234K, Recommended: YES, Action: restart,\n* Label: Safari18.0-18.0\n\tTitle: Safari, Version: 18.0, Size: 200K, Recommended: YES,\n* Label: Command Line Tools for Xcode-16.0\n\tTitle: Command Line Tools, Version: 16.0, Size: 700K, Recommended: YES,\n* Label: Command Line Tools (macOS Ventura version 13) for Xcode-15.2\n\tTitle: Command Line Tools for Xcode, Version: 15.2, Size: 700K, Recommended: YES,\n' ;;
  "sysctl -n kern.boottime") printf '{ sec = 946684900, usec = 0 } Sat Jan  1 00:01:40 2000\n' ;;
  "pmset -g batt") printf "Now drawing from 'AC Power'\n -InternalBattery-0 (id=4653155)\t87%%; charged; 0:00 remaining present: true\n" ;;
  "pmset -g custom") printf 'Battery Power:\n lidwake              1\n sleep                10\n displaysleep         2\nAC Power:\n lidwake              1\n sleep                30\n displaysleep         10\n' ;;
  "system_profiler SPPowerDataType") printf 'Power:\n\n    Battery Information:\n\n      Health Information:\n          Cycle Count: 1042\n          Condition: Service Recommended\n' ;;
  "fdesetup status") echo 'FileVault is On.' ;;
  "socketfilterfw --getglobalstate") echo 'Firewall is enabled. (State = 1)' ;;
  "launchctl list com.openssh.sshd") echo '{ "Label" = "com.openssh.sshd"; };' ;;
  "launchctl list com.apple.screensharing") echo 'Could not find service "com.apple.screensharing" in domain for system' >&2; exit 113 ;;
  "uname -r") echo '6.8.0-45-generic' ;;
  "apt-get -s -o Debug::NoLocking=1 dist-upgrade")
    printf 'Reading package lists...\nInst libssl3 [3.0.2-0ubuntu1.10] (3.0.2-0ubuntu1.18 Ubuntu:22.04/jammy-updates, Ubuntu:22.04/jammy-security [amd64])\nInst openssl [3.0.2-0ubuntu1.10] (3.0.2-0ubuntu1.18 Ubuntu:22.04/jammy-security [amd64])\nInst vim [2:8.2.3995-1ubuntu2.15] (2:8.2.3995-1ubuntu2.17 Ubuntu:22.04/jammy-updates [amd64])\nConf vim (2:8.2.3995-1ubuntu2.17 Ubuntu:22.04/jammy-updates [amd64])\n' ;;
  "findmnt -no SOURCE /") echo /dev/mapper/vg-root ;;
  "lsblk -rnso TYPE /dev/mapper/vg-root") printf 'lvm\ncrypt\npart\ndisk\n' ;;
  "ufw status") printf 'Status: inactive\n' ;;
  *) exit 0 ;;
esac
EOF
  chmod 755 "$ISTUB/_stub"
  for c in sw_vers softwareupdate sysctl pmset system_profiler fdesetup socketfilterfw launchctl uname apt-get findmnt lsblk ufw; do
    ln -sf _stub "$ISTUB/$c"
  done
}

# Checks (run in this shell, so they see the suite's variables).
iline() { grep '^RH-INVENTORY-V1 ' "$TO/result-$1.out" 2>/dev/null | tail -n 1; }
ihas() {   # ihas ID FRAGMENT...: the run is done 0 and its line has every fragment
  ih_id=$1; shift
  grep -qx "result $ih_id done 0" "$TO/calls" || { echo "  $ih_id: not done 0"; return 1; }
  ih_l=$(iline "$ih_id")
  for ih_k in "$@"; do
    case $ih_l in *"$ih_k"*) ;; *) echo "  $ih_id: missing $ih_k in $ih_l"; return 1 ;; esac
  done
}
ilacks() {  # ilacks ID FRAGMENT...: none of them in the line
  il_l=$(iline "$1"); shift
  for il_k in "$@"; do case $il_l in *"$il_k"*) echo "  unexpected $il_k in $il_l"; return 1 ;; esac; done
}
ione() {   # exactly one inventory line, version 1, at most 8 KiB, and nothing but simple values
  [ "$(grep -c '^RH-INVENTORY-V1 ' "$TO/result-$1.out")" = 1 ] || return 1
  io_j=$(iline "$1"); io_j=${io_j#RH-INVENTORY-V1 }
  [ "${#io_j}" -le 8192 ] || return 1
  printf '%s\n' "$io_j" | grep -Eq '^\{"v":1(,"[a-z_]+":("[A-Za-z0-9 ._()/+,-]*"|[0-9]+|true|false))*\}$'
}
ireadonly() {   # nothing but the read-only commands ran, and no recorded OS change
  if grep -Ev '^(sw_vers |softwareupdate -l$|sysctl -n kern\.boottime$|pmset -g (batt|custom)$|system_profiler SPPowerDataType$|fdesetup status$|socketfilterfw --getglobalstate$|launchctl list com\.(openssh\.sshd|apple\.screensharing)$|uname -r$|apt-get -s -o Debug::NoLocking=1 dist-upgrade$|findmnt -no SOURCE /$|lsblk -rnso TYPE /dev/mapper/vg-root$|ufw status$)' "$TO/inv.log" | grep -q .; then
    echo "  other commands ran:"; cat "$TO/inv.log"; return 1
  fi
  ! grep -q . "$TO/os.log"
}

inventory_suite() {
  s=$1
  lvl catalog
  ipay() { mkpay "$1" system.inventory "${2:-}" 2000 600; }
  # irun ID: the runner with the inventory stubs first on PATH, sets RC
  irun() {
    : >"$TO/inv.log"
    env PATH="$ISTUB:$TSTUB:$PATH" RH_TEST_MODE=1 RH_TEST_ROOT=1 RH_TEST_BOOT_ID=boot1 RH_TEST_OS="${TI_OS:-linux}" RH_TEST_NOW=946688500 \
      RH_TEST_KILL_GRACE=1 RH_TEST_LOGIND_DIR="$TR/ilogind" RH_TEST_POWER_SUPPLY="$TR/ipower" RH_TEST_REBOOT_REQUIRED="$TR/reboot-required" \
      RH_TEST_OS_RELEASE="$TR/os-release" RH_TEST_PROC_UPTIME="$TR/uptime" RH_TEST_LOGIND_CONF="$TR/logind.conf" \
      RH_TEST_PROBE_TIMEOUT="${TI_TIMEOUT:-}" RH_TEST_DIR="$TR" TS_OUT="$TO" TS_PAY="$TP" TS_DF=12000000 \
      TI_MODE="${TI_MODE:-ok}" TI_HANG="${TI_HANG:-}" TI_FAIL="${TI_FAIL:-}" TI_SWVERS="${TI_SWVERS:-}" TI_SU="${TI_SU:-}" \
      $(shcmd "$s") "$R/remotehound-tasks" run "$1" >"$TO/last.out" 2>&1
    RC=$?
  }
  # deadlines: RH_TEST_NOW is 946688500, so the payloads' deadline must be later
  mkpay() {
    printf '{"run_id":"%s","task":"%s","params":{%s},"deadline_unix":%s,"deadline":"2030-01-01T00:00:00Z","timeout_seconds":%s,"secret_b64":"","script_b64":"","script_sha256":""}\n' \
      "$1" "$2" "$3" 1900000000 "${5:-600}" >"$TP/$1.json"
  }

  # -- macOS ------------------------------------------------------------------------
  : >"$TO/os.log"
  TI_OS=macos; ipay run_invmac1; irun run_invmac1
  icheck "[$s] inventory (macOS): done 0, exactly one RH-INVENTORY-V1 line of simple values" ione run_invmac1
  icheck "[$s] inventory (macOS): OS, updates (the macOS update counts as security), disk, boot, uptime" ihas run_invmac1 \
    '"os_name":"macOS"' '"os_version":"14.6.1"' '"os_build":"23G93"' '"updates_pending":5' '"updates_security":2' '"updates_major":1' \
    '"disk_total_kb":100000000' '"disk_free_kb":12000000' '"boot_unix":946684900' '"uptime_seconds":3600'
  icheck "[$s] inventory (macOS): battery, sleep on AC and on battery, FileVault, firewall, Remote Login, Screen Sharing" ihas run_invmac1 \
    '"battery_present":true' '"battery_percent":87' '"battery_cycles":1042' '"battery_condition":"Service Recommended"' \
    '"sleep_ac_minutes":30' '"sleep_battery_minutes":10' '"encryption":"on"' '"firewall":"on"' '"remote_login":"on"' '"screen_sharing":"off"'
  icheck "[$s] inventory (macOS): no probe errors" ilacks run_invmac1 '"errors"'
  icheck "[$s] inventory (macOS): only read-only commands ran (pmset -g, softwareupdate -l, fdesetup status, ...)" ireadonly
  # Real output (2027-01-01) of a Mac on Tahoe 26.6.2: macOS 27 is a major, the Tahoe point release security.
  printf '%s\n' 'Software Update found the following new or updated software:' \
    '* Label: Safari27.3.1TahoeAuto-27.3.1' '	Title: Safari, Version: 27.3.1, Size: 254666KiB, Recommended: YES, ' \
    '* Label: macOS Tahoe 26.7.5-25G450' '	Title: macOS Tahoe 26.7.5, Version: 26.7.5, Size: 3164810KiB, Recommended: YES, Action: restart, ' \
    '* Label: macOS 27.3.1-26C91' '	Title: macOS 27.3.1, Version: 27.3.1, Size: 11493406KiB, Recommended: YES, Action: restart,' >"$TR/su-tahoe"
  TI_SWVERS=26.6.2; TI_SU="$TR/su-tahoe"; ipay run_invmac2; irun run_invmac2
  icheck "[$s] inventory (macOS, real Tahoe 26.6.2 list): macOS 27 counts as a major, Tahoe 26.7.5 as security" ihas run_invmac2 \
    '"updates_pending":3' '"updates_security":1' '"updates_major":1'
  # macOS 10.14 (the list before 10.15): Catalina 10.15 is a major on 10.x, the Security Update is security.
  printf '%s\n' 'Software Update found the following new or updated software:' \
    '   * Safari13.1.2MojaveAuto-13.1.2' '	Safari (13.1.2), 68183K [recommended]' \
    '   * Security Update 2020-004-10.14.6' '	Security Update 2020-004 (10.14.6), 1628186K [recommended] [restart]' \
    '   * macOS Catalina-10.15.6' '	macOS Catalina (10.15.6), 8248324K [recommended] [restart]' >"$TR/su-mojave"
  TI_SWVERS=10.14.6; TI_SU="$TR/su-mojave"; ipay run_invmac3; irun run_invmac3
  icheck "[$s] inventory (macOS 10.14): Catalina counts as a major upgrade, not a security update" ihas run_invmac3 \
    '"updates_pending":3' '"updates_security":1' '"updates_major":1'
  unset TI_SWVERS TI_SU

  # -- Linux --------------------------------------------------------------------------
  unset TI_OS
  printf 'NAME="Ubuntu"\nVERSION_ID="22.04"\nPRETTY_NAME="Ubuntu 22.04.4 LTS"\n' >"$TR/os-release"
  printf '3600.42 7000.00\n' >"$TR/uptime"
  printf '[Login]\nIdleAction=ignore\n' >"$TR/logind.conf"
  mkdir -p "$TR/ilogind" "$TR/ipower/BAT0" "$TR/ipower/AC"
  printf '[Login]\nIdleAction=suspend\nIdleActionSec=15min\n' >"$TR/ilogind/50-ada.conf"
  echo Battery >"$TR/ipower/BAT0/type"; echo 64 >"$TR/ipower/BAT0/capacity"; echo 311 >"$TR/ipower/BAT0/cycle_count"
  echo 40000000 >"$TR/ipower/BAT0/energy_full"; echo 57000000 >"$TR/ipower/BAT0/energy_full_design"; echo Mains >"$TR/ipower/AC/type"
  : >"$TO/os.log"
  ipay run_invlnx1; irun run_invlnx1
  icheck "[$s] inventory (Linux): one valid line" ione run_invlnx1
  icheck "[$s] inventory (Linux): OS from os-release, kernel as build, apt-get -s counts (security from -security), uptime and boot" ihas run_invlnx1 \
    '"os_name":"Ubuntu"' '"os_version":"22.04"' '"os_build":"6.8.0-45-generic"' '"updates_pending":3' '"updates_security":2' \
    '"uptime_seconds":3600' '"boot_unix":946684900'
  icheck "[$s] inventory (Linux): battery from /sys (70% of design -> Service Recommended), logind drop-in sleep, LUKS, ufw" ihas run_invlnx1 \
    '"battery_present":true' '"battery_percent":64' '"battery_cycles":311' '"battery_condition":"Service Recommended"' \
    '"sleep_ac_minutes":15' '"sleep_battery_minutes":15' '"encryption":"on"' '"firewall":"off"'
  icheck "[$s] inventory (Linux): no macOS-only facts" ilacks run_invlnx1 remote_login screen_sharing
  icheck "[$s] inventory (Linux): only read-only commands ran (apt-get -s, never update or install)" ireadonly
  rm -f "$TR/ilogind/50-ada.conf"
  ipay run_invlnx2; irun run_invlnx2
  icheck "[$s] inventory (Linux): IdleAction=ignore -> sleep 0 (never)" ihas run_invlnx2 '"sleep_ac_minutes":0'
  printf '[Login]\nIdleAction=suspend\nIdleActionSec=05min\n' >"$TR/ilogind/60-ada.conf"
  ipay run_invlnx3; irun run_invlnx3
  icheck "[$s] inventory (Linux): IdleActionSec=05min -> 5 (no leading zero: JSON forbids it)" ihas run_invlnx3 '"sleep_ac_minutes":5,'
  icheck "[$s] inventory (Linux): ... still one valid line" ione run_invlnx3
  for odd in 5ms '1h30min' 'x$(id)min' 9999999h; do
    printf '[Login]\nIdleAction=suspend\nIdleActionSec=%s\n' "$odd" >"$TR/ilogind/60-ada.conf"
    ipay run_invodd1; rm -rf "$R/tasks/runs/run_invodd1"; irun run_invodd1
    icheck "[$s] inventory (Linux): IdleActionSec=$odd -> no sleep fact, the line stays valid" ione run_invodd1
    icheck "[$s] inventory (Linux): IdleActionSec=$odd -> sleep left out" ilacks run_invodd1 sleep_ac_minutes
    sed -i.bak '/run_invodd1/d' "$TO/calls" && rm -f "$TO/calls.bak"
  done
  rm -f "$TR/ilogind/60-ada.conf"

  # -- a probe that hangs is stopped at its timeout; the rest still arrive ---------------
  TI_OS=macos; TI_HANG=softwareupdate; TI_TIMEOUT=2; rm -f "$TO/hang.pid"
  ipay run_invhng1; t0=$(date +%s); irun run_invhng1; t1=$(date +%s)
  unset TI_HANG TI_TIMEOUT
  icheck "[$s] inventory: a hanging softwareupdate is stopped at its timeout, done in $((t1 - t0))s" test "$((t1 - t0))" -le 30
  icheck "[$s] inventory: ... the line names updates_timeout and keeps the other facts" ihas run_invhng1 '"errors":"updates_timeout"' '"os_version":"14.6.1"' '"encryption":"on"'
  icheck "[$s] inventory: ... no updates facts from the timed-out probe" ilacks run_invhng1 updates_pending
  sleep 1
  icheck "[$s] inventory: the timed-out probe process was killed" sh -c "p=\$(cat '$TO/hang.pid' 2>/dev/null); test -n \"\$p\" && ! kill -0 \"\$p\" 2>/dev/null"

  # -- failing and malformed tool output -------------------------------------------------
  TI_FAIL="fdesetup socketfilterfw"
  ipay run_invfal1; irun run_invfal1
  unset TI_FAIL
  icheck "[$s] inventory: failing probes are named in errors, the rest kept" ihas run_invfal1 '"errors":"encryption,firewall"' '"battery_percent":87'
  icheck "[$s] inventory: ... and their facts left out" ilacks run_invfal1 '"encryption":' '"firewall":'
  TI_MODE=garbage
  ipay run_invgrb1; irun run_invgrb1
  unset TI_MODE
  icheck "[$s] inventory: garbage tool output -> done 0, still one valid line of simple values" ione run_invgrb1
  icheck "[$s] inventory: ... nothing from the garbage gets in" ilacks run_invgrb1 evil ';rm' '%%%%'
  unset TI_OS

  # -- consent and parameters, as for every catalog task --------------------------------
  ipay run_invprm1 '"deep":"true"'; irun run_invprm1
  icheck "[$s] inventory: a parameter is refused (it takes none)" sh -c "
    grep -qx 'result run_invprm1 refused -1' '$TO/calls' && grep -q \"unknown parameter 'deep'\" '$TO/result-run_invprm1.out'"
  lvl off
  ipay run_invoff1; irun run_invoff1
  icheck "[$s] inventory at level off: refused without fetching" sh -c "
    grep -qx 'result run_invoff1 refused -1' '$TO/calls' && ! grep -q 'fetch run_invoff1' '$TO/calls'"
  lvl catalog
}
