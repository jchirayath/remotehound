# security.posture tests (@feature:posture), sourced by client/test/run.sh after
# logs.sh. Runs the read-only posture check (protocol 12.13) through
# remotehound-tasks with stub OS commands (xprotect, defaults, log, spctl,
# csrutil, fdesetup, socketfilterfw; journalctl, systemctl, getenforce, ufw,
# lsblk) and fixture files under a fake root (ClamAV database and logs,
# rkhunter, chkrootkit, ld.so.preload, AppArmor). Checks the one result line
# (the run's ID, valid JSON, the server's limits), that no file path or user
# name leaves the computer, that only trusted log sources count, the time
# limits, and that nothing but read-only commands ran. Nothing on this
# computer is changed.
#
# posture_setup         once: writes the stubs into $WORK/pstub
# posture_suite SHELL   every check, with the runner run by SHELL; call it right
#                       after logs_suite (it reuses TR, R, TO, TP, mkpay and lvl)

PSTUB="$WORK/pstub"

posture_setup() {
  mkdir -p "$PSTUB"
  # One stub for every command: records "<cmd> <args>" to $TS_OUT/ps.log, then
  # prints canned output; $TP_HANG / $TP_FAIL (command names) hang or fail.
  cat >"$PSTUB/_stub" <<'EOF'
#!/bin/sh
c=$(basename "$0")
printf '%s %s\n' "$c" "$*" >>"$TS_OUT/ps.log"
case " ${TP_HANG:-} " in *" $c "*) echo $$ >"$TS_OUT/ps-hang.pid"; exec sleep 30 ;; esac
case " ${TP_FAIL:-} " in *" $c "*) echo "error: $c failed" >&2; exit 3 ;; esac
case $c in
  xprotect) printf 'Version: 5377 Installed: %s +0000\n' "$TP_XP_INSTALLED" ;;
  defaults) echo 2190 ;;
  log)
    printf 'Timestamp               Ty Process[PID:TID]\n'
    printf '%s Df XProtect[85410:15940f72] [com.apple.xpc.activity:Client] _xpc_activity_set_state: com.apple.XProtect.PluginService.daemon.fast.scan, 5\n' "$TP_XPR_OLD"
    printf '%s Df XProtect[85410:15940f73] [com.apple.xpc.activity:Client] _xpc_activity_end_running: com.apple.XProtect.PluginService.daemon.fast.scan\n' "$TP_XPR_LAST" ;;
  spctl) echo 'assessments enabled' ;;
  csrutil) echo 'System Integrity Protection status: unknown (Custom Configuration).' ;;
  fdesetup) echo 'FileVault is On.' ;;
  socketfilterfw) echo 'Firewall is disabled. (State = 0)' ;;
  journalctl)
    if [ "${TP_JMODE:-}" = hostile ]; then
      printf '%s.000001 ada-laptop clamd[812]: /tmp/a\n        b: Unix.Hidden.Newline-1 FOUND\n' "$TP_J2"
      printf '%s.000003 ada-laptop clamd[812]: /tmp/c\n        1000000000 x y: Unix.Hidden.Olddate-1 FOUND\n' "$TP_J2"
      printf '%s.000002 ada-laptop clamd[812]: /tmp/%s: Unix.Hidden.Long-1 FOUND\n' "$TP_J2" "$(head -c 8000 /dev/zero | tr '\000' 'p')"
      exit 0
    fi
    printf '%s.123456 ada-laptop clamd[812]: SelfCheck: Database status OK.\n' "$TP_J1"
    printf '%s.000001 ada-laptop clamd[812]: /home/ada/Downloads/eicar.com: Win.Test.EICAR_HDB-1(44d88612fea8a8f36de82e1278abb02f:68) FOUND\n' "$TP_J1"
    printf '%s.000002 ada-laptop clamd[812]: /var/tmp/.x/bot: Unix.Trojan.Mirai-1 FOUND\n' "$TP_J2" ;;
  systemctl) [ "${TP_SCMODE:-}" = empty ] || printf 'active\ninactive\n' ;;
  getenforce) echo Permissive ;;
  ufw) printf 'Status: active\n' ;;
  findmnt) echo "${TP_ROOTSRC:-/dev/mapper/root}" ;;
  lsblk)   # -rnso TYPE <root>: the root device and what it sits on
    case ${TP_ROOTENC:-crypt} in
      crypt) printf 'crypt\npart\ndisk\n' ;;
      plain) printf 'part\ndisk\n' ;;   # another disk may be LUKS: it does not count
    esac ;;
  firewall-cmd) [ "${TP_FWMODE:-}" = error ] && { echo 'Error: dbus' >&2; exit 2; }; echo 'not running'; exit 252 ;;
  *) exit 0 ;;
esac
exit 0
EOF
  chmod 755 "$PSTUB/_stub"
  for c in xprotect defaults log spctl csrutil fdesetup socketfilterfw journalctl systemctl getenforce ufw findmnt lsblk firewall-cmd; do
    ln -sf _stub "$PSTUB/$c"
  done
  # The same without ufw, for a firewalld machine (used with a PATH of system folders only).
  mkdir -p "$PSTUB-noufw"; cp "$PSTUB/_stub" "$PSTUB-noufw/_stub"
  for c in journalctl systemctl findmnt lsblk firewall-cmd; do ln -sf _stub "$PSTUB-noufw/$c"; done
}

posture_suite() {
  s=$1
  lvl catalog
  PS_NOW=$(date +%s)
  PSR="$TR/psroot"
  # ps_at EPOCH FORMAT: that time in UTC (BSD date -r, else GNU date -d @)
  ps_at() { date -u -r "$1" "+$2" 2>/dev/null || date -u -d "@$1" "+$2"; }
  ps_touch() { TZ=UTC touch -t "$(ps_at "$1" '%Y%m%d%H%M.%S')" "$2"; }
  ppay() { mkpay "$1" security.posture "${2:-}" 1900000000 120; }
  # prun ID: the runner with the stubs first on PATH (TP_OS, TP_HANG, TP_FAIL, TP_TIMEOUT), sets RC
  prun() {
    : >"$TO/ps.log"
    env PATH="${TP_PATH:-$PSTUB:$TSTUB:$PATH}" TZ=UTC RH_TEST_MODE=1 RH_TEST_ROOT=1 RH_TEST_BOOT_ID=boot1 RH_TEST_OS="${TP_OS:-linux}" RH_TEST_NOW="$PS_NOW" \
      RH_TEST_KILL_GRACE=1 RH_TEST_DIR="$TR" RH_TEST_POSTURE_ROOT="$PSR" RH_TEST_TRUSTED_UID="$(id -u)" \
      RH_TEST_LOG_SHOW="$PSTUB/log" RH_TEST_JOURNALCTL="${TP_JCTL:-$PSTUB/journalctl}" RH_TEST_XPROTECT="${TP_XPROTECT:-$PSTUB/xprotect}" \
      RH_TEST_SYSTEMCTL="${TP_SYSTEMCTL:-$PSTUB/systemctl}" RH_TEST_GETENFORCE="${TP_GETENFORCE:-$TR/no-getenforce}" \
      RH_TEST_SOCKETFILTERFW="$PSTUB/socketfilterfw" RH_TEST_PROBE_TIMEOUT="${TP_TIMEOUT:-}" RH_TEST_LOG_TAIL="${TP_TAIL:-}" \
      TS_OUT="$TO" TS_PAY="$TP" TP_HANG="${TP_HANG:-}" TP_FAIL="${TP_FAIL:-}" TP_JMODE="${TP_JMODE:-}" \
      TP_SCMODE="${TP_SCMODE:-}" TP_ROOTSRC="${TP_ROOTSRC:-}" TP_ROOTENC="${TP_ROOTENC:-}" TP_FWMODE="${TP_FWMODE:-}" \
      TP_XP_INSTALLED="$(ps_at $((PS_NOW - 5 * 3600)) '%Y-%m-%d %H:%M:%S')" \
      TP_XPR_OLD="$(ps_at $((PS_NOW - 30 * 3600)) '%Y-%m-%d %H:%M:%S').100" TP_XPR_LAST="$(ps_at $((PS_NOW - 2 * 3600 - 60)) '%Y-%m-%d %H:%M:%S').200" \
      TP_J1=$((PS_NOW - 3 * 86400)) TP_J2=$((PS_NOW - 3600)) \
      $(shcmd "$s") "$R/remotehound-tasks" run "$1" >"$TO/last.out" 2>&1
    RC=$?
  }
  pout() { cat "$TO/result-$1.out" 2>/dev/null; }
  pline() { pout "$1" | sed -n "s/^RH-POSTURE-V1 $1 //p"; }
  phas() {   # phas ID FRAGMENT...: done 0, and the line has every fragment
    ph_id=$1; shift
    grep -qx "result $ph_id done 0" "$TO/calls" || { echo "  $ph_id: not done 0"; pout "$ph_id"; return 1; }
    ph_l=$(pline "$ph_id")
    for ph_k in "$@"; do case $ph_l in *"$ph_k"*) ;; *) echo "  $ph_id: missing $ph_k in $ph_l"; return 1 ;; esac; done
  }
  placks() { pl_l=$(pout "$1"); shift; for pl_k in "$@"; do case $pl_l in *"$pl_k"*) echo "  unexpected $pl_k in: $pl_l"; return 1 ;; esac; done; }
  # pvalid ID: exactly one marker line, with this run's ID; valid JSON within the server's limits (internal/posture)
  pvalid() {
    [ "$(pout "$1" | grep -c '^RH-POSTURE-V1 ')" = 1 ] || { echo "  $1: not exactly one marker line"; return 1; }
    pout "$1" | grep -q "^RH-POSTURE-V1 $1 {" || { echo "  $1: the line does not carry the run ID"; return 1; }
    pline "$1" | python3 -c '
import json, re, sys
raw = sys.stdin.read().rstrip("\n")
assert len(raw.encode()) <= 8000, "over 8000 bytes"
d = json.loads(raw)
assert d.pop("v") == 1 and len(d) < 64
enums = {"av_state": {"on", "off", "passive", "absent"}, "firewall": {"on", "partial", "off"}, "mac_enforce": {"enforcing", "permissive", "off"}}
for k in ("av_realtime", "av_tamper", "gatekeeper", "sip", "encryption", "clamd", "ld_preload"): enums[k] = {"on", "off"}
for k, v in d.items():
    if k in enums: assert v in enums[k], (k, v)
    elif k.endswith("_hours"): assert isinstance(v, int) and 0 <= v <= 87600, (k, v)
    elif k in ("window_days",): assert 1 <= v <= 90
    elif k in ("rkhunter_warnings", "chkrootkit_infected", "threats_total"): assert isinstance(v, int) and 0 <= v <= 100000, (k, v)
    elif k == "av_product": assert re.fullmatch(r"[A-Za-z0-9 ._()+-]{1,64}", v)
    elif k in ("av_sig_version", "xprotect_version"): assert re.fullmatch(r"[A-Za-z0-9._-]{1,32}", v)
    elif k == "errors": assert all(re.fullmatch(r"[a-z_]{1,24}", e) for e in v.split(","))
    elif k == "threats":
        assert len(v) <= 20
        for t in v:
            assert t["source"] in ("defender", "xprotect", "clamav") and t["state"] in ("active", "failed", "allowed", "remediated", "unknown")
            assert re.fullmatch(r"[A-Za-z0-9 ._:/!()+-]{1,96}", t["name"]) and t["name"].count("/") <= 1 and not t["name"].startswith("/")
            assert 1 <= t["count"] <= 100000
    else: raise AssertionError("unknown key " + k)
' || { echo "  $1: the line breaks the server's rules: $(pline "$1")"; return 1; }
  }
  preadonly() {   # nothing but the read-only commands ran, and no recorded OS change
    if grep -Ev '^(xprotect version|defaults read .*XProtect\.bundle/Contents/Info CFBundleShortVersionString|log show --last 7d --style compact --predicate processImagePath BEGINSWITH "/Library/Apple/System/Library/CoreServices/XProtect\.app/Contents/MacOS/XProtectRemediator"|spctl --status|csrutil status|fdesetup status|socketfilterfw --getglobalstate|journalctl -a -q -o short-unix --no-pager --since -14d _SYSTEMD_UNIT=clamav-daemon\.service _SYSTEMD_UNIT=clamd@scan\.service( _UID=[0-9]+)+|systemctl is-active clamav-daemon\.service clamd@scan\.service|getenforce|ufw status|firewall-cmd --state|findmnt -no SOURCE /|lsblk -rnso TYPE /dev/[^ ]+)$' "$TO/ps.log" | grep -q .; then
      echo "  other commands ran:"; cat "$TO/ps.log"; return 1
    fi
    ! grep -q . "$TO/os.log"
  }
  : >"$TO/os.log"
  fmt_clam() { ps_at "$1" '%a %b %e %H:%M:%S %Y'; }   # clamd's LogTime form, "Mon Dec  7 10:00:00 2026"

  # -- Linux with ClamAV, rkhunter, chkrootkit and AppArmor ------------------------------------
  rm -rf "$PSR"; mkdir -p "$PSR/var/lib/clamav" "$PSR/var/log/clamav" "$PSR/var/log/chkrootkit" "$PSR/etc" "$PSR/sys/kernel/security/apparmor"
  printf 'ClamAV-VDB:07 Dec 2026 05-00 -0500:27480:2071425:90:sig:x\n' >"$PSR/var/lib/clamav/daily.cld"
  ps_touch $((PS_NOW - 5 * 3600 - 100)) "$PSR/var/lib/clamav/daily.cld"
  printf 'ClamAV-VDB:01 Jan 2026:26000:1:90\n' >"$PSR/var/lib/clamav/daily.cvd"; ps_touch $((PS_NOW - 900 * 3600)) "$PSR/var/lib/clamav/daily.cvd"
  {
    printf '%s -> /srv/old: Unix.Trojan.Old-1 FOUND\n' "$(fmt_clam $((PS_NOW - 30 * 86400)))"
    printf '%s -> /home/ada/Downloads/eicar.com: Win.Test.EICAR_HDB-1(44d88612fea8a8f36de82e1278abb02f:68) FOUND\n' "$(fmt_clam $((PS_NOW - 3 * 86400)))"
    printf '%s -> /home/ada/Documents/secret-plans.pdf: Win.Test.EICAR_HDB-1 FOUND\n' "$(fmt_clam $((PS_NOW - 2 * 86400)))"
    printf '%s -> /tmp/y: Bad"Name},{"x FOUND\n' "$(fmt_clam $((PS_NOW - 7300)))"
    printf '%s -> /tmp/x: /etc/passwd FOUND\n' "$(fmt_clam $((PS_NOW - 7200)))"
    printf '%s -> /tmp/future: Future.Forged-1 FOUND\n' "$(fmt_clam $((PS_NOW + 3600)))"
    printf '%s -> /tmp/ok.txt: OK\n' "$(fmt_clam $((PS_NOW - 3600)))"
    printf '%s -> SelfCheck: Database status OK.\n' "$(fmt_clam $((PS_NOW - 3600)))"
  } >"$PSR/var/log/clamav/clamav.log"
  chmod 640 "$PSR/var/log/clamav/clamav.log"
  # Anyone could write this one: its lines must not count.
  printf '%s -> /tmp/z: Forged.Trojan-9 FOUND\n' "$(fmt_clam $((PS_NOW - 3600)))" >"$PSR/var/log/clamd.scan"; chmod 666 "$PSR/var/log/clamd.scan"
  printf '[10:00:00] Warning: The file properties have changed:\n[10:00:01] Warning: Hidden directory found: /dev/.udev\n[10:00:02] Checking for rootkits [ None found ]\n' >"$PSR/var/log/rkhunter.log"
  chmod 640 "$PSR/var/log/rkhunter.log"; ps_touch $((PS_NOW - 20 * 3600 - 5)) "$PSR/var/log/rkhunter.log"
  printf 'Checking `ls'"'"'... not infected\nChecking `bindshell'"'"'... INFECTED (PORTS:  465)\n' >"$PSR/var/log/chkrootkit/log.today"
  chmod 640 "$PSR/var/log/chkrootkit/log.today"; ps_touch $((PS_NOW - 30 * 3600 - 5)) "$PSR/var/log/chkrootkit/log.today"
  printf '# nothing here\n\n' >"$PSR/etc/ld.so.preload"
  printf '/usr/sbin/cupsd (enforce)\n/usr/bin/man (complain)\n' >"$PSR/sys/kernel/security/apparmor/profiles"
  ppay run_pstlnx01; prun run_pstlnx01
  tcheck "[$s] security.posture (Linux): done 0, exactly one line with this run's ID, within the server's rules" pvalid run_pstlnx01
  tcheck "[$s] security.posture (Linux): ClamAV signatures (the newer database file), version from its header, clamd running" phas run_pstlnx01 \
    '"av_product":"ClamAV"' '"av_sig_age_hours":5,' '"av_sig_version":"27480"' '"clamd":"on"' '"window_days":14'
  # (a detection dated in the future keeps the time before it: a file name could have written that date)
  tcheck "[$s] security.posture (Linux): detections from clamd's log and journal, repeats counted once, state unknown, newest first" phas run_pstlnx01 \
    '"threats_total":4' "\"threats\":[{\"source\":\"clamav\",\"name\":\"Unix.Trojan.Mirai-1\",\"state\":\"unknown\",\"count\":1,\"last_unix\":$((PS_NOW - 3600))}" \
    "{\"source\":\"clamav\",\"name\":\"unrecognised-name\",\"state\":\"unknown\",\"count\":2,\"last_unix\":$((PS_NOW - 7200))}" \
    "{\"source\":\"clamav\",\"name\":\"Future.Forged-1\",\"state\":\"unknown\",\"count\":1,\"last_unix\":$((PS_NOW - 7200))}" \
    "{\"source\":\"clamav\",\"name\":\"Win.Test.EICAR_HDB-1\",\"state\":\"unknown\",\"count\":2,\"last_unix\":$((PS_NOW - 2 * 86400))}]"
  tcheck "[$s] security.posture (Linux): rkhunter and chkrootkit ages and counts; AppArmor enforcing; preload off; firewall and encryption" phas run_pstlnx01 \
    '"rkhunter_age_hours":20,' '"rkhunter_warnings":2' '"chkrootkit_age_hours":30,' '"chkrootkit_infected":1' '"mac_enforce":"enforcing"' \
    '"ld_preload":"off"' '"firewall":"on"' '"encryption":"on"'
  tcheck "[$s] security.posture (Linux): a log file others can write is not read, and is named in errors" phas run_pstlnx01 '"errors":"clamd_log"'
  tcheck "[$s] security.posture (Linux): no file path, user name, hash, path-like name, forged or old detection leaves the computer; odd names count as unrecognised-name" placks run_pstlnx01 \
    'ada' 'Downloads' 'secret' '/tmp' '/home' 'passwd' 'Forged.Trojan' 'Old-1' '44d88612' 'Bad'
  tcheck "[$s] security.posture (Linux): the journal is read by unit and journald's own _UID only" sh -c "
    grep -q '^journalctl -a -q -o short-unix --no-pager --since -14d _SYSTEMD_UNIT=clamav-daemon.service _SYSTEMD_UNIT=clamd@scan.service _UID=0 _UID=$(id -u)' '$TO/ps.log'"
  tcheck "[$s] security.posture (Linux): only read-only commands ran, nothing changed" preadonly
  tcheck "[$s] security.posture (Linux): says what it read; nothing read from a log is left in the run folder" sh -c "
    grep -q 'ClamAV detections in the last 14 days: 4' '$TO/result-run_pstlnx01.out' && ! ls '$R/tasks/runs/run_pstlnx01/work/' | grep -q '^ps\\.'"

  # -- Linux without a scanner: preload in use, SELinux permissive ------------------------------
  rm -rf "$PSR"; mkdir -p "$PSR/etc"; printf '/usr/lib/libinject.so\n' >"$PSR/etc/ld.so.preload"
  TP_GETENFORCE="$PSTUB/getenforce"; TP_JCTL="$TR/no-journalctl"; ppay run_pstlnx02; prun run_pstlnx02; unset TP_GETENFORCE TP_JCTL
  tcheck "[$s] security.posture (Linux, no ClamAV): done 0, no scanner facts and no threats list (unknown, never clean)" sh -c "
    grep -qx 'result run_pstlnx02 done 0' '$TO/calls' && ! grep -Eq 'av_product|threats|clamd|window_days' '$TO/result-run_pstlnx02.out' &&
    grep -q 'No ClamAV on this computer' '$TO/result-run_pstlnx02.out'"
  tcheck "[$s] security.posture (Linux): a non-comment line in /etc/ld.so.preload -> on; SELinux permissive" phas run_pstlnx02 '"ld_preload":"on"' '"mac_enforce":"permissive"'
  tcheck "[$s] security.posture (Linux, no ClamAV): within the server's rules" pvalid run_pstlnx02

  # -- macOS ----------------------------------------------------------------------------------
  rm -rf "$PSR"; mkdir -p "$PSR/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents"
  xpl="$PSR/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist"; printf '<plist/>\n' >"$xpl"
  ps_touch $((PS_NOW - 100 * 3600 - 5)) "$xpl"
  TP_OS=macos; ppay run_pstmac01; prun run_pstmac01
  tcheck "[$s] security.posture (macOS): done 0, one line with this run's ID, within the server's rules" pvalid run_pstmac01
  tcheck "[$s] security.posture (macOS): XProtect on, its version and age (xprotect version), Remediator's last run" phas run_pstmac01 \
    '"av_product":"XProtect"' '"av_state":"on"' '"xprotect_version":"5377"' '"av_sig_age_hours":5,' '"xpr_last_run_hours":2,'
  tcheck "[$s] security.posture (macOS): Gatekeeper on, SIP custom -> off, FileVault on, firewall off" phas run_pstmac01 \
    '"gatekeeper":"on"' '"sip":"off"' '"encryption":"on"' '"firewall":"off"'
  tcheck "[$s] security.posture (macOS): no threats reported (Remediator's detections are redacted), says so" sh -c "
    ! grep -q 'threats' '$TO/result-run_pstmac01.out' && grep -q 'detections cannot be read' '$TO/result-run_pstmac01.out'"
  tcheck "[$s] security.posture (macOS): the log is read by the XProtectRemediator programs' process image only" sh -c "
    grep -qxF 'log show --last 7d --style compact --predicate processImagePath BEGINSWITH \"/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS/XProtectRemediator\"' '$TO/ps.log'"
  tcheck "[$s] security.posture (macOS): only read-only commands ran" preadonly
  # Before macOS 15 there is no xprotect command: the bundle's version, its file time.
  TP_XPROTECT="$TR/no-xprotect"; ppay run_pstmac02; prun run_pstmac02; unset TP_XPROTECT
  tcheck "[$s] security.posture (macOS 14 and older): the bundle's version (defaults) and its file's age" phas run_pstmac02 \
    '"xprotect_version":"2190"' '"av_sig_age_hours":100,'
  rm -f "$xpl"; ppay run_pstmac03; prun run_pstmac03
  tcheck "[$s] security.posture (macOS): no XProtect bundle -> av_state absent" phas run_pstmac03 '"av_state":"absent"'

  # -- time limits: a probe that hangs is stopped, the run still reports ---------------------------
  printf '<plist/>\n' >"$xpl"
  TP_HANG="log spctl"; TP_TIMEOUT=2; rm -f "$TO/ps-hang.pid"
  ppay run_psthng01; t0=$(date +%s); prun run_psthng01; t1=$(date +%s); unset TP_HANG TP_TIMEOUT
  tcheck "[$s] security.posture: hanging log show and spctl are stopped at their limits, done in $((t1 - t0))s" test "$((t1 - t0))" -le 40
  tcheck "[$s] security.posture: ... done 0, both named in errors, the other facts still there" phas run_psthng01 \
    'xpr_timeout' 'gatekeeper_timeout' '"sip":"off"' '"xprotect_version":"5377"'
  tcheck "[$s] security.posture: ... the result is still within the server's rules" pvalid run_psthng01
  sleep 1
  tcheck "[$s] security.posture: ... the hanging processes were killed" sh -c "p=\$(cat '$TO/ps-hang.pid' 2>/dev/null); test -n \"\$p\" && ! kill -0 \"\$p\" 2>/dev/null"
  TP_FAIL="csrutil fdesetup"; ppay run_pstfal01; prun run_pstfal01; unset TP_FAIL
  tcheck "[$s] security.posture: failing probes -> named in errors, their facts left out" sh -c "
    grep -qx 'result run_pstfal01 done 0' '$TO/calls' && grep -q '\"errors\":\"sip,encryption\"' '$TO/result-run_pstfal01.out' &&
    ! grep -Eq '\"sip\"|\"encryption\"' '$TO/result-run_pstfal01.out'"
  unset TP_OS

  # -- bounded: many different detections -> 20 listed, the total counted -------------------------
  rm -rf "$PSR"; mkdir -p "$PSR/var/log/clamav"
  i=0; while [ "$i" -lt 2100 ]; do printf '%s -> /tmp/f%d: Unix.Trojan.Variant-%d FOUND\n' "$(fmt_clam $((PS_NOW - 7200)))" "$i" "$i"; i=$((i + 1)); done >"$PSR/var/log/clamav/clamav.log"
  chmod 640 "$PSR/var/log/clamav/clamav.log"
  TP_JCTL="$TR/no-journalctl"; TP_SYSTEMCTL="$TR/no-systemctl"; ppay run_pstmny01; prun run_pstmny01; unset TP_JCTL TP_SYSTEMCTL
  tcheck "[$s] security.posture: 2100 different detections -> all counted, 20 listed, within 8000 bytes" sh -c "
    grep -qx 'result run_pstmny01 done 0' '$TO/calls' && grep -q '\"threats_total\":2100' '$TO/result-run_pstmny01.out' &&
    ! grep -q 'errors' '$TO/result-run_pstmny01.out' &&
    test \$(grep '^RH-POSTURE-V1 ' '$TO/result-run_pstmny01.out' | grep -o '\"source\"' | wc -l) -eq 20"
  tcheck "[$s] security.posture: ... within the server's rules" pvalid run_pstmny01
  # Hostile input: NUL bytes, a tab in a file name before " -> " (LogTime off), a journal
  # message split by a newline, a path longer than any line cap.
  { printf '%s -> crash\000\000\000\n' "$(fmt_clam $((PS_NOW - 60)))"; printf '/home/alice/Proj\tSecretClient -> x/y: Win.Test.Real FOUND\n'
    printf '%s -> /tmp/n\n' "$(fmt_clam $((PS_NOW - 50)))"; printf 'Mon Jan  1 00:00:00 2001 -> y: Unix.Forged.Olddate-1 FOUND\n'; } >"$PSR/var/log/clamav/clamav.log"
  chmod 640 "$PSR/var/log/clamav/clamav.log"
  TP_JMODE=hostile; ppay run_psthst01; prun run_psthst01; unset TP_JMODE
  tcheck "[$s] security.posture: a detection a file name dates in 2001 keeps the time before it (clamd appends in order)" sh -c "
    grep -q '\"name\":\"Unix.Forged.Olddate-1\",\"state\":\"unknown\",\"count\":1,\"last_unix\":$((PS_NOW - 50))' '$TO/result-run_psthst01.out'"
  tcheck "[$s] security.posture: a log with NUL bytes is still read; a tab in a file name leaks nothing" sh -c "
    grep -q '\"name\":\"Win.Test.Real\"' '$TO/result-run_psthst01.out' && ! grep -q 'Secret' '$TO/result-run_psthst01.out'"
  tcheck "[$s] security.posture: journal entries split by a newline or with an 8000-byte path still count (-a, no line cap)" sh -c "
    grep -q '\"name\":\"Unix.Hidden.Newline-1\"' '$TO/result-run_psthst01.out' && grep -q '\"name\":\"Unix.Hidden.Long-1\"' '$TO/result-run_psthst01.out' &&
    grep -q '\"name\":\"Unix.Hidden.Olddate-1\",\"state\":\"unknown\",\"count\":1,\"last_unix\":$((PS_NOW - 3600))' '$TO/result-run_psthst01.out' &&
    ! grep -q 'ppppp' '$TO/result-run_psthst01.out'"
  tcheck "[$s] security.posture: ... within the server's rules" pvalid run_psthst01
  # A log its group could write (untrusted group), or in a folder others can write, is not read.
  printf '%s -> /tmp/g: Group.Forged-1 FOUND\n' "$(fmt_clam $((PS_NOW - 60)))" >"$PSR/var/log/clamav/clamav.log"; chmod 660 "$PSR/var/log/clamav/clamav.log"
  TP_JCTL="$TR/no-journalctl"; ppay run_pstgrp01; prun run_pstgrp01
  chmod 640 "$PSR/var/log/clamav/clamav.log"; chmod 777 "$PSR/var/log/clamav"; ppay run_pstgrp02; prun run_pstgrp02; chmod 755 "$PSR/var/log/clamav"; unset TP_JCTL
  tcheck "[$s] security.posture: a group-writable log, or one in a folder anyone can write, is skipped and named" sh -c "
    for r in run_pstgrp01 run_pstgrp02; do grep -q '\"errors\":\"clamd_log\"' \"$TO/result-\$r.out\" && ! grep -q 'Group.Forged' \"$TO/result-\$r.out\" || exit 1; done"
  # More log than is read, and still inside the window where it was cut: the cut is named.
  { printf '%s -> /tmp/o: Unix.Pushed.Out-1 FOUND\n' "$(fmt_clam $((PS_NOW - 3 * 86400)))"
    i=0; while [ "$i" -lt 300 ]; do printf '%s -> /var/mail/q%d: OK\n' "$(fmt_clam $((PS_NOW - 2 * 86400)))" "$i"; i=$((i + 1)); done; } >"$PSR/var/log/clamav/clamav.log"
  chmod 640 "$PSR/var/log/clamav/clamav.log"
  TP_JCTL="$TR/no-journalctl"; TP_TAIL=4096; ppay run_psttal01; prun run_psttal01
  unset TP_TAIL; ppay run_psttal02; prun run_psttal02; unset TP_JCTL
  tcheck "[$s] security.posture: a log longer than what is read, cut inside the window -> clamd_log_capped; whole -> found" sh -c "
    grep -q '\"errors\":\"clamd_log_capped\"' '$TO/result-run_psttal01.out' && ! grep -q 'Pushed' '$TO/result-run_psttal01.out' &&
    grep -q 'Unix.Pushed.Out-1' '$TO/result-run_psttal02.out' && ! grep -q 'errors' '$TO/result-run_psttal02.out'"
  # LogTime off (ClamAV's default): a date a file name writes is never taken, old or in the future.
  { printf '/tmp/a\nMon Jan  1 00:00:00 2001 -> z: lstat() failed\n/home/u/mal.exe: Win.Real FOUND\n/home/u/two: Win.Real2 FOUND\n'
    printf '/tmp/b\nTue Dec  7 10:00:00 2099 -> y: Win.Real3 FOUND\n'; } >"$PSR/var/log/clamav/clamav.log"
  chmod 640 "$PSR/var/log/clamav/clamav.log"
  TP_JCTL="$TR/no-journalctl"; ppay run_pstnt01; prun run_pstnt01; unset TP_JCTL
  tcheck "[$s] security.posture (LogTime off): injected old and future dates are ignored; every detection counts (no time)" sh -c "
    o='$TO/result-run_pstnt01.out'; grep -q '\"threats_total\":3' \"\$o\" && ! grep -q 'last_unix' \"\$o\" &&
    grep -q 'Win.Real\"' \"\$o\" && grep -q 'Win.Real2' \"\$o\" && grep -q 'Win.Real3' \"\$o\""
  # LogTime on: a future date in a file name does not drop the real detection.
  { printf '%s -> /tmp/x\n' "$(fmt_clam $((PS_NOW - 40)))"; printf 'Tue Dec  7 10:00:00 2099 -> y: Win.Future.Hidden FOUND\n'; } >"$PSR/var/log/clamav/clamav.log"
  TP_JCTL="$TR/no-journalctl"; ppay run_pstnt02; prun run_pstnt02; unset TP_JCTL
  tcheck "[$s] security.posture (LogTime on): a future date in a file name -> the detection keeps the time before it" sh -c "
    grep -q '\"name\":\"Win.Future.Hidden\",\"state\":\"unknown\",\"count\":1,\"last_unix\":$((PS_NOW - 40))' '$TO/result-run_pstnt02.out'"
  # clamd.conf says LogTime is off: no time in the log is taken, even when the tail starts with a forged one.
  mkdir -p "$PSR/etc/clamav"; printf 'LogFile /var/log/clamav/clamav.log\n#LogTime yes\n' >"$PSR/etc/clamav/clamd.conf"; chmod 644 "$PSR/etc/clamav/clamd.conf"
  { printf 'Mon Jan  1 00:00:00 2001 -> /tmp/c\n'; printf 'Mon Jan  1 00:00:00 2001 -> y: Win.Conf.Real FOUND\n'; } >"$PSR/var/log/clamav/clamav.log"
  TP_JCTL="$TR/no-journalctl"; ppay run_pstcf01; prun run_pstcf01
  printf 'LogTime yes\n' >"$PSR/etc/clamav/clamd.conf"; ppay run_pstcf02; prun run_pstcf02; unset TP_JCTL; rm -rf "$PSR/etc/clamav"
  tcheck "[$s] security.posture: LogTime off in clamd.conf -> times in the log ignored, the detection counts; LogTime yes -> the 2001 time is taken (too old)" sh -c "
    grep -q '\"name\":\"Win.Conf.Real\",\"state\":\"unknown\",\"count\":1}' '$TO/result-run_pstcf01.out' &&
    grep -q '\"threats_total\":0' '$TO/result-run_pstcf02.out'"
  # A log without times (LogTime off) counts only while the file is recent.
  printf '/tmp/a: Eicar-Test-Signature FOUND\n' >"$PSR/var/log/clamav/clamav.log"; chmod 640 "$PSR/var/log/clamav/clamav.log"
  TP_JCTL="$TR/no-journalctl"; ppay run_pstnot01; prun run_pstnot01
  ps_touch $((PS_NOW - 20 * 86400)) "$PSR/var/log/clamav/clamav.log"; ppay run_pstnot02; prun run_pstnot02; unset TP_JCTL
  tcheck "[$s] security.posture: a detection without a time counts (no last_unix) while the log is recent, not once it is old" sh -c "
    grep -q '\"name\":\"Eicar-Test-Signature\",\"state\":\"unknown\",\"count\":1}' '$TO/result-run_pstnot01.out' &&
    grep -q '\"threats_total\":0,\"threats\":\[\]' '$TO/result-run_pstnot02.out'"

  # -- failures are named, never read as "none" or "off" (review of 2026-12-08) -----------------
  rm -rf "$PSR"; mkdir -p "$PSR/var/lib/clamav" "$PSR/var/log/clamav"
  printf 'ClamAV-VDB:07 Dec 2026:27480:1:90\n' >"$PSR/var/lib/clamav/daily.cld"
  printf '%s -> /tmp/a: Unix.File.Found-1 FOUND\n' "$(fmt_clam $((PS_NOW - 600)))" >"$PSR/var/log/clamav/clamav.log"; chmod 640 "$PSR/var/log/clamav/clamav.log"
  TP_FAIL=journalctl; ppay run_pstjf01; prun run_pstjf01; unset TP_FAIL
  tcheck "[$s] security.posture: journalctl fails -> clamd_journal named; the log file's detections still reported" phas run_pstjf01 \
    'clamd_journal' '"threats_total":1' 'Unix.File.Found-1'
  tcheck "[$s] security.posture: ... within the server's rules" pvalid run_pstjf01
  rm -f "$PSR/var/log/clamav/clamav.log"
  TP_FAIL=journalctl; ppay run_pstjf02; prun run_pstjf02; unset TP_FAIL
  tcheck "[$s] security.posture: ClamAV, no log file and the journal unreadable -> clamd_no_log, no threats claimed (never a false all-clear)" sh -c "
    grep -qx 'result run_pstjf02 done 0' '$TO/calls' && grep -q 'clamd_no_log' '$TO/result-run_pstjf02.out' &&
    grep -q 'clamd_journal' '$TO/result-run_pstjf02.out' && ! grep -Eq 'threats_total|\"threats\"' '$TO/result-run_pstjf02.out'"
  tcheck "[$s] security.posture: ... within the server's rules" pvalid run_pstjf02
  ppay run_pstjf03; prun run_pstjf03
  tcheck "[$s] security.posture: ClamAV, no log file, the journal read -> threats_total 0 from the journal, no error" sh -c "
    grep -qx 'result run_pstjf03 done 0' '$TO/calls' && grep -q '\"threats_total\":2' '$TO/result-run_pstjf03.out' && ! grep -q 'clamd_no_log' '$TO/result-run_pstjf03.out'"
  TP_JCTL="$TR/no-journalctl"; ppay run_pstjf04; prun run_pstjf04; unset TP_JCTL
  tcheck "[$s] security.posture: ClamAV with no journalctl and no log file -> clamd_no_log" phas run_pstjf04 'clamd_no_log'
  TP_SCMODE=empty; ppay run_pstsc01; prun run_pstsc01; unset TP_SCMODE
  tcheck "[$s] security.posture: systemctl answers nothing -> clamd unknown (named), not off" sh -c "
    grep -q '\"errors\":\"[a-z_,]*clamd[,\"]' '$TO/result-run_pstsc01.out' && ! grep -q '\"clamd\":' '$TO/result-run_pstsc01.out'"
  # Disk encryption is the root device's: a LUKS disk elsewhere does not make / encrypted.
  TP_ROOTENC=plain; ppay run_pstenc01; prun run_pstenc01; unset TP_ROOTENC
  tcheck "[$s] security.posture: / on a plain disk -> encryption off (whatever else is LUKS)" phas run_pstenc01 '"encryption":"off"'
  TP_ROOTSRC=rpool/ROOT/ubuntu; ppay run_pstenc02; prun run_pstenc02; unset TP_ROOTSRC
  tcheck "[$s] security.posture: / not on a block device (ZFS) -> encryption unknown, named" sh -c "
    grep -q '\"errors\":\"[a-z_,]*encryption' '$TO/result-run_pstenc02.out' && ! grep -q '\"encryption\":' '$TO/result-run_pstenc02.out'"
  TP_ROOTSRC='/dev/mapper/luks-1[/@]'; ppay run_pstenc03; prun run_pstenc03; unset TP_ROOTSRC
  tcheck "[$s] security.posture: btrfs subvolume source (dev[/@]) -> the device is checked" sh -c "
    grep -q '\"encryption\":\"on\"' '$TO/result-run_pstenc03.out' && grep -qx 'lsblk -rnso TYPE /dev/mapper/luks-1' '$TO/ps.log'"
  # firewalld: only "running" and "not running" are answers; a D-Bus error is unknown, not off.
  if ! PATH=/usr/bin:/bin command -v ufw >/dev/null 2>&1; then
    TP_PATH="$PSTUB-noufw:$TSTUB:/usr/bin:/bin"; ppay run_pstfw01; prun run_pstfw01
    TP_FWMODE=error; ppay run_pstfw02; prun run_pstfw02; unset TP_FWMODE TP_PATH
    tcheck "[$s] security.posture (firewalld): not running -> off; a D-Bus error -> firewall named, not off" sh -c "
      grep -q '\"firewall\":\"off\"' '$TO/result-run_pstfw01.out' &&
      grep -q '\"errors\":\"[a-z_,]*firewall' '$TO/result-run_pstfw02.out' && ! grep -q '\"firewall\":' '$TO/result-run_pstfw02.out'"
  fi
  tcheck "[$s] security.posture: only read-only commands ran" preadonly
  rm -rf "$PSR"

  # -- parameters and consent, as for every catalog task ------------------------------------------
  ppay run_pstprm01 '"deep":"true"'; prun run_pstprm01
  tcheck "[$s] security.posture: any parameter is refused before anything runs" sh -c "
    grep -qx 'result run_pstprm01 refused -1' '$TO/calls' && grep -q \"unknown parameter 'deep'\" '$TO/result-run_pstprm01.out' && ! grep -q . '$TO/ps.log'"
  lvl off
  ppay run_pstoff01; prun run_pstoff01
  tcheck "[$s] security.posture at level off: refused without fetching" sh -c "
    grep -qx 'result run_pstoff01 refused -1' '$TO/calls' && ! grep -q 'fetch run_pstoff01' '$TO/calls'"
  lvl catalog
  rm -rf "$PSR"
}
