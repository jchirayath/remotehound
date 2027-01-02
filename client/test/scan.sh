# security.scan tests (@feature:scan), sourced by client/test/run.sh after
# posture.sh. Runs the security scan (protocol 12.15) through remotehound-tasks
# with stub OS commands and stub tools, and fixture files under a fake root.
# Checks every family of checks with something wrong and with nothing wrong,
# the list of what was seen before (new, known, old), forged log lines and
# hostile file names, the pinned downloads (a wrong hash, a tool the run does
# not allow, a tool nobody approved, a changed tool), time limits, the caps, and
# that no log line, file content or raw tool output is printed. Nothing is
# installed or changed on this computer and nothing is downloaded.
#
# scan_setup            once: writes the stubs into $WORK/scstub
# scan_suite SHELL      every check, with the runner run by SHELL; call it right
#                       after posture_suite (it reuses TR, R, TO, TP, mkpay, lvl)

SCSTUB="$WORK/scstub"
SCDL="$WORK/scdl"       # what the stub curl "downloads", by the file name in the URL

scan_setup() {
  mkdir -p "$SCSTUB" "$SCDL"
  # One stub for every command: records "<cmd> <args>" to $TS_OUT/sc.log, then
  # prints canned output. $SC_HANG / $SC_FAIL: command names that hang or fail.
  # $SCF is a folder of files that change an answer.
  cat >"$SCSTUB/_stub" <<'EOF'
#!/bin/sh
c=$(basename "$0")
printf '%s %s\n' "$c" "$*" >>"$TS_OUT/sc.log"
case " ${SC_HANG:-} " in *" $c "*) echo $$ >>"$TS_OUT/sc-hang.pid"; exec sleep 60 ;; esac
case " ${SC_FAIL:-} " in *" $c "*) echo "error: $c failed"; exit 3 ;; esac
say() { if [ -f "$SCF/$1" ]; then cat "$SCF/$1"; else printf '%s' "${2:-}"; fi; }   # FILE DEFAULT
case $c in
  journalctl) say journal ;;
  last) say last ;;
  log) say maclog 'Timestamp               Ty Process[PID:TID]
' ;;
  sshd) say sshd 'permitrootlogin no
passwordauthentication no
permitemptypasswords no
authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2
' ;;
  systemctl) case $* in is-active*ssh*) say sshactive 'inactive
' ;; is-enabled*) echo enabled ;; *) echo inactive ;; esac ;;
  ufw) say ufw 'Status: active
' ;;
  nft) say nft ;;
  iptables) say iptables '-P INPUT ACCEPT
' ;;
  findmnt) echo /dev/mapper/root ;;
  lsblk) say lsblk 'crypt
part
disk
' ;;
  ss) say ss ;;
  lsof) say lsof 'COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME
' ;;
  dpkg-query) for a in "$@"; do l=$a; done; grep -Fxq -- "$l" "$SCF/owned" 2>/dev/null; exit ;;
  apt-config) say aptconf 'APT::Periodic::Unattended-Upgrade "1";
' ;;
  apt-cache) exit 0 ;;
  apt-get) case " $* " in *" install "*) cp "$SCSTUB/_stub" "$SCBIN/clamscan"; cp "$SCSTUB/_stub" "$SCBIN/freshclam"
      if [ -n "${SC_ADOPT:-}" ]; then echo '[Service]' >"$SC_ADOPT/usr/lib/systemd/system/clamav-freshclam.service"; echo '[Timer]' >"$SC_ADOPT/usr/lib/systemd/system/logrotate.timer"; fi ;; esac ;;
  needs-restarting) exit 0 ;;
  docker) case $1 in ps) say dockerps ;; inspect) say "docker-$4" ;; esac ;;
  # macOS
  dscl) case "$*" in
      *UniqueID) say uids 'root 0
ada 501
_www 70
' ;;
      *NFSHomeDirectory) say uhomes 'root /var/root
ada /Users/ada
_www /Library/WebServer
' ;;
      *GroupMembership) say admins 'GroupMembership: root ada
' ;; esac ;;
  defaults) say "defaults-$3" ;;
  spctl) say spctl 'assessments enabled
' ;;
  csrutil) say csrutil 'System Integrity Protection status: enabled.
' ;;
  fdesetup) say fdesetup 'FileVault is On.
' ;;
  socketfilterfw) say sfw 'Firewall is enabled. (State = 1)
' ;;
  launchctl) [ -f "$SCF/launchctl" ] || exit 113 ;;
  PlistBuddy) k=${2#Print :}; k=$(printf '%s' "$k" | tr ':' '_'); sed -n "s/^$k=//p" "$3" ;;
  codesign) if [ "$1" = --verify ]; then case $2 in *unsigned*) exit 1 ;; esac; fi; exit 0 ;;
  sfltool) say btm ;;
  profiles) say profiles ;;
  security) say certs; [ -f "$SCF/certs" ] || exit 1 ;;
  mount) echo '/dev/disk3s1 on / (apfs, local)' ;;
  sw_vers) say swvers '15.5
' ;;
  pkgutil) mkdir -p "$3/clamav-programs.pkg" "$3/clamav-libraries.pkg"; cp "$SCDL/programs" "$3/clamav-programs.pkg/Payload"; cp "$SCDL/libraries" "$3/clamav-libraries.pkg/Payload" ;;
  cpio) exec tar -xf - ;;
  # tools
  curl) o=""; u=""; while [ "$#" -gt 0 ]; do [ "$1" = -o ] && { o=$2; shift; }; u=$1; shift; done   # the address is last
      [ -f "$SCDL/${u##*/}" ] || exit 22; cp "$SCDL/${u##*/}" "$o" ;;
  freshclam) for a in "$@"; do case $a in --datadir=*) d=${a#*=} ;; esac; done; echo x >"$d/main.cvd"; echo x >"$d/daily.cvd"; echo 'RAWOUTPUT freshclam' ;;
  clamscan) case $* in --version) echo 'ClamAV 1.4.3/27480/Mon Dec  7 10:00:00 2026' ;; *) say clam 'Scanned files: 12
'; exit "$(say clamrc 0)" ;; esac ;;
  *) exit 0 ;;
esac
exit 0
EOF
  chmod 755 "$SCSTUB/_stub"
  for c in journalctl last log sshd systemctl ufw nft iptables findmnt lsblk ss lsof dpkg-query apt-config apt-cache apt-get needs-restarting docker \
      dscl defaults spctl csrutil fdesetup socketfilterfw launchctl PlistBuddy codesign sfltool profiles security mount sw_vers pkgutil cpio curl; do ln -sf _stub "$SCSTUB/$c"; done

  # The stub tools, packed like the real ones.
  t="$WORK/sctools"; mkdir -p "$t/lynis"
  cat >"$t/lynis/lynis" <<'EOF'
#!/bin/sh
echo "lynis $*" >>"$TS_OUT/sc.log"; echo 'RAWOUTPUT lynis'
case " ${SC_HANG:-} " in *" lynis "*) exec sleep 60 ;; esac
while [ "$#" -gt 0 ]; do [ "$1" = --report-file ] && r=$2; shift; done
if [ -f "$SCF/lynis" ]; then cat "$SCF/lynis" >>"$r"; else echo 'hardening_index=067' >>"$r"; fi
EOF
  cat >"$t/yr" <<'EOF'
#!/bin/sh
echo "yr $*" >>"$TS_OUT/sc.log"
if [ "$1" = compile ]; then echo compiled >"$4"; exit 0; fi
for a in "$@"; do l=$a; done
if [ -f "$SCF/yara" ]; then case $l in */tmp) cat "$SCF/yara" ;; esac; fi
EOF
  cat >"$t/trivy" <<'EOF'
#!/bin/sh
echo "trivy $*" >>"$TS_OUT/sc.log"
if [ -f "$SCF/trivy" ]; then cat "$SCF/trivy"; else echo os-pkgs; fi
EOF
  chmod 755 "$t/lynis/lynis" "$t/yr" "$t/trivy"
  ( cd "$t" && tar -czf "$SCDL/lynis-3.1.7.tar.gz" lynis && tar -czf "$SCDL/yr.tgz" yr && tar -czf "$SCDL/trivy.tgz" trivy )
  for a in x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu x86_64-apple-darwin aarch64-apple-darwin; do cp "$SCDL/yr.tgz" "$SCDL/yara-x-v1.25.0-$a.tar.gz"; done
  for a in 64bit ARM64; do cp "$SCDL/trivy.tgz" "$SCDL/trivy_0.77.0_Linux-$a.tar.gz"; done
  echo 'rule stub { condition: false }' >"$SCDL/yara-forge-rules-core.zip"
  echo 'a package' >"$SCDL/clamav-1.5.5.macos.universal.pkg"
  # The package's payloads are tar here (cpio is not everywhere), and the stub cpio unpacks them.
  u="$WORK/scpkg/usr/local/clamav"; mkdir -p "$u/bin" "$u/lib" "$u/etc/certs"
  cp "$SCSTUB/_stub" "$u/bin/clamscan"; cp "$SCSTUB/_stub" "$u/bin/freshclam"
  printf 'x/usr/local/clamav/lib\0y' >"$u/lib/libclamav.1.dylib"; echo cert >"$u/etc/certs/clamav.crt"
  ( cd "$WORK/scpkg" && tar -czf "$SCDL/programs" usr/local/clamav/bin usr/local/clamav/etc && tar -czf "$SCDL/libraries" usr/local/clamav/lib )
  for k in clamav:clamav-1.5.5.macos.universal.pkg lynis:lynis-3.1.7.tar.gz yara:yr.tgz yararules:yara-forge-rules-core.zip trivy:trivy.tgz; do
    printf '%s %s %s\n' "${k%%:*}" "$(wc -c <"$SCDL/${k#*:}" | tr -d ' ')" "$(tsha <"$SCDL/${k#*:}")"
  done >"$WORK/sctable"
}

scan_suite() {
  s=$1
  lvl catalog
  SC_T0=$(date +%s); SC_AT=$SC_T0
  SCR="$TR/scroot"; SCF="$TR/scfix"; SCBIN="$TR/scbin"; SCT="$WORK/sctable"
  sc_day() { date -u -r "$1" "+$2" 2>/dev/null || date -u -d "@$1" "+$2"; }
  # A Linux computer with nothing wrong, and nothing seen before
  sc_root() {
    chmod -R u+rwx "$SCR" 2>/dev/null; rm -rf "$SCR" "$SCF" "$SCBIN" "$R/scan" "$R/tools"; mkdir -p "$SCF" "$SCBIN"
    mkdir -p "$SCR/etc/cron.d" "$SCR/etc/cron.daily" "$SCR/etc/systemd/system" "$SCR/etc/init.d" "$SCR/etc/sudoers.d" "$SCR/usr/bin" "$SCR/usr/sbin" "$SCR/opt" "$SCR/usr/lib/systemd/system" \
      "$SCR/var/log" "$SCR/var/lib" "$SCR/tmp" "$SCR/proc" "$SCR/home/ada/.ssh" "$SCR/home/ada/Downloads" "$SCR/root"
    chmod -R go-w "$SCR"; chmod 1777 "$SCR/tmp"
    printf 'root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\nada:x:1000:1000::/home/ada:/bin/sh\n' >"$SCR/etc/passwd"
    printf 'root:x:0:\nsudo:x:27:ada\n' >"$SCR/etc/group"
    printf 'root:*:1:0:99999:7:::\nada:$6$SECRETHASH:1:0:99999:7:::\n' >"$SCR/etc/shadow"
    printf 'root ALL=(ALL:ALL) ALL\n%%sudo ALL=(ALL:ALL) ALL\n' >"$SCR/etc/sudoers"
    printf '/dev/sda1 / ext4 rw 0 0\nproc /proc proc rw 0 0\nnas:/x /mnt/nas nfs rw 0 0\n' >"$SCR/proc/mounts"
    printf 'MemAvailable: 8000000 kB\n' >"$SCR/proc/meminfo"
    printf '#!/bin/sh\n' >"$SCR/usr/bin/unattended-upgrade"; chmod 755 "$SCR/usr/bin/unattended-upgrade"
    printf '#!/bin/sh\n' >"$SCR/usr/bin/job"; chmod 755 "$SCR/usr/bin/job"
    printf '17 * * * * root /usr/bin/job --now\n' >"$SCR/etc/cron.d/job"
    printf '[Service]\nExecStart=/usr/bin/job\n' >"$SCR/usr/lib/systemd/system/job.service"
    chmod 644 "$SCR/etc/cron.d/job" "$SCR/usr/lib/systemd/system/job.service"
    printf '%s.000001 h sshd[9]: Accepted publickey for ada from 192.0.2.7 port 50000 ssh2: ED25519 SHA256:KEYINLOG\n' "$((SC_T0 - 5000))" >"$SCF/journal"
    : >"$TO/sc-hang.pid"
  }
  # scan ID LEVEL [TOOLS]: one scan (SC_OS, SC_HANG, SC_FAIL, SC_PART, SC_TBL, SC_JCTL, SC_DF, SC_ADOPT, SC_AT), sets RC
  spay() { mkpay "$1" security.scan "\"level\":\"$2\"${3:+,\"tools\":\"$3\"}" 1900000000 600; }
  srun() {
    : >"$TO/sc.log"
    env PATH="$SCBIN:$SCSTUB:$TSTUB:$PATH" TZ=UTC RH_TEST_MODE=1 RH_TEST_ROOT=1 RH_TEST_BOOT_ID=boot1 RH_TEST_OS="${SC_OS:-linux}" RH_TEST_NOW="$SC_AT" \
      RH_TEST_KILL_GRACE=12 RH_TEST_DIR="$TR" RH_TEST_SCAN_ROOT="$SCR" RH_TEST_SCAN_TABLE="${SC_TBL:-$SCT}" RH_TEST_SCAN_PART="${SC_PART:-}" \
      RH_TEST_LOG_SHOW="$SCSTUB/log" RH_TEST_JOURNALCTL="${SC_JCTL:-$SCSTUB/journalctl}" RH_TEST_SYSTEMCTL="$SCSTUB/systemctl" RH_TEST_SOCKETFILTERFW="$SCSTUB/socketfilterfw" \
      RH_TEST_PKG_MGR=apt RH_TEST_REBOOT_REQUIRED="$SCF/reboot" TS_DF="${SC_DF:-50000000}" \
      TS_OUT="$TO" TS_PAY="$TP" SCF="$SCF" SCSTUB="$SCSTUB" SCBIN="$SCBIN" SCDL="$SCDL" SC_HANG="${SC_HANG:-}" SC_FAIL="${SC_FAIL:-}" SC_ADOPT="${SC_ADOPT:-}" \
      $(shcmd "$s") "$R/remotehound-tasks" run "$1" >"$TO/last.out" 2>&1
    RC=$?
  }
  scan() { spay "$@"; srun "$1"; }
  sout() { cat "$TO/result-$1.out" 2>/dev/null; }
  srep() { sout "$1" | sed -n "s/^RH-SCAN-V1 $1 //p"; }
  # shas ID FRAGMENT...: done 0, and some report line has each fragment; shasnt: none has it
  shas() {
    sh_id=$1; shift
    grep -qx "result $sh_id done 0" "$TO/calls" || { echo "  $sh_id: not done 0"; sout "$sh_id"; return 1; }
    for sh_k in "$@"; do srep "$sh_id" | grep -Fq -- "$sh_k" || { echo "  $sh_id: missing $sh_k in:"; srep "$sh_id"; return 1; }; done
  }
  shasnt() {
    sh_id=$1; shift
    grep -qx "result $sh_id done 0" "$TO/calls" || { echo "  $sh_id: not done 0"; return 1; }
    for sh_k in "$@"; do if srep "$sh_id" | grep -F -- "$sh_k"; then echo "  $sh_id: unexpected $sh_k"; return 1; fi; done
  }
  # leaks ID TEXT...: 0 when none of it is anywhere in the output, report or not
  noleak() { sh_id=$1; shift; [ -s "$TO/result-$sh_id.out" ] || return 1; for sh_k in "$@"; do if sout "$sh_id" | grep -F -- "$sh_k"; then echo "  $sh_id: printed $sh_k"; return 1; fi; done; }
  ran() { grep -Eq -- "$1" "$TO/sc.log"; }
  notran() { ! grep -E -- "$1" "$TO/sc.log"; }
  # svalid ID LEVEL: the whole report within the rules of 12.15
  svalid() {
    python3 - "$TO/result-$1.out" "$1" "$2" "${SC_OS:-linux}" <<'EOF' || { echo "  $1: the report breaks the rules"; srep "$1"; return 1; }
import json, re, sys
raw = open(sys.argv[1], "rb").read(); rid, level, osn = sys.argv[2], int(sys.argv[3]), sys.argv[4]
lines = [l for l in raw.split(b"\n") if l.startswith(b"RH-SCAN-V1 ")]
pre = ("RH-SCAN-V1 %s " % rid).encode()
assert lines and all(l.startswith(pre) for l in lines), "a marker line without this run's ID"
def uniq(p):
    assert len(p) == len({k for k, _ in p}), "a key twice"
    return dict(p)
def one(l):
    assert len(l) <= 1024, "line over 1024 bytes"
    assert all(0x20 <= b <= 0x7e for b in l), "not printable ASCII"
    return json.loads(l[len(pre):], object_pairs_hook=uniq)
d = [one(l) for l in lines]
h, e = d[0], d[-1]
assert h["t"] == "head" and h["v"] == 1 and h["level"] == level and h["window_days"] == 7 and h["baseline"] in ("new", "known") and type(h["started_unix"]) is int
assert set(h) == {"t", "v", "level", "window_days", "started_unix", "baseline", "tools"}
assert all(re.fullmatch(r"(clamav|lynis|yara|trivy)=[A-Za-z0-9._+~:-]{1,48}", x) for x in h["tools"].split(",") if h["tools"]), h["tools"]
areas = ["signin", "account", "persist", "config"] + (["malware", "harden"] if level > 1 else []) + (["yara"] if level > 2 else []) + (["vuln"] if level > 2 and osn == "linux" else [])
c = [x for x in d if x["t"] == "cover"]
assert sorted(x["a"] for x in c) == sorted(areas), [x["a"] for x in c]
for x in c:
    assert x["s"] in ("ok", "partial", "unavailable", "skipped") and (x["s"] == "ok") == ("r" not in x), x
    assert re.fullmatch(r"[a-z0-9_]{1,40}", x.get("r", "ok"))
f = [x for x in d if x["t"] == "f"]
seen = set()
for x in f:
    assert set(x) <= {"t", "id", "sub", "n", "last_unix", "sev"} and re.fullmatch(r"[a-z]+\.[a-z0-9_]+", x["id"]), x
    assert 1 <= len(x["sub"]) <= 200 and (x["id"], x["sub"]) not in seen, x
    seen.add((x["id"], x["sub"]))
    assert ("sev" in x) == (x["id"] in ("vuln.package", "harden.lynis")) and x.get("sev", "low") in ("info", "low", "medium", "high", "critical")
    assert 1 <= x.get("n", 1) <= 1000000 and x.get("last_unix", 946684801) > 946684800
assert e["t"] == "end" and e["f"] == len(f) <= 200 and type(e["capped"]) is bool, e
assert set(e) <= {"t", "f", "capped", "lynis_index", "files"}
assert len(d) == 2 + len(c) + len(f), "other lines"
EOF
  }
  cov() { shas "$1" "{\"t\":\"cover\",\"a\":\"$2\",\"s\":\"$3\"${4:+,\"r\":\"$4\"}}"; }   # ID AREA STATE [REASON]
  sclean() { ! [ -d "$R/tasks/runs/$1/work/scan" ] && ! [ -e "$R/tools/new" ] && ! [ -e "$R/scan/trivy" ] && ! [ -e "$R/scan/seen.tmp" ]; }

  # -- level 1, nothing wrong; then something new; then known; then old --------------------------
  sc_root; mkdir -p "$SCR/var/spool/cron/crontabs"
  scan run_scclean01 1
  tcheck "[$s] security.scan level 1 (Linux), nothing wrong: done 0, a valid report" svalid run_scclean01 1
  tcheck "[$s] security.scan level 1: no findings, everything covered, baseline new" shas run_scclean01 '"baseline":"new","tools":""' '"a":"signin","s":"ok"' '"a":"account","s":"ok"' \
    '"a":"persist","s":"ok"' '"a":"config","s":"ok"' '{"t":"end","f":0,"capped":false}'
  tcheck "[$s] security.scan level 1: nothing downloaded or installed, no work files left, the list only for root" sh -c "
    ! grep -Eq '^(curl|apt-get|clamscan|freshclam|lynis|yr|trivy) ' '$TO/sc.log' && ! [ -d '$R/tasks/runs/run_scclean01/work/scan' ] && test \"\$(ls -l '$R/scan/seen' | cut -c 1-10)\" = -rw-------"
  tcheck "[$s] security.scan: the seen list holds only times, kinds and hashes" sh -c "
    test -s '$R/scan/seen' && ! grep -Evq '^[0-9]+ [a-z.]+ [0-9a-f]{64} [0-9]+\$' '$R/scan/seen'"
  tcheck "[$s] security.scan: the journal is read by journald's own fields, for 7 days" ran '^journalctl -q -a -o short-unix --no-pager --since -7d _UID=0 _COMM=sshd .*\+ _EXE=/usr/bin/sudo'

  # New things (a day later)
  SC_AT=$((SC_T0 + 86400))
  printf 'eve:x:1001:1001::/home/eve:/bin/sh\ntoor:x:0:0::/root:/bin/sh\nsvc:x:998:998::/:/usr/sbin/nologin\n' >>"$SCR/etc/passwd"
  printf 'root:x:0:\nsudo:x:27:ada,eve\n' >"$SCR/etc/group"; printf 'eve::1:0:99999:7:::\n' >>"$SCR/etc/shadow"
  k1=$(printf '\000\000\000\013ssh-ed25519\000\000\000\040abcdefghijklmnopqrstuvwxyz012345' | tb64)
  kfp=$(printf '\000\000\000\013ssh-ed25519\000\000\000\040abcdefghijklmnopqrstuvwxyz012345' | openssl dgst -sha256 -binary | tb64 | tr -d '=')
  printf '# a comment\nfrom="1.2.3.4",command="echo ssh-rsa AAAAB3fake" ssh-ed25519 %s SECRETCOMMENT\n' "$k1" >"$SCR/home/ada/.ssh/authorized_keys"
  printf '* * * * * root /tmp/.x/miner SECRETARG\n' >"$SCR/etc/cron.d/evil"
  printf '@reboot /home/ada/bin/x\n' >"$SCR/var/spool/cron/crontabs/ada"
  printf '[Service]\nEnvironment=TOKEN=SECRETTOKEN\nExecStart=-/bin/sh /dev/shm/run.sh\n' >"$SCR/etc/systemd/system/upd.service"
  printf '[Timer]\nOnCalendar=daily\n' >"$SCR/etc/systemd/system/upd.timer"
  mkdir -p "$SCR/home/ada/.config/autostart" "$SCR/usr/local/share/ca-certificates" "$SCR/home/ada/.config/google-chrome/Default/Extensions/abcdefghijklmnopabcdefghijklmnop"
  printf '[Desktop Entry]\nExec=/var/tmp/start\n' >"$SCR/home/ada/.config/autostart/x.desktop"
  printf 'not really a certificate\n' >"$SCR/usr/local/share/ca-certificates/corp.crt"
  printf '/usr/lib/libx.so\n' >"$SCR/etc/ld.so.preload"
  chmod -R go-w "$SCR/etc" "$SCR/home"
  printf '%s.000001 h sshd[9]: Accepted publickey for ada from 198.51.100.9 port 50000 ssh2\n' "$((SC_AT - 60))" >>"$SCF/journal"
  scan run_scnew01 1
  tcheck "[$s] security.scan, later: a valid report" svalid run_scnew01 1
  tcheck "[$s] security.scan: baseline known; accounts: a new one, a new administrator, a second user ID 0, no password" shas run_scnew01 '"baseline":"known"' \
    '"id":"account.new_user","sub":"eve"' '"id":"account.new_admin","sub":"eve"' '"id":"account.uid0","sub":"toor"' '"id":"account.empty_password","sub":"eve"'
  tcheck "[$s] security.scan: startup: key (as its fingerprint), cron, timer, service, autostart, certificate, extension, preload" shas run_scnew01 \
    "\"id\":\"persist.new_ssh_key\",\"sub\":\"ada: ssh-ed25519 SHA256:$kfp\"" '"id":"persist.new_task","sub":"/etc/cron.d/evil"' '"id":"persist.new_task","sub":"/var/spool/cron/crontabs/ada"' \
    '"id":"persist.new_task","sub":"upd.timer"' '"id":"persist.new_service","sub":"upd.service"' '"id":"persist.new_startup","sub":"/home/ada/.config/autostart/x.desktop"' \
    '"id":"persist.new_root_cert","sub":"corp.crt"' '"id":"persist.new_extension","sub":"Chrome: abcdefghijklmnopabcdefghijklmnop"' '"id":"persist.ld_preload"'
  tcheck "[$s] security.scan: programs started from temporary folders, through a shell too" shas run_scnew01 \
    '"id":"persist.temp_path","sub":"/etc/cron.d/evil"' '"id":"persist.temp_path","sub":"/etc/systemd/system/upd.service"' '"id":"persist.temp_path","sub":"/home/ada/.config/autostart/x.desktop"'
  tcheck "[$s] security.scan: a sign-in from a new address" shas run_scnew01 '"id":"signin.new_source","sub":"ada from 198.51.100.9"'
  tcheck "[$s] security.scan: the known address, account, cron job and unit, and a system account, are not reported" shasnt run_scnew01 '192.0.2.7' '"sub":"ada"' 'job' 'svc' 'daemon'
  tcheck "[$s] security.scan: no password hash, key, key comment, command line or unit content is printed" noleak run_scnew01 SECRET "$k1" AAAAB3 KEYINLOG OnCalendar
  SC_AT=$((SC_T0 + 10 * 86400)); printf '%s.1 h sshd[9]: Connection closed by 192.0.2.7 port 1\n' "$((SC_AT - 60))" >"$SCF/journal"
  scan run_scold01 1
  tcheck "[$s] security.scan 9 days on: still new" shas run_scold01 '"id":"persist.new_service","sub":"upd.service"' '"id":"account.new_admin","sub":"eve"'
  SC_AT=$((SC_T0 + 16 * 86400)); printf '%s.1 h sshd[9]: Connection closed by 192.0.2.7 port 1\n' "$((SC_AT - 60))" >"$SCF/journal"
  scan run_scold02 1
  tcheck "[$s] security.scan 15 days on: what is wrong in itself stays" shas run_scold02 '"id":"persist.temp_path","sub":"/etc/cron.d/evil"' '"id":"account.uid0","sub":"toor"'
  tcheck "[$s] security.scan: ... nothing is called new any more" shasnt run_scold02 'new_user' 'new_admin' 'new_task' 'new_service' 'new_ssh_key' 'new_startup' 'new_extension' 'new_root_cert' 'new_source'
  printf '* * * * * root /usr/bin/job changed\n' >"$SCR/etc/cron.d/job"; scan run_scold03 1
  tcheck "[$s] security.scan: a known cron file with other contents is new" shas run_scold03 '"id":"persist.new_task","sub":"/etc/cron.d/job"'
  # A list somebody else could write is not trusted: everything starts again.
  chmod 666 "$R/scan/seen"; scan run_scold04 1
  tcheck "[$s] security.scan: a seen list others can write is thrown away: baseline new" shas run_scold04 '"baseline":"new"'
  SC_AT=$SC_T0

  # -- sign-ins ------------------------------------------------------------------------------------
  sc_root
  j() { printf '%s.000001 h %s\n' "$((SC_T0 - $1))" "$2"; }
  { i=0; while [ "$i" -lt 12 ]; do j $((2000 - i)) "sshd[$i]: Failed password for invalid user admin from 203.0.113.5 port 4$i ssh2"; i=$((i + 1)); done
    j 1900 'sshd[77]: Accepted password for ada from 203.0.113.5 port 99 ssh2'
    i=0; while [ "$i" -lt 9 ]; do j $((1800 - i)) "sshd[1$i]: Failed password for ada from 203.0.113.6 port 4$i ssh2"; i=$((i + 1)); done
    j 1600 'sshd[79]: Accepted publickey for root from 198.51.100.4 port 99 ssh2'
    j 1500 'sudo[80]:      ada : TTY=pts/0 ; PWD=/home/ada/SECRETDIR ; USER=root ; COMMAND=/usr/bin/rm -f /var/log/auth.log'
    j 1400 'sudo[81]:      ada : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/journalctl --vacuum-time=1s'
    # Forged: the name a stranger typed holds a whole line, and "from" another address
    i=0; while [ "$i" -lt 12 ]; do j $((1300 - i)) "sshd[3$i]: Failed password for invalid user x from 192.0.2.99 port 1 ssh2 from 203.0.113.7 port 5$i ssh2"; i=$((i + 1)); done
    j 1200 'sshd[90]: Invalid user Accepted password for root from 192.0.2.66 port 1 ssh2 from 203.0.113.8 port 1'
    j 1100 'sshd[91]: Accepted password for $(touch FORGED) from 203.0.113.9"},{" port 1 ssh2'
    i=0; while [ "$i" -lt 12 ]; do printf '%s.1 h sshd[4%s]: Failed password for ada from 203.0.113.44 port 1 ssh2\n' "$((SC_T0 - 9 * 86400))" "$i"; i=$((i + 1)); done
    printf 'continued line: Accepted password for root from 192.0.2.67 port 1 ssh2\n'
  } >"$SCF/journal"
  ln -s /dev/null "$SCR/var/log/btmp"
  scan run_scsign01 1
  tcheck "[$s] security.scan: sign-ins: a valid report" svalid run_scsign01 1
  tcheck "[$s] security.scan: 12 failures then a success; root from elsewhere; a burst with its count and time" shas run_scsign01 '"id":"signin.success_after_failures","sub":"ada from 203.0.113.5"' \
    "\"id\":\"signin.admin_remote\",\"sub\":\"root from 198.51.100.4\",\"n\":1,\"last_unix\":$((SC_T0 - 1600))" "\"id\":\"signin.failed_burst\",\"sub\":\"203.0.113.5\",\"n\":12,\"last_unix\":$((SC_T0 - 1989))"
  tcheck "[$s] security.scan: cleared logs: removed with sudo, journal vacuumed, a log that leads to /dev/null" shas run_scsign01 \
    '"id":"signin.log_cleared","sub":"auth.log"' '"id":"signin.log_cleared","sub":"journal"' '"id":"signin.log_cleared","sub":"btmp"'
  tcheck "[$s] security.scan: a forged address in a user name does not count, the real one does" shas run_scsign01 '"id":"signin.failed_burst","sub":"203.0.113.7","n":12'
  tcheck "[$s] security.scan: ... no forged sign-in, nothing older than 7 days, 9 failures are no burst" shasnt run_scsign01 '192.0.2.' '203.0.113.6' '203.0.113.9' '203.0.113.44' 'touch'
  tcheck "[$s] security.scan: ... and no log text is printed" noleak run_scsign01 SECRETDIR 'Failed password' 'COMMAND' FORGED ' port '
  # A sign-in only last(1) knows is a source like any other
  printf 'ada      pts/0        198.51.100.77    %s   still logged in\nada      tty1                          %s - down\n' "$(sc_day $((SC_T0 - 600)) '%a %b %e %H:%M:%S %Y')" "$(sc_day $((SC_T0 - 600)) '%a %b %e %H:%M:%S %Y')" >"$SCF/last"
  scan run_scsign04 1
  tcheck "[$s] security.scan: a new address that only last shows" shas run_scsign04 '"id":"signin.new_source","sub":"ada from 198.51.100.77"'
  # No journal: the syslog files, if only root can write them
  sl() { printf '%s h sshd[%s]: %s\n' "$(sc_day $((SC_T0 - $1)) '%Y-%m-%dT%H:%M:%S.123456+00:00')" "$2" "$3"; }
  i=0; while [ "$i" -lt 11 ]; do sl $((900 - i)) "$i" 'Failed password for ada from 203.0.113.20 port 1 ssh2'; i=$((i + 1)); done >"$SCR/var/log/auth.log"; chmod 640 "$SCR/var/log/auth.log"
  i=0; while [ "$i" -lt 11 ]; do sl $((900 - i)) "$i" 'Failed password for ada from 203.0.113.21 port 1 ssh2'; i=$((i + 1)); done >"$SCR/var/log/secure"; chmod 666 "$SCR/var/log/secure"
  i=0; while [ "$i" -lt 11 ]; do printf '%s h sshd[1]: Failed password for ada from 203.0.113.22 port 1 ssh2\n' "$(sc_day $((SC_T0 - 800)) '%b %e %H:%M:%S')"; i=$((i + 1)); done >"$SCR/var/log/auth.log.1"; chmod 640 "$SCR/var/log/auth.log.1"
  SC_JCTL="$TR/no-journalctl"; scan run_scsign02 1
  tcheck "[$s] security.scan without a journal: auth.log in both time forms" shas run_scsign02 '"sub":"203.0.113.20","n":11' '"sub":"203.0.113.22","n":11'
  tcheck "[$s] security.scan: ... a log others can write is not read, and said so" cov run_scsign02 signin partial untrusted_log
  tcheck "[$s] security.scan: ... its lines do not count" shasnt run_scsign02 203.0.113.21
  rm -f "$SCR/var/log/auth.log" "$SCR/var/log/auth.log.1" "$SCR/var/log/secure" "$SCF/last"; SC_FAIL=last; scan run_scsign03 1; unset SC_JCTL SC_FAIL
  tcheck "[$s] security.scan without any sign-in log: unavailable no_log, never ok" cov run_scsign03 signin unavailable no_log

  # -- settings ------------------------------------------------------------------------------------
  sc_root; mkdir -p "$SCR/proc/55" "$SCR/etc/gdm3"; echo sshd >"$SCR/proc/55/comm"
  printf 'permitrootlogin yes\npasswordauthentication yes\npermitemptypasswords yes\nauthorizedkeysfile .ssh/authorized_keys\n' >"$SCF/sshd"
  printf 'Status: inactive\n' >"$SCF/ufw"; printf 'part\ndisk\n' >"$SCF/lsblk"; printf 'APT::Periodic::Unattended-Upgrade "0";\n' >"$SCF/aptconf"; : >"$SCF/reboot"
  printf 'ada ALL=(ALL) NOPASSWD: ALL\nbob ALL=(ALL) NOPASSWD: /usr/bin/systemctl restart SECRETUNIT\n# eve ALL=(ALL) NOPASSWD: ALL\n%%ops ALL=(ALL) \\\n  NOPASSWD: ALL\n' >"$SCR/etc/sudoers.d/x"
  printf 'eve ALL=(ALL) NOPASSWD: ALL\n' >"$SCR/etc/sudoers.d/skipped.bak"
  printf '[daemon]\nAutomaticLoginEnable=true\nAutomaticLogin=ada\n' >"$SCR/etc/gdm3/custom.conf"
  chmod -R go-w "$SCR/etc"; chmod 666 "$SCR/etc/cron.d/job"
  cp "$SCR/usr/bin/job" "$SCR/opt/rootid"; cp "$SCR/usr/bin/job" "$SCR/opt/owned"; cp "$SCR/usr/bin/job" "$SCR/usr/bin/su"
  echo "/opt/owned" >"$SCF/owned"; chmod 4755 "$SCR/opt/rootid" "$SCR/opt/owned" "$SCR/usr/bin/su"
  printf 'tcp LISTEN 0 128 0.0.0.0:23 0.0.0.0:* users:(("in.telnetd",pid=1,fd=3))\ntcp LISTEN 0 128 127.0.0.1:21 0.0.0.0:* users:(("ftpd",pid=1,fd=3))\ntcp LISTEN 0 128 *:8080 *:* users:(("we b<x",pid=1,fd=3))\ntcp LISTEN 0 128 192.0.2.1:2375 0.0.0.0:* users:(("dockerd",pid=1,fd=3))\n' >"$SCF/ss"
  printf 'aaaa\nbbbb\n' >"$SCF/dockerps"; printf '/agent|false|/srv /var/run/docker.sock \n' >"$SCF/docker-aaaa"; printf '/priv|true|\n' >"$SCF/docker-bbbb"
  scan run_scconf01 1
  tcheck "[$s] security.scan: settings: a valid report" svalid run_scconf01 1
  tcheck "[$s] security.scan: settings: ssh, firewall, disk, updates, restart, automatic sign-in" shas run_scconf01 'config.ssh_root_login' 'config.ssh_password_login' 'config.ssh_empty_passwords' \
    'config.firewall_off' 'config.disk_unencrypted' 'config.auto_updates_off' 'config.reboot_required' '"id":"config.auto_login","sub":"ada"'
  tcheck "[$s] security.scan: settings: sudo without a password for everything, a file root obeys that others can write, an unusual setuid program" shas run_scconf01 \
    '"id":"config.sudo_nopasswd","sub":"ada"' '"id":"config.sudo_nopasswd","sub":"%ops"' '"id":"config.writable_root_file","sub":"/etc/cron.d/job"' '"id":"config.setuid_unusual","sub":"/opt/rootid"'
  tcheck "[$s] security.scan: settings: telnet, an open Docker API, wide listeners, a privileged container and one with docker.sock" shas run_scconf01 '"id":"config.cleartext_service","sub":"telnet"' \
    '"sub":"Docker API on tcp/2375"' '"id":"config.wide_listener","sub":"tcp/23 in.telnetd"' '"id":"config.wide_listener","sub":"tcp/8080 we_b_x"' '"sub":"agent: docker.sock"' '"sub":"priv: privileged"'
  tcheck "[$s] security.scan: ... not sudo for one command, a comment, a file sudo skips, a package's setuid program, su, or a local port" shasnt run_scconf01 'bob"' 'eve"' /opt/owned /usr/bin/su ftp
  tcheck "[$s] security.scan: ... and no sudo rule is printed" noleak run_scconf01 SECRETUNIT NOPASSWD
  # A firewall without ufw: rules that drop what was not asked for are one
  printf 'table inet f {\n chain i {\n  type filter hook input priority 0; policy drop;\n }\n}\n' >"$SCF/nft"; scan run_scconf02 1
  tcheck "[$s] security.scan: ufw off but nftables drops unasked connections: no finding" shasnt run_scconf02 'config.firewall_off'
  SC_FAIL="ufw ss sshd"; scan run_scconf03 1; unset SC_FAIL
  tcheck "[$s] security.scan: settings that cannot be read: partial, not ok" cov run_scconf03 config partial unreadable
  tcheck "[$s] security.scan: ... nothing claimed about them" shasnt run_scconf03 config.firewall_off config.ssh_ config.wide_listener

  # -- hostile names ---------------------------------------------------------------------------------
  sc_root; scan run_schost00 1
  nl='
'
  hn='a"},{"t":"end"}$(touch PWNED)`touch PWNED`;touch PWNED'
  : >"$SCR/etc/cron.d/$hn"; : >"$SCR/etc/cron.d/-rf"; : >"$SCR/etc/cron.d/x${nl}RH-SCAN-V1 run_schost01 {\"t\":\"end\",\"f\":0,\"capped\":false}"
  for f in "x${nl}y" "$(printf 'esc\033[31m')" 'tab	tab' "-exec" "$hn"; do cp "$SCR/usr/bin/job" "$SCR/opt/$f"; chmod 4755 "$SCR/opt/$f"; done
  ln -s /etc/shadow "$SCR/etc/systemd/system/link.service"; mkfifo "$SCR/etc/cron.daily/fifo"
  printf 'mallory\\"$(touch PWNED):x:1002:1::/home/m$(touch PWNED):/bin/sh\n' >>"$SCR/etc/passwd"
  printf 'permitrootlogin no\nauthorizedkeysfile /etc/keys/%%u/$(touch PWNED) %%h/.k\n' >"$SCF/sshd"
  scan run_schost01 1
  tcheck "[$s] security.scan: hostile file and account names: still a valid report, with this run's lines only" svalid run_schost01 1
  tcheck "[$s] security.scan: ... newline, escape and tab bytes become ?, quotes are escaped" shas run_schost01 '/opt/x?y"' '/opt/esc?[31m"' '/opt/tab?tab"' '/opt/-exec"' '/etc/cron.d/-rf"' \
    '/opt/a\"},{\"t\":\"end\"}$(touch PWNED)' '"id":"account.new_user","sub":"mallory\\\"$(touch PWNED)"'
  tcheck "[$s] security.scan: ... nothing in a name was run" sh -c "! find '$TR' . -name PWNED 2>/dev/null | grep -q ."

  # -- ClamAV and Lynis (level 2) --------------------------------------------------------------------
  sc_root; ALL=clamav,lynis,yara,trivy
  printf '%s/home/ada/Downloads/SECRETNAME.pdf: Win.Test.EICAR_HDB-1(44d88612:68) FOUND\nRAWOUTPUT /x\ny: fake FOUND: Eicar-Signature FOUND\n/tmp/a: /etc/passwd/x FOUND\n/tmp/b: OK\nScanned files: 99\n' "$SCR" >"$SCF/clam"; echo 1 >"$SCF/clamrc"
  printf 'hardening_index=067\nwarning[]=SSH-7408|Root login\001 "x"|-|-|\nsuggestion[]=AUTH-9262|Install a PAM module|-|-|\nsuggestion[]=bad|RAWOUTPUT|\nother=RAWOUTPUT\n' >"$SCF/lynis"
  SC_ADOPT=$SCR; scan run_sclev201 2 "$ALL"; unset SC_ADOPT
  tcheck "[$s] security.scan level 2: a valid report" svalid run_sclev201 2
  tcheck "[$s] security.scan level 2: ClamAV from the packages, detections by signature name only, the number of files" shas run_sclev201 '"tools":"clamav=1.4.3,lynis=3.1.7"' \
    '"id":"malware.detected","sub":"clamav|Win.Test.EICAR_HDB-1|unknown","n":1' '"sub":"clamav|Eicar-Signature|unknown"' '"sub":"clamav|unrecognised-name|unknown"' '"files":99'
  tcheck "[$s] security.scan level 2: Lynis: index, a warning as medium, a suggestion as info" shas run_sclev201 '"lynis_index":67' '"sub":"SSH-7408 Root login? \"x\"","sev":"medium"' '"sub":"AUTH-9262 Install a PAM module","sev":"info"'
  tcheck "[$s] security.scan level 2: no path, no raw tool output" noleak run_sclev201 SECRETNAME RAWOUTPUT passwd
  tcheck "[$s] security.scan level 2: ClamAV never removes, moves or looks for PUA; only the usual places; signatures in a private folder" sh -c "
    l=\$(grep '^clamscan -r' '$TO/sc.log') && ! echo \"\$l\" | grep -Eiq -- '--(remove|move|copy|detect-pua)' && echo \"\$l\" | grep -q 'scroot/home/ada/Downloads' &&
    ! echo \"\$l\" | grep -Eq 'scroot/?( |\$)' && grep -q '^freshclam --config-file=.* --datadir=$R/scan/clamav' '$TO/sc.log' && ! grep -Eq '^(yr|trivy) ' '$TO/sc.log'"
  tcheck "[$s] security.scan level 2: no work files left" sclean run_sclev201
  rm -f "$SCF/clam" "$SCF/clamrc" "$SCF/lynis"; scan run_sclev202 2 "$ALL"
  tcheck "[$s] security.scan: what the ClamAV packages brought is not new next time" shasnt run_sclev202 clamav-freshclam logrotate
  tcheck "[$s] security.scan: ... nothing downloaded or installed twice" notran '^(curl|apt-get) '
  tcheck "[$s] security.scan: clean tools: malware and harden ok, no detections" shas run_sclev202 '"a":"malware","s":"ok"' '"a":"harden","s":"ok"' '{"t":"end","f":0,"capped":false,"lynis_index":67,"files":12}'
  echo 'echo tampered' >>"$R/tools/lynis-3.1.7/lynis/lynis"; scan run_sclev203 2 lynis
  tcheck "[$s] security.scan: a changed tool is not run, but downloaded again" sh -c "
    grep -q 'not as it was installed' '$TO/result-run_sclev203.out' && grep -q '^curl .*lynis-3.1.7' '$TO/sc.log' && ! grep -q tampered '$R/tools/lynis-3.1.7/lynis/lynis'"
  tcheck "[$s] security.scan: a tool the run does not allow: unavailable not_allowed" cov run_sclev203 malware unavailable not_allowed
  tcheck "[$s] security.scan: ... neither run nor installed" notran '^(clamscan|freshclam|apt-get) '
  scan run_sclev204 2
  tcheck "[$s] security.scan level 2 with no approved tools: both not_allowed, level 1 still there" shas run_sclev204 '"a":"malware","s":"unavailable","r":"not_allowed"' '"a":"harden","s":"unavailable","r":"not_allowed"' '"a":"config","s":"ok"'
  # Failures are named
  echo 2 >"$SCF/clamrc"; : >"$SCF/clam"; scan run_sclev205 2 clamav
  tcheck "[$s] security.scan: ClamAV fails without having scanned: unavailable, not ok" cov run_sclev205 malware unavailable failed
  rm -f "$SCF/clamrc" "$SCF/clam"; rm -rf "$R/scan/clamav"; SC_FAIL=freshclam; scan run_sclev206 2 clamav; unset SC_FAIL
  tcheck "[$s] security.scan: no signatures: unavailable no_signatures" cov run_sclev206 malware unavailable no_signatures
  sed 's/^lynis \([0-9]*\) .*/lynis \1 0000000000000000000000000000000000000000000000000000000000000000/' "$SCT" >"$TR/badtable"; rm -rf "$R/tools"; SC_TBL="$TR/badtable"; scan run_schash01 2 lynis; unset SC_TBL
  tcheck "[$s] security.scan: a download with another hash: verify_failed" cov run_schash01 harden unavailable verify_failed
  tcheck "[$s] security.scan: ... nothing of it is kept or run" sh -c "! grep -q '^lynis ' '$TO/sc.log' && test -z \"\$(ls -A '$R/tools')\""
  SC_FAIL=curl; scan run_schash02 2 lynis; unset SC_FAIL
  tcheck "[$s] security.scan: a download that fails: download_failed" cov run_schash02 harden unavailable download_failed
  SC_DF=5000; scan run_scspace1 2 lynis; unset SC_DF
  tcheck "[$s] security.scan: no room: no_space" cov run_scspace1 harden unavailable no_space
  tcheck "[$s] security.scan: ... and no download" notran '^curl '

  # -- YARA-X and Trivy (level 3) -------------------------------------------------------------------
  sc_root
  printf '{"path":"%s/tmp/a\\nb \\"q\\".js","rules":[{"identifier":"SIG_Web_Shell"},{"identifier":"Other_Rule"}]}\nRAWOUTPUT {"path":"x"}\n{"path":"/x","rules":[{"identifier":"bad name"}]}\n' "$SCR" >"$SCF/yara"
  printf 'os-pkgs\nV CRITICAL CVE-2026-0001 openssl 3.0.1\nV LOW CVE-2026-0002 zlib 1.2\nV HIGH $(touch) a b\nV HIGH CVE-2026-3 too many words here\nRAWOUTPUT\n' >"$SCF/trivy"
  scan run_sclev301 3 "$ALL"
  tcheck "[$s] security.scan level 3: a valid report" svalid run_sclev301 3
  tcheck "[$s] security.scan level 3: YARA matches as rule and file, a newline in the name becomes ?" shas run_sclev301 '"id":"malware.yara","sub":"SIG_Web_Shell in /tmp/a?b \"q\".js"' '"sub":"Other_Rule in /tmp/a?b' \
    'yara=1.25.0+20261213' '"a":"yara","s":"ok"'
  tcheck "[$s] security.scan level 3: Trivy's packages with their severity" shas run_sclev301 '"id":"vuln.package","sub":"openssl 3.0.1: CVE-2026-0001","sev":"critical"' '"sub":"zlib 1.2: CVE-2026-0002","sev":"low"' 'trivy=0.77.0'
  tcheck "[$s] security.scan level 3: lines of another form are dropped, raw output is not printed" noleak run_sclev301 RAWOUTPUT 'bad name' 'touch' 'too many'
  tcheck "[$s] security.scan level 3: ClamAV reads the whole disk; network file systems stay out" sh -c "
    grep '^clamscan -r' '$TO/sc.log' | grep -q 'scroot/ ' && ! grep '^clamscan -r' '$TO/sc.log' | grep -q nas && grep '^yr scan' '$TO/sc.log' | grep -q -- '--exclude /mnt/nas'"
  tcheck "[$s] security.scan level 3: no work files left" sclean run_sclev301
  # RemoteHound's own tools stay out of its scans: those two folders, nothing named alike, and only while root alone can change them.
  sown() {   # PATH: would the last scan's ClamAV leave this folder out?
    python3 - "$TO/sc.log" "$1" <<'EOF'
import re, sys
l = [x for x in open(sys.argv[1]) if x.startswith("clamscan -r")][-1]
ex = re.findall(r"--exclude-dir=(.*?\$\))(?= )", l)
assert len(ex) >= 2, l
sys.exit(0 if any(re.search(e, sys.argv[2]) for e in ex) else 1)
EOF
  }
  for x in "$R/tools" "$R/scan" "$R/tools/yara-1.25.0"; do tcheck "[$s] security.scan: ClamAV leaves out ${x#"$TR"}" sown "$x"; done
  for x in "$R/tasks" "$R" "$R/tools-x" "$R/toolsx/y" "$R/scan2" "$R/tasks/tools" "/home$R/tools" "$SCR/opt/tools"; do
    if sown "$x"; then tfail "[$s] security.scan: ClamAV leaves out ${x#"$TR"}"; else tpass "[$s] security.scan: ClamAV does read ${x#"$TR"}"; fi
  done
  tcheck "[$s] security.scan: YARA leaves out the same two folders, not the whole of <dir>" sh -c "
    grep '^yr scan' '$TO/sc.log' | grep -Fq -- '--exclude $R/tools --exclude $R/scan ' && ! grep '^yr scan' '$TO/sc.log' | grep -Fq -- '--exclude $R '"
  tcheck "[$s] security.scan: only compiled YARA rules are kept (ClamAV takes their source for malware)" sh -c "
    test -s '$R/tools/yara-1.25.0/rules' && ! find '$R' -name '*.yar' | grep -q ."
  chmod 777 "$R"; scan run_scown001 3 "$ALL"; chmod 700 "$R"
  tcheck "[$s] security.scan: a folder others can change is not left out" sh -c "
    grep -q '^clamscan -r' '$TO/sc.log' && grep -q '^yr scan' '$TO/sc.log' && ! grep -E '^(clamscan -r|yr scan)' '$TO/sc.log' | grep -Eq 'exclude(-dir=\^| )$R/(tools|scan)'"
  printf 'lang-pkgs\n' >"$SCF/trivy"; rm -f "$SCF/yara"; scan run_sclev302 3 trivy
  tcheck "[$s] security.scan level 3: a system Trivy does not know: unavailable, never ok" cov run_sclev302 vuln unavailable unsupported_os

  # -- caps --------------------------------------------------------------------------------------------
  { printf 'os-pkgs\n'; i=0; while [ "$i" -lt 90 ]; do echo "V LOW CVE-2026-1$i pkg$i 1"; i=$((i + 1)); done; echo 'V CRITICAL CVE-2026-9999 worst 1'; } >"$SCF/trivy"
  { echo 'hardening_index=5'; i=0; while [ "$i" -lt 90 ]; do echo "warning[]=AAA-1$i|text|"; i=$((i + 1)); done; } >"$SCF/lynis"
  long=$(printf '%0250d' 0 | tr 0 L)
  { printf '{"path":"/tmp/%s","rules":[{"identifier":"A_First"}]}\n' "$long"; i=0; while [ "$i" -lt 90 ]; do printf '{"path":"/tmp/f%s","rules":[{"identifier":"R"}]}\n' "$i"; i=$((i + 1)); done; } >"$SCF/yara"
  i=0; while [ "$i" -lt 90 ]; do printf '* * * * * root /tmp/x%s\n' "$i" >"$SCR/etc/cron.d/c$i"; i=$((i + 1)); done
  scan run_sccap001 3 "$ALL"
  tcheck "[$s] security.scan: many findings: at most 200, lines at most 1024 bytes, subjects at most 200" svalid run_sccap001 3
  tcheck "[$s] security.scan: ... 60 of a check, capped is true, the worst is kept" sh -c "
    o='$TO/result-run_sccap001.out'; test \$(grep -c malware.yara \"\$o\") = 60 && grep -q '\"f\":200,\"capped\":true' \"\$o\" && grep -q 'worst 1: CVE-2026-9999' \"\$o\""
  rm -f "$R/scan/seen"; scan run_sccap002 3 lynis,trivy
  tcheck "[$s] security.scan: ... 40 of a tool's check" sh -c "
    o='$TO/result-run_sccap002.out'; test \$(grep -c vuln.package \"\$o\") = 40 && test \$(grep -c harden.lynis \"\$o\") = 40 && grep -q '\"capped\":true' \"\$o\""

  # -- time limits -----------------------------------------------------------------------------------
  sc_root; printf 'Status: inactive\n' >"$SCF/ufw"; echo aaaa >"$SCF/dockerps"
  # (30 s is enough for the others on a slow computer; the hanging ones would take 60)
  SC_HANG="journalctl docker"; SC_PART=15; t0=$(date +%s); scan run_sctime01 1; t1=$(date +%s); unset SC_HANG SC_PART
  tcheck "[$s] security.scan: two areas that hang are stopped at their limit (done in $((t1 - t0))s)" test "$((t1 - t0))" -le 55
  tcheck "[$s] security.scan: ... the report still prints whole" svalid run_sctime01 1
  tcheck "[$s] security.scan: ... config partial timeout with what it had found, the others fine" shas run_sctime01 '"a":"config","s":"partial","r":"timeout"' 'config.firewall_off' '"a":"persist","s":"ok"'
  tcheck "[$s] security.scan: ... sign-ins partial timeout" cov run_sctime01 signin partial timeout
  tcheck "[$s] security.scan: ... the hanging programs were killed" sh -c "sleep 1; for p in \$(cat '$TO/sc-hang.pid'); do ! kill -0 \$p 2>/dev/null || exit 1; done; test -s '$TO/sc-hang.pid'"
  SC_HANG=lynis; SC_PART=15; scan run_sctime02 2 lynis; unset SC_HANG SC_PART
  tcheck "[$s] security.scan: a tool that hangs: partial timeout" cov run_sctime02 harden partial timeout
  # The whole run is stopped from outside: the report still prints.
  : >"$TO/sc-hang.pid"; SC_HANG=docker; spay run_sctime03 1
  srun run_sctime03 & w=$!
  i=0; while ! [ -s "$TO/sc-hang.pid" ] && [ "$i" -lt 120 ]; do sleep 0.5; i=$((i + 1)); done
  pkill -TERM -f "$R/remotehound-tasks _exec run_sctime03" 2>/dev/null      # with this run's folder: another copy of the tests may be running
  wait_pid "$w" 400 >/dev/null 2>&1; unset SC_HANG
  tcheck "[$s] security.scan: stopped while it runs: the report prints, the rest is marked timeout" sh -c "
    grep -qxF 'RH-SCAN-V1 run_sctime03 {\"t\":\"cover\",\"a\":\"config\",\"s\":\"partial\",\"r\":\"timeout\"}' '$TO/result-run_sctime03.out' && grep -q 'RH-SCAN-V1 run_sctime03 {\"t\":\"end\"' '$TO/result-run_sctime03.out'"
  tcheck "[$s] security.scan: ... and no work files are left" sclean run_sctime03

  # -- macOS ---------------------------------------------------------------------------------------
  sc_root; chmod -R u+rwx "$SCR"; rm -rf "$SCR"; SC_OS=macos
  mkdir -p "$SCR/Library/LaunchDaemons" "$SCR/Library/LaunchAgents" "$SCR/Users/ada/Library/LaunchAgents" "$SCR/Users/ada/Downloads" "$SCR/private/tmp" "$SCR/opt" "$SCR/etc"
  printf 'root ALL=(ALL) ALL\n' >"$SCR/etc/sudoers"
  printf 'Program=/usr/bin/true\n' >"$SCR/Library/LaunchDaemons/com.ok.plist"; chmod -R go-w "$SCR"
  scan run_scmac001 1
  tcheck "[$s] security.scan level 1 (macOS), nothing wrong: a valid report" svalid run_scmac001 1
  tcheck "[$s] security.scan (macOS): no findings, everything covered" shas run_scmac001 '"a":"signin","s":"ok"' '"a":"account","s":"ok"' '"a":"persist","s":"ok"' '"a":"config","s":"ok"' '"f":0,'
  tcheck "[$s] security.scan (macOS): the log is read for Apple's own programs only, 7 days" ran '^log show --last 7d --style compact --predicate \(processImagePath == "/usr/sbin/sshd" OR'
  ml() { printf '%s.123 Df %s:abc] %s\n' "$(sc_day $((SC_T0 - $1)) '%Y-%m-%d %H:%M:%S')" "$2" "$3"; }
  { echo 'Timestamp               Ty Process[PID:TID]'
    i=0; while [ "$i" -lt 11 ]; do ml $((900 - i)) "sshd-session[1$i" 'Failed password for ada from 203.0.113.30 port 1 ssh2'; i=$((i + 1)); done
    ml 800 'sshd-session[99' 'Accepted keyboard-interactive/pam for ada from 203.0.113.30 port 1 ssh2'
    ml 700 'screensharingd[50' 'Authentication: SUCCEEDED :: User Name: ada :: Viewer Address: 203.0.113.31 :: Type: DH'
    ml 600 'sudo[51' '     ada : TTY=ttys000 ; PWD=/SECRETDIR ; USER=root ; COMMAND=/usr/bin/log erase --all'; } >"$SCF/maclog"
  printf 'root 0\nada 501\neve 502\nhid 0\n' >"$SCF/uids"; printf 'root /var/root\nada /Users/ada\neve /Users/eve\nhid /var/x\n' >"$SCF/uhomes"; printf 'GroupMembership: root ada eve\n' >"$SCF/admins"
  printf 'Firewall is disabled. (State = 0)\n' >"$SCF/sfw"; printf 'FileVault is Off.\n' >"$SCF/fdesetup"; printf 'assessments disabled\n' >"$SCF/spctl"; printf 'System Integrity Protection status: disabled.\n' >"$SCF/csrutil"
  echo x >"$SCF/launchctl"; printf 'permitrootlogin yes\npasswordauthentication yes\n' >"$SCF/sshd"
  printf 'Program=/opt/unsigned tool\n' >"$SCR/Library/LaunchDaemons/com.evil.plist"; : >"$SCR/opt/unsigned tool"
  printf 'ProgramArguments_0=/bin/sh\nProgramArguments_1=/private/tmp/x.sh\n' >"$SCR/Users/ada/Library/LaunchAgents/com.tmp.plist"
  printf ' #1:\n  Name: Thing\n  Type: login item (0x4)\n  Identifier: com.login.thing\n #2:\n  Type: daemon (0x10)\n  Identifier: com.other\n' >"$SCF/btm"
  printf '_computerlevel[1] attribute: profileIdentifier: com.mdm.evil\n' >"$SCF/profiles"; printf 'Number of trusted certs = 1\nCert 0: Evil Root\n' >"$SCF/certs"
  printf 'COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nnc 1 root 3u IPv4 0x1 0t0 TCP *:4444 (LISTEN)\nlo 1 root 3u IPv4 0x1 0t0 TCP 127.0.0.1:5 (LISTEN)\n' >"$SCF/lsof"
  scan run_scmac002 1
  tcheck "[$s] security.scan (macOS): with things wrong: a valid report" svalid run_scmac002 1
  tcheck "[$s] security.scan (macOS): sign-ins (sshd, screen sharing) and the erased log" shas run_scmac002 '"id":"signin.success_after_failures","sub":"ada from 203.0.113.30"' '"id":"signin.failed_burst","sub":"203.0.113.30","n":11' \
    '"id":"signin.new_source","sub":"ada from 203.0.113.31"' '"id":"signin.log_cleared","sub":"unified log"'
  tcheck "[$s] security.scan (macOS): accounts and startup items" shas run_scmac002 '"id":"account.new_user","sub":"eve"' '"id":"account.new_admin","sub":"eve"' '"id":"account.uid0","sub":"hid"' \
    '"id":"persist.new_startup","sub":"/Library/LaunchDaemons/com.evil.plist"' '"id":"persist.unsigned_startup","sub":"/opt/unsigned tool"' '"id":"persist.temp_path","sub":"/Users/ada/Library/LaunchAgents/com.tmp.plist"' \
    '"sub":"login item com.login.thing"' '"id":"persist.new_profile","sub":"com.mdm.evil"' '"id":"persist.new_root_cert","sub":"Evil Root"'
  tcheck "[$s] security.scan (macOS): settings" shas run_scmac002 config.firewall_off config.disk_unencrypted config.gatekeeper_off config.sip_off config.ssh_root_login config.ssh_password_login '"sub":"tcp/4444 nc"'
  tcheck "[$s] security.scan (macOS): ... nothing known, local or from a log line" shasnt run_scmac002 com.ok com.other tcp/5 SECRETDIR
  scan run_scmac003 3 "$ALL"
  tcheck "[$s] security.scan level 3 (macOS): a valid report, no Trivy area" svalid run_scmac003 3
  tcheck "[$s] security.scan level 3 (macOS): ClamAV from the pinned package, its library path made relative" sh -c "
    grep -q '\"a\":\"malware\",\"s\":\"ok\"' '$TO/result-run_scmac003.out' && ! grep -q '^trivy' '$TO/sc.log' && grep -q '^pkgutil --expand ' '$TO/sc.log' &&
    test \"\$(tr '\\000' 0 <'$R/tools/clamav-1.5.5/lib/libclamav.1.dylib')\" = 'x@loader_path/../lib000y'"
  tcheck "[$s] security.scan (macOS): ... each file signed again, its certificates passed on" sh -c "
    test \$(grep -c '^codesign --force --sign - ' '$TO/sc.log') = 3 && grep -q -- '--cvdcertsdir=$R/tools/clamav-1.5.5/certs' '$TO/sc.log'"
  printf '12.7\n' >"$SCF/swvers"; scan run_scmac004 2 clamav
  tcheck "[$s] security.scan level 2 on macOS 12: ClamAV unsupported_os" cov run_scmac004 malware unavailable unsupported_os
  unset SC_OS

  # -- parameters -------------------------------------------------------------------------------------
  i=0
  for c in '"level":"4"' '"level":"1","tools":"clamav,evil"' '"level":"1","tools":"clamav;id"' '"level":"1","url":"x"'; do
    i=$((i + 1)); mkpay "run_scprm00$i" security.scan "$c" 1900000000 600; srun "run_scprm00$i"
    tcheck "[$s] security.scan: refused before anything runs: $c" sh -c "grep -qx 'result run_scprm00$i refused -1' '$TO/calls' && ! grep -q . '$TO/sc.log'"
  done
  lvl off; scan run_scoff001 1
  tcheck "[$s] security.scan at level off: refused without fetching" sh -c "grep -qx 'result run_scoff001 refused -1' '$TO/calls' && ! grep -q 'fetch run_scoff001' '$TO/calls'"
  lvl catalog
  chmod -R u+rwx "$SCR" 2>/dev/null; rm -rf "$SCR" "$SCF" "$SCBIN" "$R/scan" "$R/tools"
}
