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
# OpenSSL in a ClamAV from the publisher must not look where anybody can put something
sslsafe() { [ "$OPENSSL_CONF $OPENSSL_MODULES $OPENSSL_ENGINES $SSL_CERT_DIR $CTLOG_FILE" = "/dev/null /var/empty /var/empty /var/empty /dev/null" ] && [ -n "$SSL_CERT_FILE" ]; }
c=$(basename "$0")
printf '%s %s\n' "$c" "$*" >>"$TS_OUT/sc.log"
case " ${SC_HANG:-} " in *" $c "*) case $* in *"${SC_HANGON:-}"*) echo $$ >>"$TS_OUT/sc-hang.pid"; exec sleep 60 ;; esac ;; esac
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
  dpkg-query) for a in "$@"; do l=$a; done; case $l in *'*'*) exit 0 ;; esac; grep -Fxq -- "$l" "$SCF/owned" 2>/dev/null; exit ;;
  apt-config) say aptconf 'APT::Periodic::Unattended-Upgrade "1";
' ;;
  apt-cache) exit 0 ;;
  apt-get) case " $* " in *" install "*) cp "$SCSTUB/_stub" "$SCBIN/clamscan"; cp "$SCSTUB/_stub" "$SCBIN/freshclam"
      if [ -n "${SC_ADOPT:-}" ]; then echo '[Service]' >"$SC_ADOPT/usr/lib/systemd/system/clamav-freshclam.service"; echo '[Timer]' >"$SC_ADOPT/usr/lib/systemd/system/logrotate.timer"; fi ;; esac ;;
  needs-restarting) exit "$(say nrrc 0)" ;;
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
  PlistBuddy) k=${2#Print :}; k=$(printf '%s' "$k" | tr ':' '_')      # \001 in a fixture: a newline in the value
      if [ "$k" = ProgramArguments ]; then grep -q "^${k}_" "$3" || exit 1; echo 'Array {'; sed -n "s/^${k}_[0-9]*=/    /p" "$3" | tr '\001' '\n'; echo '}'
      else sed -n "s/^$k=//p" "$3" | tr '\001' '\n'; fi ;;
  codesign) for a in "$@"; do l=$a; done; if [ "$1" = --verify ]; then case $l in *unsigned*) exit 1 ;; *adhoc*) case "$*" in *-R=*) exit 3 ;; esac ;; esac; fi; exit 0 ;;
  sfltool) say btm ;;
  profiles) say profiles ;;
  security) say certs; [ -f "$SCF/certs" ] || exit 1 ;;
  mount) say mount '/dev/disk3s1 on / (apfs, local)
' ;;
  # df -P [-l] PATH: $SCF/df has "PATH" of a network mount, "local PATH" of a local one
  df) for a in "$@"; do l=$a; done; case "$*" in "-P "*) ;; *) exec "$TSTUB/df" "$@" ;; esac
      echo 'Filesystem 1024-blocks Used Available Capacity Mounted on'
      case "$*" in *" -l "*) grep -Fxq -- "local ${l#"$SCROOT"}" "$SCF/df" 2>/dev/null || { grep -Fxq -- "${l#"$SCROOT"}" "$SCF/df" 2>/dev/null && exit 1; } ;; esac
      grep -Eq "^(local )?$(printf '%s' "${l#"$SCROOT"}" | sed 's/[][\.*^$+?(){}|]/\\&/g')\$" "$SCF/df" 2>/dev/null || l=/
      echo "src 10 1 9 10%    $l" ;;
  # find as a Mac has it: "dataless" is what is named *.dataless, and not local what is in *.remote; with $SCF/nodataless it does not know that mark
  # ($SCF/findcut: how many looks stop early, with the message in $SCF/findsay and the status in $SCF/findrc; only those with the text in $SCF/findon)
  find) case $* in *-maxdepth*|*-perm*|". "*) ;; *) n=$(cat "$SCF/findcut" 2>/dev/null); case $* in *"$(cat "$SCF/findon" 2>/dev/null)"*) ;; *) n=0 ;; esac; if [ "${n:-0}" -gt 0 ]; then echo $((n - 1)) >"$SCF/findcut"; cat "$SCF/findsay" >&2; exit "$(cat "$SCF/findrc" 2>/dev/null || echo 1)"; fi ;; esac
      n=$#
      while [ "$n" -gt 0 ]; do a=$1; shift; n=$((n - 1))
        case $a in
          +dataless) [ ! -f "$SCF/nodataless" ] || { echo 'find: dataless: Invalid argument' >&2; exit 1; }; set -- "$@" '*.dataless' ;;
          -flags) set -- "$@" -name ;;
          -fstype) set -- "$@" ! -path ;;
          local) set -- "$@" '*.remote*' ;;
          *) set -- "$@" "$a" ;;
        esac; done
      PATH=/usr/bin:/bin; export PATH; exec find "$@" ;;
  sw_vers) say swvers '15.5
' ;;
  pkgutil) mkdir -p "$3/clamav-programs.pkg" "$3/clamav-libraries.pkg"; cp "$SCDL/programs" "$3/clamav-programs.pkg/Payload"; cp "$SCDL/libraries" "$3/clamav-libraries.pkg/Payload" ;;
  cpio) exec tar -xf - ;;
  # tools
  curl) o=""; u=""; while [ "$#" -gt 0 ]; do [ "$1" = -o ] && { o=$2; shift; }; u=$1; shift; done   # the address is last
      [ -f "$SCDL/${u##*/}" ] || exit 22; cp "$SCDL/${u##*/}" "$o" ;;
  freshclam) case $* in *--cvdcertsdir=*) sslsafe && ls "${CVD_CERTS_DIR:?}"/*.crt >/dev/null || exit 1 ;; esac      # (it tests a new database in a process that knows only this)
      for a in "$@"; do case $a in --datadir=*) d=${a#*=} ;; esac; done; echo x >"$d/main.cvd"; echo x >"$d/daily.cvd"; echo 'RAWOUTPUT freshclam' ;;
  clamscan) case $0 in */tools/*) sslsafe || exit 2 ;; esac
      for a in "$@"; do printf 'clamarg %s\n' "$a" >>"$TS_OUT/sc.log"; case $a in --file-list=*) sed 's/^/clamlist /' "${a#*=}" >>"$TS_OUT/sc.log" ;; esac; done
      case $* in --version) echo 'ClamAV 1.4.3/27480/Mon Dec  7 10:00:00 2026' ;; *) say clam 'Scanned files: 12
'; exit "$(say clamrc 0)" ;; esac ;;
  *) exit 0 ;;
esac
exit 0
EOF
  chmod 755 "$SCSTUB/_stub"
  for c in journalctl last log sshd systemctl ufw nft iptables findmnt lsblk ss lsof dpkg-query apt-config apt-cache apt-get needs-restarting docker \
      dscl defaults spctl csrutil fdesetup socketfilterfw launchctl PlistBuddy codesign sfltool profiles security mount df sw_vers pkgutil cpio curl find; do ln -sf _stub "$SCSTUB/$c"; done

  # The stub tools, packed like the real ones.
  t="$WORK/sctools"; mkdir -p "$t/lynis"
  cat >"$t/lynis/lynis" <<'EOF'
#!/bin/sh
echo "lynis $*" >>"$TS_OUT/sc.log"; echo 'RAWOUTPUT lynis'
case " ${SC_HANG:-} " in *" lynis "*) exec sleep 60 ;; esac
while [ "$#" -gt 0 ]; do [ "$1" = --report-file ] && r=$2; [ "$1" = --profile ] && sed 's/^/lynprf /' "$2" >>"$TS_OUT/sc.log"; shift; done
if [ -f "$SCF/lynis" ]; then cat "$SCF/lynis" >>"$r"; else echo 'hardening_index=067' >>"$r"; fi
EOF
  cat >"$t/yr" <<'EOF'
#!/bin/sh
echo "yr $*" >>"$TS_OUT/sc.log"
if [ "$1" = compile ]; then echo compiled >"$4"; exit 0; fi
for a in "$@"; do l=$a; done
if [ -f "$SCF/yara" ]; then case $l in */tmp) cat "$SCF/yara" ;; esac; fi
if [ -f "$SCF/yarahome" ]; then case $l in */home/ada) cat "$SCF/yarahome" ;; esac; fi
[ ! -f "$SCF/yrfail" ] || exit 1
case " $* " in *' --scan-list '*) sed 's/^/yrlist /' "$l" >>"$TS_OUT/sc.log" ;; esac
EOF
  cat >"$t/trivy" <<'EOF'
#!/bin/sh
echo "trivy $*" >>"$TS_OUT/sc.log"
if [ -f "$SCF/trivy" ]; then cat "$SCF/trivy"; else echo os-pkgs; fi
[ ! -f "$SCF/trivyhang" ] || { echo $$ >>"$TS_OUT/sc-hang.pid"; exec sleep 60; }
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
  printf 'x/usr/local/clamav/lib\0y/tmp/tmp_mussels_output/m/ssl\0/usr/local/clamav/etc\0/Users/b/.mussels/cache/work/a.c' >"$u/lib/libclamav.1.dylib"; echo cert >"$u/etc/certs/clamav.crt"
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
    printf 'root:x:0:\nsudo:x:27:ada\n' >"$SCR/etc/group"; printf 'NAME="Ubuntu"\nVERSION_ID="24.04"\nID=ubuntu\n' >"$SCR/etc/os-release"
    printf 'root:*:1:0:99999:7:::\nada:$6$SECRETHASH:1:0:99999:7:::\n' >"$SCR/etc/shadow"
    printf 'root ALL=(ALL:ALL) ALL\n%%sudo ALL=(ALL:ALL) ALL\n' >"$SCR/etc/sudoers"
    printf '/dev/sda1 / ext4 rw 0 0\nproc /proc proc rw 0 0\nnas:/x /mnt/nas nfs rw 0 0\n' >"$SCR/proc/mounts"
    printf 'MemAvailable: 8000000 kB\n' >"$SCR/proc/meminfo"
    printf '#!/bin/sh\n' >"$SCR/usr/bin/unattended-upgrade"; chmod 755 "$SCR/usr/bin/unattended-upgrade"
    printf '#!/bin/sh\n' >"$SCR/usr/bin/job"; chmod 755 "$SCR/usr/bin/job"
    printf '17 * * * * root /usr/bin/job --now\n' >"$SCR/etc/cron.d/job"
    printf '[Service]\nExecStart=/usr/bin/job\n' >"$SCR/usr/lib/systemd/system/job.service"
    chmod 644 "$SCR/etc/cron.d/job" "$SCR/usr/lib/systemd/system/job.service"
    printf '%s.000001 h systemd[1]: Started.\n' "$((SC_T0 - 30 * 86400))" >"$SCF/journal"      # the journal covers the window
    printf '%s.000001 h sshd[9]: Accepted publickey for ada from 192.0.2.7 port 50000 ssh2: ED25519 SHA256:KEYINLOG\n' "$((SC_T0 - 5000))" >>"$SCF/journal"
    : >"$TO/sc-hang.pid"
  }
  # scan ID LEVEL [TOOLS]: one scan (SC_OS, SC_HANG, SC_FAIL, SC_PART, SC_TBL, SC_JCTL, SC_DF, SC_ADOPT, SC_AT,
  # SC_HANGON: hang only with this in the arguments; SC_LIMIT: the run's time limit; SC_ITEM: that of one
  # file of a person), sets RC
  spay() { mkpay "$1" security.scan "\"level\":\"$2\"${3:+,\"tools\":\"$3\"}" 1900000000 "${SC_LIMIT:-1800}"; }
  srun() {
    : >"$TO/sc.log"
    env PATH="$SCBIN:$SCSTUB:$TSTUB:$PATH" TZ=UTC RH_TEST_MODE=1 RH_TEST_ROOT=1 RH_TEST_BOOT_ID=boot1 RH_TEST_OS="${SC_OS:-linux}" RH_TEST_NOW="$SC_AT" \
      RH_TEST_KILL_GRACE=12 RH_TEST_DIR="$TR" RH_TEST_SCAN_ROOT="$SCR" RH_TEST_SCAN_TABLE="${SC_TBL:-$SCT}" RH_TEST_SCAN_PART="${SC_PART:-}" RH_TEST_SCAN_ITEM="${SC_ITEM:-30}" \
      RH_TEST_LOG_SHOW="$SCSTUB/log" RH_TEST_JOURNALCTL="${SC_JCTL:-$SCSTUB/journalctl}" RH_TEST_SYSTEMCTL="$SCSTUB/systemctl" RH_TEST_SOCKETFILTERFW="$SCSTUB/socketfilterfw" \
      RH_TEST_PKG_MGR=apt RH_TEST_REBOOT_REQUIRED="$SCF/reboot" TS_DF="${SC_DF:-50000000}" \
      TS_OUT="$TO" TS_PAY="$TP" TSTUB="$TSTUB" SCROOT="$SCR" SCF="$SCF" SCSTUB="$SCSTUB" SCBIN="$SCBIN" SCDL="$SCDL" SC_HANG="${SC_HANG:-}" SC_HANGON="${SC_HANGON:-}" SC_FAIL="${SC_FAIL:-}" SC_ADOPT="${SC_ADOPT:-}" \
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
    test -s '$R/scan/seen' && ! grep -Evq '^[0-9]+ [a-z0-9.]+ [0-9a-f]{64} [0-9]+\$' '$R/scan/seen'"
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
  tcheck "[$s] security.scan level 2: Lynis takes its scripts from its own folder only" ran '^lynis audit system .*--no-plugins --usecwd --plugindir ./plugins '
  tcheck "[$s] security.scan level 2: no path, no raw tool output" noleak run_sclev201 SECRETNAME RAWOUTPUT passwd
  tcheck "[$s] security.scan level 2: ClamAV never removes, moves or looks for PUA; only the usual places; signatures in a private folder" sh -c "
    l=\$(grep '^clamscan -r' '$TO/sc.log') && ! echo \"\$l\" | grep -Eiq -- '--(remove|move|copy|detect-pua)' && echo \"\$l\" | grep -q 'scroot/home/ada/Downloads' &&
    ! echo \"\$l\" | grep -Eq 'scroot/?( |\$)' && grep -q '^freshclam --config-file=.* --datadir=$R/scan/clamav' '$TO/sc.log' && ! grep -Eq '^(yr|trivy) ' '$TO/sc.log'"
  tcheck "[$s] security.scan level 2: no work files left" sclean run_sclev201
  tcheck "[$s] security.scan level 2: ... and leaves out the tests that start a program in /usr/local or /opt, or take a name or a configuration from there" eval '
    test "$(grep "^lynprf skip-test=" "$TO/sc.log" | sort | tr -d "\n")" = "$(printf "lynprf skip-test=%s\n" DBS-1828 FINT-4315 NAME-4206 PKGS-7332 PKGS-7334 PKGS-7348 PKGS-7378 PKGS-7382 | tr -d "\n")"'
  rm -f "$SCF/clam" "$SCF/clamrc" "$SCF/lynis"; scan run_sclev202 2 "$ALL"
  # order EARLY LATE: clamscan was given EARLY (a place, from its start) before LATE
  order() { sed -n 's/^clamlist //p; s/^clamarg //p' "$TO/sc.log" | awk -v a="$1" -v b="$2" '$0 == a && !x { x = NR } $0 == b && !y { y = NR } END { exit !(x && y && x < y) }'; }
  tcheck "[$s] security.scan: what the ClamAV packages brought is not new next time" shasnt run_sclev202 clamav-freshclam logrotate
  tcheck "[$s] security.scan: ... nothing downloaded or installed twice" notran '^(curl|apt-get) '
  tcheck "[$s] security.scan: clean tools: malware and harden ok, no detections" shas run_sclev202 '"a":"malware","s":"ok"' '"a":"harden","s":"ok"' '{"t":"end","f":0,"capped":false,"lynis_index":67,"files":12}'
  echo 'echo tampered' >>"$R/tools/lynis-3.1.7/lynis/lynis"; scan run_sclev203 2 lynis
  tcheck "[$s] security.scan: a changed tool is not run, but downloaded again" sh -c "
    grep -q 'not as it was installed' '$TO/result-run_sclev203.out' && grep -q '^curl .*lynis-3.1.7' '$TO/sc.log' && ! grep -q tampered '$R/tools/lynis-3.1.7/lynis/lynis'"
  f="$R/tools/lynis-3.1.7/.rh-sums"; sed 's/^[0-9]*://' "$f" >"$TO/sums"; cat "$TO/sums" >"$f"; scan run_sclev207 2 lynis
  tcheck "[$s] security.scan: a tool that an earlier client unpacked in another way is installed again" eval 'ran "^curl .*lynis-3.1.7" && cov run_sclev207 harden ok && grep -q "^[0-9][0-9]*:" "$f"'
  scan run_sclev208 2 lynis
  tcheck "[$s] security.scan: ... once" eval 'notran "^curl " && cov run_sclev208 harden ok'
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
  sc_root; printf '/tmp/e: Eicar-Signature FOUND\n/tmp/e: Eicar-Signature FOUND\n/tmp/f: Eicar-Signature FOUND\nScanned files: 3\n' >"$SCF/clam"; echo 1 >"$SCF/clamrc"
  mkdir -p "$SCR/home/ada/Downloads"; scan run_sclev310 3 clamav; rm -f "$SCF/clam" "$SCF/clamrc"
  tcheck "[$s] security.scan level 3: the likely places are scanned before the whole disk" eval 'order "$SCR/home/ada/Downloads" "$SCR/" || order "$SCR/home/ada/Downloads" "$SCR"'
  tcheck "[$s] security.scan level 3: ... and a file found in both counts once" shas run_sclev310 '"sub":"clamav|Eicar-Signature|unknown","n":2'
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
    grep '^clamscan -r' '$TO/sc.log' | grep -q 'scroot/' && grep '^clamscan -r' '$TO/sc.log' | grep -Fq -- '/mnt/nas(/|' && ! grep '^clamscan -r' '$TO/sc.log' | grep -Eq ' $SCR/mnt/nas( |\$)'"
  tcheck "[$s] security.scan level 3: ... and said so: mounts_skipped" cov run_sclev301 malware partial mounts_skipped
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
  for x in "$R/tools" "$R/scan" "$R/tools/yara-1.25.0" "$R/tasks/runs/run_sclev301/work/scan"; do tcheck "[$s] security.scan: ClamAV leaves out ${x#"$TR"}" sown "$x"; done
  for x in "$R/tasks" "$R/tasks/runs/run_sclev301/work" "$R" "$R/tools-x" "$R/toolsx/y" "$R/scan2" "$R/tasks/tools" "/home$R/tools" "$SCR/opt/tools"; do
    if sown "$x"; then tfail "[$s] security.scan: ClamAV leaves out ${x#"$TR"}"; else tpass "[$s] security.scan: ClamAV does read ${x#"$TR"}"; fi
  done
  tcheck "[$s] security.scan: YARA leaves out the same folders, not the whole of <dir>" sh -c "
    grep '^yr scan' '$TO/sc.log' | grep -Fq -- '--exclude $R/tools --exclude $R/scan --exclude $R/tasks/runs/run_sclev301/work/scan ' && ! grep '^yr scan' '$TO/sc.log' | grep -Fq -- '--exclude $R '"
  tcheck "[$s] security.scan: only compiled YARA rules are kept (ClamAV takes their source for malware)" sh -c "
    test -s '$R/tools/yara-1.25.0/rules' && ! find '$R' -name '*.yar' | grep -q ."
  chmod 777 "$R"; scan run_scown001 3 "$ALL"; chmod 700 "$R"
  tcheck "[$s] security.scan: a folder others can change is not left out" sh -c "
    grep -q '^clamscan -r' '$TO/sc.log' && grep -q '^yr scan' '$TO/sc.log' && ! grep -E '^(clamscan -r|yr scan)' '$TO/sc.log' | grep -Eq 'exclude(-dir=\^| )$R/(tools|scan)'"
  printf 'lang-pkgs\n' >"$SCF/trivy"; rm -f "$SCF/yara"; scan run_sclev302 3 trivy
  tcheck "[$s] security.scan level 3: Trivy supports the system but lists no packages: failed, never ok" cov run_sclev302 vuln unavailable failed
  for x in 'not on the EOL list' 'no longer supported by the distribution'; do
    printf '2026-12-31T10:00:00Z\tWARN\tThis OS version is %s\tfamily="ubuntu"\nos-pkgs\nV HIGH CVE-2026-0005 bash 5\n' "$x" >"$SCF/trivy"; scan run_sclev303 3 trivy
    tcheck "[$s] security.scan level 3: a release that is $x: a gap, and what was found is kept" shas run_sclev303 '"a":"vuln","s":"partial","r":"unsupported_os"' 'CVE-2026-0005'
    tcheck "[$s] security.scan level 3: ... Trivy's log is not printed" noleak run_sclev303 WARN 'OS version'
  done
  printf 'Z\tWARN\tNo OS package is detected. Make sure\nos-pkgs\n' >"$SCF/trivy"; scan run_sclev308 3 trivy
  tcheck "[$s] security.scan level 3: Trivy finds no packages at all: failed, never ok" cov run_sclev308 vuln unavailable failed
  printf 'Z\tWARN\t[dpkg] Parse error\tfile_path="x"\nos-pkgs\n' >"$SCF/trivy"; scan run_sclev309 3 trivy
  tcheck "[$s] security.scan level 3: Trivy cannot read the whole package list: a gap" cov run_sclev309 vuln partial failed
  rm -rf "$SCF/trivy" "$R/tools"
  while IFS='|' read -r x y; do      # what os-release says|the answer
    printf '%b' "$x" >"$SCR/etc/os-release"; scan run_sclev304 3 "$y"
    tcheck "[$s] security.scan level 3: os-release with $(printf %s "$x" | sed 's/[\]n/ /g')(tools: ${y:-none}): skipped, no download" cov run_sclev304 vuln skipped unsupported_os
    tcheck "[$s] security.scan level 3: ... nothing was downloaded or run" sh -c "! grep -Eq '^(curl|trivy) ' '$TO/sc.log'"
  done <<'EOF'
ID=fedora\n|trivy
ID_LIKE=ubuntu\nID="linuxmint"\n|trivy
NAME="CentOS Stream"\nID="centos"\n|trivy
ID=fedora\n|
EOF
  printf 'NAME=x\n' >"$SCR/etc/os-release"; echo lang-pkgs >"$SCF/trivy"; scan run_sclev305 3 trivy
  tcheck "[$s] security.scan level 3: no ID, and Trivy does not know the system: failed" cov run_sclev305 vuln unavailable failed
  echo os-pkgs >"$SCF/trivy"; rm -f "$SCR/etc/os-release"; scan run_sclev306 3 trivy
  tcheck "[$s] security.scan level 3: no os-release, but Trivy knows the system: ok" cov run_sclev306 vuln ok
  printf "ID='ubuntu'\n" >"$SCR/etc/os-release"; rm -rf "$R/tools"; SC_FAIL=curl; scan run_sclev307 3 trivy; unset SC_FAIL
  tcheck "[$s] security.scan level 3: Trivy cannot be downloaded: download_failed" cov run_sclev307 vuln unavailable download_failed

  # -- what an ordinary user must not be able to hide (each cut, skip and limit is a gap) -------------
  many() { i=0; while [ "$i" -lt "$1" ]; do printf "$2" "$i" "$i"; i=$((i + 1)); done; }      # N FORMAT
  # (ada's keys cannot be read at the first scan: that must not make everything of a later account known)
  sc_root; : >"$SCR/home/ada/.ssh/authorized_keys"; chmod 000 "$SCR/home/ada/.ssh/authorized_keys"; scan run_schide01 1; chmod 600 "$SCR/home/ada/.ssh/authorized_keys"
  tcheck "[$s] security.scan: authorized_keys that cannot be read: unreadable" cov run_schide01 persist partial unreadable
  mkdir -p "$SCR/home/new/.ssh"; printf 'new:x:1003:1003::/home/new:/bin/sh\n' >>"$SCR/etc/passwd"; printf 'ssh-ed25519 %s\n' "$k1" >"$SCR/home/new/.ssh/authorized_keys"; chmod 000 "$SCR/home/ada/.ssh/authorized_keys"; scan run_schide13 1; chmod 600 "$SCR/home/ada/.ssh/authorized_keys"
  tcheck "[$s] security.scan: ... a later account's key is new all the same" shas run_schide13 "\"new: ssh-ed25519 SHA256:$kfp\""
  : >"$SCR/home/ada/.ssh/authorized_keys"; scan run_schide14 1
  # A decoy key inside a quoted option, a key with white space in it, CRLF, a line that is no key
  pk() { printf "\\000\\000\\000\\013ssh-ed25519\\000\\000\\000\\040$1" | tb64; }
  pf() { printf "\\000\\000\\000\\013ssh-ed25519\\000\\000\\000\\040$1" | openssl dgst -sha256 -binary | tb64 | tr -d '='; }
  ka=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa; kb=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb; kc=cccccccccccccccccccccccccccccccc; kd=dddddddddddddddddddddddddddddddd; ke=eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee
  { printf 'environment="A=\\\\" ssh-ed25519 %s x" ssh-ed25519 %s\n' "$(pk $kd)" "$(pk $ka)"
    printf 'ssh-ed25519 %s\f%s\n' "$(pk $kb | cut -c 1-20)" "$(pk $kb | cut -c 21-)"; printf 'ssh-ed25519 %s\r\n' "$(pk $kc)"; printf '\r\n# x\n'; } >"$SCR/home/ada/.ssh/authorized_keys"
  scan run_schide02 1
  tcheck "[$s] security.scan: authorized_keys as sshd reads it: the real key behind a decoy, a form feed in a key, CRLF" shas run_schide02 "SHA256:$(pf $ka)\"" "SHA256:$(pf $kb)\"" "SHA256:$(pf $kc)\"" '"a":"persist","s":"ok"'
  tcheck "[$s] security.scan: ... the decoy is not reported" shasnt run_schide02 "$(pf $kd)"
  { printf 'this is no key SECRETLINE\n'; printf 'ssh-ed25519 %s\n' "$(pk $ke)"; } >>"$SCR/home/ada/.ssh/authorized_keys"; scan run_schide03 1
  tcheck "[$s] security.scan: ... a line that is no key is a gap, and hides none" shas run_schide03 "SHA256:$(pf $ke)\"" '"a":"persist","s":"partial","r":"unreadable"'
  tcheck "[$s] security.scan: ... and is not printed" noleak run_schide03 SECRETLINE
  { head -c 1100000 /dev/zero | tr '\000' '#'; printf '\nssh-ed25519 %s\n' "$(pk $ka)"; } >"$SCR/home/ada/.ssh/authorized_keys"; scan run_schide04 1
  tcheck "[$s] security.scan: authorized_keys over 1 MiB: too_many, not ok" cov run_schide04 persist partial too_many
  printf 'restrict,command="x" ssh-ed25519 %s\n' "$(pk $ka)" >"$SCR/home/ada/.ssh/authorized_keys"; rm -f "$R/scan/seen"; scan run_schide10 1
  printf 'ssh-ed25519 %s\n' "$(pk $ka)" >"$SCR/home/ada/.ssh/authorized_keys"; scan run_schide11 1
  tcheck "[$s] security.scan: a known key that lost its restriction is new" shas run_schide11 "SHA256:$(pf $ka)\""
  rm -f "$SCR/home/ada/.ssh/authorized_keys"
  # sshd -T cannot run: the files named in its settings are read all the same
  mkdir -p "$SCR/etc/ssh" "$SCR/etc/keys"; printf 'authorizedKeysFile=/etc/keys/%%u\n' >"$SCR/etc/ssh/sshd_config"; printf 'ssh-ed25519 %s\n' "$(pk $kb)" >"$SCR/etc/keys/ada"; SC_FAIL=sshd; scan run_schide15 1; unset SC_FAIL
  tcheck "[$s] security.scan: keys where sshd_config says, when sshd itself cannot be asked" shas run_schide15 "\"ada: ssh-ed25519 SHA256:$(pf $kb)\""
  rm -rf "$SCR/etc/ssh" "$SCR/etc/keys"
  # Somebody who came after the first scan: their keys are new too
  printf 'eve:x:1001:1001::/home/eve:/bin/sh\n' >>"$SCR/etc/passwd"; mkdir -p "$SCR/home/eve/.ssh"; printf 'ssh-ed25519 %s\n' "$(pk $kd)" >"$SCR/home/eve/.ssh/authorized_keys"; scan run_schide05 1
  tcheck "[$s] security.scan: a key of a person who was not there at the first scan is new" shas run_schide05 "\"eve: ssh-ed25519 SHA256:$(pf $kd)\""
  # Programs by other names of a temporary folder, behind a link, in a folder of somebody else
  ln -s /tmp "$SCR/opt/lib"; ln -s ../tmp/y "$SCR/opt/prog"; mkdir -p "$SCR/opt/open"; chmod 777 "$SCR/opt/open"; mkdir "$SCR/opt/open/in"; chmod 755 "$SCR/opt/open/in"; cp "$SCR/usr/bin/job" "$SCR/opt/open/in/z"
  cj() { printf '* * * * * root %s\n' "$2" >"$SCR/etc/cron.d/$1"; }
  cj p1 //tmp/x; cj p2 /usr/../tmp/x; cj p3 /opt/lib/x; cj p4 /opt/prog; cj p5 /opt/open/in/z; cj p6 /usr/bin/../bin/job; cj p7 /nowhere/../tmp/./x
  printf '[Service]\nExecStart=\\\n /tmp/c\n' >"$SCR/etc/systemd/system/cont.service"
  scan run_schide06 1
  tcheck "[$s] security.scan: a temporary folder by another name: //, .., links, a folder above it others can write, a continued line" shas run_schide06 '"persist.temp_path","sub":"/etc/cron.d/p1"' '"persist.temp_path","sub":"/etc/cron.d/p2"' \
    '"persist.temp_path","sub":"/etc/cron.d/p3"' '"persist.temp_path","sub":"/etc/cron.d/p4"' '"persist.temp_path","sub":"/etc/cron.d/p5"' '"persist.temp_path","sub":"/etc/cron.d/p7"' '"persist.temp_path","sub":"/etc/systemd/system/cont.service"'
  tcheck "[$s] security.scan: ... a normal folder written with .. is fine" shasnt run_schide06 '"persist.temp_path","sub":"/etc/cron.d/p6"'
  # A shell, env or sudo in front, SHELL= in a crontab, systemd's names for temporary folders, a comment inside a command
  sc_root; scan run_schidf00 1
  cj q1 'sh -c "exec /tmp/x"'; cj q2 'env A=1 /tmp/x'; cj q3 'sudo -u bob /tmp/x'; cj q4 'timeout -k 5 10s nice -n 5 /tmp/x'; printf 'SHELL="/tmp/sh"\n* * * * * root true\n' >"$SCR/etc/cron.d/q5"
  cj n1 '/usr/bin/job --log /tmp/x'; cj n2 'sudo ls /tmp/x'; cj n3 '/usr/bin/env python3 /usr/bin/job /tmp/x'
  printf '[Service]\nExecStart=%%T/x\n' >"$SCR/etc/systemd/system/t1.service"; printf '[Service]\nExecStart=\\\n# a comment\n %%V/x\n' >"$SCR/etc/systemd/system/t2.service"; printf '[Service]\nExecStart=%%t/x\n' >"$SCR/etc/systemd/system/n4.service"
  mkdir -p "$SCR/home/ada/.config/systemd/user"; printf '[Service]\nExecStart=%%t/x\n' >"$SCR/home/ada/.config/systemd/user/t3.service"; chmod -R go-w "$SCR/etc" "$SCR/home"
  scan run_schidf01 1
  tcheck "[$s] security.scan: temp_path behind sh -c exec, env, sudo -u, timeout and nice, and as SHELL= of a crontab" shas run_schidf01 '"persist.temp_path","sub":"/etc/cron.d/q1"' '"persist.temp_path","sub":"/etc/cron.d/q2"' \
    '"persist.temp_path","sub":"/etc/cron.d/q3"' '"persist.temp_path","sub":"/etc/cron.d/q4"' '"persist.temp_path","sub":"/etc/cron.d/q5"'
  tcheck "[$s] security.scan: ... as %T, %V behind a comment, and %t of a person's unit" shas run_schidf01 '"persist.temp_path","sub":"/etc/systemd/system/t1.service"' '"persist.temp_path","sub":"/etc/systemd/system/t2.service"' '"persist.temp_path","sub":"/home/ada/.config/systemd/user/t3.service"'
  tcheck "[$s] security.scan: ... but not a temporary file as an argument" shasnt run_schidf01 '"persist.temp_path","sub":"/etc/cron.d/n' '"persist.temp_path","sub":"/etc/systemd/system/n'
  # Places where something starts by itself
  sc_root; printf 'x1:x:998:998::/:\n' >>"$SCR/etc/passwd"; rm -f "$SCF/sshd"; scan run_schidf02 1
  mkdir -p "$SCR/var/spool/cron/tabs" "$SCR/home/ada/.config/environment.d" "$SCR/home/ada/.config/autostart" "$SCR/run/user/1000/systemd/user" "$SCR/etc/systemd/system-generators" "$SCR/usr/lib/systemd/system/job.service.d" "$SCR/etc/periodic/daily" "$SCR/etc/ssh" "$SCR/etc/keys"
  echo '* * * * * /tmp/x' >"$SCR/var/spool/cron/tabs/ada"; echo 'A=b' >"$SCR/home/ada/.config/environment.d/a.conf"; echo '[x]' >"$SCR/home/ada/.config/autostart/.dot.desktop"; echo '[x]' >"$SCR/run/user/1000/systemd/user/r.service"
  echo x >"$SCR/etc/systemd/system-generators/gen"; printf '[Socket]\nExecStartPre=/tmp/x\n' >"$SCR/etc/systemd/system/s.socket"; echo '[x]' >"$SCR/usr/lib/systemd/system/job.service.d/d.conf"; echo x >"$SCR/etc/periodic/daily/p"
  printf 'ssh-ed25519 %s\n' "$(pk $ka)" >"$SCR/etc/keys/x1"; printf 'ssh-ed25519 %s\n' "$(pk $kb)" >"$SCR/etc/keys/ca"; printf 'y1:x:997:997::/:\n' >>"$SCR/etc/passwd"
  printf 'AuthorizedKeysCommand /tmp/keys %%u SECRETARG\nTrustedUserCAKeys /etc/keys/ca\nMatch User x1\n  AuthorizedKeysFile "/etc/keys/%%u"\n  PasswordAuthentication yes\n' >"$SCR/etc/ssh/sshd_config"
  mkdir -p "$SCR/proc/55"; echo sshd >"$SCR/proc/55/comm"; chmod -R go-w "$SCR/etc" "$SCR/home" "$SCR/var" "$SCR/run" "$SCR/usr"
  scan run_schidf03 1
  tcheck "[$s] security.scan: new: SUSE's crontabs, environment.d, a hidden desktop entry, units in /run/user, a generator, a socket, a package's drop-in, /etc/periodic" shas run_schidf03 '"sub":"/var/spool/cron/tabs/ada"' '"sub":"/home/ada/.config/environment.d/a.conf"' \
    '"sub":"/home/ada/.config/autostart/.dot.desktop"' '"sub":"/run/user/1000/systemd/user/r.service"' '"sub":"/etc/systemd/system-generators/gen"' '"sub":"s.socket"' '"sub":"job.service.d/d.conf"' '"sub":"/etc/periodic/daily/p"'
  tcheck "[$s] security.scan: ... and what they start" shas run_schidf03 '"persist.temp_path","sub":"/var/spool/cron/tabs/ada"' '"persist.temp_path","sub":"/etc/systemd/system/s.socket"'
  tcheck "[$s] security.scan: keys a Match block names, of an account without a home; a certificate authority; AuthorizedKeysCommand, without its arguments" shas run_schidf03 "\"x1: ssh-ed25519 SHA256:$(pf $ka)\"" \
    "\"any user (certificate authority): ssh-ed25519 SHA256:$(pf $kb)\"" '"persist.new_startup","sub":"AuthorizedKeysCommand /tmp/keys"' '"persist.temp_path","sub":"AuthorizedKeysCommand /tmp/keys"'
  tcheck "[$s] security.scan: ... passwords a Match block allows; an account with an empty shell, which is /bin/sh" shas run_schidf03 '"config.ssh_password_login"' '"account.new_user","sub":"y1"'
  tcheck "[$s] security.scan: ... no argument is printed" noleak run_schidf03 SECRETARG
  # A folder that cannot be read is a gap, and what was in it at the first scan is new when it is first read
  sc_root; mkdir -p "$SCR/home/ada/.config/autostart"; echo '[x]' >"$SCR/home/ada/.config/autostart/first.desktop"; printf 'ssh-ed25519 %s\n' "$(pk $ka)" >"$SCR/home/ada/.ssh/authorized_keys"
  chmod 000 "$SCR/home/ada/.config"; scan run_schidf04 1; chmod 755 "$SCR/home/ada/.config"
  tcheck "[$s] security.scan: a folder of startup items that cannot be read: unreadable" cov run_schidf04 persist partial unreadable
  scan run_schidf05 1
  tcheck "[$s] security.scan: ... its items are new when they are first read, the key read before is not" shas run_schidf05 '"persist.new_startup","sub":"/home/ada/.config/autostart/first.desktop"' '"a":"persist","s":"ok"'
  tcheck "[$s] security.scan: ..." shasnt run_schidf05 persist.new_ssh_key
  rm -f "$R/scan/seen"; chmod 000 "$SCR/home/ada/.ssh"; scan run_schidf06 1; scan run_schidf07 1; chmod 755 "$SCR/home/ada/.ssh"
  tcheck "[$s] security.scan: .ssh that cannot be read: unreadable, in each scan until it can" eval 'cov run_schidf06 persist partial unreadable && cov run_schidf07 persist partial unreadable'
  scan run_schidf08 1
  tcheck "[$s] security.scan: ... then its keys are new" shas run_schidf08 "\"ada: ssh-ed25519 SHA256:$(pf $ka)\"" '"a":"persist","s":"ok"'
  chmod 000 "$SCR/home/ada"; scan run_schidf09 1; chmod 755 "$SCR/home/ada"
  tcheck "[$s] security.scan: a home that cannot be read: unreadable" cov run_schidf09 persist partial unreadable
  # One person's crontab with 600 programs in a deep folder that exists: root's and the next person's are looked at all the same
  sc_root; printf 'eve:x:1001:1001::/home/eve:/bin/sh\n' >>"$SCR/etc/passwd"; mkdir -p "$SCR/var/spool/cron/crontabs" "$SCR/home/eve"; scan run_schidg01 1
  dp=$(awk 'BEGIN { for (j = 0; j < 250; j++) printf "/d" }'); mkdir -p "$SCR/home/ada$dp"
  awk -v d="$dp" 'BEGIN { for (i = 0; i < 600; i++) print "* * * * * /home/ada" d "/" i }' >"$SCR/var/spool/cron/crontabs/ada"
  for x in root eve; do echo '* * * * * /tmp/x' >"$SCR/var/spool/cron/crontabs/$x"; done; echo '[x]' >"$SCR/etc/systemd/system/late.service"
  t0=$(date +%s); SC_PART=25; scan run_schidg02 1; unset SC_PART; t1=$(date +%s)
  tcheck "[$s] security.scan: one person's crontab with 600 programs in a deep folder: root's and the next person's program and the system's items are there (done in $((t1 - t0))s)" shas run_schidg02 \
    '"persist.temp_path","sub":"/var/spool/cron/crontabs/root"' '"persist.temp_path","sub":"/var/spool/cron/crontabs/eve"' '"sub":"late.service"' '"sub":"/var/spool/cron/crontabs/ada"'
  # (which limit comes first depends on the computer: 500 programs, or this person's share of the time)
  tcheck "[$s] security.scan: ... and the cut is said" eval 'cov run_schidg02 persist partial too_many || cov run_schidg02 persist partial timeout'
  # A person who fills the report: room for the others, and for the worst settings
  i=0; while [ "$i" -lt 90 ]; do printf 'ssh-ed25519 %s\n' "$(printf '\000\000\000\013ssh-ed25519\000\000\000\040%032d' "$i" | tb64)"; i=$((i + 1)); done >"$SCR/home/ada/.ssh/authorized_keys"
  mkdir -p "$SCR/home/ada/.config/autostart" "$SCR/home/eve/.config/autostart" "$SCR/home/eve/.ssh"; i=0; while [ "$i" -lt 90 ]; do printf '[x]\nExec=/tmp/x\n' >"$SCR/home/ada/.config/autostart/f$i.desktop"; i=$((i + 1)); done
  printf '[x]\nExec=/tmp/x\n' >"$SCR/home/eve/.config/autostart/e.desktop"; printf 'ssh-ed25519 %s\n' "$(pk $kb)" >"$SCR/home/eve/.ssh/authorized_keys"; chmod 666 "$SCR/etc/cron.d/job"; scan run_schidg03 1; chmod 644 "$SCR/etc/cron.d/job"
  tcheck "[$s] security.scan: one person fills the report: the next one's key and program, the system's unit and a critical setting are in it" shas run_schidg03 '"persist.temp_path","sub":"/home/eve/.config/autostart/e.desktop"' \
    "\"eve: ssh-ed25519 SHA256:$(pf $kb)\"" '"sub":"late.service"' '"config.writable_root_file","sub":"/etc/cron.d/job"' '"capped":true'
  # Somebody fills a folder: the others' items still count, and the cut is said
  sc_root; printf 'eve:x:1001:1001::/home/eve:/bin/sh\n' >>"$SCR/etc/passwd"; mkdir -p "$SCR/home/ada/.config/autostart" "$SCR/home/eve/.config/autostart"; scan run_scfull01 1
  i=0; while [ "$i" -lt 160 ]; do echo "$i" >"$SCR/home/ada/.config/autostart/f$i.desktop"; i=$((i + 1)); done; echo '[x]' >"$SCR/home/eve/.config/autostart/late.desktop"; echo '[x]' >"$SCR/etc/systemd/system/late.service"
  scan run_scfull02 1
  tcheck "[$s] security.scan: one person's 160 startup items: too_many" cov run_scfull02 persist partial too_many
  sed -n 's/^.*"sub":"\([^"]*\)".*/\1/p' "$TO/result-run_scfull02.out" >"$TO/subs"
  awk -v n="$SC_AT" '$2 == "home.1000" { k++ } $2 == "home.1001" && $1 == n { e++ } $2 == "service" && $1 == n { s++ } END { exit !(k == 150 && e == 1 && s == 1) }' "$R/scan/seen"; rc=$?
  tcheck "[$s] security.scan: ... 150 of them on the list, and the next person's and the system's new ones too" test "$rc" = 0
  tcheck "[$s] security.scan: ... a check of which only 60 are reported: capped" shas run_scfull02 '"capped":true' '"sub":"late.service"'
  # A full list: what is new and does not fit is reported, each time; what is gone makes room
  awk 'BEGIN { for (i = 0; i < 300; i++) printf "0 cron %064d '"$SC_AT"'\n", i + 1 }' >>"$R/scan/seen"; echo '* * * * * root /usr/bin/job' >"$SCR/etc/cron.d/extra"; rm -rf "$SCR/home/ada/.config"
  SC_AT=$((SC_T0 - 10)); scan run_scfull03 1; scan run_scfull04 1; SC_AT=$SC_T0
  tcheck "[$s] security.scan: a full list: the new item is a finding, in the next scan too, and the area list_full" sh -c "
    for i in 3 4; do o='$TO/result-run_scfull0'\$i.out; grep -q 'persist.new_task\",\"sub\":\"/etc/cron.d/extra' \"\$o\" && grep -q '\"a\":\"persist\",\"s\":\"partial\",\"r\":\"list_full\"' \"\$o\" || exit 1; done"
  SC_AT=$((SC_T0 + 100)); scan run_scfull05 1; SC_AT=$SC_T0
  tcheck "[$s] security.scan: ... items nobody saw any more make room, those of another kind do not" sh -c "
    grep -q '\"a\":\"persist\",\"s\":\"ok\"' '$TO/result-run_scfull05.out' && test \$(grep -c ' cron ' '$R/scan/seen') = 300 && test \$(grep -c ' home.1000 ' '$R/scan/seen') = 150"
  # A person whose things take too long: what the system and the others have is kept, and nothing of theirs is taken as known
  sc_root; printf 'eve:x:1001:1001::/home/eve:/bin/sh\n' >>"$SCR/etc/passwd"; mkdir -p "$SCR/home/eve/.config/autostart" "$SCR/home/ada/.ssh"; scan run_sctmo01 1
  i=0; while [ "$i" -lt 150 ]; do printf 'ssh-ed25519 %s\n' "$(printf '\000\000\000\013ssh-ed25519\000\000\000\040%032d' "$i" | tb64)"; i=$((i + 1)); done >"$TR/keys"; i=0; : >"$SCR/home/ada/.ssh/authorized_keys"
  while [ "$i" -lt 2 ]; do cat "$TR/keys" >>"$SCR/home/ada/.ssh/authorized_keys"; i=$((i + 1)); done
  echo '[x]' >"$SCR/etc/systemd/system/late.service"; printf '* * * * * root /tmp/evil\n' >"$SCR/etc/cron.d/late"; rm -f "$SCR/home/ada/.ssh/authorized_keys"; mkfifo "$SCR/home/ada/.ssh/pipe"; ln -s "$SCR/home/ada/.ssh/pipe" "$SCR/home/ada/.ssh/authorized_keys"
  scan run_sctmo02 1
  tcheck "[$s] security.scan: a pipe in place of authorized_keys does not hold the scan up" shas run_sctmo02 '"sub":"late.service"' '"a":"persist","s":"ok"'
  # Setuid: root's own program is found behind 600 of somebody else's (here all are this account's: the cut is what counts)
  sc_root; printf '/dev/sda1 / ext4 rw 0 0\n/dev/sdb1 /media/My\\040Disk vfat rw 0 0\n/dev/sdc1 /media/a\\012b vfat rw 0 0\n' >"$SCR/proc/mounts"; mkdir -p "$SCR/media/My Disk"; cp "$SCR/usr/bin/job" "$SCR/media/My Disk/su"; chmod 4755 "$SCR/media/My Disk/su"
  scan run_scsuid01 1
  tcheck "[$s] security.scan: setuid on a disk whose name has a blank" shas run_scsuid01 '"config.setuid_unusual","sub":"/media/My Disk/su"'
  tcheck "[$s] security.scan: ... a mount point with a newline in its name: odd_mount" cov run_scsuid01 config partial odd_mount
  # odd_mount limits one check only, so any other reason of the area comes before it (and ss fails after sudoers, before the mounts)
  SC_FAIL=ss; scan run_scsuid02 1; unset SC_FAIL
  tcheck "[$s] security.scan: ... with a real gap too, that one is sent" cov run_scsuid02 config partial unreadable

  # needs-restarting: 1 is a yes, anything above it no answer
  sc_root; echo 1 >"$SCF/nrrc"; scan run_scnrr01 1; echo 2 >"$SCF/nrrc"; scan run_scnrr02 1
  tcheck "[$s] security.scan: needs-restarting says yes" shas run_scnrr01 '"config.reboot_required"' '"a":"config","s":"ok"'
  tcheck "[$s] security.scan: needs-restarting fails: a gap" cov run_scnrr02 config partial unreadable

  # A file name that is a pattern to the package manager; 600 setuid programs, root's behind them
  sc_root; cp "$SCR/usr/bin/job" "$SCR/opt/pass*"; chmod 4755 "$SCR/opt/pass*"; i=0; while [ "$i" -lt 600 ]; do : >"$SCR/opt/s$i"; i=$((i + 1)); done; chmod 4755 "$SCR"/opt/s*
  scan run_scsuid03 1
  tcheck "[$s] security.scan: 600 setuid programs: too_many" cov run_scsuid03 config partial too_many
  rm -f "$SCR"/opt/s*; scan run_scsuid04 1
  tcheck "[$s] security.scan: a setuid program named like a pattern is not taken for a package's" shas run_scsuid04 '"config.setuid_unusual","sub":"/opt/pass*"'
  # Single functions of the runner, without a run
  mkdir -p "$TR/fn"; sed '/^main "\$@"$/d' "$R/remotehound-tasks" >"$TR/fn/lib.sh"
  fn() { env PATH="$SCSTUB:$PATH" RH_TEST_MODE=1 RH_DIR="$TR/fn" $(shcmd "$s") -c '. "$1"; SW="$DIR"; D="$DIR"; mkdir -p "$D/work"; PR=""; SC_ENV=""; SC_NICE=""; SC_WHO=""; SC_D=""; SC_ROOT=0; INV_ERR=""; PCUT=""; OS=linux; SC_DL=""; SC_OK=""; SC_CUR=""; SC_PEND=$(($(date +%s) + 100)); '"$1" fn "$TR/fn/lib.sh" 2>/dev/null; }
  tcheck "[$s] security.scan: root's setuid program is found behind 600 of somebody else's, and the cut is said" sh -c "test \"\$1\" = '501 Ryes X'" rh \
    "$(fn '{ i=0; while [ $i -lt 600 ]; do printf "/home/ada/s%s\000" $i; i=$((i + 1)); done; printf "R/opt/x\000"; } | sc_suidf >"$DIR/o"; echo "$(wc -l <"$DIR/o" | tr -d " ") $(sed -n "s/^R.*/Ryes/p" "$DIR/o") $(grep -x X "$DIR/o")"' | sed 's/^502 /501 /')"
  tcheck "[$s] security.scan: a filter that has to be stopped is a failure" test "$(fn 'slow() { cat >/dev/null; sleep 30; }; sc_run 60 "$DIR/o" slow echo x; echo "$SC_RC"')" = 125
  t0=$(date +%s); fr=$(fn ': >"$DIR/m.off"; (sc_watch 30 999999999 "$DIR/m"); echo over'); rm -f "$TR/fn/m.off"
  tcheck "[$s] security.scan: a time limit that was called off before it could hear it does not wait" test "$fr $(($(date +%s) - t0 < 10))" = "over 1"
  # (the watcher's first instructions are where a TERM gets lost: a lost one waits for the limit and leaves the mark)
  fr=$(fn 'i=0; l=0; while [ "$i" -lt 300 ]; do sc_watch 2 999999999 "$DIR/r" </dev/null >/dev/null 2>&1 & sc_unwatch "$!" "$DIR/r"; if [ -e "$DIR/r" ]; then l=$((l + 1)); rm -f "$DIR/r"; fi; i=$((i + 1)); done; echo "$i $l"')
  tcheck "[$s] security.scan: 300 time limits called off at once: none waits ($fr)" test "$fr" = "300 0"
  tcheck "[$s] security.scan: a command that prints without end is stopped" test "$(fn 'PMAX=1048576; probe 20 x cat /dev/zero; echo "$((PRC != 0)) $PCUT $(wc -c <"$PO" | tr -d " ")"')" = "1 1 1048576"
  # A program that ignores TERM does not outlive its limit; with "left", marks of an earlier run are there, which change nothing
  printf '#!/bin/sh\necho $$ >"$1"\ntrap "" TERM\ni=0; while [ $i -lt 20 ]; do sleep 1; echo >>"$1.n"; i=$((i + 1)); done\n' >"$TR/fn/deaf"; printf '#!/bin/sh\ntrap "sleep 1; exit 1" TERM\n"$1/deaf" "$1/pid" &\nwait\n' >"$TR/fn/around"; chmod 755 "$TR/fn/deaf" "$TR/fn/around"
  for x in probe sc_run sc_lim sc_part lg_read 'probe left' 'sc_run left' 'sc_lim left' 'sc_part left' 'lg_read left'; do
    fr=$(fn 'w="$DIR/work"; rm -f "$DIR/pid"; : >"$DIR/pid.n"; for m in "$w/probe.to" "$w/lg.to" "$DIR/to" "$DIR/pto" "$DIR/lto"; do rm -f "$m.off"; case "'"$x"'" in *left) : >"$m.off" ;; esac; done; SC_END=$SC_PEND; LG_TIME=2; LG_MAX=5; LG_RAW="$w/raw"; PRC=""
      hang() { trap "sleep 1; exit 1" TERM; "$DIR/deaf" "$DIR/pid" & wait; }      # the shell around it ends first
      case '"${x% left}"' in probe) probe 2 x hang; r=$INV_ERR ;; sc_run) sc_run 2 "$DIR/o" cat "$DIR/around" "$DIR"; r=$SC_TO ;;
        sc_lim) : >"$DIR/cov"; sc_lim 2 hang; r=$(cat "$DIR/cov") ;; sc_part) : >"$DIR/cover"; sc_part x 2 hang; r=$(cat "$DIR/cover") ;; lg_read) lg_read hang; r=$LG_TO ;; esac
      sleep 1; cp "$DIR/pid.n" "$DIR/n"; sleep 2; if cmp "$DIR/pid.n" "$DIR/n" >&2; then echo "gone $r"; else echo "alive $r"; kill -s KILL "$(cat "$DIR/pid")"; fi')
    case ${x% left} in probe) y=x_timeout ;; sc_lim) y='partial timeout' ;; sc_part) y='x partial timeout' ;; *) y=1 ;; esac
    tcheck "[$s] security.scan: $x: a program that ignores TERM is killed at the limit ($fr)" test "$fr" = "gone $y"
  done
  # Programs: behind su and a redirection; a folder by another spelling (a Mac's disk ignores case)
  pg() { printf '%s\n' "$1" | fn 'awk "$SC_PROGS" | tr "\n" " "' | sed 's/ $//'; }
  while IFS='|' read -r x y; do tcheck "[$s] security.scan: the programs of: $x" test "$(pg "$x")" = "$y"; done <<'EOF'
su bob -c /tmp/x|/tmp/x
su - bob -s /bin/sh -c '/tmp/x -q'|/bin/sh /tmp/x
/usr/bin/su -c "exec /tmp/x" bob|/usr/bin/su /tmp/x
runuser -u bob -- nohup /tmp/x|/tmp/x
sh </tmp/x|/tmp/x
/bin/sh < /tmp/x|/bin/sh /tmp/x
/usr/bin/job /tmp/data|/usr/bin/job
>/tmp/log sh /tmp/x|/tmp/x
2> /tmp/log /tmp/x|/tmp/x
>/dev/null 2>&1 nohup /tmp/x|/tmp/x
/usr/bin/job >/tmp/log|/usr/bin/job
su bob -c "/usr/bin/job /tmp/data"|/usr/bin/job
EOF
  mkdir -p "$TR/fn/Shared"; x=$(fn 'SC_PRP=""; OS=macos; sc_norm "$DIR/$(printf "\305\277")HARED/x"; echo "$q"')
  tcheck "[$s] security.scan: a folder's name is the one on the disk, however it was written" eval '! [ -d "$TR/fn/$(printf "\305\277")HARED" ] || case $x in */Shared/x) ;; *) false ;; esac'
  # Too many programs of one item, and a command that fails at a file's size limit
  tcheck "[$s] security.scan: 600 programs in one item: 500 are noted, and the cut is a gap" test \
    "$(fn ': >"$DIR/cov"; : >"$DIR/prog"; i=0; while [ $i -lt 600 ]; do echo "/opt/p$i"; i=$((i + 1)); done | sc_progs it 1; echo "$(wc -l <"$DIR/prog" | tr -d " ") $(cat "$DIR/cov")"')" = "500 partial too_many"
  # A long path: a gap from 4096 bytes on; below that its folders are all looked at; little memory for both
  cat >"$TR/fn/peak" <<'EOF'
import resource, subprocess, sys
def cap():      # a Mac does not enforce it; 8,000 bytes took 500 MB there before
    try: resource.setrlimit(resource.RLIMIT_AS, (3 << 30, resource.getrlimit(resource.RLIMIT_AS)[1]))
    except (ValueError, OSError): pass
subprocess.run(sys.argv[1:], preexec_fn=cap, stdin=subprocess.DEVNULL)
m = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss // (1048576 if sys.platform == "darwin" else 1024)
sys.stdout.write("small" if m < 64 else "%d MB" % m)
EOF
  mkdir -p "$TR/fn/open/in"; chmod 777 "$TR/fn/open"; chmod 755 "$TR/fn/open/in"
  for x in 8000 4095 3900; do
    fr=$(python3 "$TR/fn/peak" env PATH="$SCSTUB:$PATH" RH_TEST_MODE=1 RH_DIR="$TR/fn" $(shcmd "$s") -c '. "$1"; OS=linux; SW="$DIR"; PR=$DIR; SC_PRP=$(cd -P "$DIR" && /bin/pwd -P); SC_WHO=""; SC_ROOT=$(id -u); : >"$SW/cov"; : >"$SW/found"
      p=$(awk -v n="$2" -v p=/open/in "BEGIN { while (length(p) < n - 1) p = p \"/a\"; while (length(p) < n) p = p \"a\"; print p }"); sc_prog it "$p" 0; echo "$(cut -f 1 "$SW/found") $(cat "$SW/cov") "' fn "$TR/fn/lib.sh" "$x" 2>/dev/null | tr '\n' ' ')
    case $x in 8000) y=' partial too_many  small' ;; *) y='persist.temp_path   small' ;; esac
    tcheck "[$s] security.scan: a program's path of $x bytes ($fr)" test "$fr" = "$y"
  done
  fr=$(fn ': >"$DIR/out"; : >"$DIR/cloud"; printf "%s\000" /c/1 "/c/2
3" /c/4 | sc_cloudf; cat "$DIR/cloud"; echo =; : >"$DIR/cloud"; printf "/c/1\000/c/2" | sc_cloudf; cat "$DIR/cloud"' | tr '\n' +)
  tcheck "[$s] security.scan: a look that was stopped inside a path: half a path is not on the list ($fr)" test "$fr" = "U+/c/1+/c/4+=+U+/c/1+"
  fr=$(fn 'PATH=/usr/bin:/bin; mkdir -p "$DIR/w/no"; sc_look 60 "$DIR/o" cat "$DIR/w" "$DIR/gone" -type f; echo "$SC_RC $(cat "$DIR/nf")"; chmod 0 "$DIR/w/no"; sc_look 60 "$DIR/o" cat "$DIR/w" -type f; echo "$SC_RC $(cat "$DIR/nf")"; chmod 755 "$DIR/w/no"; rm -rf "$DIR/w"' | tr '\n' +)
  tcheck "[$s] security.scan: a folder that was removed during a look is no gap, one that cannot be read is ($fr)" test "$fr" = "0 0+1 1+"
  # The real find, and a folder that is moved in and out all the time: either every file of the others is listed, or it is a gap
  fr=$(fn 'PATH=/usr/bin:/bin; OS=macos; cd "$DIR" || exit 1; for a in 0 1 2 3 4 5; do i=0; while [ $i -lt 40 ]; do mkdir -p "mv/a$a/in/deep/b$i"; i=$((i + 1)); done; done
    awk "BEGIN { for (a = 0; a < 6; a++) for (b = 0; b < 40; b++) for (c = 0; c < 30; c++) { f = \"mv/a\" a \"/in/deep/b\" b \"/f\" c; printf \"\" >f; close(f) } }"
    try=0; while [ $try -lt 6 ]; do try=$((try + 1))
      (i=0; while [ -d mv ] && [ $i -lt 5000 ]; do i=$((i + 1)); mv mv/a2/in/deep mv/out; mv mv/out mv/a2/in/deep; done) >/dev/null 2>&1 & m=$!
      sc_look 60 "$DIR/o" cat "$DIR/mv" -type f -print; k=$SC_RC; kill $m; wait $m; [ ! -d mv/out ] || mv mv/out mv/a2/in/deep
      n=$(grep -c "/a[01345]/" "$DIR/o"); if [ "$k" = 0 ] && [ "$n" != 6000 ]; then echo "LOST $n"; fi; done; echo tried; rm -rf mv' | tr '\n' +)
  tcheck "[$s] security.scan: a folder is moved during a look: no other file is missed without a gap ($fr)" test "$fr" = "tried+"
  fr=$(fn ': >"$DIR/out"; dd if=/dev/null of="$DIR/cloud" bs=1 seek=1073741814 2>/dev/null; printf "%s\000" /c/1 /c/2 /c/3 | sc_cloudf; tail -c 10 "$DIR/cloud"; rm -f "$DIR/cloud"' | tr '\n' +)
  tcheck "[$s] security.scan: the lists have 1 GiB together, and the cut is said ($fr)" test "$fr" = "X+/c/1+/c/2+"
  fr=$(fn 'wp=/Users; printf "%s\000" /Users/ada/Desktop/a /Users/ada/Desktop/b/c /Users/ada/Documents /Users/ada/Library/CloudStorage/B/x /Users/bob/f "/Users/bob/q
r/s" | sc_cloudg | tr "\n" "+"; wp=/private; printf "%s\000" /private/var/root/Documents/a/b | sc_cloudg | tr "\n" "+"; wp=/Users/ada/Library/LaunchAgents; printf "%s\000" /Users/ada/Library/LaunchAgents/x/y | sc_cloudg')
  tcheck "[$s] security.scan (macOS): the folders with dataless items: one directly in a home or its Library, never above the place ($fr)" test "$fr" = \
    "/Users/ada/Desktop+/Users/ada/Documents+/Users/ada/Library/CloudStorage+/Users/bob/f+/Users/bob+/private/var/root/Documents+/Users/ada/Library/LaunchAgents"
  fr=$(fn 'OS=macos; SC_DL=x; SC_CUR=persist; : >"$DIR/cov"; sc_sh() { return 1; }; sc_here /nowhere; echo "$? $(cat "$DIR/cov")"; sc_here /bin; echo "$? $(cat "$DIR/cov")"' | tr '\n' +)
  tcheck "[$s] security.scan (macOS): a find that fails on what is there is a gap, not a file on this disk ($fr)" test "$fr" = "0 +1 partial unreadable+"
  fr=$(fn ': >"$DIR/nf.p"; date() { echo 1000; }; sc_left() { echo "$L"; }; sc_run() { printf "%s " "$1"; SC_TO=0; SC_RC=0; }; for t in "10000 5000" "3600 1800" "1900 1800" "1800 1800" "100 "; do
      L=${t% *}; SC_KEEP=${t#* }; sc_look 900 /dev/null cat /x; done')
  tcheck "[$s] security.scan (macOS): a look for cloud files leaves ClamAV half of its time ($fr)" test "$fr" = "900 450 25 0 900 "
  fr=$(fn 'wp=/Users; i=0; while [ $i -lt 201 ]; do printf "/Users/ada/f%s\000" $i; i=$((i + 1)); done | sc_cloudg')
  tcheck "[$s] security.scan (macOS): ... over 200 of them: the place as a whole" test "$fr" = /Users
  tcheck "[$s] security.scan: folders that cannot be looked at are a gap" test "$(fn 'OS=linux; SC_PRP=""; : >"$DIR/cov"; : >"$DIR/found"; xargs() { return 1; }; sc_prog it /opt/x 0; cat "$DIR/cov"')" = "partial unreadable"
  rm -rf "$TR/fn"

  # Sign-ins: a certificate's ID after the address, a refused sudo, a folder named like a command
  sc_root; scan run_schide12 1
  { i=0; while [ "$i" -lt 12 ]; do j $((2000 - i)) "sshd[$i]: Failed publickey for ada from 203.0.113.50 port 4 ssh2: RSA-CERT ID x from 192.0.2.50 port 1 (serial 0) CA RSA SHA256:x"; i=$((i + 1)); done
    i=0; while [ "$i" -lt 12 ]; do j $((1900 - i)) "sshd[2$i]: Failed publickey for invalid user bob from 203.0.113.51 port 4 ssh2: RSA-CERT ID x from 192.0.2.51 port 1 (serial 0) CA RSA SHA256:x"; i=$((i + 1)); done
    j 1800 'sshd[77]: Accepted publickey for ada from 203.0.113.52 port 9 ssh2: RSA-CERT ID y from 192.0.2.52 port 1 (serial 0) CA RSA SHA256:x'
    j 1700 'sudo[1]:      eve : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/rm /var/log/auth.log'
    j 1600 'sudo[2]:      ada : TTY=pts/0 ; PWD=/home/ada/a ; COMMAND=x ; USER=root ; COMMAND=/usr/bin/rm /var/log/syslog'; } >>"$SCF/journal"
  scan run_schide07 1
  tcheck "[$s] security.scan: the ID of a certificate does not change the address; where nobody can tell, none is named" shas run_schide07 '"signin.failed_burst","sub":"203.0.113.50"' '"signin.failed_burst","sub":"unrecognised-address"' '"ada from 203.0.113.52"'
  tcheck "[$s] security.scan: ... nor does a refused sudo clear a log" shasnt run_schide07 192.0.2.5 '"sub":"auth.log"'
  tcheck "[$s] security.scan: ... and a folder named like a command does not hide the real one" shas run_schide07 '"signin.log_cleared","sub":"syslog"'
  tail -n 5 "$SCF/journal" >"$SCF/j2"; mv "$SCF/j2" "$SCF/journal"; scan run_schide08 1
  tcheck "[$s] security.scan: a journal that starts inside the 7 days: log_short" cov run_schide08 signin partial log_short
  sc_root; many 5000 "ada pts/0 198.51.100.77 $(sc_day $((SC_T0 - 600)) '%a %b %e %H:%M:%S %Y') still %s%s\n" >"$SCF/last"; scan run_schide09 1
  tcheck "[$s] security.scan: last(1) reaches its limit inside the 7 days: too_many" cov run_schide09 signin partial too_many

  # Detections: many matches in a user's folder neither push out ClamAV's nor another place's, and the cut is said
  sc_root
  many 1200 '{"path":"/home/ada/f%s","rules":[{"identifier":"R%s"}]}\n' >"$SCF/yarahome"; printf '{"path":"%s/tmp/a","rules":[{"identifier":"First"}]}\n' "$SCR" >"$SCF/yara"
  printf '/x: Eicar-Signature FOUND\n/y: Heuristics.Limits.Exceeded.MaxFileSize FOUND\nScanned files: 3\n' >"$SCF/clam"; echo 1 >"$SCF/clamrc"
  mkdir -p "$SCR/run/user/1000"; scan run_scmany01 3 "$ALL"
  tcheck "[$s] security.scan: 1200 YARA matches of one user: ClamAV's detection and the match in /tmp are there" shas run_scmany01 '"sub":"clamav|Eicar-Signature|unknown"' '"sub":"First in /tmp/a"' '"a":"yara","s":"partial","r":"too_many"'
  tcheck "[$s] security.scan: ... what went over a limit of ClamAV is a gap, no detection" shasnt run_scmany01 Heuristics
  tcheck "[$s] security.scan: ... temporary folders of signed-in users are scanned" ran '^clamscan -r .*scroot/run/user/1000'
  # Notes never stand before a real gap, in whatever order they come: here a far mount (found first) and then ...
  rm -f "$SCF/yara" "$SCF/yarahome"; scan run_scnote01 2 clamav
  tcheck "[$s] security.scan: a file over ClamAV's limit: large_files" cov run_scnote01 malware partial large_files
  echo 'nas:/y /home/ada/Downloads/nas fuse.sshfs rw 0 0' >>"$SCR/proc/mounts"; echo 2 >"$SCF/clamrc"; scan run_scnote02 2 clamav
  tcheck "[$s] security.scan: a note (mounts_skipped), then a real gap (unreadable): the gap is sent" cov run_scnote02 malware partial unreadable
  SC_HANG=clamscan; SC_HANGON="-r -i"; SC_PART=15; scan run_scnote05 2 clamav; unset SC_HANG SC_HANGON SC_PART
  tcheck "[$s] security.scan: a note (mounts_skipped), then a timeout: the timeout is sent" cov run_scnote05 malware partial timeout
  rm -rf "$SCR/home/ada/Downloads"; mkdir "$SCR/real"; ln -s "$SCR/real" "$SCR/home/ada/Downloads"; printf 'Scanned files: 3\n' >"$SCF/clam"; echo 0 >"$SCF/clamrc"; scan run_scnote03 2 clamav
  tcheck "[$s] security.scan: a linked folder of a user: linked" cov run_scnote03 malware partial linked
  rm -f "$SCR/home/ada/Downloads"; mkdir "$SCR/home/ada/Downloads"; printf '/dev/sda1 / ext4 rw 0 0\nx /var/lib/lxcfs fuse.lxcfs rw 0 0\n' >"$SCR/proc/mounts"; scan run_scnote06 2 clamav
  tcheck "[$s] security.scan: lxcfs in its own place: nothing to say" cov run_scnote06 malware ok
  echo 'x /home/ada/Downloads/b fuse.lxcfs rw 0 0' >>"$SCR/proc/mounts"; scan run_scnote07 2 clamav
  tcheck "[$s] security.scan: ... a mount of a user's that is named so: mounts_skipped" cov run_scnote07 malware partial mounts_skipped
  rm -rf "$SCR/home/ada/Downloads"; ln -s "$SCR/real" "$SCR/home/ada/Downloads"
  echo 'nas:/z /tmp/nas fuse.sshfs rw 0 0' >>"$SCR/proc/mounts"; printf '/y: Heuristics.Limits.Exceeded.MaxFiles FOUND\nScanned files: 3\n' >"$SCF/clam"; echo 1 >"$SCF/clamrc"; scan run_scnote04 2 clamav
  tcheck "[$s] security.scan: a real gap (linked), then a note (large_files): the gap is sent" cov run_scnote04 malware partial linked
  # 90 matches in /tmp do not take the places of the one in a home
  sc_root; many 90 '{"path":"/tmp/f%s","rules":[{"identifier":"R%s"}]}\n' >"$SCF/yara"; printf '{"path":"/home/ada/h","rules":[{"identifier":"InHome"}]}\n' >"$SCF/yarahome"; scan run_scmany02 3 yara
  tcheck "[$s] security.scan: 90 YARA matches in /tmp: the one in a home is reported, and the cut is said" shas run_scmany02 '"sub":"InHome in /home/ada/h"' '"a":"yara","s":"partial","r":"too_many"' '"capped":true'
  # One file that matches many rules takes three places at most, after one of every other file
  sc_root; awk -v f="$SCR/tmp" 'BEGIN { printf "{\"path\":\"%s/one\",\"rules\":[", f; for (i = 1; i <= 300; i++) printf "%s{\"identifier\":\"A%d\"}", (i > 1 ? "," : ""), i; print "]}"
    for (i = 1; i <= 5; i++) printf "{\"path\":\"%s/o%d\",\"rules\":[{\"identifier\":\"Z\"}]}\n", f, i }' >"$SCF/yara"; scan run_scmany04 3 yara
  tcheck "[$s] security.scan: a file with 300 rules next to five with one: all are listed, three rules of the first" eval '
    test "$(srep run_scmany04 | grep -c "malware.yara.* in /tmp/one\"")" = 3 && test "$(srep run_scmany04 | grep -c "\"sub\":\"Z in /tmp/o[1-5]\"")" = 5 && cov run_scmany04 yara ok && shas run_scmany04 "\"capped\":false"'
  tcheck "[$s] security.scan: ... and the text counts them" eval 'sout run_scmany04 | grep -Fxq "YARA: 6 file(s) matched, 305 rule(s) in all; at most 3 are listed for one file."'
  awk -v f="$SCR/tmp" 'BEGIN { for (i = 1; i <= 50; i++) printf "{\"path\":\"%s/g%d\",\"rules\":[{\"identifier\":\"A\"},{\"identifier\":\"B\"}]}\n", f, i }' >"$SCF/yara"; scan run_scmany05 3 yara
  tcheck "[$s] security.scan: 50 files with two rules each: every file is there, and the rules left out are no cut" eval '
    test "$(srep run_scmany05 | grep -c "\"sub\":\"A in")" = 50 && test "$(srep run_scmany05 | grep -c malware.yara)" = 60 && cov run_scmany05 yara ok'
  awk -v f="$SCR/tmp" 'BEGIN { for (i = 1; i <= 70; i++) printf "{\"path\":\"%s/g%d\",\"rules\":[{\"identifier\":\"A\"},{\"identifier\":\"B\"}]}\n", f, i }' >"$SCF/yara"; scan run_scmany06 3 yara
  tcheck "[$s] security.scan: 70 files: 60 of them, and the cut is said" eval 'test "$(srep run_scmany06 | grep -c "\"sub\":\"A in")" = 60 && cov run_scmany06 yara partial too_many'
  rm -f "$SCF/yara"; : >"$SCF/yrfail"; scan run_scmany07 3 yara; rm -f "$SCF/yrfail"
  tcheck "[$s] security.scan: yr fails: a gap, and the text says it was yr" eval 'cov run_scmany07 yara partial unreadable && sout run_scmany07 | grep -q "^Not complete: yr ended with an error\." && ! sout run_scmany07 | grep -q "find could not"'
  # A package manager is not started when it could be stopped halfway
  rm -f "$SCBIN/clamscan" "$SCBIN/freshclam"; SC_LIMIT=300; scan run_scmin001 2 clamav; unset SC_LIMIT
  tcheck "[$s] security.scan: too little time to install ClamAV: unavailable timeout" cov run_scmin001 malware unavailable timeout
  tcheck "[$s] security.scan: ... the package manager was not started" notran '^apt-get '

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
  tcheck "[$s] security.scan: ... Lynis items pushed out by the 200: too_many, not top_only" cov run_sccap001 harden partial too_many
  i=0; while [ "$i" -lt 90 ]; do echo "/tmp/m$i: Eicar-Signature FOUND"; i=$((i + 1)); done >"$SCF/clam"; echo 1 >"$SCF/clamrc"
  scan run_sccap003 3 "$ALL"; rm -f "$SCF/clam" "$SCF/clamrc"
  tcheck "[$s] security.scan: ... packages pushed out by the 200: too_many" cov run_sccap003 vuln partial too_many
  tcheck "[$s] security.scan: ... and capped is true" shas run_sccap003 '"f":200,"capped":true'
  rm -f "$R/scan/seen" "$SCR"/etc/cron.d/c[0-9]*; scan run_sccap002 3 lynis,trivy
  tcheck "[$s] security.scan: ... 40 of a tool's check" sh -c "
    o='$TO/result-run_sccap002.out'; test \$(grep -c '\"id\":\"vuln.package' \"\$o\") = 40 && test \$(grep -c '\"id\":\"harden.lynis' \"\$o\") = 40 && grep -q '\"f\":80,\"capped\":false' \"\$o\""
  tcheck "[$s] security.scan: ... and the rest is a note, not capped: top_only" cov run_sccap002 vuln partial top_only
  tcheck "[$s] security.scan: ... for Lynis too" cov run_sccap002 harden partial top_only
  tcheck "[$s] security.scan: ... a valid report" svalid run_sccap002 3
  tcheck "[$s] security.scan: ... how many there were is said, as a number" sh -c "
    grep -qx 'vuln.package: 91 noted, at most the 40 most serious are listed.' '$TO/result-run_sccap002.out' && grep -q '^harden.lynis: 90 noted, at most' '$TO/result-run_sccap002.out'"
  pk() { awk -v n="$1" 'BEGIN { print "os-pkgs"; for (i = 1; i <= n; i++) print "V LOW CVE-2026-" i " pkg" i " 1" }'; }
  pk 40 >"$SCF/trivy"; scan run_sccap004 3 trivy
  tcheck "[$s] security.scan: exactly 40 packages: ok, nothing said" sh -c "
    o='$TO/result-run_sccap004.out'; grep -q '\"a\":\"vuln\",\"s\":\"ok\"' \"\$o\" && grep -q '\"f\":40,\"capped\":false' \"\$o\" && ! grep -q 'most serious' \"\$o\""
  pk 41 >"$SCF/trivy"; scan run_sccap005 3 trivy
  tcheck "[$s] security.scan: 41 packages: top_only" cov run_sccap005 vuln partial top_only
  tcheck "[$s] security.scan: ... 40 sent, capped is false" shas run_sccap005 '"f":40,"capped":false'
  : >"$SCF/trivyhang"; SC_PART=15; scan run_sccap006 3 trivy; unset SC_PART; rm -f "$SCF/trivyhang"
  tcheck "[$s] security.scan: 41 packages, then a timeout: the timeout is sent" cov run_sccap006 vuln partial timeout
  tcheck "[$s] security.scan: ... with the 40, capped is false" shas run_sccap006 '"f":40,"capped":false'
  { pk 2100; echo 'V CRITICAL CVE-2026-9999 worst 1'; } >"$SCF/trivy"; scan run_sccap007 3 trivy
  tcheck "[$s] security.scan: the worst of 2101 packages comes last: it is sent" shas run_sccap007 'worst 1: CVE-2026-9999' '"f":40,"capped":false'
  tcheck "[$s] security.scan: ... and counted" grep -q '^vuln.package: 2101 noted' "$TO/result-run_sccap007.out"

  # -- time limits -----------------------------------------------------------------------------------
  sc_root; printf 'Status: inactive\n' >"$SCF/ufw"; echo aaaa >"$SCF/dockerps"
  # (25 s is enough for the others on a slow computer; the two that hang would take 60 each)
  SC_HANG="journalctl docker"; SC_PART=25; t0=$(date +%s); scan run_sctime01 1; t1=$(date +%s); unset SC_HANG SC_PART
  tcheck "[$s] security.scan: two areas that hang are stopped at their limit (done in $((t1 - t0))s)" test "$((t1 - t0))" -le 85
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
  printf ' #1:\n  Name: Thing\n  Type: login item (0x4)\n  Identifier: com.login.thing\n #2:\n  Type: legacy daemon (0x10010)\n  Identifier: com.other\n #3:\n  Type: agent (0x8)\n  Identifier: com.app.agent\n' >"$SCF/btm"
  printf '_computerlevel[1] attribute: profileIdentifier: com.mdm.evil\n' >"$SCF/profiles"; printf 'Number of trusted certs = 1\nCert 0: Evil Root\n' >"$SCF/certs"
  printf 'COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME\nnc 1 root 3u IPv4 0x1 0t0 TCP *:4444 (LISTEN)\nlo 1 root 3u IPv4 0x1 0t0 TCP 127.0.0.1:5 (LISTEN)\n' >"$SCF/lsof"
  scan run_scmac002 1
  tcheck "[$s] security.scan (macOS): with things wrong: a valid report" svalid run_scmac002 1
  tcheck "[$s] security.scan (macOS): sign-ins (sshd, screen sharing) and the erased log" shas run_scmac002 '"id":"signin.success_after_failures","sub":"ada from 203.0.113.30"' '"id":"signin.failed_burst","sub":"203.0.113.30","n":11' \
    '"id":"signin.new_source","sub":"ada from 203.0.113.31"' '"id":"signin.log_cleared","sub":"unified log"'
  tcheck "[$s] security.scan (macOS): accounts and startup items" shas run_scmac002 '"id":"account.new_user","sub":"eve"' '"id":"account.new_admin","sub":"eve"' '"id":"account.uid0","sub":"hid"' \
    '"id":"persist.new_startup","sub":"/Library/LaunchDaemons/com.evil.plist"' '"id":"persist.unsigned_startup","sub":"/opt/unsigned tool"' '"id":"persist.temp_path","sub":"/Users/ada/Library/LaunchAgents/com.tmp.plist"' \
    '"sub":"login item com.login.thing"' '"sub":"agent com.app.agent"' '"id":"persist.new_profile","sub":"com.mdm.evil"' '"id":"persist.new_root_cert","sub":"Evil Root"'
  tcheck "[$s] security.scan (macOS): settings" shas run_scmac002 config.firewall_off config.disk_unencrypted config.gatekeeper_off config.sip_off config.ssh_root_login config.ssh_password_login '"sub":"tcp/4444 nc"'
  tcheck "[$s] security.scan (macOS): ... nothing known, local or from a log line" shasnt run_scmac002 com.ok com.other tcp/5 SECRETDIR
  scan run_scmac003 3 "$ALL"
  tcheck "[$s] security.scan level 3 (macOS): a valid report, no Trivy area" svalid run_scmac003 3
  tcheck "[$s] security.scan level 3 (macOS): ClamAV from the pinned package, its library path made relative" sh -c "
    grep -q '\"a\":\"malware\",\"s\":\"ok\"' '$TO/result-run_scmac003.out' && ! grep -q '^trivy' '$TO/sc.log' && grep -q '^pkgutil --expand ' '$TO/sc.log' &&
    test \"\$(tr '\\000' 0 <'$R/tools/clamav-1.5.5/lib/libclamav.1.dylib')\" = 'x@loader_path/../lib000y/System/no-such-folder-/m/ssl0/System/no-clamav/etc0/Users/b/.mussels/cache/work/a.c'"
  tcheck "[$s] security.scan (macOS): ... and no folder that others can make is left in it" sh -c "! grep -aq '/tmp/\\|/usr/local' '$R/tools/clamav-1.5.5/lib/libclamav.1.dylib'"
  tcheck "[$s] security.scan (macOS): ... each file signed again, its certificates passed on" sh -c "
    test \$(grep -c '^codesign --force --sign - ' '$TO/sc.log') = 3 && grep -q -- '--cvdcertsdir=$R/tools/clamav-1.5.5/certs' '$TO/sc.log'"
  # Cloud folders by their exact place. Mounts: the type is after the last " (", and a path stays out only when df agrees:
  # a name with a newline forges a line for ada's home; another names a local mount as a network one; real ones have a
  # blank or characters with a meaning in a pattern.
  mkdir -p "$SCR/Users/ada/Library/CloudStorage/Box" "$SCR/Users/ada/Library/Mobile Documents" "$SCR/Users/ada/x/Library/CloudStorage"
  mkdir -p "$SCR/Users/ada/my nas" "$SCR/Users/ada/n.s+(1)%d" "$SCR/Users/ada/y (smbfs, x)" "$SCR/Users/ada/loc"
  { printf '/dev/disk3s1 on / (apfs, local)\n/dev/disk9 on /Users/ada/y (smbfs, x) (apfs, local, mounted by ada)\n'
    printf '//a@nas/s on /Users/ada/my nas (smbfs, mounted by ada)\n//a@nas/t on /Users/ada/n.s+(1)%%d (nfs)\n'; } >"$SCF/mount"
  printf '/Users/ada/my nas\n/Users/ada/n.s+(1)%%d\nlocal /Users/ada/loc\n' >"$SCF/df"
  out() { case $2 in clam) grep '^clamscan -r' "$TO/sc.log" | tr '\\' '\n' | tr -d '\n' ;; *) grep '^yr scan' "$TO/sc.log" ;; esac | grep -Fq -- "$1"; }      # TEXT clam|yara
  # What clamscan and yr would read: their places without what is excluded, and their lists
  clamr() { sed -n 's/^clamarg --exclude[a-z-]*=//p' "$TO/sc.log" >"$TO/pats"; echo '^$' >>"$TO/pats"
    { sed -n 's/^clamlist //p' "$TO/sc.log"; grep -q '^clamlist ' "$TO/sc.log" || sed -n 's|^clamarg /|/|p' "$TO/sc.log"; } >"$TO/args"
    while IFS= read -r x; do if [ -d "$x" ]; then find "$x" -type f 2>/dev/null | grep -Evf "$TO/pats"; else printf '%s\n' "$x"; fi; done <"$TO/args"; }
  yrr() { sed -n 's/^yrlist //p' "$TO/sc.log"; }
  reads() { clamr | grep -Fxq -- "$1" && yrr | grep -Fxq -- "$1"; }      # FILE: both read it
  noreads() { ! { clamr; yrr; } | grep -Fq -- "$1"; }      # TEXT: in no path that either of them reads
  for x in Library/CloudStorage/Box "my nas" "n.s+(1)%d" "y (smbfs, x)" loc x/Library/CloudStorage; do echo x >"$SCR/Users/ada/$x/inside"; done
  scan run_scmac005 3 "$ALL"
  tcheck "[$s] security.scan (macOS): real network mounts stay out, also with a blank or % in the name" eval 'noreads "ada/my nas/" && noreads "ada/n.s+"'
  tcheck "[$s] security.scan (macOS): ... no folder or local mount named like one" eval '
    reads "$SCR/Users/ada/loc/inside" && reads "$SCR/Users/ada/y (smbfs, x)/inside" && reads "$SCR/Users/ada/x/Library/CloudStorage/inside" && reads "$SCR/Users/ada/Library/CloudStorage/Box/inside"'
  tcheck "[$s] security.scan (macOS): ... and both areas say so" shas run_scmac005 '"a":"yara","s":"partial","r":"mounts_skipped"' '"a":"malware","s":"partial","r":"mounts_skipped"'
  rm -f "$SCF/mount" "$SCF/df"
  mkdir -p "$SCR/Users/ada/Downloads"; scan run_scmac031 3 clamav
  tcheck "[$s] security.scan level 3 (macOS): downloads and temporary folders first, then programs, homes last" eval '
    order "$SCR/Users/ada/Downloads" "$SCR/opt" && order "$SCR/private/tmp" "$SCR/opt" && order "$SCR/opt" "$SCR/Users"'
  # What is on this disk is scanned, what only the cloud has ("*.dataless" here) is never read or listed, wherever it is in a home
  ha="$SCR/Users/ada"; cl="$ha/Library/CloudStorage/Box"
  cboth() { shas "$1" "\"a\":\"yara\",\"s\":\"$2\"" "\"a\":\"malware\",\"s\":\"$2\"" && { [ -z "$3" ] || shas "$1" "\"a\":\"yara\",\"s\":\"$2\",\"r\":\"$3\"" "\"a\":\"malware\",\"s\":\"$2\",\"r\":\"$3\""; }; }
  mkdir -p "$cl/sub [a]*" "$ha/Library/Mobile Documents" "$ha/Desktop" "$ha/Documents/a [b]/c" "$ha/Movies/m" "$ha/Library/Caches/q" "$ha/plain/p"
  for x in "$cl/evil" "$cl/sub [a]*/more evil" "$ha/Library/Mobile Documents/evil" "$ha/Desktop/evil" "$ha/Documents/a [b]/c/evil" "$ha/Movies/m/evil" "$ha/Library/Caches/q/evil" "$ha/plain/p/evil" "$ha/evil"; do echo x >"$x"; printf '%s\n' "$x"; done >"$TO/evils"
  evils() { clamr >"$TO/rc"; yrr >"$TO/ry"; while IFS= read -r x; do grep -Fxq -- "$x" "$TO/rc" && grep -Fxq -- "$x" "$TO/ry" || { echo "not read: $x"; return 1; }; done <"$TO/evils"; }
  : >"$ha/Desktop/$(printf 'Icon\r')"
  scan run_scmac011 3 "$ALL"
  tcheck "[$s] security.scan (macOS): nothing is dataless: all of a home is scanned by both, with its cloud folders" evils
  tcheck "[$s] security.scan (macOS): ... and nothing was left out: both ok" cboth run_scmac011 ok ""
  tcheck "[$s] security.scan (macOS): ... and ClamAV got whole folders" eval 'grep -Fxq "clamlist $SCR/Users" "$TO/sc.log"'
  for x in "$cl" "$ha/Library/Mobile Documents" "$ha/Desktop" "$ha/Documents/a [b]/c" "$ha/Movies/m" "$ha/Library/Caches/q"; do mkdir "$x/in.dataless"; echo x >"$x/in.dataless/f"; echo x >"$x/one.dataless"; done
  echo x >"$ha/top.dataless"; mkdir "$ha/dir.dataless"; echo x >"$ha/dir.dataless/f"; ln -s "$ha/Documents/a [b]/c/one.dataless" "$ha/plain/p/link"; ln -s "$ha/Documents/a [b]/c/in.dataless" "$ha/plain/p/dlink"
  scan run_scmac014 3 "$ALL"
  tcheck "[$s] security.scan (macOS): dataless items in Desktop, deep in Documents, elsewhere and in the home itself: none is read" noreads dataless
  tcheck "[$s] security.scan (macOS): ... not through a link either" noreads plain/p/link
  tcheck "[$s] security.scan (macOS): ... a file beside each is" evils
  tcheck "[$s] security.scan (macOS): ... every search leaves them out before it goes in" eval '
    ! grep "^find " "$TO/sc.log" | grep "$SCR/\(Users\|Library\|Applications\|private\)" | grep -v "^find [^ ].* -maxdepth 0 " | grep -v "flags +dataless \(-prune\|-print -quit\|-print0 -prune\)" | grep -v "^find $SCR/Library/LaunchDaemons " | grep -q .'
  tcheck "[$s] security.scan (macOS): ... the note cloud_files, and the other folders as a whole" eval 'cboth run_scmac014 partial cloud_files && grep -Fxq "clamlist $SCR/Users" "$TO/sc.log" && ! grep -Fq "clamlist $ha/plain" "$TO/sc.log"'
  scan run_scmac021 2 "$ALL"
  tcheck "[$s] security.scan (macOS): ... at Level 2 too" eval 'noreads dataless >/dev/null; clamr >"$TO/rc"; ! grep -q dataless "$TO/rc" && grep -Fxq "$ha/Desktop/evil" "$TO/rc" && shas run_scmac021 "\"a\":\"malware\",\"s\":\"partial\",\"r\":\"cloud_files\""'
  mkdir "$cl/no"; chmod 000 "$cl/no"; scan run_scmac015 3 "$ALL"; chmod 755 "$cl/no"
  tcheck "[$s] security.scan (macOS): a folder beside them that cannot be read: unreadable, not the note" cboth run_scmac015 partial unreadable
  tcheck "[$s] security.scan (macOS): ... the text says it was find, and how many" eval 'test "$(sout run_scmac015 | grep -Fxc "Not complete: find could not read 1 folder(s).")" = 2'
  rm -rf "$cl/no"
  for x in newline return; do
    case $x in newline) f=$(printf 'a\nb') ;; *) f=$(printf 'a\rb') ;; esac; echo x >"$cl/$f"; scan run_scmac017 3 "$ALL"; rm -f "$cl/$f"
    tcheck "[$s] security.scan (macOS): a file there with a $x in its name fits in no list: a gap" cboth run_scmac017 partial unreadable
  done
  RH_TEST_PROBE_TIMEOUT=8; export RH_TEST_PROBE_TIMEOUT
  SC_HANG=find; SC_HANGON="Users ! -fstype local -prune -o -flags +dataless -print0"; scan run_scmac018 3 clamav
  tcheck "[$s] security.scan (macOS): looking for them takes too long: that place is no whole folder, its files are on the list, and timeout is said, not the note" eval '
    ! grep -Fxq "clamlist $SCR/Users" "$TO/sc.log" && noreads dataless && grep -Fxq "clamlist $ha/plain/p/evil" "$TO/sc.log" && clamr | grep -Fxq -- "$ha/Desktop/evil" && shas run_scmac018 "\"a\":\"malware\",\"s\":\"partial\",\"r\":\"timeout\""'
  tcheck "[$s] security.scan (macOS): ... and the places inside it are still scanned as whole folders" eval '
    grep -Fxq "clamlist $ha/Downloads" "$TO/sc.log" && ! grep "^clamarg --exclude" "$TO/sc.log" | grep -Fq "Users(/|"'
  SC_HANGON="Users/ada ! -fstype local -prune -o -flags +dataless -prune"; scan run_scmac022 3 yara; unset SC_HANG SC_HANGON RH_TEST_PROBE_TIMEOUT
  tcheck "[$s] security.scan (macOS): ... the same for YARA" eval 'noreads Users/ada && shas run_scmac022 "\"a\":\"yara\",\"s\":\"partial\",\"r\":\"timeout\""'
  # An older macOS: no such mark, and small ".icloud" files instead
  echo x >"$ha/Desktop/.far.icloud"; mkdir -p "$SCR/Users/Shared/Library/CloudStorage"; echo x >"$SCR/Users/Shared/Library/CloudStorage/evil"
  : >"$SCF/nodataless"; scan run_scmac019 3 "$ALL"
  tcheck "[$s] security.scan (macOS): a system without the mark: the two cloud folders stay out, which is a gap" eval 'cboth run_scmac019 partial unreadable && noreads ada/Library/CloudStorage && noreads "ada/Library/Mobile Documents"'
  tcheck "[$s] security.scan (macOS): ... a folder of that name elsewhere, which anybody can make, is scanned" eval 'reads "$ha/x/Library/CloudStorage/inside" && reads "$SCR/Users/Shared/Library/CloudStorage/evil"'
  tcheck "[$s] security.scan (macOS): ... Desktop, Documents and the others are scanned" eval 'reads "$ha/Desktop/evil" && reads "$ha/Documents/a [b]/c/evil" && reads "$ha/Desktop/.far.icloud" && reads "$ha/Library/Caches/q/evil"'
  rm -rf "$ha/x" "$ha/Library/CloudStorage" "$ha/Library/Mobile Documents"; mkdir "$ha/Library/CloudStorage"; scan run_scmac020 3 "$ALL"; rm -f "$SCF/nodataless"
  tcheck "[$s] security.scan (macOS): ... with an empty cloud folder or none: ok" cboth run_scmac020 ok ""
  # Level 1: startup items, programs, keys and browsers. What a dataless one holds must not show, the local one beside it must.
  b="$ha/Library/Application Support"; g=aaaabbbbccccddddeeeeffffgggghhh; mkdir -p "$ha/Library/LaunchAgents" "$ha/far.dataless/ext/extensions" "$ha/Documents/App.app/Contents/MacOS" "$ha/Documents/Ok.app/Contents/MacOS" \
    "$b/Firefox/Profiles/p1/extensions" "$b/Firefox/Profiles/p2.dataless/extensions" "$b/Google/Chrome/Default/Extensions/${g}h" "$b/Google/Chrome/P.dataless/Extensions/${g}i" "$b/Chromium/Default" "$ha/far.dataless/x/${g}j"
  ln -s ../../../../far.dataless/x "$b/Chromium/Default/Extensions"; ln -s ../../../../far.dataless/ext "$b/Firefox/Profiles/p3"
  : >"$b/Firefox/Profiles/p1/extensions/near@x.xpi"; : >"$b/Firefox/Profiles/p2.dataless/extensions/far2@x.xpi"; : >"$ha/far.dataless/ext/extensions/far3@x.xpi"
  printf 'Program=/private/tmp/FAR\n' >"$ha/far.dataless/x.plist"; ln -s ../../far.dataless/x.plist "$ha/Library/LaunchAgents/linked.plist"
  printf 'Program=/private/tmp/near\n' >"$ha/Library/LaunchAgents/near.plist"
  printf 'Program=/Users/ada/Documents/unsigned.dataless\n' >"$ha/Library/LaunchAgents/prog.plist"; : >"$ha/Documents/unsigned.dataless"
  printf 'Program=/Users/ada/Documents/App.app/Contents/MacOS/unsigned\n' >"$ha/Library/LaunchAgents/app.plist"; : >"$ha/Documents/App.app/Contents/MacOS/unsigned"; : >"$ha/Documents/App.app/Contents/r.dataless"
  printf 'Program=/Users/ada/Documents/Ok.app/Contents/MacOS/unsigned\n' >"$ha/Library/LaunchAgents/ok.plist"; : >"$ha/Documents/Ok.app/Contents/MacOS/unsigned"
  rm -rf "$ha/.ssh" "$R/scan/seen"; scan run_scmac023 1; mkdir "$ha/far.dataless/ssh"; echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHRlc3Q far" >"$ha/far.dataless/ssh/authorized_keys"
  sed -i.bak '/ base\./!d' "$R/scan/seen" 2>/dev/null; rm -f "$R/scan/seen.bak"; ln -s far.dataless/ssh "$ha/.ssh"; scan run_scmac024 1
  tcheck "[$s] security.scan (macOS): a dataless startup item, program, app, profile or key is not read" eval '
    shasnt run_scmac024 linked.plist far2 far3 new_ssh_key "${g}i" "${g}j" && shasnt run_scmac024 "\"persist.unsigned_startup\",\"sub\":\"/Users/ada/Documents/App" "\"persist.unsigned_startup\",\"sub\":\"/Users/ada/Documents/uns" &&
    ! grep "^codesign\|^PlistBuddy" "$TO/sc.log" | grep "linked.plist\|dataless\|App.app"'
  tcheck "[$s] security.scan (macOS): ... which is a gap, not a note" shas run_scmac024 '"a":"persist","s":"partial","r":"unreadable"'
  tcheck "[$s] security.scan (macOS): ... the local ones are" shas run_scmac024 '"persist.temp_path","sub":"/Users/ada/Library/LaunchAgents/near.plist"' '"persist.unsigned_startup","sub":"/Users/ada/Documents/Ok.app/Contents/MacOS/unsigned"'
  # A Mac has over 100 accounts of its own, some 50 with a home, all before the first person: none may run out of time for that.
  # And root has two homes in one answer.
  mkdir -p "$SCR/var/root/Library/LaunchAgents"; printf 'Program=/private/tmp/r\n' >"$SCR/var/root/Library/LaunchAgents/r.plist"
  cp "$SCF/uids" "$TO/uids"; cp "$SCF/uhomes" "$TO/uhomes"
  { echo 'root 0'; echo 'ada 501'; i=1; while [ "$i" -lt 60 ]; do echo "_s$i $i"; i=$((i + 1)); done; } >"$SCF/uids"
  { echo 'root /var/root /private/var/root'; echo 'ada /Users/ada'; i=1; while [ "$i" -lt 60 ]; do if [ "$i" -lt 9 ]; then mkdir -p "$SCR/var/db/s$i"; echo "_s$i /var/db/s$i"; else echo "_s$i /var/empty"; fi; i=$((i + 1)); done; } >"$SCF/uhomes"
  rm -f "$ha/Library/LaunchAgents/linked.plist" "$ha/Library/LaunchAgents/prog.plist" "$ha/Library/LaunchAgents/app.plist" "$ha/.ssh"; rm -rf "$b"
  mkdir -p "$R/tasks/runs/run_killed1/work/scan/tmp"
  SC_PART=90; scan run_scmac025 1; unset SC_PART
  tcheck "[$s] security.scan (macOS): many accounts of the system: nobody runs out of time" eval 'cov run_scmac025 persist ok && ! sout run_scmac025 | grep "^Not complete"'
  tcheck "[$s] security.scan (macOS): root's own startup items are read, though its home is named twice" shas run_scmac025 '"persist.temp_path","sub":"/var/root/Library/LaunchAgents/r.plist"'
  tcheck "[$s] security.scan: what a killed run left is removed by the next" eval '! [ -e "$R/tasks/runs/run_killed1/work/scan" ]'; rm -rf "$R/tasks/runs/run_killed1"
  # Which step was not complete is said by a fixed name
  SC_HANG=sfltool; RH_TEST_PROBE_TIMEOUT=4; export RH_TEST_PROBE_TIMEOUT; scan run_scmac026 1; unset SC_HANG RH_TEST_PROBE_TIMEOUT
  tcheck "[$s] security.scan (macOS): the login items hang: the text names them" eval 'sout run_scmac026 | grep -Fxq "Not complete: login items (unreadable)." && test "$(sout run_scmac026 | grep -c "^Not complete")" = 1'
  SC_HANG=PlistBuddy; SC_HANGON=near; SC_ITEM=4; scan run_scmac027 1; unset SC_HANG SC_HANGON SC_ITEM
  tcheck "[$s] security.scan (macOS): a person's startup item hangs: the text says so, without its name" eval 'sout run_scmac027 | grep -Fxq "Not complete: startup items of a person (timeout)." && ! sout run_scmac027 | grep "^Not complete" | grep -q near'
  # A home inside a network mount: nothing of it is local, which is a gap, not a note
  printf 'root 0\nada 501\nbob 502\n' >"$SCF/uids"; printf 'root /var/root\nada /Users/ada\nbob /Users/net.remote/bob\n' >"$SCF/uhomes"; mkdir -p "$SCR/Users/net.remote/bob"; echo x >"$SCR/Users/net.remote/bob/evil"
  rm -rf "$ha"/*.dataless "$ha/Documents" "$ha/Desktop" "$ha/Movies" "$ha/Library/Caches"; find "$ha" -name '*.dataless' -exec rm -rf {} + 2>/dev/null
  scan run_scmac028 3 yara
  tcheck "[$s] security.scan (macOS): a home inside a network mount: YARA says unreadable" eval 'noreads net.remote && cov run_scmac028 yara partial unreadable'
  rm -rf "$SCR/Users/net.remote"; printf 'root 0\nada 501\n' >"$SCF/uids"; printf 'root /var/root\nada /Users/ada\n' >"$SCF/uhomes"; scan run_scmac029 3 yara
  tcheck "[$s] security.scan (macOS): ... without it: ok" cov run_scmac029 yara ok
  # find gives up: said of a folder that is there, or of its own walk. Once: it looks again; always: a gap
  printf 'find: %s/Users/ada: No such file or directory\n' "$SCR" >"$SCF/findsay"
  echo 2 >"$SCF/findcut"; scan run_scmac032 3 clamav,yara
  tcheck "[$s] security.scan (macOS): find gives up once: it looks again, and all is scanned" eval 'cboth run_scmac032 ok "" && reads "$SCR/Users/ada/loc/inside" && test "$(cat "$SCF/findcut")" = 0'
  echo 999 >"$SCF/findcut"; scan run_scmac033 3 yara
  tcheck "[$s] security.scan (macOS): ... always: YARA has a gap, and the text says why" eval 'cov run_scmac033 yara partial unreadable && sout run_scmac033 | grep -q "^Not complete: find stopped early, or folders were moved meanwhile\."'
  echo 999 >"$SCF/findcut"; scan run_scmac034 3 clamav
  tcheck "[$s] security.scan (macOS): ... ClamAV does not get such a place as a whole folder, and has a gap" eval '
    shas run_scmac034 "\"a\":\"malware\",\"s\":\"partial\"" && shasnt run_scmac034 cloud_files && noreads Users/ada/loc'
  echo 'find: fts_read: No such file or directory' >"$SCF/findsay"; echo 999 >"$SCF/findcut"; scan run_scmac035 3 yara
  tcheck "[$s] security.scan (macOS): ... the same when it speaks of its own walk" cov run_scmac035 yara partial unreadable
  printf 'find: %s/Users/ada/gone: No such file or directory\n' "$SCR" >"$SCF/findsay"; echo 999 >"$SCF/findcut"; scan run_scmac036 3 clamav
  tcheck "[$s] security.scan (macOS): ... what it names is really gone: no second look, no gap" eval 'cov run_scmac036 malware ok && ! sout run_scmac036 | grep "^Not complete"'
  # An app that cannot be looked through is not given to codesign
  mkdir -p "$SCR/opt/Cut.app/Contents/MacOS"; : >"$SCR/opt/Cut.app/Contents/MacOS/unsigned"; printf 'Program=/opt/Cut.app/Contents/MacOS/unsigned\n' >"$SCR/Library/LaunchDaemons/com.cut.plist"
  printf 'find: %s/Users/ada: No such file or directory\n' "$SCR" >"$SCF/findsay"; echo 999 >"$SCF/findcut"; scan run_scmac037 1; rm -f "$SCF/findcut"
  tcheck "[$s] security.scan (macOS): an app that find gives up on: codesign does not read it, a gap" eval 'cov run_scmac037 persist partial unreadable && notran "^codesign .*Cut.app"'
  scan run_scmac038 1; rm -rf "$SCR/opt/Cut.app" "$SCR/Library/LaunchDaemons/com.cut.plist"
  tcheck "[$s] security.scan (macOS): ... and without that it does" eval 'cov run_scmac038 persist ok && ran "^codesign .*Cut.app"'
  # A person with two homes: both are looked at
  mkdir -p "$SCR/Users/ada two/Library/LaunchAgents"; printf 'Program=/private/tmp/two\n' >"$SCR/Users/ada two/Library/LaunchAgents/two.plist"; printf 'root /var/root\nada /Users/ada /Users/ada two\n' >"$SCF/uhomes"
  scan run_scmac039 1; rm -rf "$SCR/Users/ada two"; printf 'root /var/root\nada /Users/ada\n' >"$SCF/uhomes"
  tcheck "[$s] security.scan (macOS): a person with two homes: the second is looked at too" shas run_scmac039 '"persist.temp_path","sub":"/Users/ada two/Library/LaunchAgents/two.plist"' '"a":"persist","s":"ok"'
  # ... and nothing of either is news at the first scan; what comes later is
  two() { mkdir -p "$1/Library/LaunchAgents" "$1/Library/Application Support/Firefox/Profiles/p/extensions" "$1/.ssh"; printf 'Program=/usr/bin/true\n' >"$1/Library/LaunchAgents/$2.plist"
    : >"$1/Library/Application Support/Firefox/Profiles/p/extensions/$2@x.xpi"; echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI$2 $2" >"$1/.ssh/authorized_keys"; }
  rm -f "$R/scan/seen"; two "$ha" oneone; two "$SCR/Users/ada two" twotwo; printf 'root /var/root\nada /Users/ada /Users/ada two\n' >"$SCF/uhomes"
  scan run_scmac040 1
  tcheck "[$s] security.scan (macOS): a person with two homes: nothing of them is new at the first scan" eval 'cov run_scmac040 persist ok && shasnt run_scmac040 oneone twotwo persist.new_'
  printf 'Program=/usr/bin/true\n' >"$SCR/Users/ada two/Library/LaunchAgents/later.plist"; scan run_scmac041 1
  tcheck "[$s] security.scan (macOS): ... what comes later in the second one is" eval 'shas run_scmac041 "\"persist.new_startup\",\"sub\":\"/Users/ada two/Library/LaunchAgents/later.plist\"" && shasnt run_scmac041 oneone twotwo'
  # Two accounts with one ID are the same to the list
  rm -f "$R/scan/seen"; printf 'root 0\nada 501\nbob 501\n' >"$SCF/uids"; printf 'root /var/root\nada /Users/ada\nbob /Users/ada two\n' >"$SCF/uhomes"; scan run_scmac042 1
  tcheck "[$s] security.scan (macOS): two accounts with one ID: the same" eval 'cov run_scmac042 persist ok && shasnt run_scmac042 oneone twotwo persist.new_'
  rm -rf "$SCR/Users/ada two" "$ha/.ssh" "$ha/Library/LaunchAgents/oneone.plist" "$ha/Library/Application Support/Firefox"; printf 'root 0\nada 501\n' >"$SCF/uids"; printf 'root /var/root\nada /Users/ada\n' >"$SCF/uhomes"
  # The first look for YARA is cut once: what it would have seen is still told
  : >"$ha/loc/far.dataless"; printf 'find: %s/Users/ada: No such file or directory\n' "$SCR" >"$SCF/findsay"; echo 1 >"$SCF/findcut"; echo "Users/ada ! -fstype local -prune -o -flags +dataless -print -quit" >"$SCF/findon"
  scan run_scmac043 3 yara; rm -f "$SCF/findon"
  tcheck "[$s] security.scan (macOS): the first look for YARA is cut: it looks again, and tells of the cloud file" eval 'cov run_scmac043 yara partial cloud_files && test "$(cat "$SCF/findcut")" = 0'
  rm -f "$ha/loc/far.dataless"
  # find is killed after it could not read a folder: that is a cut, not only a folder
  printf 'find: %s/Users/x: Permission denied\n' "$SCR" >"$SCF/findsay"; echo 137 >"$SCF/findrc"; echo 999 >"$SCF/findcut"; scan run_scmac044 3 clamav; rm -f "$SCF/findcut" "$SCF/findrc"
  tcheck "[$s] security.scan (macOS): find is killed, and had a folder it could not read: ClamAV does not get that place, a gap" eval 'cov run_scmac044 malware partial failed && noreads Users/ada/loc'
  # A ClamAV package with such a path in a form the client does not know is not used
  cp "$SCDL/libraries" "$TO/libraries"; i=45
  for x in /tmp/tmp_other/ssl /usr/local/clamav2/lib /opt/mussels/ssl '/private/tmp/mussels-macos/ssl' 'OPENSSLDIR: "/opt/b/ssl"' 'MODULESDIR: "/var/tmp/b"'; do
    rm -rf "$R/tools/clamav-1.5.5" "$TO/pk"; mkdir -p "$TO/pk/usr/local/clamav/lib"; printf 'x/usr/local/clamav/lib\0y/tmp/tmp_mussels_output/m/ssl\0%s\0' "$x" >"$TO/pk/usr/local/clamav/lib/libclamav.1.dylib"
    ( cd "$TO/pk" && tar -czf "$SCDL/libraries" usr ); scan "run_scmac0$i" 2 clamav
    tcheck "[$s] security.scan (macOS): a ClamAV package that still holds $x is not used" eval 'cov "run_scmac0$i" malware unavailable failed && notran "^(clamscan|freshclam) " && ! [ -e "$R/tools/clamav-1.5.5" ] && ! [ -e "$R/tools/new" ]'
    i=$((i + 1)); done
  cp "$TO/libraries" "$SCDL/libraries"; rm -rf "$TO/pk"
  SC_DF=700000; scan run_scmac030 3 yara; unset SC_DF
  tcheck "[$s] security.scan (macOS): no room for the list: a gap" cov run_scmac030 yara partial no_space
  rm -rf "$SCR/var/root" "$SCR/var/db"; cp "$TO/uids" "$TO/uhomes" "$SCF/"
  rm -rf "$ha/Library/LaunchAgents/"*.plist "$b" "$ha"/*.dataless "$ha/.ssh" "$ha/Documents" "$ha/Desktop" "$ha/Movies" "$ha/Library/Caches" "$ha/plain" "$ha/Library/CloudStorage" "$ha/evil"
  printf '/dev/disk9 on /Users/ada/z\nx on /Users/ada (smbfs, a) (apfs, local, mounted by ada)\n/dev/disk8 on /Users/ada/w (devfs,\nx (apfs, local)\n' >>"$SCF/mount"; scan run_scmac007 3 "$ALL"
  tcheck "[$s] security.scan (macOS): a mount name with a newline forges a line: a gap, never ok" shas run_scmac007 '"a":"yara","s":"partial","r":"odd_mount"' '"a":"malware","s":"partial","r":"odd_mount"'
  printf '/dev/disk3s1 on / (apfs, local)\nx on /Users/ada (smbfs, a)\n' >"$SCF/mount"; scan run_scmac008 3 "$ALL"
  tcheck "[$s] security.scan (macOS): ... a forged line for a home: the home is scanned" reads "$SCR/Users/ada/loc/inside"
  tcheck "[$s] security.scan (macOS): ... and both areas have a real gap" shas run_scmac008 '"a":"yara","s":"partial","r":"odd_mount"' '"a":"malware","s":"partial","r":"odd_mount"'
  printf '/dev/disk3s1 on / (apfs, local)\nx on /Users/ada/loc (smbfs, a)\n' >"$SCF/mount"; scan run_scmac009 3 "$ALL"
  tcheck "[$s] security.scan (macOS): ... a local mount called a network one is scanned" eval '! out ada/loc yara && ! out ada/loc clam'
  tcheck "[$s] security.scan (macOS): ... with a gap" cov run_scmac009 yara partial odd_mount
  printf '/dev/disk3s1 on / (apfs, local)\nx on /Users/ada/my nas (smbfs, a)\n' >"$SCF/mount"; SC_HANG="df"; SC_HANGON="my nas"; scan run_scmac010 3 yara; unset SC_HANG SC_HANGON
  tcheck "[$s] security.scan (macOS): a dead mount where df hangs: not left out, a gap, and the scan goes on" eval '! out "my nas" yara && cov run_scmac010 yara partial odd_mount'
  # An ad hoc signature, a hook with a secret argument, a person whose startup item hangs
  rm -f "$SCF/mount" "$SCF/df"; printf 'Program=/opt/adhoc\n' >"$SCR/Library/LaunchDaemons/com.adhoc.plist"; : >"$SCR/opt/adhoc"; printf 'Program=/System/Volumes/Data/opt/unsigned2\n' >"$SCR/Library/LaunchDaemons/com.data.plist"
  mkdir -p "$SCR/System/Volumes/Data/opt"; : >"$SCR/System/Volumes/Data/opt/unsigned2"; echo '/opt/hook --token SECRETTOKEN' >"$SCF/defaults-LoginHook"; printf 'ProgramArguments_0=/bin/sh\nProgramArguments_1=-c\nProgramArguments_2=/tmp/z\n' >"$SCR/Library/LaunchDaemons/com.c.plist"
  chmod -R go-w "$SCR/opt" "$SCR/System"
  mkdir -p "$SCR/Users/eve/Library/LaunchAgents"; printf 'Program=/usr/bin/true\n' >"$SCR/Users/eve/Library/LaunchAgents/com.eve.plist"; printf 'Program=/usr/bin/true\n' >"$SCR/Users/ada/Library/LaunchAgents/com.hang.plist"
  SC_HANG=PlistBuddy; SC_HANGON=com.hang; SC_PART=40; scan run_scmac006 1; unset SC_HANG SC_HANGON SC_PART
  tcheck "[$s] security.scan (macOS): an ad hoc signature is none, nor is the writable volume under /System Apple's" shas run_scmac006 '"persist.unsigned_startup","sub":"/opt/adhoc"' '"persist.unsigned_startup","sub":"/System/Volumes/Data/opt/unsigned2"'
  tcheck "[$s] security.scan (macOS): a login hook is named by its program, never with its arguments" shas run_scmac006 '"persist.new_startup","sub":"LoginHook /opt/hook"'
  tcheck "[$s] security.scan (macOS): ..." noleak run_scmac006 SECRETTOKEN
  tcheck "[$s] security.scan (macOS): one person's item that hangs: timeout, and the system's items and the next person's are there" shas run_scmac006 '"a":"persist","s":"partial","r":"timeout"' '"sub":"/Library/LaunchDaemons/com.c.plist"' '"persist.temp_path","sub":"/Library/LaunchDaemons/com.c.plist"' \
    '"sub":"/Users/eve/Library/LaunchAgents/com.eve.plist"'
  # Other names of a place, a newline in a program's name, a later argument, a large or hidden item, root's own login hook
  rm -f "$SCR/Library/LaunchDaemons"/*.plist "$SCR/Users/ada/Library/LaunchAgents"/*.plist "$SCF/defaults-LoginHook"
  ld() { printf "$2\n" >"$SCR/Library/LaunchDaemons/$1.plist"; }
  ld a1 'Program=/System/./Volumes/Data/opt/unsigned2'; ld a2 'Program=/System/Volumes/Data/private/var/folders/x'; ld a3 'Program=/Private/TMP/x'; ld a4 'ProgramArguments_0=/bin/sh\nProgramArguments_1=-e\nProgramArguments_2=-x\nProgramArguments_3=-u\nProgramArguments_4=-c\nProgramArguments_5=exec /tmp/x'
  ld a5 'Program=/opt/good'; ld a6 'Program=/opt/unsigned3\001/opt/good'; ld .a7 'Program=/usr/bin/true'; ld a8 'Program=/USR/bin/true'; { echo 'Program=/opt/adhoc'; head -c 1100000 /dev/zero | tr '\000' '#'; } >"$SCR/Library/LaunchDaemons/a9.plist"
  : >"$SCR/opt/good"; mkdir -p "$SCR/opt/unsigned3$nl/opt" "$SCR/System/Volumes/Data/private/var/folders"; : >"$SCR/opt/unsigned3$nl/opt/good"; chmod -R go-w "$SCR/opt" "$SCR/Library"; printf '_evil 505\n_www 70\nroot 0\nada 501\n' >"$SCF/uids"; printf '_evil /var/empty\n_www /Library/WebServer\nroot /var/root\nada /Users/ada\n' >"$SCF/uhomes"
  scan run_scmac012 1
  tcheck "[$s] security.scan (macOS): an unsigned program under /System/./Volumes/Data, and one whose name has a newline and a signed program's name after it" shas run_scmac012 '"persist.unsigned_startup","sub":"/System/./Volumes/Data/opt/unsigned2"' '"persist.unsigned_startup","sub":"/opt/unsigned3?/opt/good"'
  tcheck "[$s] security.scan (macOS): ... temporary folders on the data volume, in other case, and as the sixth argument" shas run_scmac012 '"persist.temp_path","sub":"/Library/LaunchDaemons/a2.plist"' '"persist.temp_path","sub":"/Library/LaunchDaemons/a3.plist"' '"persist.temp_path","sub":"/Library/LaunchDaemons/a4.plist"'
  tcheck "[$s] security.scan (macOS): ... Apple's own in other case and a signed one are fine" shasnt run_scmac012 '"persist.temp_path","sub":"/Library/LaunchDaemons/a8' '"persist.temp_path","sub":"/Library/LaunchDaemons/a5' '"persist.unsigned_startup","sub":"/opt/good"' '"persist.unsigned_startup","sub":"/USR'
  tcheck "[$s] security.scan (macOS): ... a hidden item, and an account with _ that is none of Apple's" shas run_scmac012 '"sub":"/Library/LaunchDaemons/.a7.plist"' '"account.new_user","sub":"_evil"'
  tcheck "[$s] security.scan (macOS): ... an item over 1 MiB: too_many" cov run_scmac012 persist partial too_many
  rm -f "$SCR/Library/LaunchDaemons"/*.plist "$SCR/Library/LaunchDaemons"/.a7.plist; printf 'Program=/usr/bin/true\n' >"$SCR/Users/ada/Library/LaunchAgents/a.hang.plist"; printf 'ProgramArguments_0=/tmp/x\n' >"$SCR/Users/ada/Library/LaunchAgents/b.plist"
  SC_HANG=PlistBuddy; SC_HANGON=a.hang; SC_ITEM=4; scan run_scmac013 1; unset SC_HANG SC_HANGON SC_ITEM
  tcheck "[$s] security.scan (macOS): one item that hangs does not end the same person's others" shas run_scmac013 '"persist.temp_path","sub":"/Users/ada/Library/LaunchAgents/b.plist"' '"a":"persist","s":"partial","r":"timeout"'
  printf '12.7\n' >"$SCF/swvers"; scan run_scmac004 2 clamav
  tcheck "[$s] security.scan level 2 on macOS 12: ClamAV unsupported_os" cov run_scmac004 malware unavailable unsupported_os
  unset SC_OS

  # -- parameters -------------------------------------------------------------------------------------
  i=0
  for c in '"level":"4"' '"level":"1","tools":"clamav,evil"' '"level":"1","tools":"clamav;id"' '"level":"1","url":"x"'; do
    i=$((i + 1)); mkpay "run_scprm00$i" security.scan "$c" 1900000000 600; srun "run_scprm00$i"
    tcheck "[$s] security.scan: refused before anything runs: $c" sh -c "grep -qx 'result run_scprm00$i refused -1' '$TO/calls' && ! grep -v '^find ' '$TO/sc.log'"      # (the runner itself uses find)
  done
  lvl off; scan run_scoff001 1
  tcheck "[$s] security.scan at level off: refused without fetching" sh -c "grep -qx 'result run_scoff001 refused -1' '$TO/calls' && ! grep -q 'fetch run_scoff001' '$TO/calls'"
  lvl catalog
  chmod -R u+rwx "$SCR" 2>/dev/null; rm -rf "$SCR" "$SCF" "$SCBIN" "$R/scan" "$R/tools"
}
