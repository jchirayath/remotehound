# More services tests (@feature:services), sourced by client/test/run.sh.
# Exercises remotehound-services and the watchdog's svc= fact (ADR-0020, protocol
# section 14) with stub name lookups (getent, dscacheutil) that answer from a file.
# No real name is resolved and no real tunnel is touched.
#
# services_setup_stubs    once: writes the stubs into $WORK/svcstub
# services_suite SHELL    every check, with the scripts run by SHELL

spass() { PASSES=$((PASSES + 1)); echo "PASS @feature:services $*"; }
sfail() { FAILS=$((FAILS + 1)); echo "FAIL @feature:services $*"; }
scheck() { sn_=$1; shift; if "$@"; then spass "$sn_"; else sfail "$sn_"; fi; }

SVSTUB="$WORK/svcstub"

services_setup_stubs() {
  mkdir -p "$SVSTUB"
  # Both answer from $SV/resolve: lines "<name> <address>".
  cat >"$SVSTUB/getent" <<'EOF'
#!/bin/sh
[ "$1" = ahostsv4 ] || exit 2
printf '%s\n' "$2" >>"$SV/lookups"
awk -v n="$2" '$1 == n { print $2 "      STREAM " n }' "$SV/resolve" 2>/dev/null | grep . || exit 2
EOF
  cat >"$SVSTUB/dscacheutil" <<'EOF'
#!/bin/sh
[ "$1 $2 $3 $4" = "-q host -a name" ] || exit 2
printf '%s\n' "$5" >>"$SV/lookups"
awk -v n="$5" '$1 == n { print "name: " n; print "ip_address: " $2; print "" }' "$SV/resolve" 2>/dev/null
EOF
  chmod 755 "$SVSTUB"/*
}

services_suite() {
  s=$1
  ST="$WORK/$s services"; V="$ST/remotehound"; SV="$ST/out"; SCF="$V/services.conf"
  DID=dev_svc0001
  extract "$BS" RH_SERVICES_EOF >"$WORK/remotehound-services"
  sreset() {   # a fresh system install with remotehound-services and no services
    rm -rf "$ST"; mkdir -p "$V" "$SV"
    cp "$WORK/remotehound-services" "$V/remotehound-services"; chmod 700 "$V/remotehound-services"
    printf 'RH_DEVICE_ID=%s\nRH_SSH_HOST=rh.test.invalid\nRH_SSH_PORT=2222\nRH_FORWARDS=22:localhost:22\nRH_CLIENT_VERSION=15\nRH_OS=linux\nRH_SERVICES=ssh:22\nRH_KEYFILE=id_ed25519\n' "$DID" >"$V/device.conf"
    printf '[rh.test.invalid]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAbcdefghijklmnopqrstuvwxyz0123456789ABCDEFG\n' >"$V/known_hosts"
    printf 'not a real key\n' >"$V/id_ed25519"; chmod 600 "$V/id_ed25519"
    printf 'nas.lan 192.168.1.30\nhome.lan 127.0.0.1\nevil.lan 93.184.216.34\nmixed.lan 10.0.0.5\nmixed.lan 8.8.8.8\nmeta.lan 169.254.169.254\nhalf.lan 10.0.0.6\nhalf.lan 169.254.1.1\n' >"$SV/resolve"
    : >"$SV/lookups"
  }
  srun() {     # srun ARGS...: remotehound-services as root (SR_ROOT=0: not), RC, output in $SV/last
    env PATH="$SVSTUB:$PATH" RH_TEST_MODE=1 RH_TEST_ROOT="${SR_ROOT:-1}" RH_TEST_SCOPE="${SR_SCOPE:-system}" RH_TEST_OS="${SR_OS:-linux}" \
      SV="$SV" $(shcmd "$s") "$V/remotehound-services" "$@" >"$SV/last" 2>&1
    RC=$?
  }

  # -- add, list, remove ---------------------------------------------------------------------
  sreset; srun add rdp 192.168.1.20:3389
  scheck "[$s] add rdp 192.168.1.20:3389: exit 0, identity 10000, waits for approval, reconnects" sh -c "
    test $RC = 0 && grep -q 'Added service 10000: rdp to 192.168.1.20:3389' '$SV/last' && grep -q 'waiting for approval' '$SV/last' &&
    tail -n 1 '$SV/last' | grep -q 'would reconnect the tunnel'"
  scheck "[$s] add: services.conf (600) holds the line" sh -c "
    test \"\$(cat '$SCF')\" = '10000 rdp 192.168.1.20 3389' && test \"\$(ls -l '$SCF' | cut -c1-10)\" = -rw------- && test ! -e '$SCF.tmp' && test ! -e '$V/.services_lock'"
  srun add ssh 127.0.0.1:2222
  scheck "[$s] add 127.0.0.1: written as localhost, identity 10001" sh -c "test $RC = 0 && grep -qx '10001 ssh localhost 2222' '$SCF'"
  srun add vnc nas.lan:5900
  scheck "[$s] add a name that resolves to a private address: kept as the name, looked up once" sh -c "
    test $RC = 0 && grep -qx '10002 vnc nas.lan 5900' '$SCF' && test \"\$(cat '$SV/lookups')\" = nas.lan"
  srun add ssh home.lan:22
  scheck "[$s] add a name that resolves to loopback: accepted" sh -c "test $RC = 0 && grep -qx '10003 ssh home.lan 22' '$SCF'"
  SR_OS=macos; : >"$SV/lookups"; srun add rdp nas.lan:3389; SR_OS=linux
  scheck "[$s] add on macOS: the name is looked up with dscacheutil" sh -c "test $RC = 0 && grep -qx '10004 rdp nas.lan 3389' '$SCF' && test \"\$(cat '$SV/lookups')\" = nas.lan"
  SR_ROOT=0; srun list; SR_ROOT=1
  scheck "[$s] list: every service with its target, no root needed" sh -c "
    test $RC = 0 && grep -Eq '^10000 +rdp +192.168.1.20:3389\$' '$SV/last' && grep -Eq '^10002 +vnc +nas.lan:5900\$' '$SV/last' && test \$(grep -c '^100' '$SV/last') = 5"
  srun remove 10001
  scheck "[$s] remove 10001: exit 0, only that line goes, reconnects" sh -c "
    test $RC = 0 && ! grep -q '^10001 ' '$SCF' && test \$(wc -l <'$SCF') -eq 4 && grep -q 'Removed service 10001' '$SV/last' && grep -q 'would reconnect' '$SV/last'"
  srun add ssh 10.1.2.3:22
  scheck "[$s] add after a remove: takes the lowest free identity (10001)" sh -c "test $RC = 0 && grep -qx '10001 ssh 10.1.2.3 22' '$SCF'"
  srun remove 10999
  scheck "[$s] remove an unknown identity: exit 1, says so" sh -c "test $RC = 1 && grep -q 'there is no service 10999' '$SV/last'"
  sreset; srun list
  scheck "[$s] list with none: says how to add one" sh -c "test $RC = 0 && grep -q 'No more services' '$SV/last' && grep -qF '<ssh|rdp|vnc|http|https>' '$SV/last'"

  # -- web pages (http, https; client v14) ------------------------------------------------------
  sreset; srun add http 192.168.1.40:80
  scheck "[$s] add http 192.168.1.40:80: exit 0, identity 10000, waits for approval" sh -c "
    test $RC = 0 && grep -q 'Added service 10000: http to 192.168.1.40:80' '$SV/last' && grep -qx '10000 http 192.168.1.40 80' '$SCF'"
  srun add https nas.lan:443
  scheck "[$s] add https to a name on this network: kept as the name" sh -c "test $RC = 0 && grep -qx '10001 https nas.lan 443' '$SCF'"
  srun add http localhost:8080
  scheck "[$s] add http localhost:8080: accepted" sh -c "test $RC = 0 && grep -qx '10002 http localhost 8080' '$SCF'"
  srun add https 192.168.1.40:80
  scheck "[$s] add https to the target of an http service: another service" sh -c "test $RC = 0 && grep -qx '10003 https 192.168.1.40 80' '$SCF'"
  srun add ssh 169.254.10.20:22
  scheck "[$s] add ssh 169.254.10.20: still accepted (only web pages refuse link-local)" sh -c "test $RC = 0 && grep -qx '10004 ssh 169.254.10.20 22' '$SCF'"
  srun add vnc meta.lan:5900
  scheck "[$s] add vnc to a name that resolves to 169.254.x: still accepted" sh -c "test $RC = 0 && grep -qx '10005 vnc meta.lan 5900' '$SCF'"
  SR_ROOT=0; srun list; SR_ROOT=1
  scheck "[$s] list: http and https with their targets" sh -c "
    test $RC = 0 && grep -Eq '^10000 +http +192.168.1.40:80\$' '$SV/last' && grep -Eq '^10001 +https +nas.lan:443\$' '$SV/last' && test \$(grep -c '^100' '$SV/last') = 6"
  srun remove 10001
  scheck "[$s] remove an https service: only that line goes" sh -c "test $RC = 0 && ! grep -q '^10001 ' '$SCF' && test \$(wc -l <'$SCF') -eq 5"

  # -- public links (web pages only; client v15) ---------------------------------------------------
  sreset; srun add https localhost:8443 --public
  scheck "[$s] add https ... --public: exit 0, says public links are allowed, reconnects" sh -c "
    test $RC = 0 && grep -q 'Added service 10000: https to localhost:8443' '$SV/last' && grep -q 'Public links are allowed for it' '$SV/last' &&
    tail -n 1 '$SV/last' | grep -q 'would reconnect the tunnel'"
  scheck "[$s] add --public: services.conf (600) holds the entry, then 'public 10000'" sh -c "
    test \"\$(cat '$SCF')\" = \"\$(printf '10000 https localhost 8443\npublic 10000')\" && test \"\$(ls -l '$SCF' | cut -c1-10)\" = -rw-------"
  srun add --public http 192.168.1.40:80
  scheck "[$s] add --public before the kind: accepted" sh -c "test $RC = 0 && grep -qx '10001 http 192.168.1.40 80' '$SCF' && grep -qx 'public 10001' '$SCF'"
  srun add http localhost:8080
  scheck "[$s] add http without --public: not public" sh -c "test $RC = 0 && grep -qx '10002 http localhost 8080' '$SCF' && ! grep -qx 'public 10002' '$SCF' && ! grep -q 'Public links' '$SV/last'"
  srun add ssh 10.0.0.1:22
  scheck "[$s] add after public entries: the entries stay above the public lines" sh -c "
    test \"\$(cat '$SCF')\" = \"\$(printf '10000 https localhost 8443\n10001 http 192.168.1.40 80\n10002 http localhost 8080\n10003 ssh 10.0.0.1 22\npublic 10000\npublic 10001')\""
  cp "$SCF" "$SV/before"
  for k in ssh rdp vnc; do
    srun add "$k" 192.168.1.50:1234 --public
    scheck "[$s] add $k --public: refused (exit 1, says why), nothing written" sh -c "
      test $RC = 1 && grep -qF 'public links are only for web pages (http, https), not $k' '$SV/last' && cmp -s '$SV/before' '$SCF'"
  done
  SR_ROOT=0; srun list; SR_ROOT=1
  scheck "[$s] list: public services are marked, the others are not" sh -c "
    test $RC = 0 && grep -Eq '^10000 +https +localhost:8443 +\\(public links allowed\\)\$' '$SV/last' &&
    grep -Eq '^10001 +http +192.168.1.40:80 +\\(public links allowed\\)\$' '$SV/last' &&
    grep -Eq '^10002 +http +localhost:8080\$' '$SV/last' && grep -Eq '^10003 +ssh +10.0.0.1:22\$' '$SV/last'"
  srun public 10002 on
  scheck "[$s] public 10002 on: exit 0, target and identity unchanged, reconnects" sh -c "
    test $RC = 0 && grep -q 'Service 10002 now allows public links' '$SV/last' && grep -qx '10002 http localhost 8080' '$SCF' &&
    grep -qx 'public 10002' '$SCF' && test \$(grep -c '^1000' '$SCF') = 4 && tail -n 1 '$SV/last' | grep -q 'would reconnect'"
  srun public 10002 on
  scheck "[$s] public 10002 on again: exit 0, says so, one line only, no reconnect" sh -c "
    test $RC = 0 && grep -q 'already allows public links' '$SV/last' && test \$(grep -cx 'public 10002' '$SCF') = 1 && ! grep -q reconnect '$SV/last'"
  srun public 10000 off
  scheck "[$s] public 10000 off: exit 0, only its public line goes, says links end, reconnects" sh -c "
    test $RC = 0 && grep -q 'Service 10000 no longer allows public links' '$SV/last' && ! grep -qx 'public 10000' '$SCF' &&
    grep -qx '10000 https localhost 8443' '$SCF' && grep -qx 'public 10001' '$SCF' && grep -qx 'public 10002' '$SCF' && grep -q 'would reconnect' '$SV/last'"
  srun public 10000 off
  scheck "[$s] public 10000 off again: exit 0, says so, no reconnect" sh -c "test $RC = 0 && grep -q 'already does not allow' '$SV/last' && ! grep -q reconnect '$SV/last'"
  cp "$SCF" "$SV/before"
  while IFS='|' read -r args rc want; do
    # shellcheck disable=SC2086
    srun $args
    scheck "[$s] refused '$args': exit $rc, says why, nothing written" sh -c "test $RC = $rc && grep -qF \"\$1\" '$SV/last' && cmp -s '$SV/before' '$SCF'" rh "$want"
  done <<'EOF'
public 10003 on|1|public links are only for web pages (http, https); service 10003 is ssh
public 10003 off|1|public links are only for web pages (http, https); service 10003 is ssh
public 10009 on|1|there is no service 10009
public 9999 on|1|give the identity
public 10001 yes|2|usage
public 10001|2|usage
public 10001 on x|2|usage
add http 10.0.0.2:80 --public --public|2|usage
add http --public|2|usage
EOF
  SR_ROOT=0; srun public 10001 off; SR_ROOT=1
  scheck "[$s] public without root: refused, nothing changed" sh -c "test $RC = 1 && grep -q 'run this as root' '$SV/last' && cmp -s '$SV/before' '$SCF'"
  srun remove 10001
  scheck "[$s] remove a public service: its entry and its public line go" sh -c "
    test $RC = 0 && ! grep -q '10001' '$SCF' && grep -qx 'public 10002' '$SCF'"
  srun add https 192.168.1.41:443
  scheck "[$s] add into the freed identity without --public: not public (no consent inherited)" sh -c "
    test $RC = 0 && grep -qx '10001 https 192.168.1.41 443' '$SCF' && ! grep -qx 'public 10001' '$SCF'"
  # A v13/v14 services.conf (no public lines) reads as nothing public; stray or
  # tampered public lines are dropped at the next change.
  printf '10000 https localhost 8443\n10001 http 192.168.1.40 80\n' >"$SCF"; chmod 600 "$SCF"
  SR_ROOT=0; srun list; SR_ROOT=1
  scheck "[$s] list, a v14 services.conf: both listed, none public" sh -c "test $RC = 0 && test \$(grep -c '^1000' '$SV/last') = 2 && ! grep -q 'public links allowed' '$SV/last'"
  printf '10000 https localhost 8443\n10001 http 192.168.1.40 80\n10002 rdp 10.0.0.2 3389\npublic 10002\npublic 10009\npublic 10001 x\npublic abc\npublic 10000\npublic 10000\n' >"$SCF"
  SR_ROOT=0; srun list; SR_ROOT=1
  scheck "[$s] list, tampered public lines: only a web page's own line counts" sh -c "
    test $RC = 0 && grep -Eq '^10000 .*\\(public links allowed\\)\$' '$SV/last' && test \$(grep -c 'public links allowed' '$SV/last') = 1"
  srun public 10001 on
  scheck "[$s] the next change rewrites the file: valid public lines only, once each" sh -c "
    test $RC = 0 && test \"\$(cat '$SCF')\" = \"\$(printf '10000 https localhost 8443\n10001 http 192.168.1.40 80\n10002 rdp 10.0.0.2 3389\npublic 10000\npublic 10001')\""

  # -- refusals: nothing written ----------------------------------------------------------------
  sreset; srun add rdp 192.168.1.20:3389; cp "$SCF" "$SV/before"
  while IFS='|' read -r args want; do
    : >"$SV/lookups"
    # shellcheck disable=SC2086
    srun $args
    scheck "[$s] refused '$args': exit 1, says why" sh -c "test $RC = 1 && grep -qF \"\$1\" '$SV/last'" rh "$want"
    scheck "[$s] refused '$args': services.conf unchanged" cmp -s "$SV/before" "$SCF"
  done <<'EOF'
add rdp 8.8.8.8:3389|is not a private IPv4 address
add rdp 172.32.0.1:3389|is not a private IPv4 address
add rdp 192.169.1.1:3389|is not a private IPv4 address
add rdp 192.168.1.256:3389|is not a private IPv4 address
add rdp 192.168.01.1:3389|is not a private IPv4 address
add rdp fd00::1:3389|IPv6 targets are not offered
add rdp [fd00::1]:3389|IPv6 targets are not offered
add rdp a_b.lan:3389|is not a host name
add rdp 0x8.0x8.0x8.0x8:3389|is not a host name
add rdp 0x08080808:3389|is not a host name
add rdp -oProxyCommand=x:3389|is not a host name
add rdp aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.lan:22|is not a host name
add rdp evil.lan:3389|resolves to 93.184.216.34
add rdp mixed.lan:3389|resolves to 8.8.8.8
add rdp nowhere.lan:3389|does not resolve
add rdp 192.168.1.20:3389|is already service 10000
add rdp 192.168.1.20:0|the port must be
add rdp 192.168.1.20:70000|the port must be
add rdp 192.168.1.20:022|the port must be
add rdp 192.168.1.20:x|the port must be
add rdp 192.168.1.20|<host>:<port>
add ftp 192.168.1.20:21|the kind is ssh, rdp, vnc, http or https
add HTTP 192.168.1.20:80|the kind is ssh, rdp, vnc, http or https
add rdp;id 192.168.1.20:80|the kind is ssh, rdp, vnc, http or https
add http 169.254.169.254:80|web pages cannot be reached at 169.254.x (link-local addresses include cloud metadata)
add https 169.254.1.1:443|web pages cannot be reached at 169.254.x
add http meta.lan:80|meta.lan resolves to 169.254.169.254: web pages cannot be reached at 169.254.x
add https half.lan:443|half.lan resolves to 169.254.1.1: web pages cannot be reached at 169.254.x
add http 8.8.8.8:80|is not a private IPv4 address
add https evil.lan:443|resolves to 93.184.216.34
remove 9999|give the identity
remove 10000;id|give the identity
EOF
  SR_ROOT=0; srun add rdp 192.168.1.21:3389; SR_ROOT=1
  scheck "[$s] add without root: refused, nothing changed" sh -c "test $RC = 1 && grep -q 'run this as root' '$SV/last' && cmp -s '$SV/before' '$SCF'"
  SR_SCOPE=user; srun add rdp 192.168.1.21:3389; SR_SCOPE=system
  scheck "[$s] add in a user-scope install: refused, nothing changed" sh -c "test $RC = 1 && grep -q 'needs a system-wide install' '$SV/last' && cmp -s '$SV/before' '$SCF'"
  for c in "" "add" "add rdp" "add rdp 1.2.3.4:1 x" "frob"; do
    # shellcheck disable=SC2086
    srun $c
    scheck "[$s] usage for '$c': exit 2" test "$RC" = 2
  done
  sreset; n=0
  while [ "$n" -lt 16 ]; do srun add ssh "10.0.0.1:$((n + 1))"; n=$((n + 1)); done
  cp "$SCF" "$SV/before"; srun add ssh 10.0.0.1:100
  scheck "[$s] the 17th service: refused, the 16 stay (10000-10015)" sh -c "
    test $RC = 1 && grep -q 'already 16 services' '$SV/last' && cmp -s '$SV/before' '$SCF' && test \$(wc -l <'$SCF') -eq 16 && grep -q '^10015 ' '$SCF'"

  # -- the watchdog: -R and svc= from services.conf --------------------------------------------
  extract "$BS" RH_TUNNEL_EOF >"$WORK/st-tunnel.sh"
  swd() {   # swd MODE ROOT: one connection of tunnel.sh; ssh's arguments in $SV/args
    rm -f "$V/state" "$SV/args"; cp "$WORK/st-tunnel.sh" "$V/tunnel.sh"
    mkdir -p "$ST/bin"; cp "$STUB/ssh" "$ST/bin/ssh"; cp "$STUB/caffeinate" "$ST/bin/caffeinate"
    env PATH="$ST/bin:$SVSTUB:$PATH" SV="$SV" RH_TEST_MODE=1 RH_TEST_FAST=1 RH_TEST_ROOT="$2" RH_TEST_OS=linux RH_TEST_TASKS_LOG="$SV/tasks.log" \
      RH_TEST_MAX_LOOPS=1 STUB_OUT="$SV" STUB_MODE="$1" STUB_DEV="$DID" $(shcmd "$s") "$V/tunnel.sh" 2>/dev/null & WPID=$!
    wait_pid "$WPID" 100
  }
  sreset; swd fail 1
  scheck "[$s] watchdog, no services.conf: svc=none, only the §2 forward" sh -c "
    grep -qx v2 '$SV/args' && grep -qx 'svc=none' '$SV/args' && test \$(grep -cx -- '-R' '$SV/args') = 1"
  printf '10000 rdp 192.168.1.20 3389\n10002 vnc nas.lan 5900\n10001 ssh localhost 2222\n' >"$SCF"; chmod 600 "$SCF"
  swd fail 1
  scheck "[$s] watchdog: -R <identity>:<host>:<port> for each, after the §2 forward" sh -c "
    a='$SV/args'; test \$(grep -cx -- '-R' \"\$a\") = 4 &&
    awk 'p == \"-R\" { r = r \" \" \$0 } { p = \$0 } END { exit !(r == \" 22:localhost:22 10000:192.168.1.20:3389 10002:192.168.1.30:5900 10001:localhost:2222\") }' \"\$a\""
  scheck "[$s] watchdog: svc= lists them in file order" grep -qx 'svc=10000:rdp:192.168.1.20:3389,10002:vnc:nas.lan:5900,10001:ssh:localhost:2222' "$SV/args"
  scheck "[$s] watchdog: a name is looked up at connect and ssh gets its address" sh -c "test \"\$(cat '$SV/lookups')\" = nas.lan"
  swd config 1
  scheck "[$s] watchdog: the real ssh parses the forwards (ssh -G)" sh -c "
    grep -Eqi '^remoteforward 10000 \\[?192.168.1.20\\]?:3389' '$SV/config' && grep -Eqi '^remoteforward 10002 \\[?192.168.1.30\\]?:5900' '$SV/config'"
  # The name now answers with a public address, or nothing: still reported
  # (the service and its logins stay), never forwarded.
  printf 'nas.lan 192.168.1.30\nnas.lan 8.8.4.4\n' >"$SV/resolve"; swd fail 1
  scheck "[$s] watchdog: a name that resolves to a public address now is reported, not forwarded" sh -c "
    grep -qx 'svc=10000:rdp:192.168.1.20:3389,10002:vnc:nas.lan:5900,10001:ssh:localhost:2222' '$SV/args' &&
    test \$(grep -cx -- '-R' '$SV/args') = 3 && ! grep -q '8.8.4.4\\|^10002:' '$SV/args' &&
    grep -q 'WARN services.conf: 10002: nas.lan does not resolve to an address on this network now' '$V/tunnel.log'"
  : >"$SV/resolve"; swd fail 1
  scheck "[$s] watchdog: a name that does not resolve now is reported, not forwarded" sh -c "
    grep -q '^svc=.*10002:vnc:nas.lan:5900' '$SV/args' && test \$(grep -cx -- '-R' '$SV/args') = 3"
  printf 'nas.lan 192.168.1.30\n' >"$SV/resolve"
  # A line written by hand (or tampered with) is checked like the command would.
  { printf '10003 rdp 8.8.8.8 3389\n10004 rdp 192.168.1.20 3389 extra\n10005 ftp 10.0.0.2 21\n'
    printf '99999 ssh 10.0.0.2 22\n11000 ssh 10.0.0.2 22\n10006 ssh 10.0.0.2 0\n10007 ssh a;id 22\n10008 ssh 127.0.0.1 22\n'
    printf '10000 ssh 10.0.0.9 22\n10009 ssh -oProxyCommand=x 22\n\n10010 vnc 10.9.8.7 5900\n10011 rdp 0x8.0x8.0x8.0x8 3389\n'; } >>"$SCF"
  swd fail 1
  scheck "[$s] watchdog, tampered lines: skipped, the valid ones kept" grep -qx 'svc=10000:rdp:192.168.1.20:3389,10002:vnc:nas.lan:5900,10001:ssh:localhost:2222,10010:vnc:10.9.8.7:5900' "$SV/args"
  scheck "[$s] watchdog, tampered lines: only valid -R" sh -c "
    test \$(grep -cx -- '-R' '$SV/args') = 5 && ! grep -q '8.8.8.8\|10.0.0.9\|ProxyCommand\|a;id\|127.0.0.1\|0x8' '$SV/args'"
  scheck "[$s] watchdog, tampered lines: each logged" sh -c "
    test \$(grep -c 'WARN services.conf: skipped a line that is not valid' '$V/tunnel.log') -ge 9 && grep -q 'WARN services.conf: skipped a second line for 10000' '$V/tunnel.log'"
  # Web pages (http, https): reported and forwarded like the others, never to 169.254.x.
  printf 'meta.lan 169.254.169.254\nnas.lan 192.168.1.30\nhalf.lan 10.0.0.6\nhalf.lan 169.254.1.1\n' >"$SV/resolve"
  printf '10000 http 192.168.1.40 80\n10001 https nas.lan 443\n10002 https meta.lan 443\n10003 http 169.254.169.254 80\n10004 ssh 169.254.10.20 22\n10005 vnc meta.lan 5900\n10006 https half.lan 8443\n' >"$SCF"
  swd fail 1
  scheck "[$s] watchdog, web pages: every entry in svc=, in file order" grep -qx 'svc=10000:http:192.168.1.40:80,10001:https:nas.lan:443,10002:https:meta.lan:443,10003:http:169.254.169.254:80,10004:ssh:169.254.10.20:22,10005:vnc:meta.lan:5900,10006:https:half.lan:8443' "$SV/args"
  scheck "[$s] watchdog, web pages: -R for http/https on this network; none to 169.254.x for web, ssh/vnc still there" sh -c "
    a='$SV/args'; test \$(grep -cx -- '-R' \"\$a\") = 5 &&
    awk 'p == \"-R\" { r = r \" \" \$0 } { p = \$0 } END { exit !(r == \" 22:localhost:22 10000:192.168.1.40:80 10001:192.168.1.30:443 10004:169.254.10.20:22 10005:169.254.169.254:5900\") }' \"\$a\""
  scheck "[$s] watchdog, web pages: each 169.254.x refusal logged" sh -c "
    grep -q 'WARN services.conf: 10003: web pages cannot be reached at 169.254.x (link-local addresses include cloud metadata); not forwarded' '$V/tunnel.log' &&
    grep -q 'WARN services.conf: 10002: meta.lan does not resolve to an address on this network now (169.254.x not counted for web pages); not forwarded' '$V/tunnel.log' &&
    grep -q 'WARN services.conf: 10006: half.lan does not resolve' '$V/tunnel.log' && ! grep -q 'WARN services.conf: 1000[0145]:' '$V/tunnel.log'"
  swd config 1
  scheck "[$s] watchdog, web pages: the real ssh parses the forwards (ssh -G)" sh -c "
    grep -Eqi '^remoteforward 10000 \\[?192.168.1.40\\]?:80' '$SV/config' && grep -Eqi '^remoteforward 10001 \\[?192.168.1.30\\]?:443' '$SV/config' &&
    ! grep -Eqi '^remoteforward 1000[236] ' '$SV/config'"
  # Public links (client v15): ":public" only on a web page root allowed them for.
  printf 'nas.lan 192.168.1.30\n' >"$SV/resolve"
  printf '10000 https localhost 8443\n10001 http 192.168.1.40 80\n10002 rdp 192.168.1.20 3389\n10003 https nas.lan 443\npublic 10000\npublic 10002\npublic 10003\npublic 10009\n' >"$SCF"
  : >"$V/tunnel.log"; swd fail 1
  scheck "[$s] watchdog, public links: :public only on the web pages with a public line" \
    grep -qx 'svc=10000:https:localhost:8443:public,10001:http:192.168.1.40:80,10002:rdp:192.168.1.20:3389,10003:https:nas.lan:443:public' "$SV/args"
  scheck "[$s] watchdog, public links: -R unchanged (no :public there), public lines are not entries" sh -c "
    a='$SV/args'; test \$(grep -cx -- '-R' \"\$a\") = 5 &&
    awk 'p == \"-R\" { r = r \" \" \$0 } { p = \$0 } END { exit !(r == \" 22:localhost:22 10000:localhost:8443 10001:192.168.1.40:80 10002:192.168.1.20:3389 10003:192.168.1.30:443\") }' \"\$a\" &&
    ! grep -q 'skipped a line that is not valid (public' '$V/tunnel.log'"
  scheck "[$s] watchdog, public links: a public line for rdp is ignored and logged" \
    grep -q 'WARN services.conf: 10002: public links are only for web pages (http, https); ignored' "$V/tunnel.log"
  printf '10000 https localhost 8443\n10001 http 192.168.1.40 80\n' >"$SCF"
  swd fail 1
  scheck "[$s] watchdog, a v14 services.conf: no :public anywhere" grep -qx 'svc=10000:https:localhost:8443,10001:http:192.168.1.40:80' "$SV/args"
  printf '10000 https localhost 8443\npublic 10000 extra\npublic x\n' >"$SCF"; : >"$V/tunnel.log"
  swd fail 1
  scheck "[$s] watchdog, malformed public lines: no :public, each logged as not valid" sh -c "
    grep -qx 'svc=10000:https:localhost:8443' '$SV/args' && test \$(grep -c 'WARN services.conf: skipped a line that is not valid (public' '$V/tunnel.log') = 2"
  printf '10000 https localhost 8443\npublic 10000\n' >"$SCF"; swd fail 0
  scheck "[$s] watchdog, not root: no svc= even with a public line" sh -c "grep -qx v2 '$SV/args' && ! grep -q '^svc=' '$SV/args'"
  printf 'nas.lan 192.168.1.30\n' >"$SV/resolve"
  n=0; : >"$SCF"; while [ "$n" -lt 17 ]; do printf '%s ssh 10.0.0.1 %s\n' "$((10000 + n))" "$((n + 1))" >>"$SCF"; n=$((n + 1)); done
  swd fail 1
  scheck "[$s] watchdog, 17 lines: 16 forwarded, the 17th skipped and logged" sh -c "
    test \$(grep -cx -- '-R' '$SV/args') = 17 && ! grep -q '10016' '$SV/args' && grep -q 'more than 16 entries; skipped 10016' '$V/tunnel.log'"
  printf '10000 rdp 192.168.1.20 3389\n' >"$SCF"
  swd fail 0
  scheck "[$s] watchdog, not root: no svc=, no extra -R" sh -c "grep -qx v2 '$SV/args' && ! grep -q '^svc=' '$SV/args' && test \$(grep -cx -- '-R' '$SV/args') = 1"
  rm -f "$V/remotehound-services"; swd fail 1
  scheck "[$s] watchdog, no remotehound-services (user install, older client): no svc=" sh -c "grep -qx v2 '$SV/args' && ! grep -q '^svc=' '$SV/args'"

  # -- the same input as the Windows client (ADR-0021 5e) ---------------------------------------
  # services_ps1.ps1 (run.sh section b) left its inputs and what remotehound-services.ps1
  # and tunnel.ps1 made of them in $WORK/psservices/parity; the sh client must make the same.
  PP="$WORK/psservices/parity"
  if [ -f "$PP/cmd.seq" ]; then
    sreset; cp "$PP/cmd.resolve" "$SV/resolve"
    while IFS= read -r c; do
      # shellcheck disable=SC2086
      [ -z "$c" ] || srun $c
    done <"$PP/cmd.seq"
    scheck "[$s] same as Windows: the same commands leave the same services.conf" cmp -s "$PP/cmd.conf" "$SCF"
    for cf in "$PP"/wd-*.conf; do
      b=${cf%.conf}
      cp "$cf" "$SCF"; cp "$b.resolve" "$SV/resolve"
      swd fail 1
      # svc= and the -R after the section 2 forward (22:localhost:22, from device.conf)
      { printf '%s\n' "$(grep '^svc=' "$SV/args")"
        awk 'p == "-R" { n++; if (n > 1) r = r (r == "" ? "" : " ") $0 } { p = $0 } END { print r }' "$SV/args"; } >"$SV/parity.out"
      scheck "[$s] same as Windows: ${b##*/} gives the same svc= and -R as tunnel.ps1" cmp -s "$b.out" "$SV/parity.out"
    done
  else
    echo "SKIP @feature:services [$s] same as Windows (pwsh not found)"
  fi

  # -- enrollment, reinstall and update ------------------------------------------------------------
  sbs() {   # sbs CODE ROOT: the bootstrap against the fake server, in $ST/enr
    mkbs "$1"
    env RH_TEST_MODE=1 RH_TEST_ROOT="$2" RH_TEST_OS=linux RH_TEST_DIR="$ST/enr" RH_TEST_SERVICES=ssh:22 \
      $(shcmd "$s") "$WORK/bs-$1.sh" >"$SV/last" 2>&1
    RC=$?
  }
  E="$ST/enr/remotehound"
  sreset; sbs k7q2mx 1
  scheck "[$s] enrol as root: remotehound-services written (700), no services.conf" sh -c "
    test $RC = 0 && cmp -s '$E/remotehound-services' '$WORK/remotehound-services' &&
    test \"\$(ls -l '$E/remotehound-services' | cut -c1-10)\" = -rwx------ && test ! -e '$E/services.conf' && grep -q 'remotehound-services' '$SV/last'"
  printf '10000 rdp 192.168.1.20 3389\n' >"$E/services.conf"; chmod 600 "$E/services.conf"; sbs k7q2my 1
  scheck "[$s] enrolled again as another device: services.conf removed" sh -c "test $RC = 0 && test ! -e '$E/services.conf'"
  sreset; sbs k7q2mx 0
  scheck "[$s] enrol without root: no remotehound-services" sh -c "test $RC = 0 && test ! -e '$E/remotehound-services'"
  sreset; printf '10000 rdp 192.168.1.20 3389\n' >"$SCF"; chmod 600 "$SCF"; cp "$SCF" "$SV/before"; printf 'old\n' >"$V/remotehound-services"
  sed -e "s#__RH_BASE_URL__#$BASE#" -e "s#__RH_UPDATE__#1#" "$BS" >"$WORK/supdate-$s.sh"
  RH_TEST_MODE=1 RH_TEST_DIR="$ST" $(shcmd "$s") "$WORK/supdate-$s.sh" >"$SV/last" 2>&1; RC=$?
  scheck "[$s] update mode: remotehound-services rewritten (700), services.conf kept" sh -c "
    test $RC = 0 && cmp -s '$V/remotehound-services' '$WORK/remotehound-services' &&
    test \"\$(ls -l '$V/remotehound-services' | cut -c1-10)\" = -rwx------ && cmp -s '$SV/before' '$SCF'"
  rm -rf "$V/next"; mkdir -p "$V/next"
  RH_TEST_MODE=1 RH_TEST_DIR="$ST" $(shcmd "$s") "$WORK/supdate-$s.sh" --signed-update >"$SV/last" 2>&1; RC=$?
  scheck "[$s] signed update: remotehound-services is one of the new files in next/, services.conf untouched" sh -c "
    test $RC = 0 && cmp -s '$V/next/remotehound-services' '$WORK/remotehound-services' && test ! -e '$V/next/services.conf' && cmp -s '$SV/before' '$SCF'"
}
