# Signed client versions (client.signed, ADR-0013, protocol section 12.12)
# (@feature:tasks), sourced by client/test/run.sh after tasks.sh. The payloads are
# signed here with throwaway keys and the same two tools devices check with; the
# server's signing command has its own tests (internal/clientsign).
#
# updates_setup          once: keys and scripts in $WORK/sign
# updates_suite SHELL    every check, after tasks_suite (uses its trun, TP, TO, R)

SG="$WORK/sign"

updates_setup() {
  mkdir -p "$SG"
  for k in one two other; do
    openssl genrsa -out "$SG/$k" 3072 2>/dev/null; chmod 600 "$SG/$k"
    openssl rsa -in "$SG/$k" -pubout 2>/dev/null | grep -v '^-' | tr -d '\n' >"$SG/$k.b64"
    ssh-keygen -y -P '' -f "$SG/$k" >"$SG/$k.pub"
  done
  for v in 6 7 8 9; do sed "s/^RH_CLIENT_VERSION=[0-9]* /RH_CLIENT_VERSION=$v /" "$BS" >"$SG/v$v.sh"; done
  { cat "$SG/v8.sh"; echo 'if then'; } >"$SG/syntax.sh"                           # the script itself
  sed 's/^# RemoteHound tunnel watchdog.*/if then/' "$SG/v8.sh" >"$SG/badfile.sh"  # a file it writes
  sed 's/^RH_TASKS_EOF$/exit 3\nRH_TASKS_EOF/; s/^SELF=\$0$/exit 3/' "$SG/v8.sh" >"$SG/badrun.sh"   # a runner that does not start
  sed 's|^  rh_write_tunnel >"$1/tunnel.sh$2"|  echo x >"$1/device.conf" \&\& rh_write_tunnel >"$1/tunnel.sh$2"|' "$SG/v8.sh" >"$SG/extra.sh"
  # RemoteHound's side of a restart: the new watchdog connects.
  printf 'sed -n "s/^RH_CLIENT_VERSION=//p" "$1/device.conf" >"$1/.connected"\n' >"$SG/connects"
  printf 'echo "$(sed -n "s/^RH_CLIENT_VERSION=//p" "$1/device.conf")" >>"$1/restarts"\n' >"$SG/silent"
}

# manifest FILE VERSION KIND KEY...: the text for script FILE
manifest() {
  mf=$1; mv=$2; mk=$3; shift 3
  printf 'remotehound-client-update v1\nversion=%s\nkind=%s\nsize=%s\nsha256=%s\n' "$mv" "$mk" "$(wc -c <"$mf" | tr -d ' ')" "$(tsha <"$mf")"
  for mk in "$@"; do printf 'key=%s\n' "$(cat "$SG/$mk.b64")"; done
}
# sign KEY: signs $SG/m
sign() {
  openssl dgst -sha256 -sign "$SG/$1" -out "$SG/m.rsa" "$SG/m"
  rm -f "$SG/m.sig"; ssh-keygen -q -Y sign -f "$SG/$1" -n "${2:-remotehound-client}" "$SG/m" 2>/dev/null
}
# send ID FILE: the payload with the manifest and signatures in $SG and script FILE
send() {
  printf '{"run_id":"%s","task":"client.signed","params":{%s},"deadline_unix":2000,"timeout_seconds":%s,"manifest_b64":"%s","signature_rsa_b64":"%s","signature_ssh_b64":"%s","script_b64":"%s"}\n' \
    "$1" "${SEND_PARAMS:-}" "${SEND_TIMEOUT:-120}" "$(tb64 <"$SG/m")" "$(tb64 <"$SG/m.rsa")" "$(tb64 <"$SG/m.sig")" "$(gzip -9c "$2" | tb64)" >"$TP/$1.json"
}

# updates_enrol SHELL: the public keys come with the enrollment script, once. Uses
# run.sh's TF (a system install made just before), O and mkbs.
updates_enrol() {
  s=$1
  ukf() {   # KEYS ROOT [OPTION]: enrols again with these keys in the script
    sed "s#^RH_UPDATE_KEYS=.*#RH_UPDATE_KEYS='$1'#" "$WORK/bs-k7q2mx.sh" >"$WORK/uk-$s.sh"
    RH_TEST_MODE=1 RH_TEST_ROOT=$2 RH_TEST_DIR="$TF" RH_TEST_SERVICES="ssh:22" $(shcmd "$s") "$WORK/uk-$s.sh" ${3:-} >"$O.uk" 2>&1; RC=$?
  }
  k1=$(cat "$SG/one.b64"); k2=$(cat "$SG/two.b64"); UK="$TF/remotehound/update-keys"
  ukf "$k1 $k2" 1 --tasks=catalog
  tcheck "[$s] enrol: the server's update keys are written, one per line (600), and step 1 says what catalog includes" sh -c "
    test $RC = 0 && printf '%s\n%s\n' '$k1' '$k2' | cmp -s - '$UK' && test \"\$(ls -l '$UK' | cut -c1-10)\" = -rw------- &&
    grep -q 'and new versions of this client that are signed' '$O.uk'"
  printf 'RH_TASKS=catalog\nRH_TASKS_PAUSED=0\nRH_UPDATES=off\n' >"$TF/remotehound/tasks.conf"; mkdir -p "$TF/remotehound/previous"
  ukf "$k2" 1 --tasks=custom
  tcheck "[$s] enrol again: the new keys replace the old ones, updates off is kept, an unfinished update is dropped" sh -c "
    printf '%s\n' '$k2' | cmp -s - '$UK' && grep -qx RH_TASKS=custom '$TF/remotehound/tasks.conf' && grep -qx RH_UPDATES=off '$TF/remotehound/tasks.conf' &&
    test ! -e '$TF/remotehound/previous'"
  printf 'echo "$*" >>"%s"\n' "$O.stop" >"$TF/remotehound/remotehound-tasks"; rm -f "$O.stop"
  ukf "$k2" 1
  tcheck "[$s] enrol again: task runners are held off first, and not any more afterwards" sh -c "grep -qx _stop-update '$O.stop' && test ! -e '$TF/remotehound/.installing'"
  ukf "$k2 AAAA" 1
  tcheck "[$s] enrol: an unusable key list is left out, and said" sh -c "test $RC = 0 && test ! -e '$UK' && grep -q 'keys for client updates are unusable' '$O.uk'"
  ukf "$k2" 0
  tcheck "[$s] enrol without root: no update keys" sh -c "test $RC = 0 && test ! -e '$UK'"
}

updates_suite() {
  s=$1
  mkdir -p "$TR/now"
  for f in "$R"/tasks/runs/*/state; do if grep -q reboot_pending "$f" 2>/dev/null; then rm -rf "${f%/state}"; fi; done   # of the suite before
  # fresh: version 6 installed, trusts "one" and "two"; snap/same compare the whole install
  fresh() {
    rm -rf "$R/previous" "$R/next" "$R/.installing" "$R/.connected" "$R/restarts" "$R/tasks/lock"
    cp "$WORK/tunnel.sh" "$R/tunnel.sh"; cp "$WORK/remotehound-tasks" "$R/remotehound-tasks"; cp "$WORK/uninstall.sh" "$R/uninstall.sh"
    printf '# the old watchdog\n' >>"$R/tunnel.sh"; rm -f "$R/remotehound-login"; printf 'exit 0 # old\n' >"$R/knock.sh"
    sed 's/^RH_CLIENT_VERSION=.*/RH_CLIENT_VERSION=6/' "$R/device.conf" >"$R/dc" && mv "$R/dc" "$R/device.conf"
    { cat "$SG/one.b64"; echo; cat "$SG/two.b64"; echo; } >"$R/update-keys"
    lvl catalog
  }
  snap() { rm -rf "$TR/now"; mkdir "$TR/now"; (cd "$R" && find . -path ./tasks -prune -o -type f ! -name .connected ! -name restarts -exec cksum {} \; | sort); }
  same() { [ "$(snap)" = "$BEFORE" ] && [ ! -e "$R/previous" ] && [ ! -e "$R/next" ]; }
  # denied ID TEXT NAME: the run is refused with TEXT and the install is as it was
  denied() {
    trun run "$1"
    if got "$1" refused -1 && out "$1" | grep -q "$2" && same && [ ! -e "$R/restarts" ]; then tpass "[$s] signed update: $3 -> refused, nothing changed"
    else tfail "[$s] signed update: $3 -> refused, nothing changed"; out "$1" | sed 's/^/    /'; fi
  }
  RH_TEST_SU_WAIT=4; RH_TEST_SU_HOOK="$SG/connects"; export RH_TEST_SU_WAIT RH_TEST_SU_HOOK

  for tool in openssl ssh; do
    if [ "$tool" = ssh ]; then RH_TEST_NO_OPENSSL=1; export RH_TEST_NO_OPENSSL; fi
    fresh; cp "$R/tasks.conf" "$TR/tc"
    manifest "$SG/v8.sh" 8 release two other >"$SG/m"; sign one; send "run_sg${tool}01" "$SG/v8.sh"
    trun run "run_sg${tool}01"
    tcheck "[$s] signed update ($tool): level catalog, good signature -> installed, connected, done 0" sh -c "
      grep -qx 'result run_sg${tool}01 done 0' '$TO/calls' && grep -q 'Version 8 is installed and connected' '$TO/result-run_sg${tool}01.out' &&
      for f in tunnel.sh uninstall.sh remotehound-tasks remotehound-login; do cmp -s '$R/'\$f '$WORK/'\$f || exit 1; done &&
      grep -qx RH_CLIENT_VERSION=8 '$R/device.conf' && cmp -s '$R/tasks.conf' '$TR/tc' &&
      test ! -e '$R/previous' && test ! -e '$R/next' && test \"\$(ls -l '$R/tunnel.sh' '$R/update-keys' | cut -c1-10 | tr '\n' ' ')\" = '-rwx------ -rw------- '"
    tcheck "[$s] signed update ($tool): the keys are now the manifest's (the signing key is dropped, as it says)" sh -c "
      { cat '$SG/two.b64'; echo; cat '$SG/other.b64'; echo; } | cmp -s - '$R/update-keys'"

    BEFORE=$(snap)
    manifest "$SG/v9.sh" 9 release one >"$SG/m"; sign one; send "run_sg${tool}02" "$SG/v9.sh"
    denied "run_sg${tool}02" 'not signed with a key this computer trusts' "($tool) signed with a key an update dropped"
    sign two; printf 'kind=release\n' >>"$SG/m"; send "run_sg${tool}03" "$SG/v9.sh"
    denied "run_sg${tool}03" 'not signed with a key' "($tool) a manifest changed after signing"
    manifest "$SG/v9.sh" 9 release one >"$SG/m"; sign two; : >"$SG/empty"
    cp "$SG/m.sig" "$SG/sig"; cp "$SG/m.rsa" "$SG/rsa"
    if [ "$tool" = openssl ]; then printf 'x' >"$SG/m.rsa"; else sed 's/^-----BEGIN.*/-----BEGIN X-----/' "$SG/sig" >"$SG/m.sig"; fi
    send "run_sg${tool}04" "$SG/v9.sh"
    denied "run_sg${tool}04" 'not signed with a key' "($tool) a broken signature, the other one good"
    cp "$SG/sig" "$SG/m.sig"; cp "$SG/rsa" "$SG/m.rsa"
  done
  sign two file; send run_sgns0001 "$SG/v9.sh"
  denied run_sgns0001 'not signed with a key' "(ssh) a signature made for another purpose (namespace)"
  mkdir -p "$TR/oldssh"; printf '#!/bin/sh\ncase " $* " in *" -Y "*) echo "unknown option -- Y" >&2; exit 1 ;; esac\nexec %s "$@"\n' "$(command -v ssh-keygen)" >"$TR/oldssh/ssh-keygen"
  chmod 755 "$TR/oldssh/ssh-keygen"
  sign two; send run_sgnotool "$SG/v9.sh"
  TR_PRE="$TR/oldssh"; denied run_sgnotool 'Install openssl' "no openssl and an ssh-keygen that cannot check"; unset TR_PRE
  unset RH_TEST_NO_OPENSSL
  # A tool that crashes, or says something else with exit 0, is no proof.
  mkdir -p "$TR/crash"; n=0
  for how in 'kill -SEGV $$' 'echo Verified OK; exit 1' 'exit 0'; do
    printf '#!/bin/sh\n%s\n' "$how" >"$TR/crash/openssl"; chmod 755 "$TR/crash/openssl"
    n=$((n + 1)); send "run_sgcrash$n" "$SG/v9.sh"
    TR_PRE="$TR/crash"; denied "run_sgcrash$n" 'not signed with a key' "openssl that does '$how'"; unset TR_PRE
  done

  # -- correctly signed, and still refused --------------------------------------------
  fresh; BEFORE=$(snap)
  manifest "$SG/v6.sh" 6 urgent one >"$SG/m"; sign one; send run_sgsame01 "$SG/v6.sh"
  denied run_sgsame01 'not newer than the installed version 6' "the installed version again"
  sed 's/^RH_CLIENT_VERSION=.*/RH_CLIENT_VERSION=10/' "$R/device.conf" >"$R/dc" && mv "$R/dc" "$R/device.conf"; BEFORE=$(snap)
  manifest "$SG/v9.sh" 9 urgent one >"$SG/m"; sign one; send run_sgolder1 "$SG/v9.sh"
  denied run_sgolder1 'version 9 is not newer than the installed version 10' "an older version"
  fresh; BEFORE=$(snap)
  manifest "$SG/v8.sh" 8 release one >"$SG/m"; sign one; send run_sgother1 "$SG/v9.sh"
  denied run_sgother1 'not the one that was signed' "another script with a good manifest"
  head -c 2000000 /dev/zero >"$SG/bomb"; send run_sgbomb01 "$SG/bomb"
  denied run_sgbomb01 'not the one that was signed' "a script that unpacks to more than 1 MiB"
  printf 'not gzip' >"$SG/ng"; send run_sgnogz01 "$SG/v8.sh"
  sed "s#\"script_b64\":\"[^\"]*\"#\"script_b64\":\"$(tb64 <"$SG/ng")\"#" "$TP/run_sgnogz01.json" >"$TP/x" && mv "$TP/x" "$TP/run_sgnogz01.json"
  denied run_sgnogz01 'not the one that was signed' "a script that is not packed"
  for c in syntax:"cannot read the script" badfile:"cannot read the new tunnel.sh" badrun:"does not start here" extra:"unexpected file"; do
    f=${c%%:*}; manifest "$SG/$f.sh" 8 build one >"$SG/m"; sign one; send "run_sg$f" "$SG/$f.sh"
    denied "run_sg$f" "${c#*:}" "a signed script that is broken ($f)"
  done
  # Signed text that is not exactly a v1 manifest.
  manifest "$SG/v8.sh" 8 release one >"$SG/good"
  n=0
  while IFS= read -r e; do
    n=$((n + 1)); sed "$e" "$SG/good" >"$SG/m"; sign one; send "run_sgform0$n" "$SG/v8.sh"
    denied "run_sgform0$n" 'malformed\|format this client does not know' "a signed manifest with '$e'"
  done <<'EOF'
1s/v1/v2/
2s/8/08/
2s/8/8;id/
3s/release/other/
4s/=/=0/
5s/$/ /
6d
6s/^/ /
6{p;p;p;p;}
EOF
  { cat "$SG/good"; echo extra=1; } >"$SG/m"; sign one; send run_sgmore01 "$SG/v8.sh"
  denied run_sgmore01 malformed "a signed manifest with one more line"
  printf '%s' "$(cat "$SG/good")" >"$SG/m"; sign one; send run_sgnonl01 "$SG/v8.sh"
  denied run_sgnonl01 malformed "a signed manifest without its last line end"

  # -- what only this computer decides -------------------------------------------------
  cp "$SG/good" "$SG/m"; sign one
  send run_sgoff001 "$SG/v8.sh"; trun updates off; BEFORE=$(snap)
  denied run_sgoff001 'signed client updates are off' "updates off"
  tcheck "[$s] updates off: the other tasks stay allowed; status and the agent line say so" sh -c "
    grep -qx RH_TASKS=catalog '$R/tasks.conf' && grep -qx RH_UPDATES=off '$R/tasks.conf'"
  trun status; cp "$TO/last.out" "$TO/st"; trun _updates
  tcheck "[$s] updates off: reported" sh -c "grep -qx 'Signed client updates: off' '$TO/st' && grep -qx off '$TO/last.out'"
  trun disable; trun enable catalog
  tcheck "[$s] updates off: kept when the level changes" grep -qx RH_UPDATES=off "$R/tasks.conf"
  trun updates maybe; tcheck "[$s] updates: only on or off" test "$RC" = 1
  TR_ROOT=0; trun updates on; unset TR_ROOT
  tcheck "[$s] updates on: refused without root" sh -c "test $RC = 1 && grep -qx RH_UPDATES=off '$R/tasks.conf'"
  trun updates on; trun _updates
  want=$(for k in one two; do { base64 -d 2>/dev/null || base64 -D; } <"$SG/$k.b64" | tsha | cut -c1-12; done | tr '\n' ',' | sed 's/,$//')
  tcheck "[$s] updates on: the agent line names the trusted keys" grep -qx "$want" "$TO/last.out"
  for lv in off paused; do
    if [ "$lv" = off ]; then lvl off; else lvl catalog 1; fi
    BEFORE=$(snap); send "run_sglv$lv" "$SG/v8.sh"; denied "run_sglv$lv" '^refused: device tasks are' "device tasks $lv"
  done
  lvl catalog
  for c in none odd five; do
    case $c in
      none) rm -f "$R/update-keys" ;;
      odd) { cat "$SG/one.b64"; echo; echo 'not a key'; } >"$R/update-keys" ;;
      five) for i in 1 2 3 4 5; do cat "$SG/one.b64"; echo; done >"$R/update-keys" ;;
    esac
    BEFORE=$(snap); send "run_sgkey$c" "$SG/v8.sh"; denied "run_sgkey$c" 'no usable key' "update-keys: $c"
    trun _updates; tcheck "[$s] update-keys: $c -> the agent line says none" grep -qx none "$TO/last.out"
  done
  # The server has no way to hand an enrolled device a key: not in the payload ...
  fresh; BEFORE=$(snap); manifest "$SG/v8.sh" 8 release other >"$SG/m"; sign other
  SEND_PARAMS="\"update_keys\":\"$(cat "$SG/other.b64")\""; send run_sgparam1 "$SG/v8.sh"; unset SEND_PARAMS
  denied run_sgparam1 "unknown parameter 'update_keys'" "a key sent as a parameter"
  send run_sgextra1 "$SG/v8.sh"
  sed "s#^{#{\"update_keys\":\"$(cat "$SG/other.b64")\",\"key\":\"$(cat "$SG/other.b64")\",#" "$TP/run_sgextra1.json" >"$TP/x" && mv "$TP/x" "$TP/run_sgextra1.json"
  denied run_sgextra1 'not signed with a key' "a key sent in the payload"
  # ... and not with client.update at custom, which leaves existing keys alone.
  lvl custom
  sed -e "s#__RH_BASE_URL__#https://rh.test.invalid#" -e "s#__RH_UPDATE__#1#" -e "s#__RH_UPDATE_KEYS__#$(cat "$SG/other.b64")#" "$BS" >"$TR/uk.full"
  packupd "$TR/uk.full" >"$TR/uk.sh"; cp "$R/update-keys" "$TR/uk"
  mkpay run_sgcust01 client.update '' 2000 120 '' "$(tb64 <"$TR/uk.sh")" "$(tsha <"$TR/uk.sh")"; trun run run_sgcust01
  tcheck "[$s] client.update at custom: existing update-keys are kept" sh -c "grep -qx 'result run_sgcust01 done 0' '$TO/calls' && cmp -s '$R/update-keys' '$TR/uk'"
  rm -f "$R/update-keys"
  mkpay run_sgcust02 client.update '' 2000 120 '' "$(tb64 <"$TR/uk.sh")" "$(tsha <"$TR/uk.sh")"; trun run run_sgcust02
  tcheck "[$s] client.update at custom: a device without keys gets the server's" sh -c "{ cat '$SG/other.b64'; echo; } | cmp -s - '$R/update-keys'"
  for f in manifest_b64 signature_rsa_b64 signature_ssh_b64 script_b64; do
    fresh; BEFORE=$(snap); cp "$SG/good" "$SG/m"; sign one; send "run_sgno$(printf %s "$f" | tr -d _)" "$SG/v8.sh"
    i="run_sgno$(printf %s "$f" | tr -d _)"; sed "s#\"$f\":\"[^\"]*\"#\"$f\":\"\"#" "$TP/$i.json" >"$TP/x" && mv "$TP/x" "$TP/$i.json"
    denied "$i" 'no complete signed client version' "$f missing"
  done

  # -- the new version does not connect --------------------------------------------------
  fresh; BEFORE=$(snap); RH_TEST_SU_HOOK="$SG/silent"; echo 6 >"$R/.connected"
  manifest "$SG/v8.sh" 8 release other >"$SG/m"; sign one; SEND_TIMEOUT=1; send run_sgback01 "$SG/v8.sh"; unset SEND_TIMEOUT
  trun run run_sgback01
  tcheck "[$s] signed update: the new version does not connect -> the old files, version and keys are back (even with a timeout of 1 s from the server)" sh -c "
    grep -qx 'result run_sgback01 failed 1' '$TO/calls' && grep -q 'version 8 did not connect .*, so version 6 is back' '$TO/result-run_sgback01.out' &&
    test \"\$(tr '\n' ' ' <'$R/restarts')\" = '8 6 '"
  rm -f "$R/restarts"
  tcheck "[$s] signed update: ... and nothing else differs" same

  # -- the runner dies while it waits (power loss) ------------------------------------------
  for c in connected not; do
    fresh; BEFORE=$(snap); RH_TEST_SU_WAIT=60; export RH_TEST_SU_WAIT; RH_TEST_SU_HOOK="$SG/silent"; echo 6 >"$R/.connected"
    send "run_sgkill$c" "$SG/v8.sh"; ( trun run "run_sgkill$c" ) 2>/dev/null & tp=$!
    i=0; while [ ! -e "$R/restarts" ] && [ "$i" -lt 600 ]; do sleep 0.1 2>/dev/null || sleep 1; i=$((i + 1)); done
    for p in $(cat "$R/tasks/lock/pid") $(cat "$R/tasks/runs/run_sgkill$c/pid"); do kill -9 "$p" 2>/dev/null; done
    wait "$tp" 2>/dev/null; rm -f "$R/restarts"
    if [ "$c" = connected ]; then echo 8 >"$R/.connected"; fi
    TR_BOOT=boot2; trun flush; unset TR_BOOT
    if [ "$c" = connected ]; then
      tcheck "[$s] signed update: power loss, then the new version connects -> kept, done" sh -c "
        grep -qx 'result run_sgkill$c done 0' '$TO/calls' && grep -qx RH_CLIENT_VERSION=8 '$R/device.conf' && cmp -s '$R/tunnel.sh' '$WORK/tunnel.sh' && test ! -e '$R/previous'"
    else
      tcheck "[$s] signed update: the runner is killed and the old watchdog connects -> the old version is put back" sh -c "
        grep -qx 'result run_sgkill$c failed 1' '$TO/calls' && test \"\$(cat '$R/restarts')\" = 6"
      rm -f "$R/restarts"; tcheck "[$s] signed update: ... and nothing else differs after that" same
    fi
  done

  # -- power loss before every single move, on the way there and on the way back ---------------
  # A stub mv counts the moves outside tasks/ and kills the runner and its task before move N.
  # The tunnel then connects with the version in device.conf. Nothing in between may remain.
  mkdir -p "$TR/kill"
  cat >"$TR/kill/mv" <<EOF
#!/bin/sh
case "\$*" in *"/tasks/"*) exec /bin/mv "\$@" ;; esac
n=\$((\$(cat "$SG/moves") + 1)); echo "\$n" >"$SG/moves"
if [ "\$n" = "\$(cat "$SG/stopat")" ]; then
  [ ! -e "$R/previous/undo" ] || : >"$SG/inundo"
  kill -9 "\$(cat "$R/tasks/lock/pid")" "\$(cat "$R"/tasks/runs/\$(cat "$R/tasks/lock/run")/pid)"; exit 1
fi
exec /bin/mv "\$@"
EOF
  chmod 755 "$TR/kill/mv"
  RH_TEST_SU_WAIT=1; RH_TEST_SU_HOOK="$SG/silent"
  manifest "$SG/v8.sh" 8 release other >"$SG/m"; sign one
  n=1; bad=""; undone=0; kept=0
  while [ "$n" -le 40 ]; do
    fresh; BEFORE=$(snap); echo 0 >"$SG/moves"; echo "$n" >"$SG/stopat"; rm -f "$SG/inundo"
    i="run_sgstep$(printf %02d "$n")"; send "$i" "$SG/v8.sh"
    TR_PRE="$TR/kill"; ( trun run "$i" ) 2>/dev/null; unset TR_PRE
    [ "$(cat "$SG/moves")" -ge "$n" ] || break                # it ran to its end: every step was tried
    # Before "pending" nothing was replaced: what was saved is only a leftover, deleted by the next update.
    if [ ! -e "$R/previous/pending" ] && [ ! -e "$R/previous/undo" ]; then rm -rf "$R/previous" "$R/next"; fi
    rm -f "$R/restarts"; sed -n 's/^RH_CLIENT_VERSION=//p' "$R/device.conf" >"$R/.connected"
    TR_BOOT=boot2; trun flush; unset TR_BOOT; rm -f "$R/restarts"
    if same; then undone=$((undone + 1))
    elif [ ! -e "$SG/inundo" ] && grep -qx RH_CLIENT_VERSION=8 "$R/device.conf" && [ ! -e "$R/previous" ] && cmp -s "$R/tunnel.sh" "$WORK/tunnel.sh" \
      && cmp -s "$R/remotehound-tasks" "$WORK/remotehound-tasks" && { cat "$SG/other.b64"; echo; } | cmp -s - "$R/update-keys"; then kept=$((kept + 1))
    else bad="$bad $n"; fi
    n=$((n + 1))
  done
  tcheck "[$s] signed update: power loss before each of $((n - 1)) moves -> always all old ($undone) or all new ($kept), never new once going back began" \
    test -z "$bad" -a "$undone" -ge 12 -a "$kept" -ge 1 -a "$n" -le 40
  [ -z "$bad" ] || echo "    wrong after a stop before move:$bad"

  # -- going back that could not finish, and a marker nobody can read ----------------------------
  for c in unreadable cantmove; do
    fresh; BEFORE=$(snap); i="run_sgun$c"; send "$i" "$SG/v8.sh"
    if [ "$c" = cantmove ]; then
      printf '#!/bin/sh\ncase "$*" in *previous/files/uninstall.sh*) exit 1 ;; esac\nexec /bin/mv "$@"\n' >"$TR/kill/mv"
      TR_PRE="$TR/kill"; trun run "$i"; unset TR_PRE
      tcheck "[$s] signed update: going back fails halfway -> said, and not given up" sh -c "
        out=\$(cat '$TO/result-$i.out'); case \$out in *'could not be put back completely'*) ;; *) exit 1 ;; esac; test -e '$R/previous/undo'"
    else
      RH_TEST_SU_WAIT=60; ( trun run "$i" ) 2>/dev/null & tp=$!
      w=0; while [ ! -e "$R/restarts" ] && [ "$w" -lt 600 ]; do sleep 0.1 2>/dev/null || sleep 1; w=$((w + 1)); done
      kill -9 "$(cat "$R/tasks/lock/pid")" "$(cat "$R/tasks/runs/$i/pid")" 2>/dev/null; wait "$tp" 2>/dev/null
      RH_TEST_SU_WAIT=1; : >"$R/previous/pending"
    fi
    echo 8 >"$R/.connected"; rm -f "$R/restarts"; TR_BOOT=boot2; trun flush; unset TR_BOOT; rm -f "$R/restarts"
    tcheck "[$s] signed update: ... the next connect puts the old version back ($c), even if the new one connected" same
  done

  # -- what root does during the wait stays ------------------------------------------------------
  fresh; printf '#!/bin/sh\necho x >>"$1/restarts"; cat "%s" >"$1/update-keys"\n' "$SG/two.b64" >"$SG/rootkeys"; RH_TEST_SU_HOOK="$SG/rootkeys"
  send run_sgrootk1 "$SG/v8.sh"; trun run run_sgrootk1
  tcheck "[$s] signed update: update-keys changed by root during the wait are not replaced by the old list" sh -c "
    grep -qx 'result run_sgrootk1 failed 1' '$TO/calls' && cmp -s '$SG/two.b64' '$R/update-keys' && grep -qx RH_CLIENT_VERSION=6 '$R/device.conf'"
  fresh; RH_TEST_SU_HOOK="$SG/silent"; RH_TEST_SU_WAIT=60; send run_sgstop01 "$SG/v8.sh"; ( trun run run_sgstop01 ) 2>/dev/null & tp=$!
  w=0; while [ ! -e "$R/restarts" ] && [ "$w" -lt 600 ]; do sleep 0.1 2>/dev/null || sleep 1; w=$((w + 1)); done
  lp=$(cat "$R/tasks/lock/pid"); kp=$(cat "$R/tasks/runs/run_sgstop01/pid"); cp "$TO/last.out" "$TO/stopped"
  trun _stop-update; sleep 1
  tcheck "[$s] enrol or uninstall during the wait: the runner is stopped, and puts nothing back" sh -c "
    ! kill -0 $lp 2>/dev/null && ! kill -0 $kp 2>/dev/null && grep -qx RH_CLIENT_VERSION=8 '$R/device.conf' && cmp -s '$R/tunnel.sh' '$WORK/tunnel.sh' &&
    test \"\$(cat '$R/restarts')\" = 8"
  wait "$tp" 2>/dev/null

  # The server keeps the runner waiting for its answer, and root enrols again or uninstalls.
  fresh; BEFORE=$(snap); mkdir -p "$TR/held"; rm -f "$SG/answer" "$SG/held"
  printf '#!/bin/sh\ncase "$*" in *task-fetch*) : >"%s/held"; while [ ! -e "%s/answer" ]; do sleep 1; done ;; esac\nexec "%s/ssh" "$@"\n' "$SG" "$SG" "$TSTUB" >"$TR/held/ssh"
  chmod 755 "$TR/held/ssh"
  send run_sgheld01 "$SG/v8.sh"; ( TR_PRE="$TR/held"; trun run run_sgheld01 ) 2>/dev/null & tp=$!
  w=0; while [ ! -e "$SG/held" ] && [ "$w" -lt 60 ]; do sleep 1; w=$((w + 1)); done
  lp=$(cat "$R/tasks/lock/pid"); trun _stop-update; : >"$SG/answer"; wait "$tp" 2>/dev/null; sleep 2
  tcheck "[$s] enrol or uninstall while the server holds its answer back: that runner ends too" sh -c "! kill -0 $lp 2>/dev/null && test ! -e '$R/restarts'"
  send run_sgheld02 "$SG/v8.sh"; trun run run_sgheld02; trun flush
  tcheck "[$s] ... no runner does anything until enrollment is done" sh -c "! grep -q 'fetch run_sgheld02' '$TO/calls' && test ! -e '$R/restarts'"
  rm -f "$R/.installing"; tcheck "[$s] ... and nothing was changed" same
  rm -rf "$R/tasks/inbox"
  rm -f "$SG/answer"; RH_TEST_FETCH_MAX=2; export RH_TEST_FETCH_MAX; send run_sgheld03 "$SG/v8.sh"
  TR_PRE="$TR/held"; trun run run_sgheld03; unset TR_PRE RH_TEST_FETCH_MAX; : >"$SG/answer"
  tcheck "[$s] a server that does not answer in time: the runner gives up, nothing was changed" same
  tcheck "[$s] ... and asks again at the next connect" test -e "$R/tasks/inbox/run_sgheld03"
  rm -rf "$R/tasks/inbox"

  # -- not started at all if it could not go back ----------------------------------------------
  RH_TEST_SU_WAIT=4; fresh; BEFORE=$(snap)
  printf '0::/system.slice/remotehound-tunnel.service\n' >"$SG/cgroup"; RH_TEST_CGROUP="$SG/cgroup"; export RH_TEST_CGROUP
  send run_sgcgrp01 "$SG/v8.sh"; denied run_sgcgrp01 "part of the tunnel's service" "a runner that a restart of the tunnel would kill"
  unset RH_TEST_CGROUP
  RH_TEST_SU_STOPPED="$SG/stopped"; export RH_TEST_SU_STOPPED; rm -f "$SG/stopped"; mkdir -p "$TR/stops"
  printf '#!/bin/sh\ncase "$*" in *task-fetch*) : >"%s/stopped" ;; esac\nexec "%s/ssh" "$@"\n' "$SG" "$TSTUB" >"$TR/stops/ssh"; chmod 755 "$TR/stops/ssh"
  send run_sgstpd01 "$SG/v8.sh"; TR_PRE="$TR/stops"; denied run_sgstpd01 'the tunnel is stopped on this computer' "root stopped the tunnel before the server answered"; unset TR_PRE
  unset RH_TEST_SU_STOPPED
  # ... or while the files were moved: the stub mv stops it when tunnel.sh goes into place.
  rm -f "$SG/stopped"; RH_TEST_SU_STOPPED="$SG/stopped"; export RH_TEST_SU_STOPPED; rm -f "$R/restarts"
  printf '#!/bin/sh\ncase "$*" in *next/tunnel.sh*) : >"%s/stopped" ;; esac\nexec /bin/mv "$@"\n' "$SG" >"$TR/kill/mv"
  send run_sgstpd02 "$SG/v8.sh"; TR_PRE="$TR/kill"; trun run run_sgstpd02; unset TR_PRE
  tcheck "[$s] signed update: root stops the tunnel while the files are moved -> all old, not started" sh -c "
    grep -q 'the tunnel is not started' '$R/tasks/runs/run_sgstpd02/output.log' && test ! -e '$R/restarts'"
  tcheck "[$s] ... and nothing else differs" same
  send run_sgstpd03 "$SG/v8.sh"; trun run run_sgstpd03
  tcheck "[$s] a stopped tunnel: the runner asks the server for nothing more" sh -c "! grep -q 'fetch run_sgstpd03' '$TO/calls' && test -e '$R/tasks/inbox/run_sgstpd03'"
  unset RH_TEST_SU_STOPPED; rm -rf "$R/tasks/inbox"

  # Enrollment leaves another task alone, also one that runs again after a crash.
  lvl custom; i=run_sgother9; mkdir -p "$R/tasks/runs/$i/work"; rm -f "$SG/ran" "$SG/go"
  printf '# remotehound: idempotent\n: >"%s/ran"; while [ ! -e "%s/go" ]; do sleep 1; done; echo finished\n' "$SG" "$SG" >"$R/tasks/runs/$i/script.sh"
  printf 'task=script\ndeadline_unix=2000\n' >"$R/tasks/runs/$i/payload.kv"; echo running >"$R/tasks/runs/$i/state"; echo boot0 >"$R/tasks/runs/$i/boot"
  echo 60 >"$R/tasks/runs/$i/timeout"; ( trun flush ) 2>/dev/null & tp=$!
  w=0; while [ ! -e "$SG/ran" ] && [ "$w" -lt 30 ]; do sleep 1; w=$((w + 1)); done
  trun _stop-update; : >"$SG/go"; wait "$tp" 2>/dev/null
  tcheck "[$s] enrol or uninstall: a task that runs again after a crash goes on to its end" sh -c "grep -qx 'done' '$R/tasks/runs/$i/state' && grep -qx finished '$R/tasks/runs/$i/output.log'"
  echo boot0 >"$R/.installing"; send run_sghold01 "$SG/v8.sh"; lvl off; trun run run_sghold01
  tcheck "[$s] a hold left from before a restart of the computer does not count" test ! -e "$R/tasks/inbox/run_sghold01"
  rm -f "$R/.installing"; rm -rf "$R/tasks/inbox"; lvl catalog

  mkdir -p "$TR/down"; printf '#!/bin/sh\n[ "$*" = "-x shutdown" ]\n' >"$TR/down/pgrep"; chmod 755 "$TR/down/pgrep"
  fresh; BEFORE=$(snap); send run_sgdown01 "$SG/v8.sh"; TR_PRE="$TR/down"; denied run_sgdown01 'about to restart' "a shutdown that is already counting down"; unset TR_PRE
  mkdir -p "$R/tasks/runs/run_sgreboot"; echo reboot_pending >"$R/tasks/runs/run_sgreboot/state"; echo boot1 >"$R/tasks/runs/run_sgreboot/boot"
  send run_sgdown02 "$SG/v8.sh"; denied run_sgdown02 'about to restart' "a restart task that the server sent just before"
  rm -rf "$R/tasks/runs/run_sgreboot"
  unset RH_TEST_SU_WAIT RH_TEST_SU_HOOK
}
