#!/bin/sh
# Tests for deploy/install.sh with stub commands on PATH (no Docker needed, nothing installed):
#   sh deploy/test/install_test.sh            # runs under sh; RH_TEST_SHELLS="sh dash bash" for more
set -u
here=$(cd "$(dirname "$0")" && pwd)
script="$here/../install.sh"
fails=0
pass() { printf 'PASS @feature:setup [%s] %s\n' "$sh" "$1"; }
fail() { printf 'FAIL @feature:setup [%s] %s\n' "$sh" "$1"; fails=$((fails + 1)); }
check() { if eval "$2"; then pass "$1"; else fail "$1"; fi; }

# stub docker: logs every call; "run ... setup" writes an .env like setup does
# (with the template's trailing comment); DOCKER_FAIL=<word> makes the call
# containing that word fail.
mkstub() {
  bin=$1/bin
  mkdir -p "$bin"
  cat >"$bin/docker" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >>"$STUB_LOG"
case " $* " in *" ${DOCKER_FAIL:-@none@} "*) exit 1 ;; esac
case "$1" in
  run) cat >/dev/null; printf 'RH_DOMAIN=rh.example.org                 # Caddy obtains a certificate\n' >.env; exit 0 ;;
esac
exit 0
EOF
  chmod 755 "$bin/docker"
  printf '#!/bin/sh\nprintf "LISTEN 0 0 0.0.0.0:443 0.0.0.0:*\\n"\n' >"$bin/ss.busy"
  chmod 755 "$bin/ss.busy"
  # A host with no Docker: only these commands, a Linux uname, and a curl that records being run.
  nod=$1/nodocker
  mkdir -p "$nod"
  printf '#!/bin/sh\necho Linux\n' >"$nod/uname"
  printf '#!/bin/sh\necho "curl $*" >>"$STUB_LOG"\n' >"$nod/curl"
  chmod 755 "$nod/uname" "$nod/curl"
  ln -s "$(command -v sh)" "$nod/sh"
}

for sh in ${RH_TEST_SHELLS:-sh}; do
  shp=$(command -v "$sh") || { printf 'SKIP %s not installed\n' "$sh"; continue; }
  t=$(mktemp -d "${TMPDIR:-/tmp}/rh install.XXXXXX")
  mkstub "$t"
  printf 'answers\n' >"$t/answers"
  export STUB_LOG="$t/log"
  base="PATH='$t/bin:/usr/bin:/bin' RH_INSTALL_INPUT='$t/answers' RH_DIR='$t/bundle dir'"

  out=$(cd "$t" && eval "$base '$shp' '$script'" 2>&1); rc=$?
  check "install: exit 0" '[ $rc -eq 0 ]'
  check "install: pulls the latest image by default" 'grep -qx "pull -q ghcr.io/jchirayath/remotehound:latest" "$t/log"'
  check "install: runs setup as the caller, the bundle directory mounted" \
    'grep "^run --rm -i --user $(id -u):$(id -g) -v " "$t/log" | grep -qF "/bundle dir:/bundle -w /bundle ghcr.io/jchirayath/remotehound:latest setup --dir /bundle"'
  check "install: no -t when the answers come from a file" '! grep -q "^run .* -t " "$t/log"'
  check "install: starts and waits for health" 'grep -qx "compose up -d --wait" "$t/log"'
  check "install: prints the URL without the .env comment" 'printf "%s" "$out" | grep -qx "RemoteHound is running: https://rh.example.org"'
  check "install: bundle written in RH_DIR" '[ -f "$t/bundle dir/.env" ]'

  : >"$t/log"
  out=$(cd "$t" && eval "$base REMOTEHOUND_VERSION=1.4.2 RH_NO_START=1 '$shp' '$script'" 2>&1); rc=$?
  check "no-start: exit 0, a pinned version, nothing started" \
    '[ $rc -eq 0 ] && grep -q ":1.4.2 setup" "$t/log" && ! grep -q "^compose up" "$t/log" && printf "%s" "$out" | grep -q "compose up -d --wait"'

  : >"$t/log"
  out=$(cd "$t" && eval "$base DOCKER_FAIL=pull RH_NO_START=1 '$shp' '$script'" 2>&1); rc=$?
  check "pull fails, local image present: says so and goes on" '[ $rc -eq 0 ] && printf "%s" "$out" | grep -q "using the copy already on this machine"'

  : >"$t/log"
  out=$(cd "$t" && eval "$base DOCKER_FAIL=setup '$shp' '$script'" 2>&1); rc=$?
  check "setup fails: install fails, nothing started" '[ $rc -ne 0 ] && ! grep -q "^compose up" "$t/log" && printf "%s" "$out" | grep -q "setup did not finish"'

  : >"$t/log"
  out=$(cd "$t" && eval "$base DOCKER_FAIL=--wait '$shp' '$script'" 2>&1); rc=$?
  check "unhealthy: install fails and says where the logs are" '[ $rc -ne 0 ] && printf "%s" "$out" | grep -q "compose logs"'

  cp "$t/bin/ss.busy" "$t/bin/ss"
  out=$(cd "$t" && eval "$base RH_NO_START=1 '$shp' '$script'" 2>&1)
  check "ports: a busy 443 is named, 80 is not" 'printf "%s" "$out" | grep -q "listens on port 443" && ! printf "%s" "$out" | grep -q "listens on port 80"'
  rm -f "$t/bin/ss"

  mkdir -p "$t/shared"
  chmod 777 "$t/shared"
  : >"$t/log"
  out=$(cd "$t" && eval "PATH='$t/bin:/usr/bin:/bin' RH_INSTALL_INPUT='$t/answers' RH_DIR='$t/shared' '$shp' '$script'" 2>&1); rc=$?
  check "a directory others can write is refused before setup runs" '[ $rc -ne 0 ] && printf "%s" "$out" | grep -q "others can change it" && ! grep -q "^run " "$t/log"'
  mkdir -p "$t/parent"
  chmod 777 "$t/parent"
  : >"$t/log"
  out=$(cd "$t" && eval "PATH='$t/bin:/usr/bin:/bin' RH_INSTALL_INPUT='$t/answers' RH_DIR='$t/parent/rh' '$shp' '$script'" 2>&1); rc=$?
  check "a parent directory others can write (not sticky) is refused" '[ $rc -ne 0 ] && printf "%s" "$out" | grep -q "on the path to" && ! grep -q "^run " "$t/log"'
  mkdir -p "$t/own/guacamole"
  chmod 755 "$t/own" "$t/own/guacamole"
  : >"$t/own/guacamole/Dockerfile"
  chmod 666 "$t/own/guacamole/Dockerfile"
  : >"$t/log"
  out=$(cd "$t" && eval "PATH='$t/bin:/usr/bin:/bin' RH_INSTALL_INPUT='$t/answers' RH_DIR='$t/own' '$shp' '$script'" 2>&1); rc=$?
  check "a bundle file others can change (guacamole/Dockerfile) is refused" '[ $rc -ne 0 ] && printf "%s" "$out" | grep -q "guacamole/Dockerfile" && ! grep -q "^run " "$t/log"'

  # No Docker on a Linux host, answers from a file: the answers never say yes to installing it.
  : >"$t/log"
  out=$(cd "$t" && eval "PATH='$t/nodocker' RH_INSTALL_INPUT='$t/answers' RH_DIR='$t/b2' '$shp' '$script'" 2>&1); rc=$?
  check "no docker + answers file: refuses, never runs get.docker.com" '[ $rc -ne 0 ] && printf "%s" "$out" | grep -q RH_INSTALL_DOCKER=1 && ! grep -q "^curl" "$t/log"'
  : >"$t/log"
  out=$(cd "$t" && eval "PATH='$t/nodocker' RH_INSTALL_INPUT='$t/answers' RH_INSTALL_DOCKER=1 RH_DIR='$t/b2' '$shp' '$script'" 2>&1)
  check "no docker + RH_INSTALL_DOCKER=1: Docker's script is fetched" 'grep -qx "curl -fsSL https://get.docker.com" "$t/log"'
  rm -rf "$t"
done
[ "$fails" -eq 0 ] && echo "install tests passed" || { echo "$fails install test(s) failed"; exit 1; }
