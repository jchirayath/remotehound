#!/bin/sh
# RemoteHound installer: checks this host, asks a few questions (remotehound
# setup, run from the image), writes a ready bundle directory and starts it.
#
#   curl -fsSL https://raw.githubusercontent.com/jchirayath/remotehound/main/deploy/install.sh | sh
#
# Environment (all optional):
#   RH_DIR               where the bundle goes (default: ./remotehound)
#   REMOTEHOUND_VERSION  image tag to install (default: latest)
#   RH_IMAGE             image name (default: ghcr.io/jchirayath/remotehound)
#   RH_NO_START=1        write the bundle, do not start it
#   RH_INSTALL_INPUT     file with the answers, one per line, instead of the terminal
#
# Nothing is installed outside RH_DIR except Docker itself, and only if you say yes.
set -eu

dir=${RH_DIR:-./remotehound}
version=${REMOTEHOUND_VERSION:-latest}
image=${RH_IMAGE:-ghcr.io/jchirayath/remotehound}

say() { printf '%s\n' "$*"; }
die() { printf 'remotehound install: %s\n' "$*" >&2; exit 1; }

# Questions come from the terminal even when this script arrives on stdin (curl | sh).
if [ -n "${RH_INSTALL_INPUT:-}" ]; then tty=$RH_INSTALL_INPUT   # answers from a file (automation, tests)
elif [ -t 0 ]; then tty=/dev/stdin
elif [ -r /dev/tty ] && (: </dev/tty) 2>/dev/null; then tty=/dev/tty
else die "run this in a terminal: setup asks a few questions"
fi
tflag=
[ -t 0 ] || [ "$tty" = /dev/tty ] && tflag=-t
ask() { printf '%s ' "$1"; IFS= read -r REPLY <"$tty" || REPLY=; }

say "RemoteHound installer"
say ""

# ---- Docker -----------------------------------------------------------------
if ! command -v docker >/dev/null 2>&1; then
  [ "$(uname -s)" = Linux ] || die "Docker is not installed. Install Docker Desktop (https://docs.docker.com/get-docker/), then run this again."
  ask "Docker is not installed. Install it now with Docker's official script (get.docker.com)? [Y/n]"
  case $REPLY in [nN]*) die "Docker is needed. Install it, then run this again." ;; esac
  command -v curl >/dev/null 2>&1 || die "curl is needed to install Docker"
  curl -fsSL https://get.docker.com | sh
fi
DOCKER=docker
if ! docker info >/dev/null 2>&1; then
  if [ "$(id -u)" != 0 ] && command -v sudo >/dev/null 2>&1 && sudo docker info >/dev/null 2>&1; then
    DOCKER="sudo docker"
    say "Using sudo for Docker (add yourself to the docker group to skip this)."
  else
    die "Docker is installed but not running, or you may not use it. Start Docker, then run this again."
  fi
fi
$DOCKER compose version >/dev/null 2>&1 || die "Docker Compose v2 is needed (the 'docker compose' plugin)."

# ---- Ports ------------------------------------------------------------------
busy() {
  if command -v ss >/dev/null 2>&1; then ss -ltnH 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$1\$"
  elif command -v lsof >/dev/null 2>&1; then lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1
  elif command -v netstat >/dev/null 2>&1; then netstat -ltn 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$1\$"
  else return 1; fi
}
for p in 80 443; do
  if busy "$p"; then
    say "Note: something already listens on port $p. RemoteHound's web server needs 80 and 443;"
    say "      stop that service first (or see docs/RUNBOOK.md for running behind your own proxy)."
  fi
done

# ---- Bundle -----------------------------------------------------------------
mkdir -p "$dir"
cd "$dir"
say "Installing into $(pwd)"
say "Fetching $image:$version ..."
$DOCKER pull -q "$image:$version" >/dev/null 2>&1 \
  || $DOCKER image inspect "$image:$version" >/dev/null 2>&1 \
  || die "could not pull $image:$version (check the network, or REMOTEHOUND_VERSION)"
# setup writes into this directory as you, not as the image's user.
# shellcheck disable=SC2086
$DOCKER run --rm -i $tflag --user "$(id -u):$(id -g)" -v "$(pwd):/bundle" -w /bundle \
  "$image:$version" setup --dir /bundle <"$tty" || die "setup did not finish; run this again to retry"

if [ "${RH_NO_START:-}" = 1 ]; then
  say ""
  say "Bundle written. Start it with:  cd $(pwd) && $DOCKER compose up -d --wait"
  exit 0
fi
say ""
say "Starting RemoteHound (the first start builds the Guacamole image: a few minutes) ..."
if $DOCKER compose up -d --wait; then
  domain=$(sed -n 's/^RH_DOMAIN=//p' .env | head -n 1)
  say ""
  say "RemoteHound is running: https://$domain"
  say "Sign in, then follow the checklist on the Overview page."
else
  die "the services did not become healthy; see: cd $(pwd) && $DOCKER compose logs"
fi
