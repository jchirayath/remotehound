#!/bin/sh
# RemoteHound installer: checks this host, asks a few questions (remotehound
# setup, run from the image), writes a ready bundle directory and starts it.
#
#   curl -fsSL https://raw.githubusercontent.com/jchirayath/remotehound/main/deploy/install.sh | sh
#
# Read it first if you like (it is short), or pin a release: replace "main" with a tag such as v0.8.0.
#
# Environment (all optional):
#   RH_DIR               where the bundle goes (default: ./remotehound); must be yours, not writable by others
#   REMOTEHOUND_VERSION  image tag to install (default: latest)
#   RH_IMAGE             image name (default: ghcr.io/jchirayath/remotehound)
#   RH_NO_START=1        write the bundle, do not start it
#   RH_INSTALL_INPUT     file with setup's answers, one per line, instead of the terminal
#   RH_INSTALL_DOCKER=1  with RH_INSTALL_INPUT: install Docker if missing (otherwise only on a typed "y")
#
# Nothing is installed outside RH_DIR except Docker itself, and only if you say so.
# Everything runs from main() at the end, so a download cut short runs nothing.
set -eu

say() { printf '%s\n' "$*"; }
die() { printf 'remotehound install: %s\n' "$*" >&2; exit 1; }

busy() {
  if command -v ss >/dev/null 2>&1; then ss -ltnH 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$1\$"
  elif command -v lsof >/dev/null 2>&1; then lsof -nP -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1
  elif command -v netstat >/dev/null 2>&1; then netstat -ltn 2>/dev/null | awk '{print $4}' | grep -Eq "[:.]$1\$"
  else return 1; fi
}

# others_can_write <path>: true when the path is not ours, or group/world-writable.
others_can_write() {
  [ -e "$1" ] || return 1
  [ -O "$1" ] || return 0
  [ -n "$(find "$1" -maxdepth 0 \( -perm -020 -o -perm -002 \) 2>/dev/null)" ]
}

# safe_path <dir>: every directory from <dir> up to / is root's or ours, and not
# writable by others unless sticky (/tmp), so nobody can swap a part of the path.
safe_path() {
  d=$1
  while :; do
    owner=$(ls -ldn "$d" 2>/dev/null | awk '{print $3}')
    [ "$owner" = 0 ] || [ "$owner" = "$(id -u)" ] || return 1
    if [ -n "$(find "$d" -maxdepth 0 \( -perm -020 -o -perm -002 \) ! -perm -1000 2>/dev/null)" ]; then return 1; fi
    [ "$d" = / ] && return 0
    d=$(dirname "$d")
  done
}

install_docker() {
  [ "$(uname -s)" = Linux ] || die "Docker is not installed. Install Docker Desktop (https://docs.docker.com/get-docker/), then run this again."
  if [ -n "${RH_INSTALL_INPUT:-}" ]; then
    # Never take this answer from the answers file: only an explicit setting installs Docker.
    [ "${RH_INSTALL_DOCKER:-}" = 1 ] || die "Docker is not installed (set RH_INSTALL_DOCKER=1 to let this install it with get.docker.com)."
  else
    printf '%s ' "Docker is not installed. Install it now with Docker's official script (get.docker.com)? [y/N]"
    IFS= read -r reply </dev/tty || reply=
    case $reply in [yY]*) ;; *) die "Docker is needed. Install it, then run this again." ;; esac
  fi
  command -v curl >/dev/null 2>&1 || die "curl is needed to install Docker"
  curl -fsSL https://get.docker.com | sh
}

main() {
  dir=${RH_DIR:-./remotehound}
  version=${REMOTEHOUND_VERSION:-latest}
  image=${RH_IMAGE:-ghcr.io/jchirayath/remotehound}

  # setup's questions come from the terminal even when this script arrives on stdin (curl | sh).
  tflag=
  if [ -n "${RH_INSTALL_INPUT:-}" ]; then input=$RH_INSTALL_INPUT   # answers from a file (automation, tests)
  elif [ -t 0 ]; then input=/dev/stdin; tflag=-t
  elif [ -r /dev/tty ] && (: </dev/tty) 2>/dev/null; then input=/dev/tty; tflag=-t
  else die "run this in a terminal: setup asks a few questions"
  fi

  say "RemoteHound installer"
  say ""

  command -v docker >/dev/null 2>&1 || install_docker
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

  for p in 80 443; do
    if busy "$p"; then
      say "Note: something already listens on port $p. RemoteHound's web server needs 80 and 443;"
      say "      stop that service first (or see docs/RUNBOOK.md for running behind your own proxy)."
    fi
  done

  # The bundle directory decides what compose runs (as root, through Docker): it, everything in it
  # and every directory above it must be safe from other users. Checked on the real path, after cd.
  others_can_write "$dir" && die "$dir is not yours or others can change it; use a directory of your own (RH_DIR)."
  (umask 077; mkdir -p "$dir")
  cd "$dir"
  here=$(pwd -P)
  case $here in *:*) die "the bundle path must not contain a colon (docker -v cannot mount it): $here" ;; esac
  safe_path "$here" || die "a directory on the path to $here belongs to another user or others can change it; use a directory of your own (RH_DIR)."
  bad=$(find "$here" -maxdepth 3 \( ! -user "$(id -u)" -o -perm -020 -o -perm -002 \) -print 2>/dev/null | head -n 1)
  [ -z "$bad" ] || die "$bad is not yours or others can change it; fix it, or use a directory of your own (RH_DIR)."
  say "Installing into $here"
  say "Fetching $image:$version ..."
  if ! $DOCKER pull -q "$image:$version" >/dev/null 2>&1; then
    $DOCKER image inspect "$image:$version" >/dev/null 2>&1 \
      || die "could not pull $image:$version (check the network, or REMOTEHOUND_VERSION)"
    say "Could not pull $image:$version; using the copy already on this machine."
  fi
  # setup writes into this directory as you, not as the image's user.
  # shellcheck disable=SC2086
  $DOCKER run --rm -i $tflag --user "$(id -u):$(id -g)" -v "$here:/bundle" -w /bundle \
    "$image:$version" setup --dir /bundle <"$input" || die "setup did not finish; run this again to retry"

  if [ "${RH_NO_START:-}" = 1 ]; then
    say ""
    say "Bundle written. Start it with:  cd $here && $DOCKER compose up -d --wait"
    exit 0
  fi
  say ""
  say "Starting RemoteHound (the first start builds the Guacamole image: a few minutes) ..."
  $DOCKER compose up -d --wait || die "the services did not become healthy; see: cd $here && $DOCKER compose logs"
  domain=$(sed -n "s/^RH_DOMAIN=//p" .env | head -n 1 | sed -e 's/[[:space:]]*#.*$//' -e "s/^'//" -e "s/'\$//")
  say ""
  say "RemoteHound is running: https://$domain"
  say "Sign in, then follow the checklist on the Overview page."
}

main "$@"
