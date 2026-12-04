#!/bin/sh
# RemoteHound client update (protocol section 12.6): the install script in update
# mode, gzip and base64, after the last line of this part. Unpacks it next to this
# file (the task run's own folder, root only) and runs it. Nothing on the computer
# changes unless all of it was unpacked.
umask 077
f="$0.full"
trap 'rm -f "$f"' EXIT
trap 'exit 143' TERM   # dash skips the EXIT trap when TERM kills it
fail() { echo "RemoteHound update: $1; nothing changed" >&2; exit 1; }
command -v gzip >/dev/null 2>&1 || fail "gzip is not installed on this computer"
b64dec() {   # GNU and new macOS, old macOS, or openssl
  if printf 'QQ==' | base64 -d >/dev/null 2>&1; then base64 -d
  elif printf 'QQ==' | base64 -D >/dev/null 2>&1; then base64 -D
  else openssl base64 -d; fi
}
sed '1,/^#DATA$/d' "$0" | b64dec 2>/dev/null | gzip -dc >"$f" 2>/dev/null || fail "the update could not be unpacked"
/bin/sh "$f"
exit $?
#DATA
