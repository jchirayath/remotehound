#!/bin/sh
# Release check (docs/RELEASE.md): once the project has public keys in client/signed/,
# the signed client built into a release is the client of that release. Whether it is
# the same script, and signed with one of the keys, is TestBuiltIn in internal/clientupdate.
set -eu
cd "$(dirname "$0")/.."
ls client/signed/*.pub >/dev/null 2>&1 || { echo "no project keys in client/signed/: nothing to check"; exit 0; }
now=$(sed -n 's/^RH_CLIENT_VERSION=\([0-9]*\).*/\1/p' client/bootstrap.sh | head -n 1)
got=$(sed -n 's/.*\\nversion=\([0-9]*\)\\n.*/\1/p' client/signed/client.json 2>/dev/null | head -n 1)
if [ -z "$now" ] || [ "$now" != "$got" ]; then
  echo "client/bootstrap.sh is v${now:-?}, but client/signed/client.json is v${got:-none}: sign it first (docs/RELEASE.md)" >&2; exit 1
fi
go test -count=1 -run '^TestBuiltIn$' ./internal/clientupdate
echo "client/signed/client.json is the signed client v$now"
