# A real pre-6.5 OpenSSH client (no ed25519), standing in for OS X 10.9/10.10's
# OpenSSH 6.2 in CI: Debian 7 "wheezy" ships OpenSSH 6.0p1 with ECDSA/ECDH,
# like 6.2. Used only by `go test -tags oldssh ./internal/integration/`
# (ci.yml job "oldssh"); never shipped. The base is pinned by digest; apt
# still checks the archive's signatures (only the Valid-Until date is waived:
# wheezy's archive metadata expired long ago).
#
#   docker build -t rh-oldssh:6.0 client/test/oldssh
FROM debian/eol:wheezy@sha256:bddcd5525189f4afeb098fba34e3131c1483fe7f54aebfad9befcb481bd8f9ed
RUN apt-get update -o Acquire::Check-Valid-Until=false -q \
 && apt-get install -y -q --no-install-recommends openssh-client \
 && rm -rf /var/lib/apt/lists/* \
 && ssh -V
