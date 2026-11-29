# A real pre-6.5 OpenSSH client (no ed25519), standing in for OS X 10.9/10.10's
# OpenSSH 6.2 in CI. Debian 7 "wheezy" ships OpenSSH 6.0p1, but built WITH ECC,
# while Apple builds 6.2 without it (no ECDH, no ECDSA — found on a real
# 10.9.5 Mac, 2026-11-28). The system ssh_config below takes away what Apple's
# build lacks or breaks: ECDH key exchange and aes-gcm. An ECDSA key type in a
# command can't be taken away this way; ssh_test.go checks the older-Mac
# command never names one. Used only by `go test -tags oldssh ./internal/integration/`
# (ci.yml job "oldssh"); never shipped. The base is pinned by digest; apt
# still checks the archive's signatures (only the Valid-Until date is waived:
# wheezy's archive metadata expired long ago).
#
#   docker build -t rh-oldssh:6.0 client/test/oldssh
FROM debian/eol:wheezy@sha256:bddcd5525189f4afeb098fba34e3131c1483fe7f54aebfad9befcb481bd8f9ed
RUN apt-get update -o Acquire::Check-Valid-Until=false -q \
 && apt-get install -y -q --no-install-recommends openssh-client \
 && rm -rf /var/lib/apt/lists/* \
 && printf '%s\n' 'Host *' \
      '    KexAlgorithms diffie-hellman-group-exchange-sha256,diffie-hellman-group14-sha1,diffie-hellman-group1-sha1' \
      '    Ciphers aes128-ctr,aes192-ctr,aes256-ctr,aes128-cbc' \
      '    MACs hmac-sha2-256,hmac-sha1' > /etc/ssh/ssh_config \
 && ssh -V
