#!/usr/bin/env python3
"""Knock receiver for client/test/run.sh (stdlib only): stands in for rh-firewall's listener.

  knock_listener.py listen --port-file F --record R
      binds 64 consecutive UDP ports on 127.0.0.1, writes the first to F, and appends
      one line "<port> <payload>" per datagram to R (never replies).
  knock_listener.py check --record R --base B --range N --id ID --secret-file S
      prints how many complete, valid knocks R holds: three datagrams "rh1 <id> 0..2" in
      order whose ports are HMAC-SHA256(key = the secret's hex text,
      "rh-knock-v1|<id>|<window>") for a window within a minute of now (ADR-0006).
      Exit 1 if any datagram does not belong to a valid knock.
"""
import argparse
import hashlib
import hmac
import os
import socket
import sys
import time

RANGE = 64


def listen(a):
    # Below the Go integration tests' ranges (52000+), so both can run at once.
    for base in range(44000, 51800, 131):
        socks = []
        try:
            for p in range(base, base + RANGE):
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.bind(("127.0.0.1", p))
                socks.append(s)
        except OSError:
            for s in socks:
                s.close()
            continue
        break
    else:
        sys.exit("no free UDP range")
    with open(a.port_file + ".tmp", "w") as f:
        f.write(str(base))
    os.replace(a.port_file + ".tmp", a.port_file)
    import selectors
    sel = selectors.DefaultSelector()
    for s in socks:
        sel.register(s, selectors.EVENT_READ)
    while True:
        for key, _ in sel.select():
            data, _ = key.fileobj.recvfrom(256)
            port = key.fileobj.getsockname()[1]
            text = data.decode("ascii", "replace").replace("\n", "?")
            with open(a.record, "a", encoding="utf-8") as f:
                f.write("%d %s\n" % (port, text))


def ports(secret, cred, w, base, rng):
    h = hmac.new(secret.encode(), ("rh-knock-v1|%s|%d" % (cred, w)).encode(), hashlib.sha256).digest()
    return [base + int.from_bytes(h[2 * i:2 * i + 2], "big") % rng for i in range(3)]


def check(a):
    secret = open(a.secret_file).read().strip()
    try:
        lines = [l.rstrip("\n").split(" ", 1) for l in open(a.record)]
    except FileNotFoundError:
        lines = []
    now = int(time.time()) // 30
    windows = range(now - 3, now + 2)
    good, i = 0, 0
    while i < len(lines):
        group = lines[i:i + 3]
        payloads = [g[1] if len(g) > 1 else "" for g in group]
        if payloads != ["rh1 %s %d" % (a.id, n) for n in range(3)]:
            sys.exit("bad datagrams: %r" % (group,))
        got = [int(g[0]) for g in group]
        if not any(got == ports(secret, a.id, w, a.base, a.range) for w in windows):
            sys.exit("ports %r match no window" % (got,))
        good, i = good + 1, i + 3
    sys.stdout.write("%d\n" % good)


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    l = sub.add_parser("listen")
    l.add_argument("--port-file", required=True)
    l.add_argument("--record", required=True)
    c = sub.add_parser("check")
    c.add_argument("--record", required=True)
    c.add_argument("--base", type=int, required=True)
    c.add_argument("--range", type=int, default=RANGE)
    c.add_argument("--id", required=True)
    c.add_argument("--secret-file", required=True)
    a = p.parse_args()
    listen(a) if a.cmd == "listen" else check(a)


if __name__ == "__main__":
    main()
