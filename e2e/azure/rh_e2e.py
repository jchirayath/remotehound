#!/usr/bin/env python3
"""API driver and assertions for the Azure e2e suite (e2e/azure/run.sh).

Talks to the bundle through the SSH tunnel run.sh opens (Caddy's TEST-ONLY
e2e overlay stamps the admin identity, so no sign-in). Standard library only.
Every assertion prints one "PASS"/"FAIL" line and exits non-zero on failure.
The first argument is always the tunnel's local URL (https://localhost:<port>).

  rh_e2e.py <url> setup <ssh_host>                        settings for devices on the VNet
  rh_e2e.py integration                              every integration check passes (recording may skip)
  rh_e2e.py code <mode> <name> <expected_os> <out.json>
  rh_e2e.py wait-used <enrollment_id> <timeout_s>    prints the device id
  rh_e2e.py device <device_id> [--transport T] [--os O] [--online true|false]
                   [--client-contains S] [--hostname H] [--code-shown TEXT_FILE] [--tasks off|catalog|custom]
  rh_e2e.py task-run <task> <device_id> <params_json> <out_run_id_file> [script_id]   run it now on one device
  rh_e2e.py task-wait <run_id_file> <status> <timeout_s> [--has REGEX] [--lacks REGEX]  output kept in <file>.out
  rh_e2e.py task-script <name> <body_file> <out_id_file>
  rh_e2e.py wait-online <device_id> <true|false> <timeout_s>
  rh_e2e.py svc <device_id> <kind> <port> <username> <password_file>
  rh_e2e.py probe <device_id> <kind> <ok|fail>
  rh_e2e.py guac <device_id> <kind>                  connect, then redeem at /guacamole/api/tokens
  rh_e2e.py enr-state <enrollment_id> <state>
  rh_e2e.py no-dup-with <device_id> <other_device_id>
  rh_e2e.py audit-has <event> <outcome>
  rh_e2e.py settings <public_url> <ssh_host>         what new codes and knock commands point at
  rh_e2e.py stays-offline <device_id> <seconds>      the device does NOT come online (a dropped connection)
  rh_e2e.py fw-mode <monitor|enforce> <timeout_s>    the helper answers, in that mode, table current
  rh_e2e.py fw-blocked <profile> <ip> <yes|no> <timeout_s>   ip is (not) among the would-be-blocked sources
  rh_e2e.py fw-packets <profile>                     prints the profile's blocked-packet counter
  rh_e2e.py fw-more <profile> <before>               the counter grew past <before>
  rh_e2e.py fw-allow <ip> <profile> <label> <device_id|-> <out_id_file>
  rh_e2e.py fw-del <entry_id>
  rh_e2e.py knock <device_id|-> <label> <out.json>   create a knock command (profile tunnel)
  rh_e2e.py knock-opened <cred_id> <ip> <timeout_s>  an opening for ip appears
  rh_e2e.py knock-del-auto <device_id>               delete the device's auto-knock credential (closes its openings)
  rh_e2e.py auto-knock-opened <device_id> <ip> <timeout_s>   the device's own credential opened ip
  rh_e2e.py diag <output_file> <ip> <label>          the Diagnostics block, with the server's view of ip
  rh_e2e.py failline <output_file> <label> [step]    one "Step N of 6 (...) failed: ... Fix: ..." line + block
  rh_e2e.py device-delete <device_id>
  rh_e2e.py prov-code <label> <os> <out.json>        a provisioning code (the file holds it: private work folder only)
  rh_e2e.py prov-device <prov.json>                  prints the device the code enrolled last
  rh_e2e.py prov-revoke <prov.json>
  rh_e2e.py guide <guide.md> <text>                  prints the one code block of a guide that contains text
  rh_e2e.py jget <json_file> <key>[.<key>...]        prints one value (no PASS line)

A knock command holds its secret: `knock` writes it to the run's private work
folder only, and nothing here prints it.
"""
import http.cookiejar
import json
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

BASE = ""  # set from argv[1] (the tunnel's local URL, e.g. https://localhost:9443)
_ctx = ssl.create_default_context()
_ctx.check_hostname, _ctx.verify_mode = False, ssl.CERT_NONE  # Caddy's local CA, through a loopback tunnel
_op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
                                  urllib.request.HTTPSHandler(context=_ctx))


def say(msg):
    sys.stdout.write(msg + "\n")
    sys.stdout.flush()


def ok(what):
    say(f"PASS {what}")


def fail(what):
    say(f"FAIL {what}")
    sys.exit(1)


def call(method, path, body=None, headers=None, form=None):
    if form is not None:
        data, ctype = urllib.parse.urlencode(form).encode(), "application/x-www-form-urlencoded"
    else:
        data, ctype = (json.dumps(body).encode() if body is not None else None), "application/json"
    req = urllib.request.Request(BASE + path, data=data, method=method)
    req.add_header("Content-Type", ctype)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    # The SSH tunnel to the UI reconnects by itself (run.sh); wait out a drop, up to a minute.
    for attempt in range(13):
        try:
            with _op.open(req, timeout=60) as r:
                raw, status = r.read(), r.status
            break
        except urllib.error.HTTPError as e:
            raw, status = e.read(), e.code
            break
        except (urllib.error.URLError, ConnectionError) as e:
            if attempt == 12:
                fail(f"{method} {path}: no answer through the tunnel ({e})")
            time.sleep(5)
    try:
        return status, json.loads(raw) if raw else {}
    except ValueError:
        return status, {"raw": raw.decode(errors="replace")[:300]}


def csrf():
    return call("GET", "/api/v1/me")[1]["data"]["csrf_token"]


def data(path):
    s, r = call("GET", path)
    if s != 200:
        fail(f"GET {path} -> {s} {r}")
    return r["data"]


def mutate(method, path, body, extra=None):
    h = {"X-CSRF-Token": csrf()}
    h.update(extra or {})
    return call(method, path, body, h)


def flags(argv):
    out, i = {}, 0
    while i < len(argv):
        out[argv[i].lstrip("-")] = argv[i + 1]
        i += 2
    return out


def main(a):
    cmd = a[0]
    if cmd == "setup":
        st = data("/api/v1/settings")
        s, r = mutate("PATCH", "/api/v1/settings", {"public_url": BASE, "ssh_public_host": a[1], "ssh_public_port": 2222},
                      {"If-Match": st["etag"]})
        ok("settings: public URL and SSH host") if s == 200 else fail(f"settings -> {s} {r}")
    elif cmd == "integration":
        # Guacamole logs "Server startup" a moment before it answers: give the checks 90 s to settle.
        deadline = time.time() + 90
        while True:
            checks = data("/api/v1/integration").get("checks", [])
            bad = [c for c in checks if c.get("status") not in ("pass", "skip")]
            if (checks and not bad) or time.time() > deadline:
                break
            time.sleep(5)
        ok(f"integration: {len(checks)} checks pass") if checks and not bad else fail(f"integration: {bad or 'no checks'}")
    elif cmd == "code":
        mode, name, os_, out = a[1], a[2], a[3], a[4]
        body = {"name": name, "mode": mode, "ttl_minutes": 60}
        if os_ != "any":
            body["expected_os"] = os_
        s, r = mutate("POST", "/api/v1/enrollments", body)
        if s != 201 or not r["data"]["ssh"]["unix"]:
            fail(f"create {mode} code -> {s} {r}")
        d = r["data"]
        if mode == "attended" and (d["command_unix"] or d["command_windows"]):
            fail("attended code carries script commands")
        with open(out, "w") as f:
            json.dump(d, f)
        ok(f"{mode} code for {name}")
    elif cmd == "wait-used":
        deadline = time.time() + float(a[2])
        while time.time() < deadline:
            e = data(f"/api/v1/enrollments/{a[1]}")
            if e["state"] == "used" and e["device_id"]:
                say(e["device_id"])
                return
            time.sleep(2)
        fail(f"enrollment {a[1]} not used within {a[2]} s")
    elif cmd == "device":
        d, f = data(f"/api/v1/devices/{a[1]}"), flags(a[2:])
        problems = []
        if "transport" in f and d["transport"] != f["transport"]:
            problems.append(f"transport {d['transport']}")
        if "os" in f and d["os"] != f["os"]:
            problems.append(f"os {d['os']}")
        if "online" in f and d["online"] != (f["online"] == "true"):
            problems.append(f"online {d['online']}")
        if "client-contains" in f and f["client-contains"] not in d["client_version"]:
            problems.append(f"client {d['client_version']}")
        if "hostname" in f and d["hostname"].lower() != f["hostname"].lower():
            problems.append(f"hostname {d['hostname']}")
        if "tasks" in f and d.get("task_effective") != f["tasks"]:
            problems.append(f"tasks {d.get('task_level')}/{d.get('task_effective')}")
        if "code-shown" in f:
            shown = open(f["code-shown"]).read()
            if not d["connection_code"] or f"Connection code: {d['connection_code']}" not in shown:
                problems.append(f"connection code {d['connection_code']!r} not in the person's terminal")
        what = f"device {d['name']} ({d['transport']}, {d['os']}, {d['client_version']}, code {d['connection_code'] or '-'})"
        fail(f"{what}: {', '.join(problems)}") if problems else ok(what)
    elif cmd == "wait-online":
        want, deadline = a[2] == "true", time.time() + float(a[3])
        while time.time() < deadline:
            if data(f"/api/v1/devices/{a[1]}")["online"] == want:
                ok(f"device {a[1]} online={want}")
                return
            time.sleep(2)
        fail(f"device {a[1]} not online={want} within {a[3]} s")
    elif cmd == "svc":
        pw = open(a[5]).read().strip()
        s, r = mutate("PUT", f"/api/v1/devices/{a[1]}/services/{a[2]}", {"remote_port": int(a[3]), "username": a[4], "password": pw})
        ok(f"saved {a[2]} login") if s == 200 else fail(f"save {a[2]} login -> {s} {r}")
    elif cmd == "probe":
        s, r = mutate("POST", f"/api/v1/devices/{a[1]}/probe", {})
        res = {x["service"]: x for x in r.get("data", [])}
        x = res.get(a[2])
        if s != 200 or x is None or x["ok"] != (a[3] == "ok"):
            fail(f"probe {a[2]} want {a[3]}: {s} {x or r}")
        ok(f"probe {a[2]} {a[3]} through the tunnel ({x.get('banner') or x.get('hint', '')[:40]})")
    elif cmd == "guac":
        s, r = mutate("POST", f"/api/v1/devices/{a[1]}/connect", {"service": a[2]})
        if s != 200:
            fail(f"connect {a[2]} -> {s} {r}")
        blob = urllib.parse.parse_qs(urllib.parse.urlparse(r["data"]["url"]).query).get("data", [""])[0] \
            or r["data"]["url"].split("data=", 1)[-1]
        s2, r2 = call("POST", "/guacamole/api/tokens", form={"data": blob})
        if s2 != 200 or not r2.get("authToken") or r2.get("dataSource") != "json":
            fail(f"guacamole token for {a[2]} -> {s2} {r2}")
        ok(f"Guacamole accepted the {a[2]} connection (json data source)")
    elif cmd == "enr-state":
        st = data(f"/api/v1/enrollments/{a[1]}")["state"]
        ok(f"enrollment {a[1]} is {st}") if st == a[2] else fail(f"enrollment {a[1]} is {st}, want {a[2]}")
    elif cmd == "no-dup-with":
        ws = [w for w in data(f"/api/v1/devices/{a[1]}")["identity_warnings"] if w.get("other_device_id") == a[2]]
        ok("ended one-time session not flagged as a duplicate") if not ws else fail(f"duplicate warning: {ws}")
    elif cmd == "audit-has":
        rows = data("/api/v1/audit?page_size=200")
        hit = any(e.get("event") == a[1] and e.get("outcome") == a[2] for e in rows)
        ok(f"audit has {a[1]} {a[2]}") if hit else fail(f"audit lacks {a[1]} {a[2]}")
    elif cmd == "settings":
        st = data("/api/v1/settings")
        s, r = mutate("PATCH", "/api/v1/settings", {"public_url": a[1], "ssh_public_host": a[2], "ssh_public_port": 2222},
                      {"If-Match": st["etag"]})
        ok(f"settings: new codes point at {a[1]} and {a[2]}:2222") if s == 200 else fail(f"settings -> {s} {r}")
    elif cmd == "stays-offline":
        deadline = time.time() + float(a[2])
        while time.time() < deadline:
            if data(f"/api/v1/devices/{a[1]}")["online"]:
                fail(f"device {a[1]} came online (its new connection was not dropped)")
            time.sleep(3)
        ok(f"device {a[1]} stayed offline for {a[2]} s")
    elif cmd == "fw-mode":
        deadline, last = time.time() + float(a[2]), {}
        while time.time() < deadline:
            fw_sync()
            last = data("/api/v1/firewall")
            if last.get("reachable") and last.get("mode") == a[1] and last.get("table_current"):
                ok(f"firewall helper answers: mode {a[1]}, table current, profiles "
                   f"{','.join(p['name'] for p in last.get('profiles', []))}, knocking {last.get('knock_ports') or 'off'}")
                return
            time.sleep(3)
        fail(f"firewall not in mode {a[1]}: reachable={last.get('reachable')} mode={last.get('mode')} "
             f"table_current={last.get('table_current')} error={last.get('error', '')}")
    elif cmd == "fw-blocked":
        want, deadline, srcs = a[3] == "yes", time.time() + float(a[4]), []
        while time.time() < deadline:
            fw_sync()
            srcs = fw_profile(a[1]).get("blocked_sources") or []
            if any(x.split()[0].split("/")[0] == a[2] for x in srcs) == want:  # entries read "10.0.0.5 (85387s left)"
                ok(f"{a[1]}: {a[2]} {'is' if want else 'is not'} listed as blocked / would be blocked")
                return
            time.sleep(3)
        fail(f"{a[1]}: {a[2]} {'missing from' if want else 'listed in'} the blocked sources ({len(srcs)} listed)")
    elif cmd in ("fw-packets", "fw-more"):
        fw_sync()
        n = fw_profile(a[1]).get("blocked_packets", -1)
        if cmd == "fw-packets":
            say(str(n))
        elif n > int(a[2]):
            ok(f"{a[1]}: blocked-packet counter rose from {a[2]} to {n}")
        else:
            fail(f"{a[1]}: blocked-packet counter did not rise ({a[2]} -> {n})")
    elif cmd == "fw-allow":
        body = {"cidr": a[1], "profiles": [a[2]], "label": a[3]}
        if a[4] != "-":
            body["device_id"] = a[4]
        s, r = mutate("POST", "/api/v1/firewall/entries", body)
        if s != 201:
            fail(f"allow {a[1]} -> {s} {r}")
        with open(a[5], "w") as f:
            f.write(r["data"]["id"])
        ok(f"allowlisted {a[1]} for {a[2]} ({a[3]}; applied={r['data'].get('applied')})")
    elif cmd == "fw-del":
        s, r = mutate("DELETE", f"/api/v1/firewall/entries/{a[1]}", None)
        ok(f"removed allowlist entry {a[1]}") if s in (200, 204) else fail(f"remove entry -> {s} {r}")
    elif cmd == "knock":
        body = {"label": a[2], "profiles": ["tunnel"]}
        if a[1] != "-":
            body["device_id"] = a[1]
        s, r = mutate("POST", "/api/v1/firewall/knocks", body)
        if s != 201 or not (r.get("data", {}).get("commands") or {}).get("unix"):
            fail(f"create knock command -> {s} {r.get('error', '')}")
        with open(a[3], "w") as f:  # holds the secret: the run's private work folder only
            json.dump(r["data"], f)
        ok(f"knock command created for {a[2]}")
    elif cmd == "knock-del-auto":
        # The device's own (auto-knock) credential: deleting it closes its
        # openings and the watchdog's knocks then open nothing.
        autos = [k for k in data(f"/api/v1/firewall/knocks?device_id={urllib.parse.quote(a[1])}") if k.get("auto")]
        if not autos:
            fail(f"device {a[1]} has no auto knock credential (auto-knock not issued at enrollment)")
        for k in autos:
            s, r = mutate("DELETE", f"/api/v1/firewall/knocks/{k['id']}", None)
            if s not in (200, 204):
                fail(f"delete auto knock {k['id']} -> {s} {r}")
        ok(f"device {a[1]}: auto knock credential deleted ({len(autos)}); its openings closed")
    elif cmd == "auto-knock-opened":
        # The device's own credential opened ip (the watchdog knocked by itself).
        t0, deadline = time.time(), time.time() + float(a[3])
        while time.time() < deadline:
            autos = {k["id"] for k in data(f"/api/v1/firewall/knocks?device_id={urllib.parse.quote(a[1])}") if k.get("auto")}
            for o in data("/api/v1/firewall/openings"):
                if o["cred_id"] in autos and o["addr"].split("/")[0] == a[2]:
                    ok(f"device {a[1]} knocked by itself: {a[2]} opened by its auto credential")
                    return
            time.sleep(2)
        fail(f"device {a[1]}: no opening for {a[2]} from its auto credential within {a[3]} s")
    elif cmd == "knock-opened":
        t0, deadline = time.time(), time.time() + float(a[3])
        while time.time() < deadline:
            for o in data("/api/v1/firewall/openings"):
                if o["cred_id"] == a[1] and o["addr"].split("/")[0] == a[2]:
                    ok(f"knock opened {a[2]} for {','.join(o['profiles'])} {time.time() - t0:.0f} s after it was sent")
                    return
            time.sleep(1)
        fail(f"no opening for {a[2]} from knock {a[1]} within {a[3]} s")
    elif cmd == "diag":
        text = open(a[1], errors="replace").read()
        if "Diagnostics (read these out to the person helping you):" not in text:
            fail(f"{a[3]}: no Diagnostics block in the output")
        m = re.search(r"Public IP:\s+(\S+) \(as the server sees it\)", text)
        missing = [f for f in ("Computer:", "Server:", "SSH tunnel:", "Client:") if f not in text]
        if not m or m.group(1) != a[2] or missing:
            fail(f"{a[3]}: Diagnostics shows public IP {m.group(1) if m else 'none'} (want the server's view, {a[2]})"
                 f"{'; missing ' + ' '.join(missing) if missing else ''}")
        ok(f"{a[3]}: Diagnostics block shows the public IP the server saw ({a[2]})")
    elif cmd == "failline":
        text = open(a[1], errors="replace").read()
        m = re.search(r"Step (\d) of 6 \(([^)]*)\) failed: (.+?)\. Fix: (.+)", text)
        if not m:
            fail(f"{a[2]}: no 'Step N of 6 (...) failed: ... Fix: ...' line")
        if len(a) > 3 and m.group(1) != a[3]:
            fail(f"{a[2]}: failed at step {m.group(1)} ({m.group(2)}), want step {a[3]}")
        if "Diagnostics (read these out" not in text[m.end():]:
            fail(f"{a[2]}: no Diagnostics block after the failure line")
        ok(f"{a[2]}: one-line failure at step {m.group(1)} ({m.group(2)}): {m.group(3)[:80]}; then the Diagnostics block")
    elif cmd == "task-run":
        # task-run <task> <device_id> <params_json> <out_run_id_file> [script_id]: run it now on one device.
        body = {"name": f"e2e {a[1]}", "task": a[1], "params": json.loads(a[3]),
                "target": {"device_ids": [a[2]]}, "when": {"kind": "once"}}
        if len(a) > 5:
            body["script_id"] = a[5]
        s, r = mutate("POST", "/api/v1/tasks/schedules", body)
        if s != 201:
            fail(f"schedule {a[1]} -> {s} {r}")
        sid, deadline = r["data"]["id"], time.time() + 60
        while time.time() < deadline:  # the scheduler makes the run a moment later
            runs = data(f"/api/v1/tasks/runs?schedule_id={urllib.parse.quote(sid)}")
            if runs:
                with open(a[4], "w") as f:
                    f.write(runs[0]["id"])
                ok(f"{a[1]} scheduled on {a[2]} (run {runs[0]['id']}, {runs[0]['status']})")
                return
            time.sleep(2)
        fail(f"schedule {sid} ({a[1]}) made no run within 60 s")
    elif cmd == "task-wait":
        # task-wait <run_id_file> <status> <timeout_s> [--has REGEX] [--lacks REGEX]: the run ends in <status>.
        rid, want, deadline = open(a[1]).read().strip(), a[2], time.time() + float(a[3])
        f, final = flags(a[4:]), ("done", "failed", "timed_out", "refused", "interrupted", "expired",
                                  "skipped", "missed", "cancelled", "not_eligible")
        r = {}
        while time.time() < deadline:
            r = data(f"/api/v1/tasks/runs/{rid}")
            if r["status"] in final:
                break
            time.sleep(5)
        out = r.get("output") or ""
        with open(a[1] + ".out", "w") as fh:  # the run's (redacted) output, kept with the gate results
            fh.write(out)
        what = f"run {rid} ({r.get('task')} on {r.get('device_name')})"
        if r.get("status") != want:
            tail = out.strip().splitlines()[-6:]
            fail(f"{what}: {r.get('status')} {r.get('reason', '')} exit={r.get('exit_code')}, want {want}; output ends: {tail}")
        if "has" in f and not re.search(f["has"], out, re.M):
            fail(f"{what}: output lacks /{f['has']}/")
        if "lacks" in f and re.search(f["lacks"], out, re.M):
            fail(f"{what}: output has /{f['lacks']}/")
        ok(f"{what}: {want}{(' (' + r['reason'] + ')') if r.get('reason') else ''}")
    elif cmd == "task-script":
        # task-script <name> <body_file> <out_id_file>: a custom script (for the "Windows refuses custom" check).
        s, r = mutate("POST", "/api/v1/tasks/scripts", {"name": a[1], "body": open(a[2]).read()})
        if s != 201:
            fail(f"create script -> {s} {r}")
        with open(a[3], "w") as f:
            f.write(r["data"]["id"])
        ok(f"custom script {a[1]} created")
    elif cmd == "prov-code":
        s, r = mutate("POST", "/api/v1/provisioning-codes", {"label": a[1], "os": a[2], "max_uses": 2, "ttl_days": 1, "task_cap": "off"})
        if s != 201 or r["data"]["code"] in r["data"]["command_unattended"]:
            fail(f"create provisioning code -> {s}, or its build-script command contains the code")
        with open(a[3], "w") as f:
            json.dump(r["data"], f)
        ok(f"provisioning code {a[1]}")
    elif cmd in ("prov-device", "prov-revoke"):
        pid = json.load(open(a[1]))["id"]
        if cmd == "prov-revoke":
            s, r = mutate("DELETE", f"/api/v1/provisioning-codes/{pid}", None)
            ok("provisioning code revoked") if s == 204 else fail(f"revoke provisioning code -> {s} {r}")
            return
        dev = [p["last_device_id"] for p in data("/api/v1/provisioning-codes") if p["id"] == pid]
        say(dev[0]) if dev and dev[0] else fail("the provisioning code enrolled no device")
    elif cmd == "guide":
        blocks = [b.split("\n", 1)[1] for b in open(a[1], encoding="utf-8").read().split("```")[1::2] if a[2] in b]
        say(blocks[0]) if len(blocks) == 1 else fail(f"{len(blocks)} code blocks of {a[1]} contain {a[2]!r}")
    elif cmd == "device-delete":
        s, r = mutate("DELETE", f"/api/v1/devices/{a[1]}", None)
        ok(f"deleted device {a[1]}") if s in (200, 204) else fail(f"delete device -> {s} {r}")
    elif cmd == "jget":
        v = json.load(open(a[1]))
        for k in a[2].split("."):
            v = v[k]
        say(str(v))
    else:
        fail(f"unknown command {cmd}")


def fw_sync():
    """Ask RemoteHound to push to and read back from the helper now (rate-limited; best effort)."""
    call("POST", "/api/v1/firewall/sync", {}, {"X-CSRF-Token": csrf()})


def fw_profile(name):
    return next((p for p in data("/api/v1/firewall").get("profiles", []) if p["name"] == name), {})


if __name__ == "__main__":
    BASE = sys.argv[1].rstrip("/")
    main(sys.argv[2:])
