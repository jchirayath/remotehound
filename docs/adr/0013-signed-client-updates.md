# ADR-0013 — Signed client updates: update a `catalog` device without trusting the server

Status: **proposed** (2026-12-03). Nothing is built. Builds on ADR-0007 (task levels) and ADR-0012 (client v6).
Would change: docs/specs/CLIENT_PROTOCOL.md §12.3–12.6, THREAT_MODEL S6, docs/RELEASE.md.

## Context
`client.update` replaces the scripts on an enrolled Mac or Linux device and keeps its key and registration.
It needs task level `custom`, because the server sends both the script and its SHA-256: whoever controls the
server chooses what runs as root. Most devices are at `catalog`, as THREAT_MODEL S6 advises, so today a new
client version means someone with root on the device either raises the level for the update or enrols again.

A second problem is size. The update is the whole `bootstrap.sh`: 194,518 bytes now, and enrolled runners refuse
more than 196,608. The next client feature does not fit.

**Goal:** an admin updates a `catalog` device from the console, and a compromised server still cannot run its own
code there. **Not goals:** updates without an admin starting them; changing what `custom` allows.

## Decision
### The project signs, the device checks
A **release key** that no server and no CI job holds signs each client version. The public key is part of the
client. At `catalog` the device runs an update only if the signature is good, so the server delivers it and cannot
change it.

What is signed is a small text file, the **manifest**:

```
remotehound-client-update v1
version=7
size=<bytes of bootstrap.sh>
sha256=<of bootstrap.sh>
```

The signed script is `bootstrap.sh` exactly as it is in the repo, with no server values filled in. Update mode needs
none: the server's address, the device's ID and its settings are already in `device.conf`. The runner starts it with
a fixed argument, and nothing from the server reaches its command line or environment.

### One RSA key, two ways to check it
The client can only use what the device already has. Tested on 2026-12-03 with a throwaway RSA-3072 key, on stock
images with only the SSH client added (RemoteHound needs it anyway):

| System | `openssl dgst -verify` | `ssh-keygen -Y verify` |
|---|---|---|
| macOS 26 (LibreSSL 3.3.6) | works | works |
| Rocky 9 | works | works |
| Ubuntu 20.04 and 24.04, Debian 12, Alpine 3.20, Fedora 41, Amazon Linux 2023 | not installed | works |
| Ubuntu 18.04 (OpenSSH 7.6) | not installed | not supported |

Each manifest therefore carries two signatures by the same key: a plain RSA/SHA-256 one and an SSH one with the
namespace `remotehound-client`. The runner uses `openssl` if it is there, else `ssh-keygen`. With neither it refuses
and says to install `openssl`. A failed check is final: it never tries the other tool. RSA and not Ed25519,
because old Macs' `openssl` cannot check Ed25519. Macs older than 26 still have to be tested.

### What the runner checks, in order
1. Level `catalog` or `custom`, and signed updates not turned off on the device.
2. The signature, over the manifest's exact bytes, before anything in it is read.
3. The format line, then `version` **higher** than the installed one. The server can never send an older client,
   even a correctly signed one.
4. Unpacked size and SHA-256 equal to the manifest's. Unpacking stops at 1 MiB.
5. `sh -n` on the script and on every file it writes, before any file is replaced.

Any failure is `refused`, with the reason, and changes nothing. An update keeps `tasks.conf` and `login.conf`: it
never raises a level or turns on passkey sign-in.

### If the new version does not connect
The old scripts are kept in `previous/`. The runner that started the update is still the old code; it waits up to
10 minutes for the new watchdog to connect, and otherwise puts the old scripts back and restarts the tunnel. It
does this once per update. An outage of the server in those minutes also causes a return to the old version, which
is harmless: the admin starts the update again.

### Consent on the device
`catalog` would come to mean "the built-in tasks, and new client versions signed by the project". That is a wider
promise than today, so:
- It starts only with the client version that has the check. Getting that version takes root on the device or level
  `custom`, and the installer says what `catalog` now includes.
- `remotehound-tasks updates off` turns it off and keeps the other tasks. Only root can change it.

In the console the task stays admin-only, as `client.update` is now, and is audited the same way, with the version
and the manifest's SHA-256.

### The key
- **Two keys from the start:** one in use and one spare, kept in different places. Clients trust both. If the first
  is lost or stolen, the spare signs a version that drops it and adds a new spare.
- **Kept offline** by the maintainer, protected by a passphrase or a hardware token. Never in GitHub, Key Vault or a
  server.
- **Signing** is a script the maintainer runs on a reviewed commit. It writes `client/signed/` (the packed script, the
  manifest and the signatures), which is committed and built into the server.
- **CI checks, never signs:** a Go test verifies `client/signed/` against the public keys with the standard library. A
  release is refused if the signed copy is not the current `bootstrap.sh`.
- A version number is signed once. Any later change to the client needs a higher number.

**Builds between releases** (betty runs these) offer the last signed version to `catalog` devices. New enrolments
get the build's own script, as now. To roll out a client change before a release, sign it when it is merged.

**Forks** that change the client put their own public keys in it and sign with their own key. Without a key, they use
`custom` or enrol again, as today.

### The size limit goes first, and needs no signing
`client.update` runs whatever script the server sends at `custom`. The server can send a short script that unpacks
the real one: 82,958 bytes instead of 194,518. This was tested with today's `bootstrap.sh` on all nine systems above
and gave back identical bytes. Enrolled clients need no change. The packed size then counts against the 196,608 limit,
which leaves room for the client to about double. The wrapper needs `gzip` and `base64`; if either is missing it
changes nothing and says so. (Old Macs spell the option `base64 -D`; the runner already handles that.)

Signed updates send the same packed form.

## What this does and does not protect
- **Compromised server:** cannot run its own code through an update at `catalog`. It can withhold updates, offer any
  signed version newer than the installed one, and make an update fail by refusing the connection. Everything else S6
  says it can do at `catalog` stays true.
- **Stolen release key:** not enough alone. The thief also needs control of a server the device is enrolled with.
  With both, they have root on every `catalog` device of that server that accepts updates.
- **Enrolment is unchanged:** `curl … | sh` trusts the server at that moment, and the public keys arrive with that
  script. A server compromised **before** enrolment can install anything. Signing protects devices enrolled earlier.
- **`custom` is unchanged:** it already means "this server may run any script as root".

## Rollout
1. **Packed updates** (server only). Removes the size limit. Useful even if the rest is rejected.
2. **Keys and signing script.** The maintainer makes the keys.
3. **Client v7:** the check, the return to the old version, `updates on|off`. Protocol, threat model, denied-path
   tests (bad signature, changed manifest, older version, wrong size, no verifier) and a security review.
4. **Server and UI:** the task at `catalog` for clients from v7; older clients still need `custom`.
5. **Every device needs one last visit** to get v7, through `custom` or by enrolling again. The first update that
   works from the console alone is v7 to v8, and the release gate must cover an update of that kind.

Windows is not included: it has no remote update today. The manifest can name a second script later, and .NET can
check the same RSA signature.

## Alternatives
- **Allow `client.update` at `catalog` without signing.** One line of code, but it gives a compromised server root on
  every `catalog` device. Rejected.
- **Each server signs with its own key.** Works for forks with no effort, but the key is on the machine we want to
  protect against. Rejected.
- **Sign in CI, or Sigstore without a key,** as the images are. Checking needs `cosign` and network access on the
  device, and a key in CI makes a GitHub account takeover enough to sign. Rejected.
- **The device downloads from GitHub releases.** Devices would need to reach GitHub, and the file still needs a
  signature. Rejected.
- **Keep enrolling again.** No new trust and no work, but a visit to every device for every version.

## Decisions for the maintainer
1. **Is a signed update part of `catalog`?** Proposed: yes, with the off switch. The other choice is off until root
   turns it on, which is stricter and means one more command on each device.
2. **Where do the two keys live?** Proposed: one on a hardware token or in a passphrase-protected file, the spare
   offline somewhere else. The token must support RSA-3072.
3. **Sign only at releases, or whenever a client change is merged?** Proposed: at releases, and earlier only when
   betty needs it.
4. **Build step 1 now?** Proposed: yes, whatever the answers above.
