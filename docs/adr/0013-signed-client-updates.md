# ADR-0013 — Signed client updates: update a `catalog` device without trusting the server

Status: **accepted** (2026-12-03). Its non-goal "updates without an admin starting them" is superseded by
[ADR-0023](0023-automatic-client-updates.md) (2026-12-31): staged automatic updates, off by default. The maintainer chose to build it, with the choices below made by each server's
admin. Built so far: packed updates (step 1), the signing command (step 2: key in a file, token, Key Vault) and
client v7 (step 3, docs/specs/CLIENT_PROTOCOL.md §12.12). No server sends a signed file or gives out keys yet.
Builds on ADR-0007 (task levels), ADR-0009 (step-up) and ADR-0012 (client v6). Step 4 will change api/openapi.yaml.

## Context
`client.update` replaces the scripts on an enrolled Mac or Linux device and keeps its key and registration.
It needs task level `custom`, because the server sends both the script and its SHA-256: whoever controls the
server chooses what runs as root. Most devices are at `catalog`, as THREAT_MODEL S6 advises, so today a new
client version means someone with root on the device either raises the level for the update or enrolls again.

A second problem is size. The update was the whole `bootstrap.sh`, 194 KB, and enrolled runners refuse more than
196,608 bytes. The next client feature would not have fitted.

**Goal:** an admin updates a `catalog` device from the console, and a compromised server still cannot run its own
code there. **Not goals:** updates without an admin starting them; changing what `custom` allows.

## Decision
### A signing key the server never has
A **signing key** signs each client version. The public key is on the device. At `catalog` the device runs an update
only if the signature is good, so the server delivers it and cannot change it.

What is signed is a small text file, the **manifest**:

```
remotehound-client-update v1
version=7
kind=release
size=<bytes of bootstrap.sh>
sha256=<of bootstrap.sh>
key=<public key 1>
key=<public key 2>
```

This v1 form never changes: no added lines, no other order. A later form is a second manifest next to it in the same
file, with its own signatures, so devices that know only v1 still find theirs.

The signed script is `bootstrap.sh` exactly as it is in the repo, with no server values filled in. Update mode needs
none: the server's address, the device's ID and its settings are already in `device.conf`. The runner starts it with
a fixed argument, and nothing from the server reaches its command line or environment.

### What the server's admin decides
Three choices differ between servers, so they are the admin's and not fixed in the code:

| Choice | Options | Default | Where it is set |
|---|---|---|---|
| Offer signed updates to `catalog` devices | on, off | off | Settings → Client updates |
| Which signed versions to offer | releases; releases and urgent fixes; every signed version | releases and urgent fixes | Settings → Client updates |
| Who signs, and where the private key is | the project's releases, or the admin's own key: hardware token, passphrase-protected file, Azure Key Vault, or a CI secret | the project's releases | which public keys new devices get: Settings. Where the private key is: an option of the signing command |

- Changing these settings needs `settings.write` and a step-up confirmation, and is audited.
- `kind` in the manifest is `release`, `urgent` or `build`. The signer sets it, and the server offers what the setting
  allows.
- The settings page says what each place for the key risks. A key in Key Vault or CI is convenient, and whoever gets
  into that account can sign. A token cannot be copied. The server never holds or asks for the private key.

### What a setting must not be able to do
The settings are on the server, and the server is what this design does not trust. So:
- **The server cannot change which keys an enrolled device trusts.** A device gets the public keys once, when it
  enrolls. After that they change only through a manifest signed by a key it already trusts (the `key=` lines replace
  its list), or by root on the device. If a setting could replace them, a compromised server would add its own key
  and the signature would mean nothing.
- **Changing the keys in Settings affects new enrollments only.** Enrolled devices follow when they get an update
  signed with the old key that names the new one. The page says so and lists the devices still on the old keys.
- **The other two settings can only hold updates back.** A compromised server could ignore them, and would still be
  able to send only what was signed.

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
because old Macs' `openssl` cannot check Ed25519. Both signatures are RSA over a hash, which tokens and Key Vault can
make without giving out the key. Macs older than 26 still have to be tested.

### What the runner checks, in order
1. Level `catalog` or `custom`, and signed updates not turned off on the device.
2. The signature, over the manifest's exact bytes, with a key the device already trusts, before anything in the
   manifest is read.
3. The format line, then `version` **higher** than the installed one. The server can never send an older client,
   even a correctly signed one.
4. Unpacked size and SHA-256 equal to the manifest's. Unpacking stops at 1 MiB.
5. `sh -n` on the script and on every file it writes, before any file is replaced.

Any failure is `refused`, with the reason, and changes nothing. An update keeps `tasks.conf` and `login.conf`: it
never raises a level or turns on passkey sign-in.

### If the new version does not connect
The old scripts and the old key list are kept in `previous/`. The runner that started the update is still the old
code; it waits up to 10 minutes for the new watchdog to connect, and otherwise puts them back and restarts the
tunnel. It does this once per update. An outage of the server in those minutes also causes a return to the old
version, which is harmless: the admin starts the update again.

### Consent on the device
`catalog` would come to mean "the built-in tasks, and new client versions signed with a key this device trusts". That
is a wider promise than today, so:
- It starts only with the client version that has the check. Getting that version takes root on the device or level
  `custom`, and the installer says what `catalog` now includes.
- `remotehound-tasks updates off` turns it off and keeps the other tasks. Only root can change it, and the server's
  setting cannot override it.

In the console the task stays admin-only, as `client.update` is now, and is audited the same way, with the version
and the manifest's SHA-256.

### The keys
- **Two keys from the start:** one in use and one spare, kept in different places. Devices trust both. If the first
  is lost or stolen, the spare signs a version that drops it and adds a new spare.
- **Signing** is a command run on a reviewed commit, on the signer's own computer or in their CI. It writes one file:
  the packed script, the manifest and the signatures. The project's is committed in `client/signed/` and built into
  the server. An admin with their own key uploads theirs under Settings → Client updates, with a step-up confirmation.
- **The server checks every signed file** against its configured public keys before it offers it, with the Go standard
  library. This catches mistakes early; the device's own check is the one that protects it.
- **A project release** is refused by CI if the signed copy is not the current `bootstrap.sh`.
- A version number is signed once. Any later change to the client needs a higher number.

**Builds between releases** offer the newest signed version the settings allow. New enrollments get the build's own
script, as now.

**Forks and self-builders** that change the client use their own key, or stay with `custom` or enrolling again.

### The size limit goes first, and needs no signing
`client.update` runs whatever script the server sends at `custom`. The server now sends a short script that unpacks
the real one: 84 KB instead of 194 KB. Enrolled clients need no change. The packed size counts against the
196,608-byte limit, which leaves room for the client to about double. It needs `gzip`, and `base64` or `openssl`;
without them it changes nothing and says so. Signed updates send the same packed form.

## What this does and does not protect
- **Compromised server:** cannot run its own code through an update at `catalog`. It can withhold updates, offer any
  signed version newer than the installed one, and make an update fail by refusing the connection. Everything else S6
  says it can do at `catalog` stays true.
- **Stolen signing key:** not enough alone. The thief also needs control of a server the device is enrolled with.
  With both, they have root on every `catalog` device of that server that accepts updates. A key kept in an account
  the server can also reach brings the two together, which is why the settings page warns about it.
- **Enrollment is unchanged:** `curl … | sh` trusts the server at that moment, and the public keys arrive with that
  script. A server compromised **before** enrollment can install anything. Signing protects devices enrolled earlier.
- **`custom` is unchanged:** it already means "this server may run any script as root".

## Rollout
1. **Packed updates** (server only). Removes the size limit.
2. **The signing command,** with a file key first, then a token and Key Vault. The maintainer makes the project's keys.
3. **Client v7:** the trusted keys, the check, the return to the old version, `updates on|off`. Protocol, threat
   model, denied-path tests (bad signature, unknown key, changed manifest, older version, wrong size, no verifier, a
   server that tries to change the keys) and a security review.
4. **Server and UI:** the settings, the upload, and the task at `catalog` for clients from v7; older clients still
   need `custom`. Off until an admin turns it on. The choices are `client_updates_offer`, `client_updates_kinds`
   (releases, also urgent fixes, or all) and `client_updates_signer` (the project's keys or the admin's own). Changing
   them, the keys or the uploaded versions needs a step-up.
5. **Every device needs one last visit** to get v7, through `custom` or by enrolling again. The first update that
   works from the console alone is v7 to v8, and the release gate must cover an update of that kind. On a Mac with
   client v5 or older the task does not start by itself (fixed in v6), so there it is enrolling again, or root
   starting the run by hand.

Windows is not included: it has no remote update today. A second manifest can name its script later, and .NET can
check the same RSA signature. (2026-12-31: done, as a second part of the same file: ADR-0024, Windows client 10.)

## Alternatives
- **Allow `client.update` at `catalog` without signing.** One line of code, but it gives a compromised server root on
  every `catalog` device. Rejected.
- **Let a setting choose the keys enrolled devices trust.** Simplest for the admin, and the same as no signature once
  the server is compromised. Rejected.
- **The server signs with its own key.** No effort for anyone, but the key is on the machine we want to protect
  against. Rejected. An admin's own key is kept somewhere else.
- **Sigstore without a key,** as for the images. Checking needs `cosign` and network access on the device. Rejected.
- **The device downloads from GitHub releases.** Devices would need to reach GitHub, and the file still needs a
  signature. Rejected.
- **Keep enrolling again.** No new trust and no work, but a visit to every device for every version.
