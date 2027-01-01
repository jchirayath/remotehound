# Release (REL-3)

How a RemoteHound version is released. Pushing a `v<semver>` tag starts
`.github/workflows/release.yml` (images, SBOM, provenance, the GitHub release from the
CHANGELOG section); everything below happens **before** the tag exists.

## The release gate: `e2e/azure/run.sh`

No version is tagged until the full end-to-end suite has passed on the exact commit being
tagged and its results folder is attached to the release.

1. Check out the commit to release, clean (`git status` shows nothing; the suite deploys `HEAD`).
2. On a Mac with `az` logged in, the e2e browser deps installed (`cd e2e && npm ci`) and
   Chrome, run:
   ```bash
   e2e/azure/run.sh
   ```
   It takes under an hour and under USD 1 of Azure time, and deletes everything it
   creates (see [e2e/azure/README.md](../e2e/azure/README.md) for what it covers and what it
   needs from the Mac).
3. It must exit 0. `e2e/azure/out/<run id>/summary.txt` lists every stage per OS as PASS,
   FAIL or NOT RUN. A release needs every stage PASS, with two exceptions that must be named
   in the release notes:
   - `Notifications / email` is NOT RUN until a build has email notifications
     (`RH_SMTP_HOST` in `remotehound config-doc`). Once it has them, the stage must pass.
   - `macOS / script install` is NOT RUN on a Mac that already has a RemoteHound user
     install (the script would replace it). Run the gate from a Mac without one when the
     release changes `client/bootstrap.sh`.
   `RH_E2E_MAC=0` or `RH_E2E_BROWSER=0` runs are for debugging only and never gate a release.
4. Check the results folder: `results.txt` (every check), `summary.txt`, the screenshots and
   each device's output. The suite removes this Mac's hostname, account name, home folder
   and public address from the text files; look through it anyway before publishing.
5. Confirm nothing is left in Azure: `az group list --query "[?starts_with(name,'rh-e2e')].name"`
   prints nothing (deletion runs in the background and takes a few minutes).
6. Tag and push (`git tag -a vX.Y.Z <gated commit> && git push origin vX.Y.Z`; sign it with
   `-s` where a signing key is set up). The release workflow creates the GitHub release as a
   **draft**: releases in this repository are **immutable once published** (GitHub refuses
   new assets and note edits), so everything goes on before publishing:
   ```bash
   cd e2e/azure/out && zip -r rh-e2e-vX.Y.Z.zip <run id>
   gh release upload vX.Y.Z rh-e2e-vX.Y.Z.zip
   gh release edit vX.Y.Z --notes-file <notes with the run id and summary.txt appended>
   gh release edit vX.Y.Z --draft=false        # publish: from here on it cannot change
   ```
   Until it is published the release is visible only to maintainers; the images are already
   on ghcr.io. (v0.2.0 was published before this step existed, so its gate results —
   run `rh-e2e-20261129-204124`, all 19 stages PASS — are named in its tag message and
   CHANGELOG instead of attached.)

A failing stage blocks the release. Fix the product (with a test that would have caught
it) or, if the test is wrong, fix the test in its own commit and run the whole suite again;
never tag on a partial or re-run-until-green result.

## Also before tagging

- `go test ./...`, `node --test web/ui/tests/`, `sh client/test/run.sh`, `./ci/guards.sh`
  and `tools/standard/check.sh` pass (CI runs them on every pull request, on `main` and on release tags).
- The `## [Unreleased]` section of `CHANGELOG.md` becomes `## [X.Y.Z] — <date>`; security
  fixes are disclosed there once users can update (VULN-7).
- An upgrade from the previous release keeps devices online (RUNBOOK "Upgrade / roll back").
- If `client/signed/` has public keys, `client/signed/client.json` is the signed `client/bootstrap.sh` **and**
  `client/bootstrap.ps1` of this commit (ADR-0024), as kind `release` or `urgent`, and names every key in `client/signed/`
  (only the signing key may be left out, to replace it) (`sh ci/signed-client.sh`; the release workflow stops without it).
  While a release is not yet signed, `client.json` stays the last signed one: the gate then fails, as it should.
- If the client version went up, a device with the previous version updated itself with the signed one (task **Update the
  RemoteHound client**, level `catalog`) on macOS and on Linux. If the Windows client version went up, the same on a
  Windows 10 or 11 PC at `catalog` (client 10 or later), and once more with a version that cannot connect, which must
  be replaced by the old one. `e2e/azure/run.sh` does not do this yet: do it by hand and name it in the release notes.

## Signing a client version (ADR-0013, ADR-0024)

One signed file holds both clients: `client/bootstrap.sh` (macOS and Linux, `RH_CLIENT_VERSION`) and
`client/bootstrap.ps1` (Windows, `$ClientVersion`), each with its own manifest, version number and signature by the same
key. Devices from client v7 on (Windows from client 10) take a new client version at task level `catalog` if it is signed with a key they trust. A
server offers the version that is built into it (`client/signed/client.json`), or one its admin signed and uploaded, once
an admin turns that on in **Settings → Client updates**.

The public keys go into the repository as `client/signed/<name>.pub` and are built into the server: that is what new
devices get at enrollment. Add them **before** the first signed version, in their own reviewed commit. While there are no
`.pub` files, servers built from this repository have no project version to offer, and a release needs no signed file.

**The keys, once.** The maintainer makes two on their own computer, one in use and one spare, each with its own strong
passphrase. They are only for this: never use them to sign in anywhere, and never add these files to an SSH agent, which
signs whatever it is asked to. Never put a private key in the repository or on a server.

```bash
mkdir -m 700 ~/remotehound-signing && cd ~/remotehound-signing
ssh-keygen -t rsa -b 3072 -C remotehound-client-1 -f client-1
ssh-keygen -t rsa -b 3072 -C remotehound-client-2 -f /Volumes/<USB stick>/client-2
ssh-keygen -y -f /Volumes/<USB stick>/client-2 >client-2.pub   # must ask for the passphrase; also checks the spare opens
```

The spare is made directly on the USB stick, so it was never on this computer's disk or in its backups. Keep a backup
of `client-1` too, but not together with the spare. If the key in use is lost or stolen, the spare signs a version that
drops it and names a new spare. If both are lost, every device needs a visit.

**Each version.** On a clean checkout of the reviewed commit, with `RH_CLIENT_VERSION` raised in `client/bootstrap.sh`
if that changed, and `$ClientVersion` raised in `client/bootstrap.ps1` if that changed:

```bash
git status --short                                                   # must print nothing
git show <reviewed commit>:client/bootstrap.sh | shasum -a 256       # client-sign must show the same sha256
git show <reviewed commit>:client/bootstrap.ps1 | shasum -a 256      # and this one for the Windows client
K=~/remotehound-signing
go run ./cmd/remotehound client-sign --kind release --key $K/client-1 --trust $K/client-1.pub --trust $K/client-2.pub
go run ./cmd/remotehound client-verify --trust $K/client-1.pub client/signed/client.json
```

- It signs the `client/bootstrap.sh` and `client/bootstrap.ps1` of that checkout, asks for the passphrase and writes
  `client/signed/client.json`. Compare both sha256 values and the keys it shows **before** you type the passphrase.
- A client that did not change since the last signed file (the same number, script, kind and keys) is kept as it was
  signed (`unchanged ... kept as it is`); at least one of the two must be new. The same number with anything else
  changed is refused: raise the number.
- `--kind` is `release`, `urgent` (a fix that should not wait for a release) or `build` (anything else).
- `--trust` names **every** key devices trust after this update. A key you leave out stops working on them.
  If they differ from the last signed version, the command marks them `NEW` and `REMOVED` and wants `--change-keys`.
- A version is signed once, in one place. Two different scripts signed with the same number are both valid, and a device
  that has one never takes the other. After any change to the client or its kind, raise the version and sign again.

### A key on a hardware token or in Azure Key Vault

Not tried yet with a physical token or a real vault: do a trial signing with `--out` outside the repository first.

`--key` is then the **public** key, and these may sign without asking you anything. So:
- `--sha256` and `--sha256-windows` are required: the command signs only if this build's `client/bootstrap.sh` and
  `client/bootstrap.ps1` are the reviewed ones.
- The first time, and whenever the trusted keys change, it stops and shows their fingerprints. Compare them with your own
  record (`ssh-keygen -l -f client-1.pub`, noted when you made the key), then run it again with `--change-keys`.

**Hardware token.** The private key cannot be copied off it. It must be RSA with 3072 or 4096 bits (a YubiKey's PIV part
has these from firmware 5.7) and made on the token. Set it to ask for a touch for every signature and for the PIN once
(YubiKey: slot 9a, PIN policy `once`, touch policy `always`; slot 9c wants the PIN each time, which an SSH agent cannot
ask for). Use a new SSH agent only for this, never your everyday or a forwarded one. In the checkout:

```bash
ssh-agent -P "$(realpath <the token's PKCS#11 library>)" bash   # a new shell; the agent ends with it
K=~/remotehound-signing
SUM=$(git show <reviewed commit>:client/bootstrap.sh | shasum -a 256 | cut -c1-64)
WSUM=$(git show <reviewed commit>:client/bootstrap.ps1 | shasum -a 256 | cut -c1-64)
ssh-add -s "$(realpath <the token's PKCS#11 library>)"          # asks for the PIN
ssh-add -L                                                      # only the token's keys; save this key's line as $K/client-1.pub
go run ./cmd/remotehound client-sign --agent "$SSH_AUTH_SOCK" --sha256 "$SUM" --sha256-windows "$WSUM" --kind release \
  --key $K/client-1.pub --trust $K/client-1.pub --trust $K/client-2.pub
exit
```

It signs twice for the macOS/Linux client and once for the Windows client, so expect exactly three touches (two or one
if a client is kept unchanged, as the command says). If it asks for more, or fails before the count, something else
used the key: stop, and treat the key as misused.

**Azure Key Vault.** It uses the Azure CLI and whoever is signed in there (`az login`); only a hash is sent. The vault must
use Azure RBAC. Someone with *Key Vault Crypto Officer* makes the key:

```bash
K=~/remotehound-signing
az keyvault key create --vault-name <vault> --name remotehound-client-1 --kty RSA --size 3072 --ops sign verify
az keyvault key download --vault-name <vault> --name remotehound-client-1 --version <version> --encoding PEM --file $K/client-1.pem
ssh-keygen -i -m PKCS8 -f $K/client-1.pem >$K/client-1.pub
```

The signer needs only to read this key and sign with it: a custom role with the data actions
`Microsoft.KeyVault/vaults/keys/read` and `Microsoft.KeyVault/vaults/keys/sign/action`, assigned on the key. The built-in
*Key Vault Crypto User* also allows updating and backing up the key. Then, in the checkout:

```bash
K=~/remotehound-signing
SUM=$(git show <reviewed commit>:client/bootstrap.sh | shasum -a 256 | cut -c1-64)
WSUM=$(git show <reviewed commit>:client/bootstrap.ps1 | shasum -a 256 | cut -c1-64)
go run ./cmd/remotehound client-sign --sha256 "$SUM" --sha256-windows "$WSUM" --kind release \
  --vault-key https://<vault>.vault.azure.net/keys/remotehound-client-1/<version> \
  --key $K/client-1.pub --trust $K/client-1.pub --trust $K/client-2.pub
```

Whoever gets into that account can sign. **Do not use it if the RemoteHound server runs in the same subscription** or can
reach the vault: then one break-in gives both the server and the key, which is what signing is meant to prevent.
