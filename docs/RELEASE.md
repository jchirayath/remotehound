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
   - `Notifications / e-mail` is NOT RUN until a build has e-mail notifications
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
  and `tools/standard/check.sh` pass (CI runs them on every push).
- The `## [Unreleased]` section of `CHANGELOG.md` becomes `## [X.Y.Z] — <date>`; security
  fixes are disclosed there once users can update (VULN-7).
- An upgrade from the previous release keeps devices online (RUNBOOK "Upgrade / roll back").

## Signing a client version (ADR-0013)

Nothing uses signed files yet: devices check them from client v7 on. This is how they are made.

**The keys, once.** The maintainer makes two on their own computer, one in use and one spare, each with its own strong
passphrase. They are only for this: never use them to sign in anywhere, and never add them to an SSH agent, which signs
whatever it is asked to. Never put a private key in the repository or on a server.

```bash
mkdir -m 700 ~/remotehound-signing && cd ~/remotehound-signing
ssh-keygen -t rsa -b 3072 -C remotehound-client-1 -f client-1
ssh-keygen -t rsa -b 3072 -C remotehound-client-2 -f /Volumes/<USB stick>/client-2
ssh-keygen -y -f /Volumes/<USB stick>/client-2 >client-2.pub   # must ask for the passphrase; also checks the spare opens
```

The spare is made directly on the USB stick, so it was never on this computer's disk or in its backups. Keep a backup
of `client-1` too, but not together with the spare. If the key in use is lost or stolen, the spare signs a version that
drops it and names a new spare. If both are lost, every device needs a visit.

**Each version.** On a clean checkout of the reviewed commit, with `RH_CLIENT_VERSION` raised in `client/bootstrap.sh`:

```bash
git status --short                                                   # must print nothing
git show <reviewed commit>:client/bootstrap.sh | shasum -a 256       # client-sign must show the same sha256
K=~/remotehound-signing
go run ./cmd/remotehound client-sign --kind release --key $K/client-1 --trust $K/client-1.pub --trust $K/client-2.pub
go run ./cmd/remotehound client-verify --trust $K/client-1.pub client/signed/client.json
```

- It signs the `client/bootstrap.sh` of that checkout, asks for the passphrase and writes `client/signed/client.json`.
  Compare the sha256 and the keys it shows **before** you type the passphrase.
- `--kind` is `release`, `urgent` (a fix that should not wait for a release) or `build` (anything else).
- `--trust` names **every** key devices trust after this update. A key you leave out stops working on them.
  If they differ from the last signed version, the command marks them `NEW` and `REMOVED` and wants `--change-keys`.
- A version is signed once, in one place. Two different scripts signed with the same number are both valid, and a device
  that has one never takes the other. After any change to the client or its kind, raise the version and sign again.
