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
