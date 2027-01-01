# ADR-0023 — Automatic client updates, in stages

Status: **accepted** (2026-12-31, owner decision). Supersedes the non-goal "updates without an admin starting them"
of [ADR-0013](0013-signed-client-updates.md); everything else there stays. Off by default.

## Context
ADR-0013 made signed client updates possible at task level `catalog`: the device checks the signature with keys it
got when it enrolled, so the server cannot choose the code. It still left one manual step: an admin starts every
update with the task **Update the RemoteHound client**, device by device or group by group. With a release every
few weeks and devices on two OS lines (Mac/Linux and Windows, each with its own version numbers), admins forget, and
devices stay on old clients with known bugs.

The device side already protects itself against a bad update: it keeps the old files in `previous/`, waits up to
10 minutes for the new watchdog to connect, and otherwise puts the old version back (CLIENT_PROTOCOL §12.12). What is
missing is a server-side policy that starts updates by itself, slowly enough that a bad release stops early.

## Decision
### The setting
Settings → Client updates gets **Update clients automatically** (`client_updates_auto`, off), **canary devices**
(`client_updates_canaries`, 1 to 10 device IDs, at least one to turn it on), a **soak time**
(`client_updates_soak_hours`, 1 to 168, default 24) and a **batch size** (`client_updates_batch`, 1 to 50, default 3).
They are runtime settings in `model.Settings`, not environment. Changing any of them needs `settings.write` and a
step-up (`settings.security`, like the other client update settings), and is audited once (`settings.update` with
`client_updates_auto_before` / `_after`). Turning it on needs **Offer signed client updates** on. A canary must be a
device the admin can see.

### A rollout
When `clientupdate.Offer(settings, device)` offers a device a signed version newer than its client, and the device
can take it at `catalog`, a **rollout** for that version starts. A rollout is keyed by the offered signed version's
manifest (`rol_` and 16 hex digits of its SHA-256), not by a version number: version numbers are per OS line, and
whatever `Offer` decides for a device (including OS-specific manifests) is what the device gets.

1. **Canaries.** The canary devices that are offered this version get it. A canary already on it (updated by hand)
   counts as updated. If no canary takes it (none on that OS line, or each is skipped), the rollout waits and says so.
2. **Soak.** When every canary that needed it finished `done`, the soak starts from the last one's finish. At its end
   (the setting as it is then) every canary must be online and active; a canary that is offline holds the rollout
   until it connects again. Every minute in between, a canary back on an older version pauses it.
3. **Batches.** Then the other devices, `batch` at a time, online ones only, by name. The next batch starts only when
   every run of the previous one is final.
4. **Done** when no device waits for this version. A device that appears later (enrolled with an old client) reopens
   it at the batch step: the canaries already proved the version.

A newer version for devices the rollout has (updated or updating) **ends** it: waiting runs are canceled and the new
version starts again from the canaries. A rollout whose version is no longer offered (deleted, other signer, other
kinds) ends too. So there is one rollout per OS line and version at a time. An ended rollout whose version is
offered again comes back **from the start**: only its failed devices and the updates still on a device are kept, so the
canary step and the full soak run again, and the next batch waits for every update still running. A pause survives the
end and the return; an update that failed after the end, or a device that went back to an older client meanwhile, pauses
it when it returns. So only an admin's Resume lets a failed version go on.

### What stops it
- A run that ends `failed`, `timed_out`, `interrupted`, `refused` or `expired` (`refused` includes the device's own
  signature, version and size checks), and a device on an older version after its run reported `done` (rolled back),
  **pause** the rollout: the reason is recorded (`client_update.rollout_pause`, by `system`, with the device, status and
  run) and the admins get an email (category **Device tasks**). Its waves are paused too, so waiting runs wait.
- An admin can **Pause** at any time and **Resume** a paused rollout; both need `settings.write` and a step-up
  (`settings.client_updates`). Resume tries the devices whose update failed again first; if one of them is a canary,
  the rollout goes back to the canary step and the soak starts over once it is done. A failure while an admin has it
  paused takes the pause over (by `system`, with the failure as the reason, and the email).
- Turning the setting off cancels waiting runs (updates already on a device finish) and starts nothing; the rollouts
  keep their state and continue when it is on again.

These are **not** failures: a device that is offline (its run waits in the task's 24-hour window; a missed run is
tried again later), and a device that is current or cannot take it: at task level `custom` (it would get this server's
own client), `updates off` on the device, a client older than v7, an OS the task or version is not for, tasks off.
Those are **skipped**, listed with the reason.

### How it sends: through the tasks service only
The engine is the job `client-rollout` (every minute) in `internal/rollout`. It never sends anything itself: each wave
is a server schedule of `client.update` (`TaskSchedule.System = client_update`, `Rollout = <id>`, made by `system`, no
parameters, once, 24-hour window), like the health and posture schedules. The task scheduler makes the runs with
`tasks.Eligible`, the fetch checks `clientupdate.Offer` and `Load` again and audits the version, manifest and key ID as
for a run an admin started. `tasks.RolloutAllows` is checked at every dispatch and fetch: the rollout runs (not paused,
not ended), the device is at `catalog`, and it is offered this rollout's version. There is no way to send anything
unsigned: a device at `custom` is never part of a rollout, and a device that moves to `custom` after its run was made
has the run refused.

### State
`model.State.ClientRollouts` (at most 10; finished ones go first): phase, soak start, batch count, pause, and each
device the rollout started an update on with its wave and state. The job reads the state under the read lock and
decides what would change; with nothing to do it writes nothing. It is idempotent: a restart continues from the
stored state, and the same tick twice does the same thing once. Each tick starts at most one wave per rollout.

### What the console shows
Settings → Client updates: the switch, the canary picker, soak and batch fields, and a card per rollout: version,
phase (canaries; soaking until a time; batch n of m; paused and why; done), counts (updated, updating, waiting,
skipped, failed), Pause and Resume, and the devices. `GET /api/v1/client-updates/rollouts`,
`POST /api/v1/client-updates/rollouts/{id}/pause|resume`; admins only (rollouts are fleet-wide).

## What a compromised server can now do
ADR-0013 said a compromised server "can withhold updates, offer any signed version newer than the installed one, and
make an update fail". That stays true, and one thing is new: **it can start updates without an admin.** Bounded by:

- Still **only signed versions**, with a key the device already trusts, and **newer than installed**: the device checks
  all of it, whatever the server decides.
- Still refused by a device with `remotehound-tasks updates off`, and never sent at `custom`.
- A compromised server could already have started the same updates through the task API with an admin's session; the
  setting removes the need for one, which matters only if the attacker has the server but not an admin.

**The main risk is a bad signed release**: correctly signed, but broken. It reaches the canaries first, the rest only
after the soak, then a batch at a time, and any failure or rollback stops it. A release that breaks only after the soak,
or only on systems unlike the canaries, still reaches one batch before it shows. So: canaries like the fleet (one per
OS line), a soak long enough to see a day of use, and small batches.

## Alternatives
- **Keep manual updates only.** No new risk, but devices stay on old clients. Rejected by the owner.
- **Update everything at once when a version appears.** Simplest; a bad release reaches every device. Rejected.
- **Percentage-based waves without canaries.** Needs no setup, but nobody chose devices they can reach when it goes
  wrong. Canaries first, then fixed-size batches, are easier to reason about. Rejected.
- **A separate sender for automatic updates.** Would duplicate the checks of the tasks service and their audit; one
  path is easier to keep right. Rejected.
