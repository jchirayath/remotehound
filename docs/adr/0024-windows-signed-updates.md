# ADR-0024 — Signed client updates on Windows, with backup and automatic rollback

Status: **accepted** (2026-12-31, owner decision: Windows gets the same signed remote update as macOS and Linux).
Built: the second manifest in the signed file, the signing and verifying commands, the OS-aware offer on the server,
and Windows client 10 (docs/specs/CLIENT_PROTOCOL.md §12.14). Extends ADR-0013, which said: "Windows is not
included… A second manifest can name its script later, and .NET can check the same RSA signature." Builds on
ADR-0007 (task levels) and ADR-0021 (the Windows runner's ACL rules).

## Context
A Windows device has levels `off` and `catalog` only; the server caps it at `catalog` and refuses `client.update`
and custom scripts there. A newer Windows client therefore means someone runs the enrollment command again as
Administrator on every PC, for every version (CLIENT_PROTOCOL §12.9). macOS and Linux have had signed updates at
`catalog` since client 7 (ADR-0013): the server delivers a version, the device installs it only if a key it already
trusts signed it, and it goes back by itself if the new version does not connect.

**Goal:** the same for Windows, with the same promise: a compromised server cannot run its own code on a `catalog`
Windows device through an update. **Not goals:** rollouts (ADR-0023 is about when to offer; this is about what a
device accepts), per-user installs (no runner), Windows level `custom`.

## Decision
### A second manifest in the same file
`client/signed/client.json` (format `remotehound-client-signed v1`) gets an optional `windows` part: its own manifest,
its own RSA signature and the packed `bootstrap.ps1`. The manifest has the fixed form of ADR-0013 with another header,
so neither client can take the other's:

```
remotehound-client-update-windows v1
version=10
kind=release
size=<bytes of bootstrap.ps1>
sha256=<of bootstrap.ps1>
key=<public key 1>
key=<public key 2>
```

- **`version` is the Windows client version** (`$ClientVersion` in `bootstrap.ps1`), a number line of its own:
  Windows 10 ships next to macOS/Linux 16. The signer refuses a script whose `$ClientVersion` is not set exactly once,
  and the device checks the script names the signed version.
- **The macOS/Linux part is untouched, byte for byte.** RSA PKCS #1 v1.5 is deterministic, so signing a file with the
  Windows part gives the same manifest, signatures and packed script as signing without it; a v1-only reader decodes
  the file and finds what it found before (Go tests check both). Enrolled Macs and Linux machines never see the new
  part: the server sends each device only its own OS's manifest.
- **The same keys sign both,** and the server refuses a file whose two parts name different keys: a device's
  `update-keys` follows one list, whatever its OS.
- **No SSH signature** for Windows: .NET checks RSA itself, so there is no second tool to cater for.
- **One limitation of the file format:** a server older than this change rejects a file with a `windows` part on
  upload (it decodes strictly). Devices are not affected; an admin with their own key uploads to an updated server.

### The device: the same checks, in .NET, with nothing of the new version run first
The order and the meaning are ADR-0013's: refuse before the signature check what could not be undone (an update
still pending, the runner inside the tunnel's Scheduled Task, the task not running, a restart coming); the signature
over the manifest's exact bytes with a trusted key before anything in it is read; the format line; a version
strictly higher; size and SHA-256; a parse check of everything before anything is replaced; `previous\` with copies
of every file to be replaced, the keys and `device.conf`; `pending`; move; restart; wait 10 minutes for `.connected`
from the new watchdog; else `undo` and put the old files back. `pending` / `undo` are settled at the next `run` or
`flush`. What differs:

- **RSA without `ImportSubjectPublicKeyInfo`.** Windows PowerShell 5.1 runs on .NET Framework 4.x, which cannot import
  a SubjectPublicKeyInfo. The runner parses the DER itself, strictly (rsaEncryption with NULL parameters, shortest
  lengths, modulus 3072 to 4096 bits, exponent 65537, nothing after it), into `RSAParameters`, and verifies with
  `RSA.VerifyHash(SHA256, Pkcs1)` where that overload exists (.NET Framework 4.6+, PowerShell 7), else with
  `RSACryptoServiceProvider` on PROV_RSA_AES. The second is tried only if the first could not check at all; a "no"
  is final.
- **Nothing of the new script runs before the switch.** macOS/Linux run the signed script in a staging mode to write
  `next/`. On Windows the old runner reads the new `bootstrap.ps1`'s syntax tree instead: a top-level
  `$RhUpdateFiles = @{ tunnelPs1 = 'tunnel.ps1'; … }` read with `SafeGetValue` (constants only) names the
  here-strings to install and their file names; each is taken from its top-level single-quoted here-string (assigned
  exactly once anywhere in the script, so enrollment and an update install the same text) and parse-checked. A script
  with `using assembly` or `using module` is refused before it is parsed, because Windows PowerShell loads what they
  name while parsing. A future version can add a file by adding it to the table. The only code of the new version that
  runs before the switch is `remotehound-tasks.ps1 status` from `next\`, as a start check (macOS/Linux do the same).
- **The tunnel is a Scheduled Task.** The runner is started by the watchdog through WMI, so it is outside the task
  and survives a restart of it; if WMI failed and the watchdog started it directly (a `tunnel.ps1` among its parents),
  the update is refused. "Stopped by someone at this computer" is a task that is not `Running` before the update, and
  a task turned off (`Disabled`) or removed when going back (a stopped task restarts by itself within 5 minutes).
- **ACLs instead of modes.** `update-keys`, `next\` and `previous\` carry the install folder's protected DACL
  (SYSTEM + Administrators). An `update-keys` that is a link or that another account owns or can write is not used:
  the device then trusts no key.
- **Plain ASCII.** The signer refuses a `bootstrap.ps1` that is not plain ASCII, and so does the device: Windows
  PowerShell 5.1 reads a script without a byte-order mark as ANSI.
- **An update guard, because a restart in the wait is common.** macOS/Linux accept a known limit: if the runner is
  stopped during the 10-minute wait and the new version cannot connect, nothing starts a runner to put the old one
  back. On Windows a restart in those minutes (Windows Update) is common enough that this is not accepted. Before the
  switch the runner registers a Scheduled Task, `RemoteHound Update Guard` (SYSTEM, at startup after 2 minutes and
  every 15 minutes), that runs a copy of the old runner kept in `previous\` with the one command `_guard`: it gives
  the new version the same 10 minutes to connect and then keeps it or puts the old one back, exactly as `run` and
  `flush` settle an update. It uses the old runner so a broken new version cannot break its own rollback. The task
  has fixed arguments, the copy is in the protected `previous\`, and whoever settles the update removes the task; an
  update is refused if the task cannot be registered as SYSTEM with that action (a task of that name made by someone
  else is deleted, not updated, and the result read back). Uninstall removes the task only after it stopped every
  runner, and keeps the install folder while it or the tunnel task may exist (only "not found" counts as gone), because a task that runs a file in a deleted
  `%ProgramData%` folder as SYSTEM would let anyone who creates that path again run code as SYSTEM. Going back is also tried 3 times before it counts as not
  complete, and the guard keeps trying after that. Every file written to `next\` is flushed to the disk before the
  switch renames it over an installed one, so a power loss right after the switch cannot leave an empty script.

### Consent on the device
As ADR-0013: `catalog` on a Windows 10 client means "the built-in tasks, and new client versions signed with a key in
`update-keys`". It starts with client 10, which arrives by enrolling again; the installer and `status` say what
`catalog` includes. `remotehound-tasks.ps1 updates off` (Administrator or SYSTEM; `RH_UPDATES` in `tasks.conf`, kept
on re-enrollment) refuses them and keeps the other tasks; the server cannot override it. A manifest's `key=` lines
replace `update-keys` only after its signature verified with a key already in it; nothing raises the task level.

### The server
`clientupdate.Offer(settings, device)` keeps its signature and becomes OS-aware: a Windows device (client 10 or
later) is offered the Windows part's version, compared with its own Windows version and checked against the key IDs
it reports; a macOS or Linux device the v1 part, as before. The server checks every signed file, both parts, against
its configured keys before it offers anything, and refuses a Windows part signed by other keys than the v1 part. The
release gate (`ci/signed-client.sh`) checks the committed signed copy against `bootstrap.ps1` too.

Automatic rollouts (ADR-0023) key a rollout by the offered version's manifest SHA-256, so the Windows part of a
file gets a rollout of its own (OS `windows`), with the same canaries, soak and batches; a rollout lasts while its
part is still offered (`rollout.offered` looks at both parts), and removing only the Windows part ends only the
Windows rollout.

The two parts are also uploaded on their own: a file whose Mac/Linux part is one already on the server, byte for byte
(`client-sign` keeps an unchanged part as it was signed), is accepted for a new Windows part, and the other way round.
A number already there with other bytes is refused for either part, and so is a file with nothing new. A Windows
device is offered the highest Windows version it would take, whatever the Mac/Linux numbers of the files.

## What this does and does not protect
The same as ADR-0013, now for Windows `catalog` devices on client 10:
- **Compromised server:** cannot run its own code as SYSTEM through an update. It can withhold updates, offer any
  signed Windows version newer than the installed one, make an update fail (and so roll back) by refusing the
  connection, and send a macOS/Linux manifest, which the device refuses as another format.
- **Stolen signing key** plus control of a server the device is enrolled with: SYSTEM on every Windows `catalog`
  device of that server with updates on, as for root on macOS/Linux.
- **Enrollment** still trusts the server at that moment; the keys arrive with the script.
- **An Administrator on the device** can already do anything; `update-keys` is theirs to change.

## Alternatives
- **Run the new `bootstrap.ps1` in a staging mode** (as macOS/Linux do). Same trust (it is signed), but it runs new
  code as SYSTEM before the files are checked and needs a mode switch in the installer. The syntax-tree read gives the
  same files with less running. Rejected.
- **A fixed list of files in the old runner.** Simpler, but a later version could never add a file. Rejected for the
  `$RhUpdateFiles` table.
- **Authenticode-sign `bootstrap.ps1`** and check it with `Get-AuthenticodeSignature`. Needs a code-signing
  certificate and a CA the device trusts, which the project does not have and which an admin with their own key would
  have to buy; it also proves less (any CA-issued certificate). Rejected.
- **Keep enrolling again on Windows.** A visit to every PC for every version. Rejected by the owner.

## Rollout
1. Server, signing commands and Windows client 10 (this change). `client/signed/client.json` is not signed here: the
   owner signs the release, which then carries both parts (docs/RELEASE.md).
2. **Every Windows device needs one last visit** to get client 10: run the enrollment command again as Administrator.
   From then on Windows versions come from the console, like macOS/Linux from client 7.
3. Not verified before the first signed Windows release: a real Windows 10/11 PC, Windows PowerShell 5.1 and its
   `RSACryptoServiceProvider` path, the Scheduled Task restart and the WMI start. The release gate should include one
   update of a real Windows PC from 10 to 11, and one that is made to fail and roll back.
