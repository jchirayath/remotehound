# ADR-0019 — Reinstalling the client in place

Status: accepted (2026-12-20)

## Context
A device whose client is broken (damaged files, a missing service entry) could only be enrolled again. That makes a
new entry, and people then move their saved logins one by one (ADR-0017). ADR-0017 left room for a re-enrollment
proven by the old device key. Such a machine usually still has that key, and the server already serves an install
script over SSH to a device that logs in with its key (`<id>+install`, CLIENT_PROTOCOL §10).

## Decision
- **Reuse the install login.** A macOS or Linux script device may fetch the install script with its existing key. The
  script rewrites the client in the same folder, under the same entry. Devices need no newer client first. It stops when the key in the folder is not the one the
  server knows, and it neither turns services on nor removes another install.
- **A person opens it first.** `POST /devices/{id}/reinstall` (`device.update`, audited `device.reinstall`) opens one
  hour. Outside it the key fetches nothing, so a copied key gains nothing by itself. The device's first tunnel
  connection after it fetched the script closes the hour early (amended 2026-12-21): the reinstall has worked, and
  the key should not stay able to fetch for the rest of it. A connection before any fetch leaves it open, since
  the machine may just have been switched on.
- **The key stays.** Binding a new one would let a copied key push the real machine out for good, and an
  interruption between the server's change and the device's would lock the machine out. A key believed copied is
  handled as before: delete the device.
- **No passkey confirmation.** The command holds no secret and is useless without the device's key; nothing is sent
  anywhere new.

## Alternatives
- *Enroll with a code plus the old key.* Two proofs and a new redeem path, for the same result.
- *The `client.update` task.* Needs a client that still connects.
- *Windows.* Its script has neither an update nor an adopt mode; it needs its own work. Until then: enroll again and
  move the logins.

## Consequences
- A wiped machine has lost its key and still has to be enrolled again.
- Whoever holds a copy of the key while the window is open (until the hour ends or the reinstalled client connects) can fetch the script, and with it the device's knock credential
  for the tunnel port (it sits next to the key on the device). Nothing changes for the real device.
- The command knocks with the credential on the device. Where the firewall enforces knocking and that file is gone,
  an admin has to allow the machine's address first.
- Like any run of the install script, it trusts the server once more for the update-signing keys (ADR-0013). It takes
  root on the device.
