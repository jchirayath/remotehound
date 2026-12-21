# ADR-0017 — Moving saved logins after a re-enrollment

Status: accepted (2026-12-14)

## Context
Enrolling a machine again makes a new device: new ID, new key, nothing inherited (THREAT_MODEL E4). That is
deliberate. A hostname, an OS and a serial number are only what a machine says about itself, so anyone with an
enrollment code could claim another machine's name and be sent its passwords. But people who re-enroll the same
machine (a wiped disk, a reinstalled client) had to type every saved login again, and lost them when they
deleted the old entry.

## Decision
- **A person moves them; nothing is automatic.** The new entry's page offers the logins of an older entry of the
  same machine. The dialog shows both entries (name, hostname, address, when last seen and when enrolled) and
  which logins move, and warns when someone else enrolled the new entry (admins see who). It is a dangerous action (ADR-0009, `device.logins_move`), because the passwords are
  from then on sent to the new entry; whether a passkey is asked for follows the step-up policy.
- **What moves.** The caller's **own** personal logins, and for **admins** (`device.move_shared_login`) the
  **shared** ones. Operators may use a shared login but never read it, and they can enroll a machine of their
  own under any name: moving the login there would show it to them. Other people's personal logins are not
  touched or mentioned: each person moves their own, so "nobody else can use it, admins included" stays true.
  A shared login brings its service's options if the new service has none, because an RDP domain is part of the login, but not an RDP security
  mode other than NLA. A personal login brings no options.
- **Move, not copy.** The old entry no longer has them. A login the new entry already has is never
  overwritten; the old one then stays.
- **Only from an older entry of the same machine**: enrolled earlier, in the same group, reporting the same
  hostname and OS or the same serial number (the identity behind *This machine may be enrolled twice*), and
  neither of them a one-time session.
- **Only when the old entry is gone**, not just offline at that instant (an operator can make a device
  reconnect, and machines reboot): offline for 10 minutes, which is longer than a live client's longest
  reconnect delay, counted from the server's start if that was later; and not connected any more once the new
  entry had been enrolled for 10 minutes. An entry that never connected has nothing to wait for.
- **Refused** when either entry is disabled or at risk (ADR-0015).
- **RDP protection is not lost.** A login stays when the old RDP service verifies the certificate and the new
  one accepts any, or when the old one requires NLA (which never hands the password over) and the new one does
  not. The pin itself is not moved: changing it is for admins, and a reinstalled machine
  has a new certificate.
- **Secrets stay in the server.** Each is opened with the old entry's associated data and sealed with the new
  one's, in one store transaction that also repeats every check. No API returns them.

## Alternatives
- *Carry logins over at enrollment.* Refused: it hands passwords to whoever claims a hostname.
- *Re-enroll in place*, proven by the old device key. Stronger, since the machine proves who it is, but it needs
  a new signed client and cannot help a wiped machine, which has lost the key. Added later for macOS and Linux, without a new client: ADR-0019.

## Consequences
- The old entry has to exist: deleting it first deletes its logins (the delete dialog says so), and so does a
  provisioning code with *Replace* (ADR-0011).
- A machine re-enrolled into another group is not offered anything. An admin can move one entry to the other's
  group first.
- After a re-enrollment people wait up to 10 minutes before the button works; the page says how long.
- The person's judgment remains the last check. Someone with a machine in the group, enrolled later than the
  target, can make it report the target's name at any login (no new code is needed). If the target has been
  gone for 10 minutes and a user confirms, that machine receives that user's own logins, and from an admin the
  shared ones. Typing the password again on that entry has the same risk. The comparison is shown by the
  console; the API checks the rules above but cannot check that anyone looked.
- Known limits of "gone", each of which still needs someone to confirm: an operator can make a live machine
  look gone for good by disabling and enabling it (its client stops when it is refused; both are audited);
  and after a crash the last-seen time of a machine that had stayed connected can be older than the new
  entry, so only the 10 minutes from the restart protect it. The NLA check is made when the login moves;
  whoever may edit the service can change the mode later, as for any saved login.
