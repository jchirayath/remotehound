# Settings

Settings change how RemoteHound behaves while it runs, without a restart. Every change is recorded in the [audit log](/docs/audit).

Listeners, secrets and the identity provider are configured with environment variables when the server starts; they do not appear here.

## Public address

- **Public URL**: the https address people and devices use, for example `https://rh.example.com`. Used in enrolment commands.
- **SSH tunnel host** and **SSH tunnel port**: where devices connect their tunnel (port 2222 by default). The port must be reachable from the internet.

## Enrolment and connections

- **Enrolment code lifetime**: default validity of new codes, 5 to 1440 minutes.
- **Connect link lifetime**: how long a Connect link stays usable, 15 to 600 seconds.
- **Default group**: group for devices whose enrolment code names none.
- **Allow VNC connections**: turn VNC off if you do not need it.

## Operator sessions

- **Sign out after inactivity** and **Maximum sign-in length** control RemoteHound sign-in sessions. Open remote sessions are not cut by these.

## Recording

- **Record sessions** records the screen of every new session. Tell your users when this is on.
- **Keep recordings for** deletes older recordings automatically.

## Logging and retention

- **Default log level** after a restart.
- **Collect device client logs** stores the log lines devices send.
- **Keep audit events for** and **Keep session history for** set retention in days.

## Device tasks

- **Operators may run catalog tasks on their groups** lets operators run built-in tasks (patches, updates, power settings, restarts…) on devices in their own groups. Off by default: only admins run tasks. Adding users, custom scripts and client updates always stay admin-only. Turning it off pauses every task an operator scheduled (their schedules are re-checked at each run: a demoted, disabled or deleted operator's tasks pause too, and they reach only the groups the operator is still in).
- **Keep task runs and output for** sets how long task runs and their output are kept (7 to 3650 days, default 90).

Whether a device runs tasks at all is set on the device itself, never here. See [Tasks](tasks.md).

## Device health

- **Collect device health daily** runs the read-only **Collect health facts** task every day at 04:00 UTC
  (and once right away) on every device whose task level allows it. It reads facts and changes nothing.
  Off by default. Turning it off ends the schedule; the facts already collected stay.
- The thresholds decide when a check warns or turns critical: days offline (7 / 30), free disk (10 % / 5 %),
  pending updates (20), days security updates may wait (14) and how old the facts may get while
  collection is on (3 days). Critical must be stricter than warning.

See [Device health](health.md).

## Sign-in roles

Map values of a claim from your identity provider to RemoteHound roles. Set **Role claim** to the claim name (for example `groups`), then add rows: a claim value on the left, a role on the right. When a user signs in, the highest matching role wins.

## Saving

A bar at the bottom shows how many changes are unsaved. Select **Save changes** to apply them, or **Discard** to return to the saved values. If someone else saved settings after you opened the page, you are asked to reload first.

Only Admins can change settings.

## E-mail notifications

This card shows whether e-mail is set up, how many admins receive notifications, and how many e-mails were sent or failed, with the last error. **Send me a test e-mail** sends one to your own address.

E-mail is set up on the server, not here: `RH_SMTP_HOST`, `RH_SMTP_PORT` (587 with STARTTLS, or 465), `RH_SMTP_USER`, the password (`RH_SMTP_PASSWORD_FILE`) and `RH_SMTP_FROM`. RemoteHound always requires TLS to the mail server. Each admin chooses which notifications they get on their Profile.
