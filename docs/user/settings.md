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

## Sign-in roles

Map values of a claim from your identity provider to RemoteHound roles. Set **Role claim** to the claim name (for example `groups`), then add rows: a claim value on the left, a role on the right. When a user signs in, the highest matching role wins.

## Step-up confirmation

Choose when dangerous actions need a fresh confirmation with a passkey ([Passkeys](/docs/passkeys)):

- **Off**: never. Servers that existed before passkeys start here.
- **Admins with a passkey** (new servers): admins who registered a passkey confirm with it; admins without one get a reminder and are not blocked.
- **Required for everyone**: anyone doing a dangerous action must confirm; without a passkey the action is blocked until they add one on their Profile.

Before you save **Required**, the card lists the admins who have no passkey yet. You need a passkey yourself, and saving asks you to confirm with it. **Which actions ask for a passkey?** opens the list.

Changing the public URL, the sign-in roles, the session lifetimes, session recording, how long recordings or audit events are kept, or this policy is itself a dangerous action. While step-up is on and passkeys exist, the public URL's **host** cannot change (passkeys belong to it): switch to Off first.

If the server was started with `RH_STEPUP_RECOVERY`, a banner says step-up is off and until when.

## Saving

A bar at the bottom shows how many changes are unsaved. Select **Save changes** to apply them, or **Discard** to return to the saved values. If someone else saved settings after you opened the page, you are asked to reload first.

Only Admins can change settings.

## E-mail notifications

This card shows whether e-mail is set up, how many admins receive notifications, and how many e-mails were sent or failed, with the last error. **Send me a test e-mail** sends one to your own address.

E-mail is set up on the server, not here: `RH_SMTP_HOST`, `RH_SMTP_PORT` (587 with STARTTLS, or 465), `RH_SMTP_USER`, the password (`RH_SMTP_PASSWORD_FILE`) and `RH_SMTP_FROM`. RemoteHound always requires TLS to the mail server. Each admin chooses which notifications they get on their Profile.
