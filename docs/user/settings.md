# Settings

Settings change how RemoteHound behaves while it runs, without a restart. Every change is recorded in the [audit log](/docs/audit).

Listeners, secrets and the identity provider are configured with environment variables when the server starts; they do not appear here.

## Public address

- **Public URL**: the https address people and devices use, for example `https://rh.example.com`. Used in enrollment commands.
- **SSH tunnel host** and **SSH tunnel port**: where devices connect their tunnel (port 2222 by default). The port must be reachable from the internet.

## Enrollment and connections

- **Enrollment code lifetime**: default validity of new codes, 5 to 10080 minutes (7 days). Anything over 1440 minutes (24 hours) needs **Automatic bans** on; while they are off, new codes last at most 24 hours.
- **Connect link lifetime**: how long a Connect link stays usable, 15 to 600 seconds.
- **Default group**: group for devices whose enrollment code names none.
- **Allow VNC connections**: turn VNC off if you do not need it.

## Operator sessions

- **Sign out after inactivity** and **Maximum sign-in length** control RemoteHound sign-in sessions, and the remote sessions opened from them: within a minute of a sign-in passing its maximum length, its remote desktops are closed, even if open. After the inactivity limit, its remote sessions end too, unless a desktop is still open (an open desktop counts as activity). Remote sessions also end when the user is deleted or disabled. Behind a sign-in proxy, the proxy decides how long sign-ins last.

## Remote desktop

- **RDP certificates**: *Ignore* (the default, and what servers did before this setting) accepts any RDP certificate. *Verify* accepts only a certificate that matches the device's pinned fingerprint or is valid from a certificate authority. Windows RDP certificates are self-signed, so pin each machine's fingerprint on its **Services** tab (see [Devices](/docs/devices)) before switching to *Verify*, or its connections fail. Admins can also override this per device. Changing it asks for your passkey.

## Terminal access

- **Allow terminal access (admins only)**: off by default. When on, admins can add SSH keys and open a window of 1 to 12 hours on their [Profile](/docs/profile) to reach devices' SSH, RDP and VNC services from their own SSH client, with RemoteHound's SSH tunnel port as the jump host. Nobody else can use it, and web pages on devices are never reachable this way. Turning it on asks for your passkey when step-up is on (like other security settings). Turning it off ends every open terminal login at once, closes everyone's window and refuses new ones; it does not delete anyone's keys. **Session recording does not cover terminal access**: each connection and its size are in connection history, but not what is typed; keep it off if every session must be recorded.

## Public links

- **Allow public links to device web pages**: off by default. When on, operators and admins can share a web page
  added on a device with anyone who has a link, for 1 hour to 7 days, without that person signing in to
  RemoteHound. Only pages that root on the device allowed can be shared (`remotehound-services public <identity> on`,
  client version 15 or later), and every link is confirmed with a passkey at least a day old. Admins are emailed
  for each new link, and live links are listed in the security digest. Turning it on asks for your passkey when
  step-up is on (like other security settings). Turning it off ends every public link at once; they stay listed on
  each device as ended. See [Public links](/docs/devices#public-links).

## Recording

- **Record sessions** records the screen of every new session. Tell your users when this is on.
- **Keep recordings for** deletes older recordings automatically.

## Logging and retention

- **Default log level** after a restart.
- **Collect device client logs** stores the log lines devices send.
- **Keep audit events for** and **Keep session history for** set retention in days.
- **Keep connection history for** sets how long each device's [connection history](connections.md) is kept (7 to 3650 days, 90 by default). Lowering it deletes older history within the hour.

## Host firewall

Rules RemoteHound adds to the host firewall by itself. They need the rh-firewall helper (see [Firewall](firewall.md)); without it they do nothing.

- **Allow the address a device enrolls from** (off by default): each new device gets an allowlist entry for the address it enrolled from, owned by the device, so it can reach the tunnel port when the firewall enforces.
- **Enrollment address stays allowed for**: 1–365 days (default 30). The entry then expires; edit it on the device's Firewall tab to keep it.
- **Port profile for enrollment addresses**: which protected ports the entry opens (default `tunnel`).

## Automatic bans

Temporarily block, on every protected port, source addresses that keep failing (needs the rh-firewall helper; see [Firewall](firewall.md#automatic-bans-admins)).

- **Ban sources that keep failing** (off by default).
- **Failed tunnel logins before a ban** and **Wrong enrollment codes before a ban**: per address, in 10 minutes (3–1000, default 10 each).
- **First ban lasts**: 5–1440 minutes (default 60). **Repeat offenders are banned for**: 60–10080 minutes (default 1440 = 24 hours), for an address banned in the last 7 days; it cannot be shorter than the first ban.
- **Also ban allowlisted and knocked addresses** (off by default): leave it off so your own devices can never be banned.
- **Ignore knock sprays** (off by default): knock sprays never ban on their own anyway (their source can be forged); when this is off, an address that sprays knocks is banned after 3 failed logins or codes instead of the full count.

The break-glass list and trusted proxies are never banned.

## Device tasks

- **Operators may run catalog tasks on their groups** lets operators run built-in tasks (patches, updates, power settings, restarts…) on devices in their own groups. Off by default: only admins run tasks. Adding users, custom scripts and client updates always stay admin-only. Turning it off pauses every task an operator scheduled (their schedules are re-checked at each run: a demoted, disabled or deleted operator's tasks pause too, and they reach only the groups the operator is still in).
- **Keep task runs and output for** sets how long task runs and their output are kept (7 to 3650 days, default 90).

Whether a device runs tasks at all is set on the device itself, never here. See [Tasks](tasks.md).

## Client updates

New versions of the RemoteHound client for Mac, Linux and Windows devices. A device at task level **custom** (Mac and Linux only) gets this server's own version, whatever is set here. A device at **catalog** takes only a version that is **signed** with a key it got when it enrolled. The device checks the signature itself, so someone who takes over this server cannot use an update to run their own code on it.

- **Offer signed client updates**: off by default. When it is on, an admin can run **Update the RemoteHound client** on devices at level catalog. Nothing is sent by itself unless **Update clients automatically** is on too.
- **Which versions**: releases only, releases and urgent fixes (the default), or every signed version.
- **Who signs them**: the RemoteHound project (the default), or you with your own key.
- **Update clients automatically**: off by default. See [Automatic updates](#automatic-updates) below.
- **Canaries run a new version for**: the soak time, 1 to 168 hours (default 24).
- **Then update at a time**: the batch size, 1 to 50 devices (default 3).
- **Canary devices**: the devices that get each new version first.

Saving these asks for your passkey if step-up confirmation is on.

### Automatic updates

With **Update clients automatically** on, you no longer start each update yourself. When a signed version newer than a device's client is offered, its **rollout** starts:

1. The **canary devices** get it first. Choose at least one for each kind of system you have (for example one Mac and one Linux machine you can reach if something goes wrong). A version waits until a canary on the same kind of system takes it.
2. Every canary must then **soak**: run the new version for the soak time and be connected at the end of it. A canary that is offline then holds the rollout until it connects again.
3. Then the other devices get it, **a batch at a time**. The next batch starts only when every device of the previous one has finished.

It is still only signed versions, still only devices at task level **catalog**, and a device with `remotehound-tasks updates off` still refuses them. Each batch is an ordinary run of **Update the RemoteHound client** under **Tasks**, made by the system.

**If an update fails**, times out, or the device goes back to its old version, the rollout **pauses** by itself, says why, and emails every admin (the **Device tasks** email category). Devices that already have the new version keep it. Find out what went wrong on that device, then select **Resume rollout**: the devices that failed are tried again first. If a canary failed, the canaries get it again and the soak starts over. You can also select **Pause rollout** at any time; updates that are already on a device finish. Both ask for your passkey if step-up confirmation is on.

**Devices that wait or are skipped.** A device that is offline waits for its turn; that is never a failure. Devices that are already current, at task level custom (they would get this server's own client, which is never sent by itself), with updates turned off, with a client too old for signed updates, or on a system the version is not for are **skipped**, and the card says why.

**A newer version** replaces a rollout that is still going: the old one ends, its waiting runs are canceled, and the new version starts again from the canaries.

The **Automatic rollouts** card shows each rollout: its version, where it stands (**Canaries**, **Soaking** until a time, **Batch 2 of 5**, **Paused** and why, or **Done**), how many devices are updated, updating, waiting, skipped and failed, and **Show the devices**.

### Keys and versions

**A device gets its keys once, when it enrolls.** Changing the keys here affects only devices that enroll afterwards. Enrolled devices change their keys only through an update signed with a key they already trust. So set this up before you enroll many devices.

To sign versions yourself:

1. Make two RSA keys on your own computer: one to use, and a spare that you keep somewhere else. [How to make the keys and sign a version](https://github.com/jchirayath/remotehound/blob/main/docs/RELEASE.md#signing-a-client-version-adr-0013).
2. Under **Client updates: keys and versions**, select **Add public key** and paste the line from each `.pub` file. Compare the fingerprints with `ssh-keygen -l -f <file>.pub`.
3. Set **Who signs them** to **Me, with my own key** and save.
4. For each version, select **Upload signed version** and choose the file that the signing command wrote. The server refuses a file that none of your keys signed, a version number that is already there with other contents, and a file with no new client in it. A file that adds only a new Windows client (its Mac and Linux client unchanged from one already here) is accepted, and the other way round. The same client can then be in more than one file: to withdraw a version, remove every file that has it.

One signed file holds both clients: the Mac and Linux one and the Windows one, each with its own version number and signature by the same key. Each device gets only its own. A Windows device takes signed versions from client 10, at level catalog; on the device an Administrator can turn that off with `remotehound-tasks.ps1 updates off`. If a new Windows version does not connect within 10 minutes, the device puts the old one back, as Macs and Linux machines do; on Windows this also happens after a restart in those minutes, through a Scheduled Task named **RemoteHound Update Guard** that is there only until the update is settled. Each Windows device is offered the highest signed Windows version.

RemoteHound never needs a private key. Never put one on this server.

**Changing to a new key:** add the new public key and keep the old one. Sign the next version with the **old** key and name the new one in it. Remove the old key here only when every device has that version.

**Where devices stand** is at the end of the card:

| State | Meaning |
|---|---|
| Update ready | A newer signed version can be sent |
| Up to date | There is no newer signed version for it |
| Needs a visit | Its client is older than v7 (Windows: older than client 10), or tasks are off on it. Enroll it again (on Windows, in an Administrator PowerShell), or update a Mac or Linux device at level custom |
| No key | It enrolled when there was no key to give it. Enroll it again |
| Other keys | It trusts none of the keys in use now. Send a version signed with a key it has, or enroll it again |
| Turned off on the device | Root ran `remotehound-tasks updates off` on it. Only root can turn it on again |
| Not offered | The setting above is off |

## Device health

- **Collect device health daily** runs the read-only **Collect health facts** task every day at 04:00 UTC
  (and once right away) on every device whose task level allows it. It reads facts and changes nothing.
  Off by default. Turning it off ends the schedule; the facts already collected stay.
- The thresholds decide when a check warns or turns critical: days offline (7 / 30), free disk (10 % / 5 %),
  pending updates (20), days security updates may wait (14) and how old the facts may get while
  collection is on (3 days). Critical must be stricter than warning.

See [Device health](health.md).

## Security posture

- **Check device security posture** runs the read-only **Check security posture** task (and once right
  away) on every device whose task level allows it. It reads the machine's own malware protection and OS
  protections and changes nothing. Off by default. Turning it off ends the schedule; devices already at
  risk stay at risk until an admin clears them.
- **How often**: every hour, every 6 hours or once a day.
- **Threat names that never put a device at risk**: one exact name per line, as the device reports it
  (for example `PUA:Win32/Presenoker`); at most 50.

Changing any of these asks for your passkey when step-up is on. See [Device security posture](posture.md).

## Security scan

- **Default level** is the level the Run dialog starts with: 1 Basic (installs nothing), 2 Standard or 3 Deep.
  Whoever starts or schedules a scan can choose another.
- **Tools a scan may use and install**: one checkbox for each approved tool, with what it is for, its license
  and where it runs. All are allowed at first. Without a tool, its part of the scan is reported as not
  checked. A change applies at once, also to scans already scheduled or waiting.

These settings start no scan. Changing them asks for your passkey when step-up is on. See
[Security scan](security-scan.md).

## Location and rate limits

Refuse, or first just watch, connections from countries you choose. A country rule removes background scanning and noise; it is not a lock. VPNs and cloud servers in other countries walk straight past it, so keys, passkeys and sign-in stay what keeps people out.

- **Country rule**: **Off** (the default), **Monitor** or **Enforce**. Monitor blocks nothing and lists below every address from a listed country, so you can see who would be blocked. Enforce refuses *new* connections from those countries. Tunnels and sessions that are already open are never cut, so a device is refused only at its next reconnect.
- **Countries to block** starts empty. Add countries from the list; RemoteHound never picks any for you.
- **Also apply it to the console, API and enrollment** (on by default). Off: only the device tunnel and knocks are covered. Health checks (`/healthz`, `/readyz`) are never blocked. A blocked browser sees *Access from your location is blocked by this server's administrator* with a request ID.
- **A correct knock from a blocked country still opens its address** (on by default). A device with automatic knock that moves into a blocked country then lets itself back in, and the knock email says the country was blocked. Off: those knocks are refused and the device stays out until you add an allowlist entry.
- **Enrollment requests per address** and **Sign-in attempts per address**: how many requests one address may make each minute to the enrollment script and redeem routes (30 by default), and to sign-in (20). Short bursts of a third of the limit (at least 10) are allowed. An IPv6 address counts per /64.

These are never blocked by a country rule:
- addresses on the server's break-glass list (`RH_FIREWALL_ALWAYS_ALLOW`, set on the host; the console cannot change it),
- addresses with a live allowlist entry on the Firewall screen,
- addresses a knock has opened,
- addresses whose country is unknown, and private addresses.

The rule needs the country database (the same download as **IP location** below; choosing Monitor or Enforce downloads it even when IP location is off). Until it is in, nothing is blocked and Enforce cannot be chosen. If the downloads stop, the last good data keeps being used.

**Do not lock yourself out.** Before choosing Enforce, make yourself a knock credential or an allowlist entry on the Firewall screen, so you can get in from anywhere. RemoteHound refuses to save Enforce when your own address would be blocked, and also when it is let in only by something that runs out: an allowlist entry with an expiry or one tied to a device, or a knock opening while knock bypass is off. The section warns you while you edit. An allowlist entry without an expiry, the break-glass list, or knocking with knock bypass on all count. Changing any of these settings asks for your passkey.

If you are locked out anyway: from an address on the break-glass list you can still get in. Or, on the server, set `RH_GEO_DISABLE=true` in RemoteHound's environment and restart it. Every country rule is off until you remove it (see the runbook).

The list under the settings shows the addresses refused (Enforce) or that would have been (Monitor): where (console, tunnel or knock), how often, when last, and the device when the address is one of yours. It is kept in memory, at most 4,096 addresses, and starts again when RemoteHound restarts. A device that connects from a listed country anyway (through an exemption, or in Monitor) shows a warning on its page.

Enrollment over SSH (the one-liner without a script) arrives on the tunnel port, so the tunnel rule covers it whether or not the console option is on. An allowlist entry or knock opening exempts an address on every surface, whichever port profile it was made for. A knock opening of a disabled device no longer counts.

RemoteHound applies the rule itself: it checks the console and API, and closes a tunnel connection before the SSH handshake. With the host firewall (rh-firewall) it is also applied in the server's packet filter, before a connection reaches RemoteHound at all:

- **Host firewall** (shown under the countries when rh-firewall is set up) says where the rule applies, how many address ranges of the listed countries the firewall holds, and how many packets it caught. RemoteHound builds the ranges from the country database and sends them to the firewall when they change: when you change the list or the mode, and when a new month's database arrives. Ten countries come to roughly 30,000 IPv4 and 30,000 IPv6 ranges; the firewall takes at most 250,000 of each, and the section tells you if your list needs more. An older rh-firewall says it needs an update; RemoteHound's own checks still apply.
- **Host firewall profiles**: which of the firewall's port profiles the country rule and the limits below apply to. None ticked means the profile that holds only the tunnel port. Leave the host's own SSH profile out, so a mistaken country list can never lock you out of the server itself. To enforce on any profile other than the tunnel's, your own address needs an allowlist entry without an expiry for that profile first (or be on the break-glass list); otherwise saving is refused with *This could block you*.
- With knock bypass off, knocks from listed countries are dropped by the firewall too.
- **Host firewall limits**: **Off** (the default), **Monitor** (count what they would drop) or **Enforce**. They cap, per address (an IPv6 /64 counts as one): **new tunnel connections** per minute (120; bursts of half that), **open tunnel connections** at once (64), and **knock datagrams** per second (10; bursts of three times that), with at most 5,000 knocks a second from everyone together. Allowlisted and knocked addresses are never limited; break-glass addresses never meet them. They stop a flood from one address before it costs RemoteHound anything. They cannot stop a flood that fills the server's network link: that needs the cloud provider's DDoS protection.

The list below also shows addresses the firewall caught in the last 7 days (**Seen by: Host firewall**). The firewall keeps no count per address, only a total, so those rows show a dash under **Times**. Changing the rule or the profiles makes the firewall rebuild its table, which resets its counters; open connections are never cut.

## IP location

Adds an approximate location to the addresses in **knock** and **new address** emails (and the push and chat messages made from them), for example *Berlin, Germany · AS3320 Deutsche Telekom AG*.

- **Download DB-IP Lite and show locations** (off by default). RemoteHound downloads [DB-IP](https://db-ip.com)'s free Lite databases for countries and network operators, about 10 MB, and keeps them in its data folder. It looks addresses up on this server and never sends them to DB-IP or anyone else. The databases are licensed [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/): by turning this on you accept that license, and every email that shows a location credits DB-IP.
- **Include the city** uses DB-IP's city database instead (about 60 MB to download, 130 MB on disk), so locations also name a city and region.

DB-IP publishes new files at the start of each month. RemoteHound checks every 6 hours and downloads them once. Until this month's are out, it keeps using last month's. A file that is damaged or isn't the expected database is refused, and the one in use stays. The section shows which month's data is in use and the last download error, if any. If downloads keep failing for 45 days, it warns that the data is old.

Country rules (above) use the same data. Locations are approximate. City results are often tens of kilometers off, and VPNs, mobile networks and cloud servers show the provider's location rather than the person's. Private addresses (home and office networks) are never looked up. Turning the setting off stops using the data; the files stay on disk until it is turned on again.

## Notifications: device online/offline

For devices whose online/offline alerts are on ([Devices](devices.md#onlineoffline-alerts)):

- **"Came online" only after being offline for** (default 5 minutes): a device that was away for less is not announced when it comes back.
- **"Went offline" only after staying offline for** (default 10 minutes): the notice waits this long and is dropped if the device reconnects first. It is also how long RemoteHound stays quiet after it restarts, while every device reconnects.

Each device sends at most one notice of each kind every 30 minutes.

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

## Email notifications

This card shows whether email is set up, how many admins receive notifications, and how many emails were sent or failed, with the last error. **Send me a test email** sends one to your own address.

## Push and chat notifications

Send the same notifications to **ntfy** (push to your phone) or to a **Slack**, **Microsoft Teams** or **Discord** channel, as well as — or instead of — email. They get the same events under the same limits: at most 20 single messages an hour (the rest are counted in the digest) and the security digest at most every 15 minutes.

1. Select **Add channel** and choose the kind.
2. Paste the **URL** from the service: the ntfy topic URL (`https://ntfy.sh/your-topic`), or the *incoming webhook* URL from Slack, Teams or Discord. For a protected ntfy topic, add its **access token**.
3. Choose which notifications it gets, and select **Add channel**. Then select **Test**.

The URL and token are secrets (anyone with a webhook URL can post to your channel). They are stored encrypted and never shown again — the list shows only the host. To change one, delete the channel and add it again. Only public `https://` services can be reached: private, loopback and cloud metadata addresses are refused, also when a host name resolves to one. Adding, removing and testing a channel is recorded in the audit log.

Email is set up on the server, not here: `RH_SMTP_HOST`, `RH_SMTP_PORT` (587 with STARTTLS, or 465), `RH_SMTP_USER`, the password (`RH_SMTP_PASSWORD_FILE`) and `RH_SMTP_FROM`. RemoteHound always requires TLS to the mail server. Each admin chooses which notifications they get on their Profile.
