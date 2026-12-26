# Firewall

The Firewall screen decides which internet addresses may reach **protected ports** on the RemoteHound host. The most important one is the tunnel port that devices dial. Once the firewall **enforces**, a device or person can reach a protected port only from:

- an address on the allowlist (this screen, or a device's **Firewall** tab);
- an address that recently **knocked**, which lets a device whose address changed back in (see *Knocking* below);
- the server's **always-allowed** list, a break-glass list set by whoever runs the server, which this screen cannot change.

The firewall never replaces sign-in. An allowed address still needs the device's key, or the service's own password, to get in. It only shrinks who can *try*.

## Monitoring first

A new firewall starts in **Monitoring only** mode, where nothing is blocked. For each port profile, **Status** shows the addresses that *would* have been blocked in the last day. While the host is applying a change (loading the country lists can take up to a minute), **Status** says so and shows the counts from just before it.

1. Leave it monitoring for a few days.
2. For each address you expect (your devices, your own computers), select **Allow…** next to it.
3. When nothing unexpected is left, an admin switches the helper to enforce (see *For admins* below).

## Allow an address

1. Select **Allow an address**.
2. Enter one **address** (`203.0.113.7`) or a **range** (`203.0.113.0/24`, `2001:db8::/48`). Ranges may be at most /16 for IPv4 or /48 for IPv6.
3. Tick the **protected ports** it may reach, for example `tunnel` for the device tunnel port.
4. Give it a **Name** and, if you like, a **Note** and an **Expiry**.
5. Select **Add to allowlist**. The change is applied to the host immediately for new connections; a connection that is already open stays open until it reconnects.

## Allow a device

Open the device and go to its **Firewall** tab. It shows the address the device last connected from; select **Allow** with that address. A device's entries:

- are removed when the device is deleted;
- are not applied while the device is disabled.

## Allow new devices automatically (enrollment address)

In **Settings → Host firewall**, an admin can turn on **Allow the address a device enrolls from** (off by default). Each device that enrolls from then on gets an allowlist entry for the address it enrolled from:

- named **enrollment address**, owned by the device (removed with it, not applied while it is disabled), added by *system*;
- on the port profile set in **Port profile for enrollment addresses** (default `tunnel`, the device tunnel port);
- expiring after **Enrollment address stays allowed for** (default 30 days). Edit the entry to keep it longer, or give the device a knock command for when its address changes.

It is recorded in the audit log as an ordinary `firewall.entry_create` with `by: system`, and admins get the usual *Firewall changes* e-mail. Addresses that are never a remote client (loopback, link-local) are skipped, as are profiles the helper does not have.

**Why it makes enforcing safe:** without it, a machine enrolled after you switch to enforce redeems its code over HTTPS (not a protected port) and then cannot open its tunnel, because its address is on no list. With it on, the address that just proved a valid enrollment code is allowed on the tunnel port before the device dials it, so new enrollments keep working in enforce mode without anyone watching the Firewall screen. The address comes from the server's one client-address rule (`X-Forwarded-For` only from `RH_TRUSTED_PROXIES`), so a caller cannot choose it; it is one address, not a range, and only someone with a valid code can add it.

## Knocking: let a device open its own new address

A device on a home connection or traveling gets a new address now and then. Rather than editing the allowlist each time, let it knock.

### Installed devices knock by themselves

When knocking is on, every device installed with the enrollment command (or made permanent with the install command of a typed ssh device) gets its **own knock credential**, shown in the Knocking section with an **Auto** badge ("created at enrollment"). Its tunnel then knocks by itself:

- when it starts, and before it reconnects after the server could not be reached (connection refused or timed out, for example because its address changed and the firewall now blocks it) — not when the server refused its key;
- at most once every 30 seconds, waiting 1.5 seconds after each knock before it connects.

Each knock appears as a `knocked` line in the device's log (never the secret). The credential opens only a profile that is exactly the tunnel port (normally `tunnel`), for 8 hours per knock. If the tunnel port shares a profile with other ports, no automatic credential is made (keep the tunnel port in a profile of its own to use auto-knock). Its secret is stored only on the device, next to its key and as private: readable only by root (or Administrators and SYSTEM on Windows) for a system-wide install, or only by the user for a per-user install. A stolen copy lets someone open only *their own* address to the tunnel port; without the device's key they still cannot connect. Deleting an **Auto** credential stops the device knocking by itself until it is enrolled again (which makes a new one). Running the enrollment command again on a machine creates a new device with a new credential; the old device keeps its own until you delete it (deleting a device deletes its credential), so delete the old entry marked **Check identity**. Running a typed device's install command again replaces its credential.

Devices enrolled before this (or while knocking was off) do not knock by themselves: re-run the enrollment command on them, or give them a knock command as below. On macOS and Linux the tunnel needs bash and openssl to knock (both built in on macOS); without them it simply does not knock.

### Knock commands

For anything else (a person, an app, an older device), give it a **knock command**:

1. Open the device, go to its **Firewall** tab and select **Create knock command**. You can also use **New knock command** in the Knocking section of the Firewall screen, for a person or app.
2. Choose which protected ports a knock opens and for how long (default 8 hours).
3. Copy the command. It is **shown only once** because it contains the secret. There is one for macOS/Linux (Terminal) and one for Windows (PowerShell). The Windows command asks for the **knock key** when it runs: copy the key shown under it and paste it at the prompt (it is not shown as you type). This keeps the secret out of PowerShell's history file and logs.
4. Run it on the device. It sends three small UDP packets to the server; the server checks them and opens the address they came from. The device can then connect.

How it works: the three ports change every 30 seconds and are derived from the command's secret, so a recorded knock is useless a minute later and cannot be replayed. The server never answers a knock, so a scan finds nothing. A knock only lets an address *try*: the device still needs its own key to get in.

**Open by knock now** lists the addresses currently open; an admin can close one early. Deleting a knock command closes everything it opened. A device's knock commands stop working while it is disabled, and are deleted with it.

Needs bash and openssl on macOS/Linux (both built in on macOS, including 10.9), or PowerShell 5+ on Windows. The device's clock must be within about a minute of the correct time.

## Automatic bans (admins)

With **Settings → Automatic bans** on (off by default), RemoteHound temporarily blocks source addresses that keep failing, on **every** protected port — like fail2ban:

- too many **failed tunnel logins** from one address in 10 minutes (default 10): a wrong device key, an unknown device or a refused enrollment code over SSH;
- too many **wrong enrollment codes** from one address in 10 minutes (default 10);
- a **knock spray** from an address that *also* failed at least 3 tunnel logins or enrollment codes in the same 10 minutes.

A ban lasts 1 hour; an address banned again within 7 days is banned for 24 hours (both adjustable). Bans survive a restart and are lifted by the host firewall itself when they run out.

**Banned now** on this screen lists the bans in force with the reason and counts; **Unban** lifts one at once and forgets its earlier bans. Every ban and unban is in the audit log (`firewall.ban`, `firewall.unban`), and bans appear in the security digest e-mail.

What is never banned:

- the server's **always-allowed** (break-glass) list — so you cannot lock yourself out;
- addresses on the **allowlist** or **opened by a knock**, unless an admin turns on *Also ban allowlisted and knocked addresses*;
- the server's own trusted proxies.

**Why knock sprays need more:** knock packets are UDP, and the sender of a UDP packet can write any return address on it. Someone could send junk knocks "from" your office's address. So knock traffic alone never bans anyone; it only means that address is banned after 3 real failures (which need a real connection from that address) instead of 10. Turn on *Ignore knock sprays* to leave knocks out completely.

A disabled device that keeps reconnecting with its own key does not count as failing. Devices behind one shared address (an office or mobile network) share a ban if one of them keeps failing — allowlist that address to exempt it.

## Entry states

| State | Meaning |
|---|---|
| active | Applied on the host. |
| expired | Past its expiry; no longer applied. Edit it to extend it, or remove it. |
| inactive | Its device is disabled or was deleted. |

## Who can do what

- **Admins** add, edit and remove entries and see everything, including blocked addresses and the always-allowed list.
- **Operators** see the entries of devices and groups in their own groups.
- **Viewers** have no access.

## For admins: enabling the firewall

The firewall is an optional helper container, **rh-firewall**. It runs in the host's network with permission to change the packet filter (and nothing else), and it manages only its own nftables table (`inet remotehound`).

1. Generate a token with `remotehound gen-secret`. Put the same `RH_FIREWALL_TOKEN` in `.env` for both remotehound and the helper, and set `RH_FIREWALL_URL=http://172.29.0.1:9092`.
2. Set the protected ports with `RH_FIREWALL_PROFILES`, e.g. `tunnel=tcp/2222;admin-ssh=tcp/22`. Inbound mail (port 25) cannot be protected.
3. Put your own admin address in `RH_FIREWALL_ALWAYS_ALLOW`, so you can never lock yourself out.
4. Start it with `docker compose --profile firewall up -d --build`. It starts in monitor mode. Use `RH_FIREWALL_TOKEN_FILE` (a compose secret) rather than the plain variable where you can.
5. If the host also has a cloud firewall (Azure NSG, AWS security group), that firewall must let the protected ports reach the host. The host's own firewall (ufw) must let the remotehound container reach `172.29.0.1:9092`.
6. For knocking, set `RH_FIREWALL_KNOCK_PORTS` (e.g. `40000-41023`) and let that UDP range through the cloud firewall and the host firewall (ufw).
7. Turn on **Settings → Host firewall → Allow the address a device enrolls from**, so devices enrolled later can connect once you enforce.
8. When monitoring shows nothing unexpected, set `RH_FIREWALL_MODE=enforce` and restart the helper. The runbook describes the rollout and how to undo it.

After a host reboot, the protected ports are open until the helper starts, unless the boot table (`remotehound firewall-render`, see the runbook) is loaded at boot.

## Troubleshooting

- **The helper is not answering.** Check `docker compose --profile firewall ps` and the helper's logs. Changes you make are saved, and they are applied when it is back.
- **A device stopped connecting after enforcing.** Its address probably changed. Look under **Would be blocked** / **Blocked in the last day**, or on its Firewall tab, and allow the new address.
- **An address is refused as too broad.** Use a narrower range.
