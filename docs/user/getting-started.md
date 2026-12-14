# Getting started

RemoteHound lets you open SSH, Remote Desktop (RDP) and VNC sessions to Linux, macOS and Windows machines from any browser, including a phone. Nothing is installed on the machines: each one joins with one short command and keeps an outbound SSH tunnel open using the `ssh` client its operating system already ships.

## Before you begin

- RemoteHound and its Guacamole bundle are running, and you can sign in.
- The SSH tunnel port (2222 by default) is reachable from the internet, so devices behind home or office routers can dial out to it.

## Your first session

1. **Check the integration.** Open [Integration](/docs/integration) and select **Run checks**. Every check should pass.
2. **Create a group (optional).** Groups decide which devices operators and viewers can see. See [Groups](/docs/groups).
3. **Enroll a device.** Open [Enroll](/docs/enroll), select **Create code**, and type the command shown on the machine.
4. **Connect.** When the device appears, open it from [Devices](/docs/devices) and select **Connect**.

The **Overview** shows these steps as a checklist that ticks itself off. Admins also see three more:

5. **Add a passkey** on your [Profile](/docs/profile). Changing roles, settings or the firewall asks for it. Add a second one (a phone or a security key) as a spare, so losing one device does not lock you out.
6. **Turn on e-mail alerts** (below).
7. **Invite your team** on [Users](/docs/users): add each person's e-mail and role. They sign in with the same provider you use.

Select **Hide checklist** when you no longer need it.

## Turn on e-mail alerts

RemoteHound e-mails admins about new devices, firewall changes and anything suspicious (see [Profile](/docs/profile#e-mail-notifications)). It needs an SMTP server that offers TLS. The server's administrator sets it in the bundle's `.env` file, then restarts:

```env
RH_SMTP_HOST=mail.example.com
RH_SMTP_PORT=587
RH_SMTP_USER=remotehound@example.com
RH_SMTP_PASSWORD=...
RH_SMTP_FROM=RemoteHound <remotehound@example.com>
```

`docker compose up -d` applies it. The setup wizard (`remotehound setup`) asks for these too. Then select **Send me a test e-mail** on the [Settings](/docs/settings) screen to check that mail arrives.

## Finding your way around

- Press **Ctrl+K** (**⌘K** on a Mac) to jump to any screen or device, or to search help.
- Press **?** on any screen to open its help panel. The panel links to the full guide for that screen.
- On a phone, the bottom bar holds Overview, Devices, Enroll and Sessions; everything else is under **More**.
- Change between light, dark and system theme at the bottom of the sidebar (or under **More** on a phone). Your choice follows you to other browsers.
- The version of RemoteHound the server runs, such as *RemoteHound 0.4.1*, is the small line at the very bottom of the sidebar (or of **More** on a phone). Quote it when you report a problem. It is hidden while the sidebar is collapsed.

## Roles at a glance

- **Admin**: everything, including users, settings, logs and debugging.
- **Operator**: connect to, enroll and manage devices in their groups.
- **Viewer**: see devices and sessions in their groups, read-only.

## If you cannot sign in

If you see **Your account is not set up in RemoteHound**, you signed in at your identity provider but no RemoteHound user matches your account. Ask an admin to add your email on the [Users](/docs/users) screen.
