# Error codes

Every error RemoteHound returns has a stable **code** and a **request ID**. Quote both if you ask for
help — the request ID finds the exact log lines on the **Logs** screen (filter *Request ID*).

| Code | What happened | How to fix it |
|---|---|---|
| `VALIDATION_FAILED` | One or more fields are invalid. | Each field shows what is wrong; correct it and save again. |
| `REQUEST_MALFORMED` | The request body was not valid JSON. | A client bug — reload the page. |
| `AUTH_REQUIRED` | You are not signed in, or your session expired. | Sign in again. Sessions end after the idle and absolute limits in Settings. |
| `AUTH_FORBIDDEN` | Your role cannot do this. You get it also for something you can see but may not change, such as a device in your group when you are a viewer; something in a group you are not in answers *not found* instead. | Ask an admin to make the change, change your role, or add you to the device's group. |
| `AUTH_CSRF_FAILED` | The page's security token is stale. | Reload the page and try again. |
| `NOT_FOUND` | The item does not exist (or you cannot see it). | Check the link; it may have been deleted. |
| `PRECONDITION_FAILED` | Someone changed this item after you opened it. | Reload to see their change, then make yours again. |
| `PRECONDITION_REQUIRED` | The edit was sent without a version check. | A client bug — reload the page. |
| `RATE_LIMITED` | Too many requests in a short time. | Wait 30 seconds. |
| `INTERNAL` | Something failed on the server. | Retry. If it persists, send the request ID to your admin. |
| `SERVICE_UNAVAILABLE` | A dependency (e.g. the identity provider) did not answer. | Retry shortly; check the Integration screen. |
| `HEALTH_MUTE_REFUSED` | The device does not have that health finding now, or it is a security posture or security scan finding, which cannot be muted. | Reload the device. Posture findings are cleared or acknowledged by an admin on the Security posture card, with a passkey. |
| `DEVICE_NOT_FOUND` | No such device, or it is in a group you are not in. | Check the device list; ask an admin for group access. |
| `DEVICE_OFFLINE` | The device has no live tunnel. | It reconnects on its own within minutes. If not, check the device's client log and that it has network. Re-running the enrollment command is always safe. |
| `DEVICE_DISABLED` | The device is disabled. | Enable it on the device page (Danger zone). |
| `SERVICE_NOT_CONFIGURED` | The device has no such service (SSH/RDP/VNC). | Add it on the device's **Services** tab. |
| `SERVICE_NOT_FORWARDED` | The device is online but not forwarding that port. | Turn the service on at the device (Remote Login, Screen Sharing, Remote Desktop) and use **Reconnect**. |
| `WEB_PAGES_OFF` | The device offers a web page, but this server has no separate domain to show device pages on. | An admin sets `RH_SERVICE_DOMAIN` (wildcard DNS and Caddy's on-demand certificates, see the RUNBOOK), restarts RemoteHound, then approves the page again. |
| `TERMINAL_OFF` | You tried to add an SSH key or open terminal access, but terminal access is off on this server. | An admin turns it on in **Settings → Terminal access**. |
| `NO_SSH_KEY` | You tried to open terminal access without an SSH key. | Add your SSH client's public key under **Profile → Terminal access**, then open it. |
| `SERVICE_NOT_APPROVED` | Someone with root on the device added this service, and nobody has approved it yet (or it was refused). | An operator or admin of the device's group approves it on the device's **Services** tab. |
| `PUBLIC_LINKS_OFF` | You tried to share a device's web page with a public link, but public links are off on this server. | An admin turns them on in **Settings → Public links**. |
| `SERVICE_NOT_PUBLIC` | That service cannot be shared with a public link: it is not a web page (http, https), or root on the device has not allowed it. | Root on the device (on Windows, an Administrator) runs `remotehound-services public <identity> on` (client version 15 or later, Windows client 8 or later; the page's card on the **Services** tab shows the exact command). Try again once the device has reconnected. |
| `PUBLIC_LINK_LIMIT` | The web page already has 5 live public links, or the server has 50. | Revoke a link you no longer need under **Public links** on the device's **Services** tab, or wait for one to expire. |
| `PUBLIC_LINK_NOT_FOUND` | The public link does not exist on this device. It may have been removed some time after it ended. | Reload the device's **Services** tab to see its links. |
| `GUAC_UNAVAILABLE` | Guacamole is not answering. | Open **Integration** and run the checks; each failing check says how to fix it. |
| `ENROLL_CODE_INVALID` | The enrollment code does not exist. | Check for typos or create a new code. |
| `ENROLL_CODE_USED` | The code was already used. | Codes are single use — create a new one. |
| `PASSKEY_LOGIN_UNAVAILABLE` | You asked to sign in over SSH with a passkey, but the machine has not turned that on, or has not confirmed the account yet. | Connect with a password, or use a machine that has it on. Only an administrator of the machine can turn it on, on the machine itself; after that, wait for it to reconnect. |
| `CREDENTIALS_REQUIRED` | Mac Screen Sharing, or Remote Desktop with Network Level Authentication, needs a username and password before it starts. | Save them with **Use my own login** on the device page, then connect. |
| `ENROLL_WRONG_OS` | The code was made for another kind of machine (macOS, Linux or Windows). | Run it on the machine it was made for, or create a code for this OS. The code is still usable. |
| `ENROLL_WRONG_METHOD` | The code is for a one-time session, and was used with the install script. | Use the ssh command shown with the code. The code is still usable. |
| `ENROLL_CODE_EXPIRED` | The code expired. | Create a new one (the lifetime is set in Settings). |
| `SETTINGS_PUBLIC_URL_INVALID` | The stored public address is not a plain https URL (it may predate a stricter check), so no enrollment command can be built from it. | An admin sets **Settings → Public URL** to e.g. `https://rh.example.com` (letters, digits, `. - / _ ~` only), then creates the code again. |
| `ENROLL_KEY_INVALID` | The device sent an unusable key. | Re-run the command; it generates a fresh key. |
| `GROUP_NOT_EMPTY` | The group still has devices. | Move or delete them first. |
| `GROUP_NOT_FOUND` | The group does not exist. | Pick an existing group. |
| `USER_NOT_FOUND` / `USER_EXISTS` | No such user / the email is already a user. | Check the Users list. |
| `LAST_ADMIN` | The change would leave no admin, or targets yourself. | Make someone else admin first. |
| `LAST_IDENTITY` | You tried to unlink your only sign-in method; you could not sign in again. A passkey confirms actions but does not sign you in, so it does not count. | Link another sign-in provider on your [Profile](/docs/profile) first, then unlink this one. |
| `SESSION_NOT_FOUND` | The session already ended. | Refresh the Sessions list. |
| `JOB_NOT_FOUND` | No such background job. | Refresh the Debug screen. |
| `RECORDING_NOT_FOUND` | The recording is gone (retention) or storage is not mounted. | See Integration → *Session recording storage*. |
| `PROXY_IDENTITY_MISSING` | RemoteHound runs behind a sign-in proxy, and this request arrived without the proxy's identity (or not from the proxy). | Sign in again. If it keeps happening, an admin should check the proxy passes the email header and the proxy secret — see Services and the runbook. |
| `CONTROL_UNAVAILABLE` | Container control is not set up, or the rh-control helper is not answering. | Status still works. An admin sets `RH_CONTROL_URL` and runs rh-control, or checks that the helper container is running. |
| `FIREWALL_UNAVAILABLE` | The host firewall is not set up (`RH_FIREWALL_URL` is empty), the rh-firewall helper is not answering, or it has not yet reported its port profiles. | Status still shows what is known. An admin enables the helper or checks that its container is running; saved entries are applied when it answers. |
| `NOTIFICATIONS_UNAVAILABLE` | Email is not set up on the server (`RH_SMTP_HOST` is empty), or the mail server refused the test message. | An admin checks the SMTP settings; Settings → Email notifications shows the last error. |
| `STEPUP_REQUIRED` | This is a dangerous action and needs confirmation with your passkey (ADR-0009). | Select **Use passkey** in the dialog and confirm on your device. One confirmation covers dangerous actions for 5 minutes. See [Passkeys](/docs/passkeys). |
| `STEPUP_NO_PASSKEY` | The server requires a passkey for this action, and you have none for this address. | Add one on your Profile (**Passkeys**), then try again. |
| `STEPUP_FAILED` | Your passkey's answer did not verify: another account's passkey, a passkey made for another address, the prompt answered on another site, or no fingerprint/face/PIN check. | Try again with a passkey you added to RemoteHound, at the server's public address. |
| `STEPUP_CHALLENGE_INVALID` | The confirmation request expired (2 minutes), was already used, or belongs to another sign-in. | Do the action again to get a fresh request. |
| `STEPUP_PUBLIC_URL_LOCKED` | Changing the public URL's host would make every passkey stop working. | Set **Step-up confirmation** to Off, change the address, then have everyone add passkeys again. |
| `PASSKEY_NOT_FOUND` | No passkey with that ID on your account. | Reload your Profile. |
| `PASSKEY_LIMIT` | You already have 10 passkeys. | Delete one you no longer use. |
| `PASSKEY_TOO_NEW` | You asked to sign in to a machine with your passkey, open terminal access, clear or connect to a device at risk, or approve a service on a device's network, but the passkey was added less than 24 hours ago. The wait gives everyone time to notice a passkey that somebody else added. | Use a passkey you added earlier, or wait a day. To sign in to a machine meanwhile, connect with a password. |
| `PASSKEY_EXISTS` | This authenticator already holds a passkey registered here. | Use it, or add a different authenticator. |
| `FIREWALL_ENTRY_NOT_FOUND` | No allowlist entry with that ID — it was removed, or it belongs to a device or group you cannot see. | Reload the Firewall screen or the device's Firewall tab. |
| `BAD_PAGE_TOKEN` | A list's next page was asked for after the list changed: the row it continues from was removed, or the filters now leave it out. | Load the list again from the first page. Lists on screen do this on their own and say so. |
| `TASK_NOT_FOUND` | No such task schedule, run, script or saved set — it was removed, or it belongs to devices you cannot see. | Reload the Tasks screen. |
| `TASK_RUN_STATE` | Not possible in this state: a run can be canceled only before the device fetched it, and retried only after it finished without success; a script an active schedule uses cannot be deleted. | Reload to see the current state; stop the schedule first to delete its script. See [Tasks](tasks.md). |
| `CLIENT_UPDATE_STATE` | The keys or signed client versions do not allow this change now. | The message says what to do first, for example add a public key, or raise the version number and sign again. |
| `CONTROL_ACTION_NOT_ALLOWED` | That action is not allowed for this service — by its container label, or because RemoteHound can only restart itself (stopping it would leave no console to start it again). | Use an allowed action, or change the container's `io.remotehound.control.actions` label. |
| `CONTROL_TARGET_NOT_FOUND` | No container is labeled for that service. | Add `io.remotehound.control.service=<name>` to the container in compose and recreate it. |
| `EMAIL_IN_USE` | You signed in with an account that is not linked to any RemoteHound user, and its email already belongs to another user. Two users never share an email. | Sign in the way you usually do, then link this sign-in method from your [Profile](/docs/profile). Or ask an admin. |
| `DEVICE_AT_RISK` | The device's malware protection reported a threat, or an admin marked it at risk, so new sessions are refused. | Open the device's **Health** tab to see why. An admin checks the machine and clears it; in an emergency an admin can **Connect anyway** with a passkey. See [Device security posture](/docs/posture). |
| `DEVICE_NOT_AT_RISK` | You tried to clear a device that is not at risk. | Someone may have cleared it already. Reload the device. |
| `GEO_BLOCKED` | This server blocks connections from the country your address is in. | If you should have access, ask an admin for an allowlist entry for your address, or use your knock command first. See [Settings → Location and rate limits](/docs/settings#location-and-rate-limits). |
| `GEO_NO_DATA` | Country rules cannot be enforced before the location database has been downloaded. | Choose **Monitor**, wait until **IP location** shows the data, then switch to **Enforce**. |
| `GEO_SELF_BLOCK` | The change would block your own address, or let you in only until an allowlist entry or knock opening expires. | Add an allowlist entry without an expiry for yourself on the **Firewall** screen (or keep knock bypass on and use a knock command), or take that country off the list. |
| `LOGIN_MOVE_REFUSED` | These saved logins cannot move to this entry. Logins move only from an older entry of the same machine, in the same group, once it has been offline for 10 minutes, and while neither entry is disabled or at risk. Only admins move shared logins. | The message says which rule applies. Otherwise save the login again on the new entry with **Use my own login**. See [Devices → Moving saved logins](/docs/devices#moving-saved-logins-after-enrolling-again). |
| `REINSTALL_UNSUPPORTED` | The client can be reinstalled in place only on macOS and Linux devices that were enrolled with the install script. | Enroll the machine again, then [move its saved logins](/docs/devices#moving-saved-logins-after-enrolling-again) to the new entry. If the message is about the SSH address, ask an admin to fix it in Settings. |
| `RDP_CERT_UNVERIFIABLE` | Certificate checking is on for this machine, but its RDP security mode is `rdp`, which has no certificate to check. | Edit the RDP service and choose another security mode (or leave it empty), or ask an admin to set the machine's RDP certificate to **Ignore** ([Devices → RDP certificate](/docs/devices#rdp-certificate)). |
