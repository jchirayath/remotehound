# Data inventory (SEC-13)

| Data | Classification | Where | Retention | Deletion path |
|---|---|---|---|---|
| Operator email, display name, IdP subject | Personal | state.json `users` | Until the user is deleted | Users → Delete |
| Operator IP + user agent | Personal | audit.jsonl, logs | Audit 365 d (setting), logs per collector (30 d) | Ages out; audit records identify actors by user ID |
| Device hostname, OS, last IP, the last 20 addresses it enrolled and connected from (`seen_addrs`); on Macs the model and the account signed in at the screen (`console_user`) | Personal (device of a person) | state.json `devices` | Until the device is deleted | Device → Delete |
| Device client logs | May contain personal data | memory only (200 lines/device) | Until restart or device delete | Device → Delete |
| Automatically banned source addresses (reason, counts) | Personal (an IP address) | state.json `firewall_bans` | Until 7 d after the ban ends | Firewall → Banned now → Unban |
| Notification channel URLs and ntfy tokens | Secret | state.json `notify_channels`, AES-256-GCM sealed (host shown in clear) | Until the channel is removed | Settings → Push and chat notifications → Remove |
| Service usernames/passwords | Secret | state.json, AES-256-GCM sealed | Until changed/cleared | Services → clear password |
| Passkeys (ADR-0009): credential ID, public key, name, AAGUID (authenticator model, self-reported), transports, sign count, created / last-used times | Personal (linked to a user); no secrets — private keys and biometrics never leave the authenticator | state.json `passkeys` | Until deleted, or the user is deleted | Profile → Passkeys → Delete; Users → Remove passkeys; Users → Delete |
| Step-up challenges and grants | Security tokens (short-lived) | memory only (grant stored as a SHA-256) | 2 min / 5 min | Expire; sign-out drops the session's grants |
| Session records | Personal | state.json `sessions` | 90 d after end (setting) | Retention job |
| Session recordings | Sensitive personal (screen contents) | recordings volume | 30 d (setting); off by default | Retention job; delete files |
| Enrolment codes | Secret (short-lived) | state.json, HMAC only | 7 d after expiry/use | Retention job / Revoke |
