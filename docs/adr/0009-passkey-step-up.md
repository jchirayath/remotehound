# ADR-0009 — Passkey (WebAuthn) step-up for dangerous actions

Status: accepted (2026-11-29)

## Context
RemoteHound has no passwords of its own: people sign in through an identity provider (OIDC/OAuth) or
a trusted sign-in proxy (docs/AUTH_PROVIDERS.md). After that, a session cookie (or the proxy's) is all
the authority a request carries. A stolen cookie, a CSRF-style mistake that slips past the token, or
someone at an unlocked, signed-in browser can then do the most damaging things: delete devices and
users, change roles, open the host firewall, download screen recordings, or rewrite the sign-in role
mapping.

We want a second, *fresh* proof of presence for those actions that the session alone cannot supply.
WebAuthn passkeys give one (a user-verified signature from a key that never leaves the authenticator)
and are now built into every mainstream OS and browser.

Constraints: one external Go module (x/crypto) — no WebAuthn library, so verification is written with
the standard library; the UI has no build step and only `web/ui/lib/api.js` touches the network;
existing installs must not change behavior on upgrade; nobody may be locked out for good.

## Decision
### Passkeys
- Any user can **register passkeys** on their Profile (WebAuthn registration). Stored per passkey
  (`model.Passkey`, in `state.json`): credential ID, COSE public key, algorithm, sign count,
  transports, name, created / last-used times, AAGUID, backed-up flag, and the **RP ID it was made
  for**. Up to 10 per user. Removed with the user.
- Registration options: `attestation: "none"`, `userVerification: "required"`, `residentKey:
  "preferred"`, algorithms **ES256, EdDSA, RS256** (RS256 for Windows Hello), and
  `excludeCredentials` = the user's existing passkeys. `user.id` is the RemoteHound user ID (opaque).
- **Attestation is not verified.** Every format is accepted and treated as `none`; the AAGUID is the
  authenticator's own claim, shown for information only. We do not need to know *which* authenticator
  it is — only that the same key answers later.
- **Adding a passkey when you already have one is a dangerous action** (below); otherwise a stolen
  session could add the thief's authenticator and pass every later step-up. The **first** passkey
  needs only the session (trust on first use; see Consequences).

### Verification (internal/webauthn, stdlib only)
- **CBOR**: a strict subset decoder — major types 0–5, simple values false/true/null/undefined; tags,
  floats, indefinite lengths and reserved encodings refused; integers must fit int64; map keys are
  ints or text, never repeated; text is valid UTF-8; input ≤ 16 KiB, depth ≤ 8, ≤ 128 entries per
  container, and every declared length is checked against the bytes left before allocating. Fuzzed
  (`FuzzDecodeCBOR`), RFC 8949 Appendix A vectors.
- **COSE keys**: EC2/P-256/ES256 (point checked on the curve), OKP/Ed25519/EdDSA, RSA/RS256
  (2048–4096-bit modulus, odd exponent, no leading zero); anything else refused.
- **clientDataJSON**: `type` (`webauthn.create` / `webauthn.get`), `challenge` (constant-time),
  `origin` **exactly equal** to the public URL's origin (scheme, host, port), `crossOrigin` not true.
- **authenticatorData**: `rpIdHash` = SHA-256(RP ID), **UP and UV both required**, sign count,
  attested credential data (credential ID ≤ 1023 bytes) and extensions parsed strictly with no
  trailing bytes; `BS` without `BE` refused. Fuzzed (`FuzzParseAuthenticatorData`).
- **Signature** over `authData ‖ SHA-256(clientDataJSON)` with the stored key.
- **RP ID** = the public URL's host; **origin** = the public URL's origin. Both come from the
  `public_url` setting at request time, never from the request.
- **Sign count**: a counter at or below the stored one (when either is non-zero) is a possible clone
  — logged at WARN and audited (`stepup.ok` with `sign_count_regressed`), **not** blocked: many
  platform authenticators always report 0 and synced passkeys may not count.
- Tests: a Go software authenticator (`internal/webauthn/webauthntest`, ES256/EdDSA/RS256) produces
  real registration and assertion responses; every failure has a stable reason.

### Challenges and grants (internal/stepup)
- Challenges: **32 random bytes**, **single-use** (taken on the first finish attempt, right or wrong),
  **2-minute** lifetime, bound to the **user, the session ID and the purpose** (register / stepup).
  At most 8 outstanding per user (oldest dropped) and 10,000 overall; kept in memory.
- A verified step-up assertion creates a **grant**: a random 32-byte token sent as an `HttpOnly`,
  `SameSite=Strict`, `Secure` cookie (`__Host-rh_stepup`), kept on the server only as its SHA-256,
  valid **5 minutes**, and honored only for the **same user and the same session ID**. One grant per
  session (a new confirmation replaces it), at most 16 per user; deleting a passkey ends its user's grants. So the
  confirmation is bound to the browser that made it (also behind a sign-in proxy, where the session ID
  is per user), a cross-site request never carries it, and it ends at sign-out (grants of the session
  are dropped; the cookie is cleared) or when the session ends (role change, disable, delete).
- One grant covers every dangerous action for its 5 minutes ("within the last 5 minutes"); the
  dialog says so. A restart forgets grants and challenges (people confirm again).

### Dangerous actions
The list is `stepup.Actions` (shown in Settings and returned by `/api/v1/me`):
- firewall: adding an allowlist entry, changing an entry's address, ports or expiry, deleting one
  (also by deleting a group that owns entries); creating and deleting knock commands; closing a knock
  opening (switching the firewall to *enforce* is a helper environment change, so out of scope);
- deleting a device; disabling a device, and enabling a disabled one again (`device.enable`, added
  2026-12: it lets the device's key back in, so it is as dangerous as disabling);
- changing a user's role — **including creating a user with the admin role**, re-enabling a disabled
  admin, and changing the email of an admin nobody has signed in as yet (the next sign-in with that
  verified email becomes that admin) — all equivalent to granting admin; deleting a user; removing
  another user's passkeys;
- downloading a session recording (a GET; the UI now downloads through `lib/api.js`);
- Settings changes to authentication and evidence (`settings.security`): `public_url` (it is the
  WebAuthn origin and RP ID), `roles_claim`, `roles_map`, `session_idle_minutes`,
  `session_absolute_hours`, `recording_enabled`, `recording_retention_days`, `audit_retention_days`,
  `rdp_certs` (RDP certificate checking, either way), `step_up_policy`, and `client_updates_offer`,
  `client_updates_kinds`, `client_updates_signer` (ADR-0013);
- the admin's own keys for signed client updates, and adding or removing a signed version
  (`settings.client_updates`, ADR-0013);
- adding a passkey when you already have one (checked when the registration starts **and** when it
  finishes, so a registration begun with no passkey cannot land as an unconfirmed second one);
  deleting a passkey that is usable here (one made for an old address confirms nothing, so it can be
  removed freely).
- device tasks (ADR-0007, `task.run`): scheduling a task (including "run now"), retrying a run and
  resuming a paused schedule — for every task that can change a device. **Read-only catalog tasks**
  (`read_only: true`: `system.inventory`, `logs.errors`) are exempt: they change nothing, their output
  is already gated by role (`logs.errors` output is admin-only, like the Logs screen), and health
  collection stays one click; a stolen session gains nothing from them it could not read in the
  console. Pausing, stopping and canceling only take capability away and are not gated;
- custom scripts (`task.script`): adding a script, and adding a version of one (deleting is not gated);
- adding a push/chat notification channel (`notify.channel_create`: it receives security
  notifications at an address outside RemoteHound);
- creating an enrollment code (`enrollment.create`: it lets a new machine join a group);
- adding or changing a device's service (`device.service`: the port, the shared login and the options
  — the shared password is sent to whatever answers there);
- moving saved logins to a machine's new entry after it was enrolled again (`device.logins_move`, ADR-0017:
  the passwords are sent to the new entry from then on);
- changing a device's RDP certificate checking or pinned fingerprint (`device.rdp_certificate`,
  admins only);
- changing who may sign in to a device over SSH with a passkey, or turning that off
  (`device.login_policy`, admins only, ADR-0012);
- opening an SSH session with a certificate instead of the machine's password
  (`session.passkey_login`, ADR-0012). This one is **always** confirmed: the policies `off` and
  `admins` and `RH_STEPUP_RECOVERY` do not skip it, and it needs a passkey added at least 24 hours ago.

For tasks, enrollment codes and services the service layer's checks run first (`tasks.CheckSchedule`,
`CheckRetry`, `CheckResume`, `CheckScript`, `CheckScriptVersion`, `enroll.CheckCreate`,
`device.CheckServiceInput` + the device gate), so a request that would be refused for its role,
group or content is refused before anyone is asked for a passkey.

Handlers call `s.stepUp(w, r, action)` **after** their authorization and existence checks (so 403 and
404 come first and never prompt) and **before** changing anything. Where the decision depends on the
current record (a user's role, an entry's address), it is re-checked inside the store transaction and
a change that became dangerous meanwhile answers 412. A gated GET from a cross-site navigation
(`Sec-Fetch-Site` not `same-origin`) gets no challenge.

Not on the list (decided): linking another sign-in method to your account (`/auth/link/{provider}`,
a browser navigation through the IdP — it gives lasting sign-in as you, but cannot pass a later
step-up), editing labels and notes, enrollment codes, device edits other than disable/delete.

### Policy (Settings → Step-up confirmation)
`step_up_policy`:
- `off` — never asked. **Existing installs read as off** (the field is empty) until an admin opts in.
- `admins` — **the default for new installs**: admins who have a usable passkey must confirm; admins
  without one are **reminded** (a dismissible banner, Profile notice) and not blocked; other roles
  are never asked.
- `required` — **everyone** doing a dangerous action must confirm; without a usable passkey the action
  is refused (`STEPUP_NO_PASSKEY`) until they add one.
"Usable" = registered for the current RP ID.

### API
- A gated action without a live grant answers **403 `STEPUP_REQUIRED`** with an RFC 9457 extension
  member `stepup` = `{challenge_id, action, expires_at, public_key: PublicKeyCredentialRequestOptions
  (base64url)}`; `STEPUP_NO_PASSKEY` when the policy blocks.
- `POST /api/v1/me/stepup` verifies an assertion and sets the grant cookie.
- `GET /api/v1/me/passkeys`, `POST /api/v1/me/passkeys/options`, `POST /api/v1/me/passkeys`,
  `PATCH|DELETE /api/v1/me/passkeys/{id}`, `DELETE /api/v1/users/{id}/passkeys` (admin reset).
- `/api/v1/me` gains `stepup {policy, need, passkeys, recovery, confirmed_until, actions}`;
  `GET /api/v1/settings` gains `step_up_policy` and `step_up {admins_without_passkey,
  recovery_until, rp_id}`.
- The UI: `lib/api.js` is the only caller of `navigator.credentials.*`. On `STEPUP_REQUIRED` it calls
  `config.onStepUp` (the dialog in `lib/stepup.js`), which runs `passkeys.confirm()` **from the user's
  click** (Safari requires a gesture), then the original request is sent again (at most 3 rounds).

### Never lock out the last admin
- A user with **no** passkey can always register one (no confirmation needed), so the policy alone
  can never strand anyone: under `required` they are blocked only until they add a passkey.
- Switching the policy **to `required`** always needs your **own** passkey and a **fresh
  confirmation**, whatever the current policy — nobody can switch on a rule they could not meet.
  Settings lists the admins without a passkey first.
- The public URL's **host** cannot change while step-up is on (or being turned on) and passkeys exist
  (`STEPUP_PUBLIC_URL_LOCKED`): it is every passkey's RP ID and changing it would strand everyone.
  Switch to `off`, change it, re-register.
- **Lost authenticator:** another admin removes the user's passkeys (Users → Remove passkeys; itself a
  dangerous action); the user registers a new one.
- **Break-glass:** `RH_STEPUP_RECOVERY=<new value>` turns step-up off for **one start**, for at most
  **one hour**. The value's SHA-256 is stored, so the same value never works twice (a crash-restart
  re-enables step-up); start and refusal are audited (`stepup.recovery`), every action it lets through
  is audited (`stepup.ok` with `recovery: true`), and Settings/Profile show a banner. RUNBOOK
  "Passkey step-up recovery".

### Audit and observability
`passkey.register` (success / failure with reason), `passkey.rename`, `passkey.delete`, `stepup.ok`,
`stepup.failed` (reason: challenge, wrong_origin, wrong_rp_id, user_not_verified, bad_signature,
unknown_credential, …), `stepup.required` (success = challenged; denied = no passkey),
`stepup.recovery`. Failed confirmations, policy blocks, passkeys removed and recovery starts feed the
ADR-0008 security digest. An added passkey is mailed at once to its owner and to admins (ADR-0012).

## Consequences
- A stolen session cookie, a forged cross-site request, or a walk-up at an unlocked browser can no
  longer do the listed actions for a covered user without their authenticator and its user
  verification. See THREAT_MODEL S7 for what this does not cover.
- **Trust on first use:** whoever holds a session for a user with no passkey can register the first
  one. Mitigations: `passkey.register` is audited and mailed to the owner and admins; under `admins` the
  reminder pushes admins to register early. Organizations that need more should register passkeys
  at onboarding and then switch to `required`.
- Behind a sign-in proxy the session ID is per user, so the grant's binding to one browser rests on
  the step-up cookie (random, HttpOnly, SameSite=Strict).
- Grants and challenges are in memory: a single instance (as today). A future multi-instance
  deployment needs a shared store for them.
- `state.json` gains `passkeys` and `step_up_recoveries` without a schema bump (like ADR-0006): a
  rollback drops them on the next write, and people re-register (RUNBOOK).
- Changing the public URL's host means re-registering passkeys.
- Not verified here: real hardware security keys and Safari/iOS passkeys (the browser tests use
  Chrome's virtual authenticator).
