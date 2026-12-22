/**
 * Pure helpers for passkeys and step-up (ADR-0009) — no DOM, unit-tested in Node
 * (tests/passkeys.test.mjs). The dialog is lib/stepup.js; the WebAuthn calls are in lib/api.js.
 */

/** Policies as the Settings screen offers them. */
export const POLICIES = [
  { value: 'off', label: 'Off', detail: 'Nobody is asked to confirm with a passkey.' },
  { value: 'admins', label: 'Admins with a passkey', detail: 'Admins who have a passkey confirm dangerous actions with it; admins without one are reminded to add one.' },
  { value: 'required', label: 'Required for everyone', detail: 'Anyone doing a dangerous action must confirm with a passkey. Without one, the action is blocked until they add one.' },
]

/** The label for a step-up action id, from /api/v1/me's stepup.actions. */
export function actionLabel(id, actions = []) {
  if (id === 'settings.stepup_required') return 'Require passkeys for everyone'
  return actions.find(a => a.id === id)?.label || 'This action'
}

/**
 * What to tell the user when the browser's passkey prompt failed (a DOMException from
 * navigator.credentials) or the server refused the answer (an ApiError).
 * @returns {{title:string, detail:string}}
 */
// Actions confirmed one at a time (stepup.needsOwnConfirmation on the
// server): a confirmation covers this action only, and only once.
const OWN_CONFIRMATION = new Set(['user.ssh_key_add', 'user.terminal_open', 'device.public_link_create'])

/** What one confirmation covers, for the dialog. */
export function coverage(action) {
  return OWN_CONFIRMATION.has(action)
    ? 'This confirmation covers this one action only.'
    : 'One confirmation covers dangerous actions for 5 minutes.'
}

export function passkeyFailure(err) {
  switch (err?.name) {
    case 'NotAllowedError':
      return { title: 'The passkey prompt was closed', detail: 'It was canceled or timed out. Try again, and pick a passkey you added to RemoteHound.' }
    case 'InvalidStateError':
      return { title: 'That passkey is already registered', detail: 'This authenticator already holds a passkey for your account. Use another one, or keep the one you have.' }
    case 'SecurityError':
      return { title: 'This address cannot use passkeys', detail: 'Passkeys work only on the server’s public URL over HTTPS. Open RemoteHound at its public address and try again.' }
    case 'NotSupportedError':
      return { title: 'No compatible passkey', detail: 'This device offered no passkey type RemoteHound accepts. Try another browser or a security key.' }
    case 'AbortError':
      return { title: 'The passkey prompt was interrupted', detail: 'Try again.' }
  }
  if (err?.name === 'ApiError') return { title: err.title || 'Your passkey was not accepted', detail: err.detail || '' }
  return { title: 'Your passkey could not be used', detail: String(err?.message || '') }
}

/** True when the shell should remind this user to add a passkey (policy "admins", none yet). */
export function shouldNudge(me) {
  return me?.stepup?.need === 'nudge'
}

/** A friendly algorithm/transport summary for a passkey row. */
export function passkeyKind(p) {
  const t = p.transports || []
  const where = t.includes('internal') ? 'This device' : t.includes('hybrid') ? 'Phone' : t.some(x => ['usb', 'nfc', 'ble'].includes(x)) ? 'Security key' : 'Passkey'
  return p.backed_up ? `${where} · synced` : where
}
