/**
 * Signed client updates (ADR-0013). Pure: no DOM, no network. The states are the server's
 * (clientupdate.State) and the kinds the signing command's; a UI test checks both.
 */
export const UPDATE_STATES = {
  ready: { label: 'Update ready', many: 'updates ready', tone: 'info' },
  current: { label: 'Up to date', tone: 'success' },
  not_offered: { label: 'Not offered', tone: 'neutral' },
  old_client: { label: 'Needs a visit', many: 'need a visit', tone: 'warning' },
  off: { label: 'Turned off on the device', tone: 'neutral' },
  no_key: { label: 'No key', tone: 'warning' },
  other_key: { label: 'Other keys', tone: 'warning' },
}

const ORDER = ['ready', 'other_key', 'no_key', 'old_client', 'off', 'not_offered', 'current']

export const KIND_LABELS = { release: 'Release', urgent: 'Urgent fix', build: 'Other build' }

export function updateState(s) { return UPDATE_STATES[s] || { label: String(s || 'Unknown'), tone: 'neutral' } }

/** "2 updates ready, 1 no key": the counts of the states that have devices, the ones to act on first. */
export function stateSummary(counts) {
  const words = (s) => (counts[s] > 1 && updateState(s).many) || updateState(s).label.toLowerCase()
  return ORDER.filter(s => counts?.[s]).map(s => `${counts[s]} ${words(s)}`).join(', ')
}

/** Devices in the same order, so the ones that need something come first. */
export function sortDevices(devices) {
  const rank = (d) => { const i = ORDER.indexOf(d.state); return i < 0 ? ORDER.length : i }
  return [...(devices || [])].sort((a, b) => rank(a) - rank(b))
}

const MAX_FILE = 2 * 1024 * 1024

/**
 * Read a file made by `remotehound client-sign`. The server checks the signature; this only
 * catches the wrong file before it is sent, above all a private key.
 * @returns {{body?:object, error?:string}}
 */
export function readSigned(text) {
  const s = String(text || '')
  if (s.includes('PRIVATE KEY')) return { error: 'This is a private key. It was not sent. Keep it off every server, and choose the signed file (client.json) instead.' }
  if (s.length > MAX_FILE) return { error: 'This file is too large to be a signed client version.' }
  let body
  try { body = JSON.parse(s) } catch { body = null }
  if (!body || typeof body !== 'object' || !String(body.format || '').startsWith('remotehound-client-signed')) {
    return { error: 'This is not a signed client version. Choose the file that the signing command wrote (client.json).' }
  }
  return { body }
}

/** Check a pasted public key before it is sent. @returns {string} what is wrong, or '' */
export function publicKeyProblem(line) {
  const s = String(line || '').trim()
  if (s.includes('PRIVATE KEY')) return 'This is a private key. It was not sent. Paste the line from the .pub file.'
  if (!s.startsWith('ssh-rsa ')) return 'Paste the line from the .pub file. It starts with ssh-rsa.'
  if (s.includes('\n')) return 'Paste one key at a time.'
  return ''
}
