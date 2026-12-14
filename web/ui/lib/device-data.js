/**
 * Pure helpers for the device page. No DOM and no network, so node:test can import them.
 */

/** Rows for the "Seen from" table: the device's address history, newest first. */
export function seenRows(device) {
  return [...(device?.seen_addrs || [])].sort((a, b) => String(b.last_seen).localeCompare(String(a.last_seen)))
}

/** What an address row is: the enrollment address, the current one, or a past one. */
export function seenNote(s, device) {
  const parts = []
  if (s.enrol) parts.push('Enrolled from here')
  if (device?.online && s.addr === device.last_ip) parts.push('Connected now')
  else if (s.addr === device?.last_ip) parts.push('Last address')
  return parts.join(' · ')
}

/** RDP certificate checking choices for a device (PUT /devices/{id}/services/rdp/certificate). */
export const CERT_MODES = [
  { value: 'inherit', label: 'Use the server setting' },
  { value: 'verify', label: 'Verify: CA-valid or the pinned fingerprint' },
  { value: 'ignore', label: 'Ignore: accept any certificate' },
]

/**
 * Normalize a pasted SHA-256 certificate fingerprint exactly as the server does
 * (validate.CertFingerprint): 64 hex digits, run together or as 32 pairs joined by one
 * consistent ':' or '-', any case, surrounding spaces ignored. Returns 'aa:bb:…' or null.
 */
export function normalizeFingerprint(v) {
  const t = String(v ?? '').trim()
  let hex
  if (t.length === 64) hex = t
  else if (t.length === 95 && (t[2] === ':' || t[2] === '-')) {
    const parts = t.split(t[2])
    if (parts.length !== 32 || parts.some(p => p.length !== 2)) return null
    hex = parts.join('')
  } else return null
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) return null
  return hex.toLowerCase().match(/../g).join(':')
}

/**
 * What the device page says about an RDP service's certificate checking.
 * @param {{mode:string, server:string, effective:string, fingerprint:string}|undefined} c
 * @returns {{tone:'success'|'warning'|'neutral', label:string, detail:string}}
 */
export function certSummary(c) {
  if (!c) return { tone: 'neutral', label: 'Not reported', detail: '' }
  const how = c.mode === 'inherit' ? `server setting: ${c.server}` : 'set for this device'
  if (c.effective !== 'verify') return { tone: 'neutral', label: 'Not checked', detail: `Any certificate is accepted (${how}).` }
  if (c.fingerprint) return { tone: 'success', label: 'Verified', detail: `CA-valid or the pinned fingerprint (${how}).` }
  return { tone: 'warning', label: 'Verify, nothing pinned', detail: `Only a CA-valid certificate is accepted, which a Windows machine rarely has: pin its fingerprint or connections fail (${how}).` }
}
