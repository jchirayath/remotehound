/**
 * Pure helpers for the Firewall screen and the device page's Firewall tab (ADR-0006). No DOM and no
 * network, so node:test can import them.
 */

/** datetime-local value ("2026-12-01T09:30", viewer's time zone) → ISO string, or null. */
export function localToISO(v) {
  if (!v) return null
  const d = new Date(v)
  return Number.isNaN(d.getTime()) ? null : d.toISOString()
}

/** ISO string → datetime-local value in the viewer's time zone ('' when empty or invalid). */
export function isoToLocal(iso) {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return ''
  const p = (n) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`
}

/** Owner text for an entry row. */
export function ownerLabel(e) {
  if (e.device_id) return `Device: ${e.device_name || e.device_id}`
  if (e.group_id) return `Group: ${e.group_name || e.group_id}`
  return 'Named entry'
}

/** Badge tone for an entry state. */
export function stateTone(state) {
  return { active: 'success', expired: 'neutral', inactive: 'warning' }[state] || 'neutral'
}

/** The address part of a blocked-source string ("192.0.2.9 (3600s left)" → "192.0.2.9"). */
export function sourceAddress(s) { return String(s || '').split(' ')[0] }

/** Headline (banner tone, title, body) for the status card. */
export function statusHeadline(st) {
  if (!st?.configured) return { tone: 'neutral', title: 'The host firewall is not set up', body: 'Allowlist entries need the rh-firewall helper. See the help for how to enable it.' }
  if (!st.reachable) return { tone: 'danger', title: 'The firewall helper is not answering', body: st.error || 'Check that the rh-firewall container is running.' }
  if (st.last_push?.error) return { tone: 'warning', title: 'The last change was not applied', body: st.last_push.error }
  if (st.mode === 'enforce') return { tone: 'success', title: 'Enforcing', body: 'Protected ports accept only allowlisted, knocked and break-glass addresses.' }
  return { tone: 'info', title: 'Monitoring only', body: 'Nothing is blocked yet. Addresses that would be blocked are listed below; allow the ones you expect, then an admin switches the helper to enforce.' }
}

/** Status-card note while the helper applies a change (its counts are from its last read before it); null otherwise. */
export function countsNote(st) {
  return st?.reachable && st.applying ? 'A change is being applied on the host. The counts below are from just before it.' : null
}

/** Display text for a ban reason (model.Ban*). */
export function banReasonLabel(reason) {
  return {
    tunnel_auth: 'Failed tunnel logins',
    wrong_codes: 'Wrong enrollment codes',
    knock_and_tcp: 'Knock spray and failed logins',
  }[reason] || reason || '—'
}

/** "First ban" / "3rd ban" for an offense count. */
export function offenseLabel(n) {
  if (!n || n <= 1) return 'First ban'
  const suffix = n % 100 >= 11 && n % 100 <= 13 ? 'th' : ({ 1: 'st', 2: 'nd', 3: 'rd' }[n % 10] || 'th')
  return `${n}${suffix} ban`
}

/** "Open for" choices for knock commands (5 min – 24 h, the server's limits). */
export const OPEN_CHOICES = [
  { seconds: 1800, label: '30 minutes' },
  { seconds: 3600, label: '1 hour' },
  { seconds: 4 * 3600, label: '4 hours' },
  { seconds: 8 * 3600, label: '8 hours (default)' },
  { seconds: 24 * 3600, label: '24 hours' },
]

/** "8 h" / "30 min" for an open duration in seconds. */
export function openLabel(seconds) {
  if (!seconds) return '—'
  if (seconds % 3600 === 0) return `${seconds / 3600} h`
  return `${Math.round(seconds / 60)} min`
}

/**
 * The "Auto" badge for a knock credential made at enrollment for the device's own watchdog
 * (auto-knock), or null for one an admin created.
 */
export function knockBadge(k) {
  if (!k?.auto) return null
  return { text: 'Auto', tone: 'info', title: 'Created at enrollment: the device knocks by itself before reconnecting' }
}

/** Confirmation text for deleting a knock credential. */
export function knockDeleteBody(k) {
  if (k?.auto) return 'The device stops knocking by itself, and any address it opened is closed now. It gets a new one the next time it is enrolled.'
  return 'Its commands stop working, and any address it opened is closed now.'
}
