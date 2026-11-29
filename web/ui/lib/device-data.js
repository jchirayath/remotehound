/**
 * Pure helpers for the device page. No DOM and no network, so node:test can import them.
 */

/** Rows for the "Seen from" table: the device's address history, newest first. */
export function seenRows(device) {
  return [...(device?.seen_addrs || [])].sort((a, b) => String(b.last_seen).localeCompare(String(a.last_seen)))
}

/** What an address row is: the enrolment address, the current one, or a past one. */
export function seenNote(s, device) {
  const parts = []
  if (s.enrol) parts.push('Enrolled from here')
  if (device?.online && s.addr === device.last_ip) parts.push('Connected now')
  else if (s.addr === device?.last_ip) parts.push('Last address')
  return parts.join(' · ')
}
