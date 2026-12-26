/**
 * Notification categories (ADR-0008) and their display names. Pure: no DOM, no network.
 * Must match the server's notify.Categories (a UI test checks the keys).
 */
export const NOTIFY_CATEGORIES = ['devices', 'device_status', 'firewall', 'tasks', 'health', 'security', 'accounts', 'posture']

export const NOTIFY_LABELS = {
  devices: 'New devices, and devices connecting from a new address (one e-mail each)',
  device_status: 'Device online/offline, for devices whose alerts are on (one e-mail each; at most one per device and direction every 30 minutes, and 10 an hour in all)',
  firewall: 'Firewall changes and knocks from new addresses (one e-mail each)',
  tasks: 'Device task failures (one e-mail per schedule; the rest summarized)',
  health: 'Device health digest (devices that newly turned critical; each device and rule at most once a day)',
  security: 'Security digest (at most every 15 minutes, only when something happened), and single alerts: a passkey added or possibly copied, a web-page link used from another browser',
  accounts: 'Accounts: a role changed by the identity provider at sign-in (one email each), and a daily digest of sign-ins refused behind the sign-in proxy',
  posture: 'Devices at risk (quarantined by their own malware protection or an admin; one email each, at most 10 an hour)',
}

/** The new opt-out list after turning `cat` on or off. */
export function toggledOff(off, cat, on) {
  const s = new Set(off || [])
  if (on) s.delete(cat); else s.add(cat)
  return NOTIFY_CATEGORIES.filter(c => s.has(c))
}
