/**
 * Device health (ADR-0010): labels, tones and icons for health levels, the rules and inventory
 * states the server reports, and the formatting of inventory facts. Pure: no DOM, no network.
 * The server evaluates the rules (internal/health); this module only presents its answer.
 */
import { bytes, duration, absoluteTime, plural } from './format.js'

/** Levels, best first. Every level has text and an icon, so color is never the only signal. */
export const HEALTH_LEVELS = Object.freeze({
  ok: { label: 'Healthy', tone: 'success', icon: 'status.success', rank: 0 },
  info: { label: 'Info', tone: 'info', icon: 'status.info', rank: 1 },
  warning: { label: 'Needs attention', tone: 'warning', icon: 'status.warning', rank: 2 },
  critical: { label: 'Critical', tone: 'danger', icon: 'status.danger', rank: 3 },
})

/** The display of a level ("" and unknown values read as healthy). */
export function healthLevel(level) {
  return HEALTH_LEVELS[level] || HEALTH_LEVELS.ok
}

/** Device-list filter choices (the server's ?health=). */
export const HEALTH_FILTER = Object.freeze([
  { value: 'attention', label: 'Needs attention (warning or critical)' },
  { value: 'critical', label: 'Critical' },
  { value: 'warning', label: 'Warning' },
  { value: 'info', label: 'Info' },
  { value: 'ok', label: 'Healthy' },
])

/** The device-list cell text for a brief {status, issues, top}: "Critical · 3 issues". */
export function healthCellText(brief) {
  const lv = healthLevel(brief?.status)
  const n = Number(brief?.issues) || 0
  return n ? `${lv.label} · ${plural(n, 'issue')}` : lv.label
}

/** Sort value: worst first when sorted descending. */
export function healthSortValue(brief) {
  return healthLevel(brief?.status).rank * 1000 + (Number(brief?.issues) || 0)
}

/** Rule IDs → a short name (matches internal/health Rules). */
export const RULE_LABELS = Object.freeze({
  offline: 'Offline for long',
  os_unsupported: 'No security updates',
  security_updates: 'Security updates pending',
  updates_pending: 'Many updates pending',
  macos_upgrade: 'New major macOS available',
  disk_low: 'Low disk space',
  battery_service: 'Battery needs service',
  sleep_on_ac: 'Sleeps on AC power',
  client_old: 'Client update available',
  inventory_stale: 'Health facts out of date',
  // Security posture (ADR-0015)
  posture_at_risk: 'At risk (sessions refused)',
  posture_protection: 'Malware protection weak',
  posture_hardening: 'OS protections off',
  posture_detections: 'Threats seen',
  posture_no_scanner: 'No malware scanner',
  posture_unknown: 'Security posture unknown',
  posture_incomplete: 'Threat check incomplete',
  // Security scan (ADR-0025)
  scan_findings: 'Security scan findings',
  scan_incomplete: 'Security scan incomplete',
})
export const ruleLabel = (id) => RULE_LABELS[id] || String(id || '')

/** Inventory states → a sentence for the Health tab. */
export const INVENTORY_STATES = Object.freeze({
  fresh: { label: 'Up to date', tone: 'success' },
  stale: { label: 'Out of date', tone: 'warning' },
  none: { label: 'No inventory yet', tone: 'neutral' },
  tasks_off: { label: 'No inventory (tasks off)', tone: 'neutral' },
})
export const inventoryState = (s) => INVENTORY_STATES[s] || INVENTORY_STATES.none

const onOff = (v, on = 'On', off = 'Off') => (v === 'on' ? on : v === 'off' ? off : '')

/**
 * Inventory facts as [label, text] rows, in a fixed order; facts the device did not report are left out.
 * @param {object} inv the latest inventory (GET /devices/{id}/health → latest)
 * @param {string} [os] the device's OS (names FileVault / LUKS)
 */
export function factRows(inv, os) {
  if (!inv) return []
  const rows = []
  const add = (label, v) => { if (v !== '' && v !== null && v !== undefined) rows.push([label, String(v)]) }
  add('Operating system', [inv.os_name, inv.os_version, inv.os_build ? `(${inv.os_build})` : ''].filter(Boolean).join(' '))
  if (inv.updates_pending !== undefined) add('Pending updates', inv.updates_pending)
  if (inv.updates_security !== undefined) add('Security updates', inv.updates_security)
  if (inv.updates_major) add('Major macOS upgrade', `${inv.updates_major} on offer (never installed by tasks)`)
  if (inv.disk_total_kb) {
    const free = inv.disk_free_kb
    add('Disk (/)', free === undefined ? `${bytes(inv.disk_total_kb * 1024)} total`
      : `${bytes(free * 1024)} free of ${bytes(inv.disk_total_kb * 1024)} (${Math.round(free * 100 / inv.disk_total_kb)}%)`)
  }
  if (inv.uptime_seconds !== undefined) add('Uptime', duration(inv.uptime_seconds))
  if (inv.boot_at) add('Last boot', absoluteTime(inv.boot_at))
  if (inv.battery_present === false) add('Battery', 'None')
  else if (inv.battery_present) {
    add('Battery', [inv.battery_percent !== undefined ? `${inv.battery_percent}%` : '', inv.battery_condition || '',
      inv.battery_cycles !== undefined ? plural(inv.battery_cycles, 'cycle') : ''].filter(Boolean).join(', ') || 'Present')
  }
  const sleep = (m) => (m === undefined ? '' : m === 0 ? 'Never' : `After ${plural(m, 'minute')}`)
  add('Sleep on AC power', sleep(inv.sleep_ac_minutes))
  add('Sleep on battery', sleep(inv.sleep_battery_minutes))
  add(os === 'macos' ? 'FileVault' : os === 'linux' ? 'Disk encryption (LUKS)' : 'Disk encryption', onOff(inv.encryption))
  add('Firewall', onOff(inv.firewall))
  add('Remote Login (SSH)', onOff(inv.remote_login))
  add('Screen Sharing', onOff(inv.screen_sharing))
  if ((inv.probe_errors || []).length) add('Could not read', inv.probe_errors.join(', '))
  if ((inv.dropped || []).length) add('Refused by the server', inv.dropped.join(', '))
  return rows
}

/** A one-line summary of an inventory for the history list. */
export function inventorySummary(inv) {
  if (!inv) return ''
  const parts = []
  if (inv.os_version) parts.push(`${inv.os_name || 'OS'} ${inv.os_version}`)
  if (inv.updates_pending !== undefined) parts.push(`${plural(inv.updates_pending, 'update')} pending`)
  if (inv.disk_total_kb && inv.disk_free_kb !== undefined) parts.push(`${Math.round(inv.disk_free_kb * 100 / inv.disk_total_kb)}% disk free`)
  if (inv.battery_condition) parts.push(`battery ${inv.battery_condition}`)
  if ((inv.probe_errors || []).length) parts.push(`${plural(inv.probe_errors.length, 'probe')} failed`)
  return parts.join(' · ')
}

/** Overview: the counts in a fleet summary as [level, count] in worst-first order. */
export function summaryCounts(summary) {
  const by = summary?.by_status || {}
  return ['critical', 'warning', 'info', 'ok'].map(l => [l, Number(by[l]) || 0])
}

/** The Run task dialog options for a fix ({task, params}) on one device. */
export function fixRunOptions(fix, deviceId) {
  return { task: fix.task, params: { ...(fix.params || {}) }, deviceIds: [deviceId] }
}
