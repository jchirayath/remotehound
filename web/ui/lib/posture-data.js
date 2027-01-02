/**
 * Device security posture (ADR-0015): labels, tones and icons for the posture state, the
 * findings that quarantined a device and the facts of a security.posture report. Pure: no DOM,
 * no network. The server decides what quarantines a device (internal/posture); this module only
 * presents its answer.
 */
import { absoluteTime, plural } from './format.js'

/** States. Every state has text and an icon, so color is never the only signal. */
export const POSTURE_STATES = Object.freeze({
  at_risk: { label: 'At risk', tone: 'danger', icon: 'status.danger' },
  incomplete: { label: 'Threat check incomplete', tone: 'warning', icon: 'status.warning' },
  ok: { label: 'No threats reported', tone: 'success', icon: 'status.success' },
  unknown: { label: 'Not checked', tone: 'neutral', icon: 'status.info' },
})
export const postureState = (s) => POSTURE_STATES[s] || POSTURE_STATES.unknown

/** True when the device's brief says it is quarantined. */
export const atRisk = (device) => device?.posture?.state === 'at_risk'

/** Device-list filter choices (the server's ?posture=). */
export const POSTURE_FILTER = Object.freeze([
  { value: 'at_risk', label: 'At risk' },
  { value: 'incomplete', label: 'Threat check incomplete' },
  { value: 'weak', label: 'Protection weak or off' },
  { value: 'ok', label: 'No threats reported' },
  { value: 'unknown', label: 'Not checked' },
])

const THREAT_STATES = Object.freeze({
  active: 'active', failed: 'removal failed', allowed: 'allowed by a user', remediated: 'removed', unknown: 'state unknown',
})
const SOURCES = Object.freeze({ defender: 'Microsoft Defender', xprotect: 'XProtect', clamav: 'ClamAV' })

/** One finding as a sentence: "Unix.Trojan.Mirai-1 (ClamAV, active, 3 Dec 2026 10:00)". */
export function findingText(f) {
  if (f?.threat) {
    const t = f.threat
    const bits = [SOURCES[t.source] || t.source, THREAT_STATES[t.state] || t.state]
    if (t.executed === true) bits.push('it ran')
    if (t.last_at) bits.push(absoluteTime(t.last_at))
    return `${t.name} (${bits.filter(Boolean).join(', ')})`
  }
  if (f?.reason === 'manual') return f.note ? `Marked at risk by an admin: ${f.note}` : 'Marked at risk by an admin'
  if (f?.reason === 'reenrolled') return f.note || 'Enrolled again while the same machine was at risk'
  if (f?.reason === 'more') return f.note || 'More detections. Clear acknowledges them too.'
  return String(f?.key || '')
}

const onOff = (v, on = 'On', off = 'Off') => (v === 'on' ? on : v === 'off' ? off : v === 'partial' ? 'On for some networks' : '')
const hours = (h) => (h === undefined || h === null ? '' : h < 48 ? `${plural(h, 'hour')} ago` : `${plural(Math.floor(h / 24), 'day')} ago`)
const AV_STATES = Object.freeze({ on: 'On', off: 'Off', passive: 'Passive (another antivirus is active)', absent: 'None found' })

/**
 * Report facts as [label, text] rows, in a fixed order; facts the device did not report are left out.
 * @param {object} rep the latest report (GET /devices/{id}/posture → latest)
 * @param {string} [os] the device's OS (names FileVault / LUKS / BitLocker)
 */
export function reportRows(rep, os) {
  if (!rep) return []
  const rows = []
  const add = (label, v) => { if (v !== '' && v !== null && v !== undefined) rows.push([label, String(v)]) }
  add('Antivirus', [rep.av_product, AV_STATES[rep.av_state]].filter(Boolean).join(' · '))
  add('Real-time protection', onOff(rep.av_realtime))
  add('Tamper protection', onOff(rep.av_tamper))
  add('Signatures', [rep.av_sig_version, hours(rep.av_sig_age_hours) && `updated ${hours(rep.av_sig_age_hours)}`].filter(Boolean).join(', '))
  add('Last quick scan', hours(rep.quick_scan_age_hours))
  add('Last full scan', hours(rep.full_scan_age_hours))
  add('XProtect', rep.xprotect_version ? `version ${rep.xprotect_version}` : '')
  add('XProtect Remediator last ran', hours(rep.xpr_last_run_hours))
  add('ClamAV daemon', onOff(rep.clamd, 'Running', 'Not running'))
  add('rkhunter', rep.rkhunter_age_hours !== undefined ? `ran ${hours(rep.rkhunter_age_hours)}${rep.rkhunter_warnings ? `, ${plural(rep.rkhunter_warnings, 'warning')}` : ''}` : '')
  add('chkrootkit', rep.chkrootkit_age_hours !== undefined ? `ran ${hours(rep.chkrootkit_age_hours)}${rep.chkrootkit_infected ? `, ${plural(rep.chkrootkit_infected, 'infected line')}` : ''}` : '')
  add('Firewall', onOff(rep.firewall))
  add('Gatekeeper', onOff(rep.gatekeeper))
  add('System Integrity Protection', onOff(rep.sip))
  add(os === 'macos' ? 'FileVault' : os === 'linux' ? 'Disk encryption (LUKS)' : os === 'windows' ? 'BitLocker' : 'Disk encryption', onOff(rep.encryption))
  add('SELinux / AppArmor', { enforcing: 'Enforcing', permissive: 'Permissive', off: 'Off' }[rep.mac_enforce] || '')
  add('/etc/ld.so.preload', onOff(rep.ld_preload, 'In use', 'Not used'))
  if (rep.threats_total !== undefined) add('Threats in the window', `${rep.threats_total}${rep.window_days ? ` in ${plural(rep.window_days, 'day')}` : ''}`)
  if ((rep.probe_errors || []).length) add('Could not read', rep.probe_errors.join(', '))
  if ((rep.dropped || []).length) add('Refused by the server', rep.dropped.join(', '))
  return rows
}

/** A one-line summary of a report for the history list. */
export function reportSummary(rep) {
  if (!rep) return ''
  const parts = []
  if (rep.av_product) parts.push(rep.av_product)
  const n = (rep.threats || []).length
  parts.push(n ? plural(n, 'threat') : 'no threats')
  if ((rep.probe_errors || []).length) parts.push(`${plural(rep.probe_errors.length, 'probe')} failed`)
  return parts.join(' · ')
}

/**
 * Parse the Settings "ignore" textarea: one exact threat name per line, trimmed, blank lines
 * dropped, de-duplicated (the server checks each name and the limit of 50).
 */
export function parseIgnore(text) {
  return [...new Set(String(text || '').split('\n').map(s => s.trim()).filter(Boolean))]
}

/** Settings: how often the check runs. */
export const POSTURE_INTERVALS = Object.freeze([
  { value: 1, label: 'Every hour' },
  { value: 6, label: 'Every 6 hours' },
  { value: 24, label: 'Once a day' },
])
