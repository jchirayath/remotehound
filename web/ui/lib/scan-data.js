/**
 * Security scan (ADR-0025): labels, tones and icons for a scan's state, severities and coverage, and
 * the choices of the Run dialog and Settings. Pure: no DOM, no network. The server decides what a
 * finding means (internal/secscan); this module only presents its answer. A finding's subject comes
 * from the device and is never trusted: screens put it in text nodes only.
 */
import { plural } from './format.js'
import { listJoin } from './tasks-data.js'
import { findingText } from './posture-data.js'

/** Severities, worst first. Each has words and an icon, so color is never the only signal. */
export const SEVERITIES = Object.freeze({
  critical: { label: 'Critical', tone: 'danger', icon: 'status.danger' },
  high: { label: 'High', tone: 'danger', icon: 'status.warning' },
  medium: { label: 'Medium', tone: 'warning', icon: 'status.warning' },
  low: { label: 'Low', tone: 'info', icon: 'status.info' },
  info: { label: 'Info', tone: 'neutral', icon: 'status.info' },
})
const SEVERITY_ORDER = Object.keys(SEVERITIES)
export const severity = (s) => SEVERITIES[s] || SEVERITIES.info

/** {critical: 1, low: 2} becomes [['critical', 1], ['low', 2]]: worst first, zeros left out. */
export const severityCounts = (counts) => SEVERITY_ORDER.map(s => [s, Number(counts?.[s]) || 0]).filter(([, n]) => n > 0)
export const totalFindings = (counts) => severityCounts(counts).reduce((sum, [, n]) => sum + n, 0)
/** "1 critical, 2 low", or "no findings". */
export const countsText = (counts) => severityCounts(counts).map(([s, n]) => `${n} ${s}`).join(', ') || 'no findings'

/**
 * The state badge of a scan or a history row. A scan that is not complete says so and is never
 * green, whatever state the server names.
 * @param {{state?:string, complete?:boolean, counts?:object}} scan
 */
export function scanState(scan) {
  const s = scan?.state
  if (!s || s === 'none') return { label: 'Not scanned', tone: 'neutral', icon: 'status.info' }
  const n = totalFindings(scan.counts)
  if (n) {
    const worst = severity(severityCounts(scan.counts)[0][0])
    return {
      label: `${plural(n, 'finding')}${scan.complete ? '' : ', incomplete scan'}`,
      tone: scan.complete || worst.tone === 'danger' ? worst.tone : 'warning',
      icon: worst.icon,
    }
  }
  if (s === 'ok' && scan.complete) return { label: 'No findings', tone: 'success', icon: 'status.success' }
  return { label: 'Incomplete scan', tone: 'warning', icon: 'status.warning' }
}

/** Areas in display order. */
export const AREAS = Object.freeze({
  malware: 'Malware',
  signin: 'Sign-ins',
  account: 'Accounts',
  persist: 'Programs that start by themselves',
  config: 'Security settings',
  yara: 'Malware patterns (YARA)',
  vuln: 'Known vulnerabilities',
  events: 'Windows event logs',
  harden: 'Hardening advice (Lynis)',
})
const AREA_ORDER = Object.keys(AREAS)
export const areaLabel = (a, title) => AREAS[a] || title || String(a || 'Other')
const rankIn = (order, x) => (order.includes(x) ? order.indexOf(x) : order.length)

/**
 * Findings by area, then by check: one check (same ID, title and severity) is explained once, with
 * every subject under it. Areas in display order, checks worst first.
 * @param {Array<object>} findings
 * @returns {Array<{area:string, label:string, counts:object, checks:Array<{id:string, severity:string, title:string, why:string, fix:string, items:object[]}>}>}
 */
export function groupFindings(findings) {
  const areas = new Map()
  for (const f of findings || []) {
    if (!areas.has(f.area)) areas.set(f.area, { area: f.area, label: areaLabel(f.area), counts: {}, checks: new Map() })
    const a = areas.get(f.area)
    a.counts[f.severity] = (a.counts[f.severity] || 0) + 1
    const key = JSON.stringify([f.id, f.severity, f.title])
    if (!a.checks.has(key)) a.checks.set(key, { id: f.id, severity: f.severity, title: f.title || f.id, why: f.why || '', fix: f.fix || '', items: [] })
    a.checks.get(key).items.push(f)
  }
  return [...areas.values()].sort((x, y) => rankIn(AREA_ORDER, x.area) - rankIn(AREA_ORDER, y.area))
    .map(a => ({ ...a, checks: [...a.checks.values()].sort((x, y) => rankIn(SEVERITY_ORDER, x.severity) - rankIn(SEVERITY_ORDER, y.severity)) }))
}

/**
 * Whether a finding gets the "New" mark: it was not in the earlier scan. With no earlier scan to
 * compare, the server calls every finding new, which says nothing, so none is marked.
 */
export const isNew = (finding, scan) => !!scan?.compared_at && finding?.status === 'new'

/** What a finding is about. Detections come as source|name|state; they read as on the posture card. */
export function subjectText(f) {
  const s = String(f?.subject || '')
  const parts = s.split('|')
  return f?.id === 'malware.detected' && parts.length === 3 ? findingText({ threat: { source: parts[0], name: parts[1], state: parts[2] } }) : s
}

export const COVERAGE = Object.freeze({
  ok: { label: 'Checked', tone: 'success', icon: 'status.success' },
  partial: { label: 'Partly checked', tone: 'warning', icon: 'status.warning' },
  unavailable: { label: 'Not checked', tone: 'warning', icon: 'status.warning' },
  skipped: { label: 'Skipped', tone: 'warning', icon: 'status.warning' },
})
export const coverageStatus = (s) => COVERAGE[s] || COVERAGE.unavailable

/** Reason codes (CLIENT_PROTOCOL §12.15) in plain words. */
export const REASONS = Object.freeze({
  not_allowed: 'The tool it needs was not chosen for this scan, or Settings does not allow it.',
  download_failed: 'The tool or its data could not be downloaded. Check that the device can reach the internet.',
  verify_failed: 'A downloaded tool did not match its expected fingerprint, so it was not used.',
  unsupported_arch: 'The tool does not exist for this kind of processor.',
  no_space: 'There was not enough free disk space.',
  timeout: 'It ran out of time before it finished.',
  no_log: 'The device has no log that could be read for this.',
  unreadable: 'Something it needed could not be read.',
  not_installed: 'The tool it needs is not installed on the device.',
  failed: 'The check failed on the device. The output of the task run may say more.',
  not_reported: 'The device sent no result for this part.',
  // tools and space
  no_curl: 'The device has no curl, which it needs to download the tool.',
  no_memory: 'The device does not have enough memory for this tool.',
  unsupported_os: 'The tool does not support this version of the operating system.',
  no_signatures: 'The antivirus has no malware signatures yet.',
  old_signatures: 'The malware signatures could not be updated, so older ones were used.',
  av_passive: 'Another antivirus protects this computer, so Microsoft Defender could not scan.',
  av_off: 'Microsoft Defender is off, so it could not scan.',
  // sign-ins and logs
  no_failures: 'The device keeps no record of failed sign-ins; only successful ones were checked.',
  untrusted_log: 'A log file could have been changed by other users, so it was not trusted.',
  audit_off: 'Windows does not record all sign-ins: its audit policy is off for some.',
  audit_unknown: 'It could not be read whether Windows records failed sign-ins.',
  log_short: 'The log does not go back far enough to cover the whole period.',
  log_capped: 'The log has too many entries; only the newest were read.',
  // files and lists
  too_many: 'There was more to check than one scan allows, so some of it was left out.',
  list_full: 'The list of what was seen before is full, so new items may be missed.',
  odd_mount: 'A disk with unusual characters in its name was left out.',
  no_files: 'No files to check were found.',
  user_signed_out: 'Someone who uses this computer was signed out, so their startup programs were not checked.',
})
/** A coverage line's reason; '' when everything was checked. An unknown code is shown as sent. */
export function reasonText(c) {
  if (c?.status === 'ok') return ''
  if (!c?.reason) return 'The device gave no reason.'
  return Object.hasOwn(REASONS, c.reason) ? REASONS[c.reason] : `Reason from the device: ${c.reason}.`
}

/** Coverage with what was not checked first, then in display order. */
export const sortCoverage = (list) => [...(list || [])].sort((a, b) =>
  Number(a.status === 'ok') - Number(b.status === 'ok') || rankIn(AREA_ORDER, a.area) - rankIn(AREA_ORDER, b.area))

/**
 * Why a scan is not a complete answer, as sentences; [] when it is complete.
 * @param {{complete?:boolean, latest?:object}} scan
 */
export function gaps(scan) {
  const r = scan?.latest
  if (!r) return []
  const out = []
  const missing = sortCoverage(r.coverage).filter(c => c.status !== 'ok')
  if (missing.length) out.push(`Not fully checked: ${missing.map(c => areaLabel(c.area, c.title)).join(', ')}. The reasons are under "What was checked".`)
  if (r.ended === false) out.push('The report was cut short, so findings may be missing.')
  if (r.dropped?.length) out.push(`RemoteHound refused parts of the report: ${r.dropped.join(', ')}.`)
  if (!out.length && !scan.complete) out.push('The report does not cover everything.')
  return out
}

/** Names of the approved tools in a report (the server's catalog has the details). */
const TOOLS = Object.freeze({ clamav: 'ClamAV', lynis: 'Lynis', yara: 'YARA-X', trivy: 'Trivy', hayabusa: 'Hayabusa' })
export const toolName = (id) => (Object.hasOwn(TOOLS, id) ? TOOLS[id] : String(id || ''))
export const toolsText = (tools) => (tools || []).map(t => [toolName(t.id), t.version].filter(Boolean).join(' ')).join(', ')

/* ── starting a scan ── */

export const SCAN_TASK = 'security.scan'
/** The first client version that knows the task (the same numbers as the server's catalog; a test compares them). */
export const MIN_CLIENT = Object.freeze({ macos: 18, linux: 18, windows: 13 })

/** Why this device's client cannot scan, or ''. */
export function scanClientProblem(device) {
  const want = MIN_CLIENT[device?.os]
  if (!want) return 'The device has not reported an operating system that can be scanned.'
  const have = Number(device.client_version)
  if (have >= want) return ''
  const now = have ? `This device has client version ${have}` : 'This device has not reported its client version'
  return `${now}. A security scan needs version ${want} or later: run the task "Update the RemoteHound client" when a signed version ${want} is offered, or run the enroll command on the machine again.`
}

/** "up to 15 minutes", "up to 3 hours". */
export function timeLimit(seconds) {
  const m = Math.round((Number(seconds) || 0) / 60)
  if (!m) return ''
  return m % 60 === 0 ? `up to ${plural(m / 60, 'hour')}` : `up to ${plural(m, 'minute')}`
}

/** The part of a scan that each approved tool does. */
const TOOL_AREA = Object.freeze({ clamav: 'malware', lynis: 'harden', yara: 'yara', trivy: 'vuln', hayabusa: 'events' })

/**
 * The operating systems of a target's devices (sorted), or null when the target names no known device.
 * @param {{device_ids?:string[], set_id?:string, group_id?:string, tag?:string}} target
 * @param {Array<{id:string, os:string, group_id?:string, tags?:string[]}>} devices
 * @param {Array<{id:string, device_ids?:string[]}>} sets
 */
export function targetOSes(target, devices = [], sets = []) {
  const t = target || {}
  const ids = t.device_ids || (t.set_id ? sets.find(s => s.id === t.set_id)?.device_ids || [] : null)
  const hit = ids ? devices.filter(d => ids.includes(d.id))
    : t.group_id ? devices.filter(d => d.group_id === t.group_id)
      : t.tag ? devices.filter(d => (d.tags || []).includes(t.tag)) : []
  const oses = [...new Set(hit.map(d => d.os).filter(Boolean))].sort()
  return oses.length ? oses : null
}

/**
 * The approved tools a scan at `level` can use on these operating systems (null: any).
 * blocked: Settings does not allow them, so the parts they do are reported as not checked.
 * @returns {{allowed:object[], blocked:object[]}}
 */
export function toolsFor(catalog, level, oses = null) {
  const here = (catalog?.tools || []).filter(t => t.min_level <= Number(level) && (!oses || (t.os || []).some(o => oses.includes(o))))
  return { allowed: here.filter(t => t.allowed), blocked: here.filter(t => !t.allowed) }
}

/** What stays unchecked without these tools: "Malware (ClamAV), Hardening advice (Lynis)". */
export const withoutTools = (tools) => tools.map(t => (TOOL_AREA[t.id] ? areaLabel(TOOL_AREA[t.id]).replace(/ \(.*\)$/, '') + ` (${toolName(t.id)})` : toolName(t.id))).join(', ')

/**
 * The `tools` value to send. A missing value means every tool Settings allows when the device fetches
 * the run, so it is sent only for a real subset. Tools of other operating systems stay in: a group can
 * get such a device later. Nothing chosen is an error only when there was something to choose.
 * @param {object} catalog
 * @param {string|number} level
 * @param {string[]|null} oses
 * @param {string[]} unticked tool IDs the admin turned off
 * @returns {{tools?:string[], error?:string}}
 */
export function toolsChoice(catalog, level, oses, unticked) {
  const shown = toolsFor(catalog, level, oses).allowed.map(t => t.id)
  const off = shown.filter(id => unticked.includes(id))
  if (!off.length) return {}
  if (off.length === shown.length) return { error: 'Choose at least one tool, or choose level 1, which uses none. Settings, Security scan sets which tools are allowed.' }
  return { tools: toolsFor(catalog, level).allowed.map(t => t.id).filter(id => !off.includes(id)) }
}

/** "macOS and Linux · GPL-2.0" for a tool of the catalog. */
export const toolFacts = (tool, osLabel) => [listJoin((tool.os || []).map(osLabel)), tool.license].filter(Boolean).join(' · ')
