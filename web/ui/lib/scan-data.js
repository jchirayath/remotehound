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
 * green, whatever state the server names; nor is one while findings of an earlier scan are open, or
 * when a newer report was refused.
 * @param {{state?:string, complete?:boolean, counts?:object, findings?:object[], refused?:object}} scan
 */
export function scanState(scan) {
  const s = scan?.state
  const refused = !!scan?.refused
  if (refused && !totalFindings(scan.counts)) return { label: 'Last scan gave no usable result', tone: 'warning', icon: 'status.warning' }
  if (!s || s === 'none') return { label: 'Not scanned', tone: 'neutral', icon: 'status.info' }
  const n = totalFindings(scan.counts)
  if (n) {
    const worst = severity(severityCounts(scan.counts)[0][0])
    return {
      label: `${plural(n, 'finding')}${refused ? ', from an older scan' : scan.complete ? '' : ', incomplete scan'}`,
      tone: (scan.complete && !refused) || worst.tone === 'danger' ? worst.tone : 'warning',
      icon: worst.icon,
    }
  }
  // a part this system cannot have checked: complete, but not a clean result for that part
  if (s === 'ok' && scan.complete && !scan.findings?.length && notCheckedText(scan)) return { label: 'No findings in what was checked', tone: 'neutral', icon: 'status.info' }
  // findings that expired unchecked are not known to be gone: no green
  if (s === 'ok' && scan.complete && !scan.findings?.length && scan.expired > 0) return { label: 'No current findings', tone: 'neutral', icon: 'status.info' }
  if (s === 'ok' && scan.complete && !scan.findings?.length) return { label: 'No findings', tone: 'success', icon: 'status.success' }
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
/** An earlier scan found it, and the last one did not fully check that part: it may still be there. */
export const notRechecked = (finding) => finding?.status === 'not_rechecked'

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
/**
 * The server's `note` (it decides, ScanCoverage.note): shown with its reason, but no gap. Partial: only a limit
 * that is normal on a healthy device. Skipped: nothing can check this part on this system, so never read it as clean.
 */
const NOTED = Object.freeze({ label: 'Checked, with limits', tone: 'neutral', icon: 'status.info' })
const NOT_HERE = Object.freeze({ label: 'Not checked', tone: 'neutral', icon: 'status.info' })
const isNotHere = (c) => c?.status === 'skipped' && c.note === true
export const isNoted = (c) => c?.note === true && (c.status === 'partial' || c.status === 'skipped')
/** The parts that cannot be checked on this system, as a sentence; '' when there are none. */
export function notCheckedText(scan) {
  return notHere((scan?.latest?.coverage || []).filter(isNotHere).map(c => areaLabel(c.area, c.title)))
}
const notHere = (parts) => (parts.length ? `Not checked on this system: ${parts.join(', ')}.` : '')
/** A history row's result in words: "no findings. Not checked on this system: Known vulnerabilities." */
export function historyText(row) {
  const rest = notHere((row.not_checked || []).map(a => areaLabel(a)))
  return `${countsText(row.counts)}${row.complete ? '' : ', incomplete'}${rest ? `. ${rest}` : ''}`
}
const isGap = (c) => c.status !== 'ok' && !isNoted(c)
/** Label, tone and icon of a coverage entry. */
export const coverageStatus = (c) => (isNotHere(c) ? NOT_HERE : isNoted(c) ? NOTED : (Object.hasOwn(COVERAGE, c?.status) ? COVERAGE[c.status] : COVERAGE.unavailable))

/** Reason codes (CLIENT_PROTOCOL §12.15) in plain words. */
export const REASONS = Object.freeze({
  not_allowed: 'The tool it needs was not chosen for this scan, or Settings does not allow it.',
  download_failed: 'The tool or its data could not be downloaded. Check that the device can reach the internet.',
  verify_failed: 'A downloaded tool did not match its expected fingerprint, so it was not used.',
  unsupported_arch: 'The tool does not exist for this kind of processor.',
  no_space: 'There was not enough free disk space.',
  timeout: 'It ran out of time before it finished.',
  no_log: 'The device has no log that could be read for this.',
  unreadable: 'Something it needed could not be read or understood.',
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
  log_short: 'The logs that were read do not cover the whole period, so some sign-ins may have been missed.',
  log_capped: 'The log is very large, so only its newest part was read.',
  // files and lists
  too_many: 'There was more to check or report than one scan allows, so some of it was left out.',
  list_full: 'The list of what was seen before is full for one kind of item. New items are still reported, and may be reported again in every scan.',
  odd_mount: 'A disk with unusual characters in its name was left out.',
  no_files: 'No files to check were found.',
  top_only: 'Only some of the findings are listed.',
  several: 'More than one limit applied here, so this part does not count as fully checked.',
  linked: 'A file or folder is a link to another place. Links are not followed, so what it points to was not checked.',
  // normal on a healthy computer: these must not read as a fault
  cloud_files: 'Files that are only in the cloud, such as in iCloud Drive or OneDrive, were left out: checking them would download them. This is normal.',
  large_files: 'Very large files were left out, to keep the scan short. This is normal.',
  mounts_skipped: 'Network drives and other attached file systems were left out. This is normal: scan the computer that holds the files.',
  user_signed_out: 'Someone who uses this computer was signed out, so their startup programs were not checked.',
})
/** Reasons that mean something else in one area ('area/reason'), or there with one status ('area/reason/status'). */
const AREA_REASONS = Object.freeze({
  'events/log_short': 'Windows no longer has the full 7 days of this log. This is normal on a busy or new computer.',
  'vuln/unsupported_os/partial': 'Trivy has no current data for this release of the system, so newer vulnerabilities are missing. Upgrade the system to a supported release.',
  'vuln/unsupported_os/skipped': 'Known vulnerabilities were not checked: the tool (Trivy) does not support this system. Use the system\'s own updates to stay current.',
  'vuln/top_only': 'Only the 40 most serious packages are listed. This is normal on many computers. Update those first; a later scan then lists the next ones.',
  'harden/top_only': 'Only the 40 most serious items are listed. This is normal. When those are fixed, a later scan lists the next ones.',
})
/** A coverage line's reason; '' when everything was checked. An unknown code is shown as sent. */
export function reasonText(c) {
  if (c?.status === 'ok') return ''
  if (!c?.reason) return 'The device gave no reason.'
  const own = `${c.area}/${c.reason}`
  for (const k of [`${own}/${c.status}`, own]) if (Object.hasOwn(AREA_REASONS, k)) return AREA_REASONS[k]
  return Object.hasOwn(REASONS, c.reason) ? REASONS[c.reason] : `Reason from the device: ${c.reason}.`
}

/** Coverage with what was not checked first, then what was checked with limits, then the rest; each in display order. */
export const sortCoverage = (list) => [...(list || [])].sort((a, b) =>
  Number(isGap(b)) - Number(isGap(a)) || Number(isNoted(b)) - Number(isNoted(a)) || rankIn(AREA_ORDER, a.area) - rankIn(AREA_ORDER, b.area))

/** How a run ended that did not finish. */
export const RUN_ENDS = Object.freeze({
  failed: 'The scan failed before it was done.',
  timed_out: 'The scan ran out of time and was stopped.',
  interrupted: 'The scan was interrupted, for example because the device restarted.',
})
const runEnd = (s) => (!s ? '' : Object.hasOwn(RUN_ENDS, s) ? RUN_ENDS[s] : 'The scan did not finish.')

/** Findings that left the list because no scan checked them again for 30 days (the server's limit); '' when none. */
export function expiredText(scan) {
  const n = Number(scan?.expired) || 0
  if (n < 1) return ''
  return `${n === 1 ? '1 older finding is' : `${n} older findings are`} no longer shown: no scan checked ${n === 1 ? 'it' : 'them'} again for 30 days. That does not mean ${n === 1 ? 'it is' : 'they are'} gone. To check, scan again at the same level or higher.`
}

/** Why the server refused a whole report. */
export const REFUSALS = Object.freeze({
  no_report: 'The device sent no report.',
  bad_head: 'The start of the report was missing or damaged.',
  two_heads: 'The report held the start of two scans.',
  after_end: 'The report went on after its end.',
  wrong_level: 'The report was for another level than the one that was asked for.',
})
/** Why the last scan gave no result, as sentences. */
export function refusalText(refused) {
  if (!refused) return ''
  const why = Object.hasOwn(REFUSALS, refused.reason) ? REFUSALS[refused.reason] : 'RemoteHound could not accept the report.'
  return [runEnd(refused.run_status), why].filter(Boolean).join(' ')
}

/**
 * Why a scan is not a complete answer, as sentences; [] when it is complete. A refused later report
 * is not a gap of this one: refusalText() explains it.
 * @param {{complete?:boolean, latest?:object}} scan
 */
export function gaps(scan) {
  const r = scan?.latest
  if (!r) return []
  const out = []
  if (r.run_status) out.push(`${runEnd(r.run_status)} This is only what it had found by then.`)
  const missing = sortCoverage(r.coverage).filter(isGap)
  if (missing.length) out.push(`Not fully checked: ${missing.map(c => areaLabel(c.area, c.title)).join(', ')}. The reasons are under "What was checked".`)
  if (r.capped) out.push('There were too many findings for one report, so some were left out. Fix the most serious ones and scan again.')
  if (r.ended === false) out.push('The report was cut short, so findings may be missing.')
  if (r.dropped?.length) out.push(`RemoteHound refused parts of the report: ${r.dropped.join(', ')}.`)
  if (!out.length && !scan.complete && !scan.refused) out.push('The report does not cover everything.')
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
