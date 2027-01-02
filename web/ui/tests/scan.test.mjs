// Security scan (ADR-0025): an incomplete scan never reads as clean, severities and coverage have words
// and icons, findings are grouped and explained once, tools are sent only for a real subset, and the
// labels, client versions, help and docs match the server's contract.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, existsSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  SEVERITIES, AREAS, COVERAGE, REASONS, MIN_CLIENT, SCAN_TASK, countsText, severityCounts, scanState, groupFindings, isNew, reasonText, sortCoverage,
  gaps, toolsText, scanClientProblem, timeLimit, targetOSes, toolsFor, toolsChoice, withoutTools, toolFacts, coverageStatus, severity, subjectText,
} from '../lib/scan-data.js'

const here = dirname(fileURLToPath(import.meta.url))
const root = join(here, '..', '..', '..')
const read = (...p) => readFileSync(join(root, ...p), 'utf8')
const registry = JSON.parse(read('web', 'ui', 'help', 'registry.json'))
const api = read('api', 'openapi.yaml')
const none = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }

const CATALOG = {
  default_level: 1,
  tools: [
    { id: 'clamav', os: ['macos', 'linux'], min_level: 2, license: 'GPL-2.0', allowed: true },
    { id: 'lynis', os: ['macos', 'linux'], min_level: 2, allowed: true },
    { id: 'yara', os: ['macos', 'linux', 'windows'], min_level: 3, allowed: true },
    { id: 'trivy', os: ['linux'], min_level: 3, allowed: false },
    { id: 'hayabusa', os: ['windows'], min_level: 3, allowed: true },
  ],
}

test('@feature:security-scan only a complete scan without findings is green', () => {
  assert.equal(scanState({ state: 'ok', complete: true, counts: none }).tone, 'success')
  for (const s of [{ state: 'incomplete', complete: false, counts: none }, { state: 'ok', complete: false, counts: none }, { state: 'later', complete: true, counts: none }]) {
    assert.equal(scanState(s).tone, 'warning')
    assert.match(scanState(s).label, /Incomplete/)
  }
  assert.equal(scanState(null).label, 'Not scanned')
  assert.equal(scanState({ state: 'none' }).label, 'Not scanned')
  const some = scanState({ state: 'findings', complete: false, counts: { ...none, low: 2 } })
  assert.equal(some.label, '2 findings, incomplete scan')
  assert.equal(some.tone, 'warning')
  assert.deepEqual(scanState({ state: 'findings', complete: true, counts: { ...none, critical: 1, low: 3 } }), { label: '4 findings', tone: 'danger', icon: 'status.danger' })
})

test('@feature:security-scan gaps name every reason a scan is incomplete', () => {
  assert.deepEqual(gaps({ complete: true, latest: { ended: true, coverage: [{ area: 'signin', status: 'ok' }] } }), [])
  assert.deepEqual(gaps(null), [])
  const g = gaps({ complete: false, latest: { ended: false, dropped: ['id:x.y'], coverage: [{ area: 'malware', status: 'skipped', reason: 'not_allowed' }, { area: 'signin', status: 'ok' }] } }).join(' ')
  assert.match(g, /Not fully checked: Malware\./)
  assert.match(g, /cut short/)
  assert.match(g, /id:x\.y/)
  assert.equal(gaps({ complete: false, latest: { ended: true, coverage: [] } }).length, 1, 'never silent when the server says it is incomplete')
})

test('@feature:security-scan severities and coverage have words and icons, and counts read worst first', () => {
  for (const v of [...Object.values(SEVERITIES), ...Object.values(COVERAGE)]) assert.ok(v.label && v.icon && v.tone)
  assert.equal(severity('bogus'), SEVERITIES.info)
  assert.notEqual(coverageStatus('bogus').tone, 'success')
  assert.deepEqual(severityCounts({ low: 2, critical: 1, info: 0 }), [['critical', 1], ['low', 2]])
  assert.equal(countsText({ low: 2, critical: 1 }), '1 critical, 2 low')
  assert.equal(countsText(none), 'no findings')
})

test('@feature:security-scan findings: one explanation per check, areas in order, worst check first', () => {
  const f = (id, area, sev, subject) => ({ id, area, severity: sev, title: id, why: 'w', fix: 'x', subject })
  const g = groupFindings([f('vuln.package', 'vuln', 'low', 'a'), f('vuln.package', 'vuln', 'critical', 'b'), f('vuln.package', 'vuln', 'low', 'c'),
    f('zzz.new', 'zzz', 'high', 'd'), f('signin.new_source', 'signin', 'low', 'e')])
  assert.deepEqual(g.map(a => a.area), ['signin', 'vuln', 'zzz'])
  assert.deepEqual(g[1].checks.map(c => [c.severity, c.items.length]), [['critical', 1], ['low', 2]])
  assert.deepEqual(g[1].counts, { low: 2, critical: 1 })
  assert.equal(g[2].label, 'zzz', 'an unknown area is shown, not lost')
  assert.deepEqual(groupFindings(undefined), [])
})

test('@feature:security-scan "New" only when there is an earlier scan to compare with', () => {
  assert.ok(isNew({ status: 'new' }, { compared_at: '2027-01-01T00:00:00Z' }))
  assert.ok(!isNew({ status: 'new' }, {}))
  assert.ok(!isNew({ status: 'existing' }, { compared_at: '2027-01-01T00:00:00Z' }))
})

test('@feature:security-scan detections read as sentences, other subjects as sent', () => {
  assert.equal(subjectText({ id: 'malware.detected', subject: 'clamav|Unix.Trojan.Mirai-1|active' }), 'Unix.Trojan.Mirai-1 (ClamAV, active)')
  assert.equal(subjectText({ id: 'malware.detected', subject: 'odd' }), 'odd')
  assert.equal(subjectText({ id: 'persist.new_task', subject: 'a|b|c' }), 'a|b|c')
  assert.equal(subjectText({}), '')
})

test('@feature:security-scan reasons are in plain words; unknown codes are shown; gaps sort first', () => {
  const spec = read('docs', 'specs', 'CLIENT_PROTOCOL.md').replace(/\s+/g, ' ')
  const common = spec.match(/Common reasons: (.*?)\. \*\*Checks/)?.[1]
  assert.ok(common, 'the reasons in CLIENT_PROTOCOL §12.15')
  for (const [, code] of common.matchAll(/`([a-z0-9_]+)`/g)) if (code !== 'tools') assert.ok(REASONS[code], code)
  // and every code the clients can send
  const sh = read('client', 'bootstrap.sh')
  const ps = read('client', 'bootstrap.ps1')
  const sent = new Set([...sh.matchAll(/sc_cov (?:partial|unavailable|skipped) ([a-z_]+)/g), ...sh.matchAll(/SC_WHY="?([a-z_]+)/g),
    ...ps.matchAll(/Add-ScGap \S+ '([a-z_]+)'/g), ...ps.matchAll(/\bWhy = '([a-z_]+)'/g)].map(m => m[1]))
  assert.ok(sent.size > 15, `found ${sent.size} codes in the clients`)
  assert.deepEqual([...sent].filter(c => !REASONS[c]), [], 'reason codes without words')
  assert.equal(reasonText({ status: 'ok' }), '')
  assert.match(reasonText({ status: 'skipped', reason: 'new_code' }), /new_code/)
  assert.match(reasonText({ status: 'skipped', reason: 'constructor' }), /constructor/)
  assert.ok(reasonText({ status: 'partial' }))
  assert.deepEqual(sortCoverage([{ area: 'signin', status: 'ok' }, { area: 'harden', status: 'skipped' }, { area: 'malware', status: 'partial' }]).map(c => c.area), ['malware', 'harden', 'signin'])
})

test('@feature:security-scan tools are sent only for a real subset', () => {
  assert.deepEqual(toolsFor(CATALOG, 2, ['windows']), { allowed: [], blocked: [] })
  assert.deepEqual(toolsFor(CATALOG, 3, ['linux']).allowed.map(t => t.id), ['clamav', 'lynis', 'yara'])
  assert.deepEqual(toolsFor(CATALOG, 3, ['linux']).blocked.map(t => t.id), ['trivy'])
  assert.deepEqual(toolsChoice(CATALOG, 2, ['linux'], []), {}, 'everything allowed: left out')
  assert.deepEqual(toolsChoice(CATALOG, 2, ['windows'], ['clamav', 'lynis']), {}, 'nothing applies to Windows at level 2: allowed to run')
  assert.deepEqual(toolsChoice(CATALOG, 1, ['linux'], ['clamav', 'lynis']), {}, 'level 1 uses none')
  assert.deepEqual(toolsChoice(CATALOG, 2, ['linux'], ['lynis']), { tools: ['clamav'] })
  assert.deepEqual(toolsChoice(CATALOG, 3, ['linux'], ['lynis']), { tools: ['clamav', 'yara', 'hayabusa'] }, 'a tool for another OS was not turned off')
  assert.match(toolsChoice(CATALOG, 2, ['linux'], ['clamav', 'lynis']).error, /level 1.*Settings, Security scan/)
  const noneAllowed = { tools: CATALOG.tools.map(t => ({ ...t, allowed: false })) }
  assert.deepEqual(toolsChoice(noneAllowed, 3, null, []), {}, 'Settings allows none: the scan still runs')
  assert.equal(withoutTools(toolsFor(noneAllowed, 2).blocked), 'Malware (ClamAV), Hardening advice (Lynis)')
  assert.equal(toolFacts(CATALOG.tools[0], (o) => o), 'macos and linux · GPL-2.0')
  assert.equal(toolsText([{ id: 'yara', version: '1.0' }, { id: 'other' }]), 'YARA-X 1.0, other')
})

test('@feature:security-scan the operating systems of a target', () => {
  const devs = [{ id: 'a', os: 'linux', group_id: 'g1', tags: ['lab'] }, { id: 'b', os: 'windows', group_id: 'g1' }, { id: 'c', os: 'macos' }]
  assert.deepEqual(targetOSes({ device_ids: ['a'] }, devs), ['linux'])
  assert.deepEqual(targetOSes({ group_id: 'g1' }, devs), ['linux', 'windows'])
  assert.deepEqual(targetOSes({ tag: 'lab' }, devs), ['linux'])
  assert.deepEqual(targetOSes({ set_id: 's' }, devs, [{ id: 's', device_ids: ['c'] }]), ['macos'])
  for (const t of [{}, { set_id: 'gone' }, { tag: 'nobody' }]) assert.equal(targetOSes(t, devs), null, 'unknown: every tool is offered')
})

test('@feature:security-scan an old client says which version it needs', () => {
  assert.equal(scanClientProblem({ os: 'linux', client_version: '18' }), '')
  assert.equal(scanClientProblem({ os: 'windows', client_version: '13' }), '')
  assert.match(scanClientProblem({ os: 'macos', client_version: '17' }), /version 17.*needs version 18/)
  assert.match(scanClientProblem({ os: 'windows' }), /not reported its client version.*needs version 13/)
  assert.ok(scanClientProblem({}))
  assert.equal(timeLimit(900), 'up to 15 minutes')
  assert.equal(timeLimit(3600), 'up to 1 hour')
  assert.equal(timeLimit(10800), 'up to 3 hours')
  assert.equal(timeLimit(undefined), '')
})

test('@feature:security-scan labels and client versions match the contract', () => {
  const en = (name) => api.match(new RegExp(`${name}: \\{ type: string, enum: \\[([^\\]]+)\\]`))[1].split(',').map(s => s.trim()).sort()
  assert.deepEqual(en('ScanArea'), Object.keys(AREAS).sort())
  const finding = api.slice(api.indexOf('    ScanFinding:'))
  assert.deepEqual(finding.match(/severity: \{ type: string, enum: \[([^\]]+)\]/)[1].split(',').map(s => s.trim()).sort(), Object.keys(SEVERITIES).sort())
  const go = read('internal', 'tasks', 'catalog.go')
  const def = go.slice(go.search(/Title: "Security scan"|Title: "Scan for/))
  const m = def.match(/MinClient:\s*map\[string\]int\{([^}]+)\}/)
  assert.ok(m, 'security.scan MinClient in internal/tasks/catalog.go')
  assert.deepEqual(Object.fromEntries([...m[1].matchAll(/"(\w+)":\s*(\d+)/g)].map(x => [x[1], Number(x[2])])), { ...MIN_CLIENT })
  assert.equal(SCAN_TASK, 'security.scan')
})

test('@feature:security-scan help, docs and screens are wired', () => {
  for (const k of ['device.scan_state', 'device.scan_severity', 'device.scan_level', 'device.scan_compared', 'device.scan_baseline', 'device.scan_clean', 'device.scan_tools', 'device.scan_lynis',
    'tasks.scan_level', 'tasks.scan_tools', 'tasks.scan_defender', 'settings.security_scan_level', 'settings.security_scan_tools']) assert.ok(registry.fields[k], k)
  assert.match(registry.fields['device.scan_clean'], /can lie/)
  assert.ok(registry.empty['device.scan'])
  assert.ok(existsSync(join(root, 'docs', 'user', 'security-scan.md')))
  for (const p of ['posture', 'health', 'tasks', 'settings']) assert.match(read('docs', 'user', `${p}.md`), /security-scan/, p)
  const dev = read('web', 'ui', 'screens', 'device-detail.js')
  assert.match(dev, /can\('device\.scan'\) \?/, 'the card is for device.scan only')
})
