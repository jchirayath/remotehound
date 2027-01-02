// Device security posture (ADR-0015): state display (never color alone), list filter values matching
// the server, finding sentences, report facts, the Settings ignore-list parser, help and docs wiring,
// and that the screens reach the posture endpoints only through lib/api.js.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, existsSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  POSTURE_STATES, postureState, atRisk, POSTURE_FILTER, findingText, reportRows, reportSummary, parseIgnore, POSTURE_INTERVALS,
} from '../lib/posture-data.js'

const here = dirname(fileURLToPath(import.meta.url))
const root = join(here, '..', '..', '..')
const read = (...p) => readFileSync(join(root, ...p), 'utf8')
const registry = JSON.parse(readFileSync(join(here, '..', 'help', 'registry.json'), 'utf8'))

test('@feature:posture every state has words and an icon, not only a color', () => {
  for (const [k, v] of Object.entries(POSTURE_STATES)) assert.ok(v.label && v.icon && v.tone, k)
  assert.equal(postureState('bogus'), POSTURE_STATES.unknown)
  assert.equal(postureState('at_risk').tone, 'danger')
  assert.ok(atRisk({ posture: { state: 'at_risk' } }))
  assert.ok(!atRisk({ posture: { state: 'ok' } }) && !atRisk({}) && !atRisk(null))
  // A report that could not read detections must not look like a clean one.
  assert.equal(postureState('incomplete').tone, 'warning')
  assert.notEqual(postureState('incomplete').label, postureState('ok').label)
})

test('@feature:posture the states are the contract\'s PostureBrief states', () => {
  const line = read('api', 'openapi.yaml').split('\n').find(l => l.trim().startsWith('PostureBrief:'))
  const m = line && line.match(/state: \{ type: string, enum: \[([^\]]+)\]/)
  assert.ok(m, 'PostureBrief.state enum')
  assert.deepEqual(m[1].split(',').map(s => s.trim()).sort(), Object.keys(POSTURE_STATES).sort())
})

test('@feature:posture list filter and intervals match the server', () => {
  const go = read('internal', 'api', 'handlers_devices.go')
  const line = go.split('\n').find(l => l.includes('"/posture"'))
  assert.ok(line, 'the server validates ?posture=')
  for (const f of POSTURE_FILTER) assert.ok(line.includes(`"${f.value}"`), f.value)
  assert.deepEqual(POSTURE_INTERVALS.map(i => i.value), [1, 6, 24])
})

test('@feature:posture findings read as sentences', () => {
  assert.equal(findingText({ reason: 'threat', threat: { source: 'clamav', name: 'Unix.Trojan.Mirai-1', state: 'active' } }),
    'Unix.Trojan.Mirai-1 (ClamAV, active)')
  assert.match(findingText({ reason: 'threat', threat: { source: 'defender', name: 'Trojan:Win32/X', state: 'remediated', executed: true } }),
    /Microsoft Defender, removed, it ran/)
  assert.equal(findingText({ reason: 'manual', note: 'beaconing' }), 'Marked at risk by an admin: beaconing')
  assert.equal(findingText({ reason: 'manual' }), 'Marked at risk by an admin')
  assert.match(findingText({ reason: 'reenrolled' }), /Enrolled again/)
  const more = ['clamav|X|active|1']
  assert.equal(findingText({ key: 'more|1', reason: 'more', note: '+151 more detections. Clear acknowledges them too.', more }), '+151 more detections. Clear acknowledges them too.')
  assert.match(findingText({ key: 'more|1', reason: 'more', more }), /^More detections/)
})

test('@feature:posture report facts leave out what was not reported', () => {
  assert.deepEqual(reportRows(null), [])
  const rows = Object.fromEntries(reportRows({ av_product: 'Microsoft Defender', av_state: 'on', av_realtime: 'off', av_sig_age_hours: 72,
    firewall: 'partial', encryption: 'on', probe_errors: ['tamper'], threats_total: 2, window_days: 14 }, 'windows'))
  assert.equal(rows.Antivirus, 'Microsoft Defender · On')
  assert.equal(rows['Real-time protection'], 'Off')
  assert.equal(rows.Signatures, 'updated 3 days ago')
  assert.equal(rows.Firewall, 'On for some networks')
  assert.equal(rows.BitLocker, 'On')
  assert.equal(rows['Could not read'], 'tamper')
  assert.equal(rows['Threats in the window'], '2 in 14 days')
  assert.ok(!('Gatekeeper' in rows) && !('Tamper protection' in rows))
  assert.equal(Object.fromEntries(reportRows({ encryption: 'off' }, 'macos')).FileVault, 'Off')
  assert.equal(reportSummary({ av_product: 'ClamAV', threats: [{}, {}] }), 'ClamAV · 2 threats')
  assert.equal(reportSummary({}), 'no threats')
})

test('@feature:posture the ignore list is one name per line', () => {
  assert.deepEqual(parseIgnore(' PUA:Win32/Presenoker \n\nEICAR-Test-File\nPUA:Win32/Presenoker\n'), ['PUA:Win32/Presenoker', 'EICAR-Test-File'])
  assert.deepEqual(parseIgnore(''), [])
  assert.deepEqual(parseIgnore(undefined), [])
})

test('@feature:posture help, errors and docs are wired', () => {
  for (const k of ['device.posture_state', 'device.posture_checked', 'posture.note', 'settings.posture_collect', 'settings.posture_interval_hours', 'settings.posture_ignore']) {
    assert.ok(registry.fields[k], `field help ${k}`)
  }
  assert.ok(registry.empty['device.posture'])
  for (const c of ['DEVICE_AT_RISK', 'DEVICE_NOT_AT_RISK']) assert.equal(registry.errors[c]?.doc, '/docs/posture', c)
  assert.ok(existsSync(join(root, 'docs', 'user', 'posture.md')))
})

test('@feature:posture screens use lib/api.js and the posture endpoints', () => {
  const dev = read('web', 'ui', 'screens', 'device-detail.js')
  assert.ok(!/\bfetch\(/.test(dev), 'no fetch in the device screen')
  assert.match(dev, /`\$\{path\}\/posture`/)
  assert.match(dev, /posture\/\$\{what\}/)
  assert.match(dev, /posture_override: true/)
  assert.match(read('web', 'ui', 'screens', 'devices.js'), /POSTURE_FILTER/)
  assert.match(read('web', 'ui', 'screens', 'settings.js'), /posture_ignore/)
})
