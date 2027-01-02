// Device health (ADR-0010): level display (never color alone), the device-list cell and sort, inventory
// fact formatting, the fix's Run dialog options, rule labels matching the server, help and docs wiring,
// and that the screens reach the health endpoints only through lib/api.js.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, existsSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  HEALTH_LEVELS, healthLevel, healthCellText, healthSortValue, HEALTH_FILTER, RULE_LABELS, ruleLabel, inventoryState,
  factRows, inventorySummary, summaryCounts, fixRunOptions,
} from '../lib/health-data.js'

const here = dirname(fileURLToPath(import.meta.url))
const root = join(here, '..', '..', '..')
const read = (...p) => readFileSync(join(root, ...p), 'utf8')
const registry = JSON.parse(readFileSync(join(here, '..', 'help', 'registry.json'), 'utf8'))

test('@feature:health every level has words and an icon, not only a color', () => {
  for (const [k, v] of Object.entries(HEALTH_LEVELS)) {
    assert.ok(v.label && v.icon && v.tone, k)
  }
  assert.equal(healthLevel('bogus'), HEALTH_LEVELS.ok)
  assert.equal(healthLevel(undefined).label, 'Healthy')
  assert.ok(HEALTH_LEVELS.critical.rank > HEALTH_LEVELS.warning.rank && HEALTH_LEVELS.warning.rank > HEALTH_LEVELS.info.rank)
})

test('@feature:health the device-list cell says the worst level and the issue count', () => {
  assert.equal(healthCellText({ status: 'critical', issues: 3 }), 'Critical · 3 issues')
  assert.equal(healthCellText({ status: 'warning', issues: 1 }), 'Needs attention · 1 issue')
  assert.equal(healthCellText({ status: 'ok', issues: 0 }), 'Healthy')
  assert.equal(healthCellText(undefined), 'Healthy')
  const worst = [{ status: 'ok' }, { status: 'critical', issues: 1 }, { status: 'warning', issues: 5 }, { status: 'critical', issues: 2 }]
    .sort((a, b) => healthSortValue(b) - healthSortValue(a))
  assert.deepEqual(worst.map(b => `${b.status}${b.issues || 0}`), ['critical2', 'critical1', 'warning5', 'ok0'])
  assert.deepEqual(HEALTH_FILTER.map(f => f.value).sort(), ['attention', 'critical', 'info', 'ok', 'warning'])
})

test('@feature:health rule labels match the server rules', () => {
  const go = read('internal', 'health', 'rules.go') + read('internal', 'health', 'posture_rules.go') + read('internal', 'health', 'scan_rules.go')
  const ids = [...go.matchAll(/Rule\w+\s+= "([a-z_]+)"/g)].map(m => m[1])
  assert.ok(ids.length >= 9, `found ${ids.length} rules`)
  assert.deepEqual(ids.sort(), Object.keys(RULE_LABELS).sort())
  assert.equal(ruleLabel('sleep_on_ac'), 'Sleeps on AC power')
})

test('@feature:health inventory facts are formatted, unknown ones left out', () => {
  const inv = { os_name: 'macOS', os_version: '14.6.1', os_build: '23G93', updates_pending: 3, updates_security: 0, disk_total_kb: 1048576 * 100,
    disk_free_kb: 1048576 * 5, uptime_seconds: 90000, battery_present: true, battery_percent: 87, battery_cycles: 1042, battery_condition: 'Normal',
    sleep_ac_minutes: 0, sleep_battery_minutes: 10, encryption: 'on', firewall: 'off', remote_login: 'on', probe_errors: ['sharing_timeout'] }
  const rows = Object.fromEntries(factRows(inv, 'macos'))
  assert.equal(rows['Operating system'], 'macOS 14.6.1 (23G93)')
  assert.equal(rows['Pending updates'], '3')
  assert.equal(rows['Security updates'], '0')
  assert.match(rows['Disk (/)'], /free of .* \(5%\)/)
  assert.equal(rows['Battery'], '87%, Normal, 1,042 cycles')
  assert.equal(rows['Sleep on AC power'], 'Never')
  assert.equal(rows['Sleep on battery'], 'After 10 minutes')
  assert.equal(rows['FileVault'], 'On')
  assert.equal(rows['Firewall'], 'Off')
  assert.equal(rows['Remote Login (SSH)'], 'On')
  assert.equal(rows['Could not read'], 'sharing_timeout')
  assert.ok(!('Screen Sharing' in rows), 'unknown facts are left out')
  assert.equal(Object.fromEntries(factRows({ encryption: 'off' }, 'linux'))['Disk encryption (LUKS)'], 'Off')
  assert.equal(Object.fromEntries(factRows({ battery_present: false }))['Battery'], 'None')
  assert.deepEqual(factRows(null), [])
  assert.equal(inventorySummary(inv), 'macOS 14.6.1 · 3 updates pending · 5% disk free · battery Normal · 1 probe failed')
})

test('@feature:health inventory states and summary counts', () => {
  assert.equal(inventoryState('tasks_off').label, 'No inventory (tasks off)')
  assert.equal(inventoryState('bogus').label, 'No inventory yet')
  assert.deepEqual(summaryCounts({ by_status: { ok: 4, critical: 1 } }), [['critical', 1], ['warning', 0], ['info', 0], ['ok', 4]])
})

test('@feature:health a fix opens the Run dialog prefilled for this device (power.set sleep 0 on AC)', () => {
  const fix = { task: 'power.set', params: { on: 'ac', sleep_minutes: '0' }, available: true }
  const o = fixRunOptions(fix, 'dev_ada')
  assert.deepEqual(o, { task: 'power.set', params: { on: 'ac', sleep_minutes: '0' }, deviceIds: ['dev_ada'] })
  o.params.on = 'battery'
  assert.equal(fix.params.on, 'ac', 'the report is not mutated')
  const runDialog = read('web', 'ui', 'screens', 'task-run.js')
  assert.match(runDialog, /o\.params/, 'the Run dialog applies prefilled parameters')
})

test('@feature:health screens, help and docs are wired', () => {
  const list = read('web', 'ui', 'screens', 'devices.js')
  const detail = read('web', 'ui', 'screens', 'device-detail.js')
  const overview = read('web', 'ui', 'screens', 'overview.js')
  assert.match(list, /id: 'health', label: 'Health'/)
  assert.match(list, /label: 'Health', value: query\.health/)
  assert.match(detail, /id: 'health', label: 'Health'/)
  assert.match(detail, /\/health`/)
  assert.match(overview, /\/api\/v1\/health\/summary/)
  for (const src of [list, detail, overview]) assert.doesNotMatch(src, /fetch\(|innerHTML/)
  assert.ok(registry.screens.devices.columns.health)
  for (const k of ['device.health', 'device.health_facts', 'device.health_history', 'overview.health']) assert.ok(registry.empty[k], k)
  assert.ok(registry.fields['settings.health_collect'])
  assert.ok(existsSync(join(root, 'docs', 'user', 'health.md')))
  assert.match(read('docs', 'user', 'health.md'), /power\.set/)
})
