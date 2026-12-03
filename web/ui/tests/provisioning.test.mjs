// Provisioning codes (ADR-0011): the Enroll screen's pure helpers match the server's limits, never
// offer custom tasks, and the build-script examples read the code from the environment only.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  PROV_LIMITS, PROV_OS, PROV_TASKS, PROV_EXPIRY, PROV_STATE, PROV_ENV, validateProvision, provisionBody, usesText, buildScriptExample, optionsText,
} from '../lib/provisioning-data.js'

const here = dirname(fileURLToPath(import.meta.url))
const root = join(here, '..', '..', '..')
const registry = JSON.parse(readFileSync(join(here, '..', 'help', 'registry.json'), 'utf8'))
const goProv = readFileSync(join(root, 'internal', 'enroll', 'provision.go'), 'utf8')

test('@feature:provisioning limits, machine types and task levels match the server', () => {
  assert.match(goProv, new RegExp(`ProvisionMaxUses\\s+= ${PROV_LIMITS.maxUses}\\b`))
  assert.match(goProv, new RegExp(`ProvisionDefaultUses\\s+= ${PROV_LIMITS.defaultUses}\\b`))
  assert.match(goProv, new RegExp(`ProvisionMaxDays\\s+= ${PROV_LIMITS.maxDays}\\b`))
  assert.match(goProv, new RegExp(`ProvisionDefaultDays\\s+= ${PROV_LIMITS.defaultDays}\\b`))
  assert.match(goProv, new RegExp(`ProvisionEnvVar\\s+= "${PROV_ENV}"`))
  assert.match(goProv, new RegExp(`ProvisionMaxKeep\\s+= ${PROV_LIMITS.maxKeep}\\b`))
  assert.deepEqual(PROV_OS.map(o => o.value).sort(), ['linux', 'macos', 'windows'])
  assert.deepEqual(PROV_TASKS.map(t => t.value), ['off', 'catalog'], 'custom must never be offered')
  assert.ok(PROV_EXPIRY.every(([d]) => d >= 1 && d <= PROV_LIMITS.maxDays))
  assert.ok(PROV_EXPIRY.some(([d]) => d === PROV_LIMITS.defaultDays))
  assert.deepEqual(Object.keys(PROV_STATE).sort(), ['expired', 'open', 'used_up'])
})

test('@feature:provisioning the form is checked before it is sent', () => {
  const ok = { label: 'AVD hosts', os: 'windows', max_uses: 10, ttl_days: 90, task_cap: 'catalog', replace: true, group_id: 'grp_a' }
  assert.deepEqual(validateProvision(ok), {})
  assert.deepEqual(provisionBody(ok), { label: 'AVD hosts', os: 'windows', max_uses: 10, ttl_days: 90, task_cap: 'catalog', replace: true, group_id: 'grp_a' })
  assert.equal(provisionBody({ ...ok, group_id: '' }).group_id, undefined)
  const bad = validateProvision({ label: ' ', os: '', max_uses: 101, ttl_days: 400, task_cap: 'custom' })
  assert.deepEqual(Object.keys(bad).sort(), ['label', 'max_uses', 'os', 'task_cap', 'ttl_days'])
  assert.ok(validateProvision({ ...ok, max_uses: 0 }).max_uses)
  assert.ok(validateProvision({ ...ok, max_uses: 2.5 }).max_uses)
  assert.ok(validateProvision({ ...ok, os: 'any' }).os, 'a provisioning code is for one machine type')
  assert.ok(validateProvision({ ...ok, label: 'x'.repeat(65) }).label)
})

test('@feature:provisioning keep only the newest machines: optional, 1 to 100, sent only when set', () => {
  const ok = { label: 'AVD hosts', os: 'windows', max_uses: 100, ttl_days: 365, task_cap: 'off', replace: false, group_id: '' }
  for (const off of [undefined, null, '', '  ']) {
    assert.deepEqual(validateProvision({ ...ok, keep_newest: off }), {})
    assert.equal('keep_newest' in provisionBody({ ...ok, keep_newest: off }), false, `off (${JSON.stringify(off)}) is not sent`)
  }
  assert.equal(provisionBody({ ...ok, keep_newest: '3' }).keep_newest, 3)
  assert.equal(provisionBody({ ...ok, keep_newest: 100 }).keep_newest, 100)
  for (const bad of ['101', '-1', '2.5', 'abc']) assert.ok(validateProvision({ ...ok, keep_newest: bad }).keep_newest, `${bad} refused`)
  assert.equal(optionsText({ task_cap: 'catalog', replace: true, keep_newest: 3 }), 'tasks: catalog, replaces, keeps newest 3')
  assert.equal(optionsText({ task_cap: 'off', replace: false, keep_newest: 0 }), 'tasks: off')
  const guide = readFileSync(join(root, 'docs', 'user', 'provisioning.md'), 'utf8')
  assert.match(guide, /## Machines that get a new name on every rebuild \(AVD\)/)
  assert.match(registry.fields['provisioning.keep_newest'], /15 minutes/)
  assert.match(readFileSync(join(here, '..', 'screens', 'provisioning.js'), 'utf8'), /id: 'provisioning\.keep_newest'/)
})

test('@feature:provisioning uses left', () => {
  assert.equal(usesText({ max_uses: 10, uses: 3, uses_left: 7 }), '7 of 10 left')
  assert.equal(usesText({ max_uses: 2, uses: 2 }), '0 of 2 left')
})

test('@feature:provisioning build-script examples read the code from the environment and never print it', () => {
  const win = "$env:RH_TASKS = 'catalog'; irm -Headers @{ 'X-RemoteHound-Code' = $env:RH_PROVISION_CODE } https://rh.example.com/e | iex"
  const ps = buildScriptExample('windows', win)
  assert.ok(ps.includes(win) && ps.includes('Remove-Item Env:RH_PROVISION_CODE') && ps.includes('$LASTEXITCODE'))
  const unix = `printf 'X-RemoteHound-Code: %s\\n' "$RH_PROVISION_CODE" | curl -fsSL -H @- https://rh.example.com/e | sh`
  const sh = buildScriptExample('linux', unix)
  assert.ok(sh.includes(unix) && sh.includes('unset RH_PROVISION_CODE') && sh.includes('set -eu'))
  for (const s of [ps, sh]) {
    assert.doesNotMatch(s, /rhp_[a-z0-9]/, 'no literal code')
    assert.doesNotMatch(s, /(echo|Write-Host|Write-Output)[^\n]*RH_PROVISION_CODE/, 'never echoed')
    assert.doesNotMatch(s, /set -x|Set-PSDebug/)
  }
  assert.equal(buildScriptExample('linux', ''), '', 'no command (public URL invalid): no example')
})

test('@feature:provisioning help, empty state and docs exist; the screen uses lib/api.js only', () => {
  const s = registry.screens.provisioning
  for (const k of ['title', 'purpose', 'how_to', 'roles', 'doc', 'columns']) assert.ok(s?.[k], `screens.provisioning.${k}`)
  for (const k of ['label', 'group_id', 'os', 'max_uses', 'ttl_days', 'task_cap', 'replace', 'keep_newest', 'command', 'command_unattended']) {
    assert.ok(registry.fields[`provisioning.${k}`], `fields.provisioning.${k}`)
  }
  assert.ok(registry.fields['device.provisioning'])
  assert.ok(registry.empty['provisioning.codes'])
  const guide = readFileSync(join(root, 'docs', 'user', 'provisioning.md'), 'utf8')
  assert.match(guide, /RH_PROVISION_CODE/)
  assert.match(guide, /X-RemoteHound-Code/)
  assert.match(guide, /```powershell/)
  assert.match(guide, /### Getting the code onto the machine/)
  assert.doesNotMatch(guide, /--protected-parameters|param\(\[string\]\$RhCode\)/, 'Windows logs parameters, protected ones included')
  assert.match(guide, /```sh/)
  assert.match(readFileSync(join(root, 'docs', 'user', 'enroll.md'), 'utf8'), /## Provisioning codes \(for build scripts\)/)
  const screen = readFileSync(join(here, '..', 'screens', 'provisioning.js'), 'utf8')
  assert.doesNotMatch(screen, /fetch\(|localStorage|sessionStorage/, 'the code must stay in memory, through lib/api.js')
  assert.match(readFileSync(join(here, '..', 'screens', 'enroll.js'), 'utf8'), /can\('provisioning\.manage'\)/, 'admins only')
})
