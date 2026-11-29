// Automatic firewall rules (ADR-0006): the Settings fields match the server's limits and have help.
// settings.js is read as text (importing a screen pulls in the DOM helpers).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const root = join(here, '..', '..', '..')
const registry = JSON.parse(readFileSync(join(here, '..', 'help', 'registry.json'), 'utf8'))
const settingsSrc = readFileSync(join(here, '..', 'screens', 'settings.js'), 'utf8')
const spec = (k) => settingsSrc.split('\n').find(l => l.includes(`{ k: '${k}'`)) || ''
const num = (k, attr) => { const m = spec(k).match(new RegExp(`${attr}: (\\d+)`)); return m ? Number(m[1]) : null }

test('@feature:firewall @feature:settings enrolment-address settings match the server and have help', () => {
  assert.match(spec('firewall_auto_allow_enrolment'), /type: 'checkbox'/)
  assert.equal(num('firewall_auto_allow_days', 'min'), 1)
  assert.equal(num('firewall_auto_allow_days', 'max'), 365)
  const go = readFileSync(join(root, 'internal', 'firewall', 'autoallow.go'), 'utf8')
  assert.match(go, /MaxAutoAllowDays = 365/)
  assert.ok(spec('firewall_auto_allow_profile'))
  for (const k of ['firewall_auto_allow_enrolment', 'firewall_auto_allow_days', 'firewall_auto_allow_profile']) assert.ok(registry.fields[`settings.${k}`], k)
  assert.match(readFileSync(join(root, 'docs', 'user', 'firewall.md'), 'utf8'), /Why it makes enforcing safe/)
})
