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

test('@feature:firewall @feature:settings enrollment-address settings match the server and have help', () => {
  assert.match(spec('firewall_auto_allow_enrolment'), /type: 'checkbox'/)
  assert.equal(num('firewall_auto_allow_days', 'min'), 1)
  assert.equal(num('firewall_auto_allow_days', 'max'), 365)
  const go = readFileSync(join(root, 'internal', 'firewall', 'autoallow.go'), 'utf8')
  assert.match(go, /MaxAutoAllowDays = 365/)
  assert.ok(spec('firewall_auto_allow_profile'))
  for (const k of ['firewall_auto_allow_enrolment', 'firewall_auto_allow_days', 'firewall_auto_allow_profile']) assert.ok(registry.fields[`settings.${k}`], k)
  assert.match(readFileSync(join(root, 'docs', 'user', 'firewall.md'), 'utf8'), /Why it makes enforcing safe/)
})

test('@feature:firewall @feature:settings automatic-ban settings match the server limits and have help', () => {
  const admin = readFileSync(join(root, 'internal', 'api', 'handlers_admin.go'), 'utf8')
  for (const [k, lo, hi] of [['firewall_ban_tunnel_failures', 3, 1000], ['firewall_ban_wrong_codes', 3, 1000], ['firewall_ban_minutes', 5, 1440]]) {
    assert.equal(num(k, 'min'), lo, `${k} min`)
    assert.equal(num(k, 'max'), hi, `${k} max`)
    assert.ok(admin.includes(`rng("/${k}", `) && admin.includes(`, ${lo}, ${hi})`), `${k} server range`)
  }
  assert.equal(num('firewall_ban_repeat_minutes', 'max'), 7 * 24 * 60) // MaxBanTTL
  assert.match(readFileSync(join(root, 'internal', 'firewall', 'nft.go'), 'utf8'), /MaxBanTTL = 7 \* 24 \* time.Hour/)
  for (const k of ['firewall_auto_ban', 'firewall_ban_allowlisted', 'firewall_ban_ignore_knocks']) assert.match(spec(k), /type: 'checkbox'/, k)
  for (const k of ['firewall_auto_ban', 'firewall_ban_tunnel_failures', 'firewall_ban_wrong_codes', 'firewall_ban_minutes', 'firewall_ban_repeat_minutes', 'firewall_ban_allowlisted', 'firewall_ban_ignore_knocks']) {
    assert.ok(registry.fields[`settings.${k}`], k)
  }
  for (const c of ['ban_addr', 'ban_reason', 'ban_offences', 'ban_created_at', 'ban_expires_at']) assert.ok(registry.screens.firewall.columns[c], c)
  assert.ok(registry.empty['firewall.bans']?.title)
})

test('@feature:firewall ban reason and offense labels', async () => {
  const { banReasonLabel, offenseLabel } = await import('../lib/firewall-data.js')
  const go = readFileSync(join(root, 'internal', 'model', 'model.go'), 'utf8')
  for (const r of ['tunnel_auth', 'wrong_codes', 'knock_and_tcp']) {
    assert.ok(go.includes(`"${r}"`), `server lacks reason ${r}`)
    assert.notEqual(banReasonLabel(r), r, `no label for ${r}`)
  }
  assert.equal(banReasonLabel('something_new'), 'something_new')
  assert.equal(offenseLabel(1), 'First ban')
  assert.equal(offenseLabel(2), '2nd ban')
  assert.equal(offenseLabel(3), '3rd ban')
  assert.equal(offenseLabel(11), '11th ban')
  assert.equal(offenseLabel(22), '22nd ban')
})

test('@feature:firewall the Banned now card is admin-only and unbans through the API', () => {
  const src = readFileSync(join(here, '..', 'screens', 'firewall.js'), 'utf8')
  assert.match(src, /const bg = writable \? grid\(/)
  assert.match(src, /api\.del\(`\/api\/v1\/firewall\/bans\//)
  assert.ok(!/\bfetch\(|innerHTML|style=/.test(src))
})
