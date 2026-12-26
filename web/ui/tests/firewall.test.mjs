// Firewall screen (ADR-0006): pure helpers, route + help wiring, and that the screen only talks to
// the API through lib/api.js.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { ROUTES } from '../lib/routes.js'
import { localToISO, isoToLocal, ownerLabel, stateTone, sourceAddress, statusHeadline, countsNote } from '../lib/firewall-data.js'

const here = dirname(fileURLToPath(import.meta.url))
const registry = JSON.parse(readFileSync(join(here, '..', 'help', 'registry.json'), 'utf8'))

test('@feature:firewall route is gated by firewall.read and has help + a doc', () => {
  const r = ROUTES.find(x => x.path === '/firewall')
  assert.ok(r, 'route exists')
  assert.equal(r.perm, 'firewall.read')
  assert.equal(r.screen, 'firewall')
  const s = registry.screens.firewall
  assert.ok(s && s.purpose && s.how_to.length && s.roles && s.doc === '/docs/firewall')
  readFileSync(join(here, '..', '..', '..', 'docs', 'user', 'firewall.md'), 'utf8')
})

test('@feature:firewall every column, field, empty state and error code has help', () => {
  for (const c of ['label', 'cidr', 'profiles', 'owner', 'state', 'expires_at']) assert.ok(registry.screens.firewall.columns[c], `column ${c}`)
  for (const f of ['cidr', 'profiles', 'label', 'note', 'expires_at']) assert.ok(registry.fields[`firewall.${f}`], `field ${f}`)
  for (const e of ['firewall', 'firewall.off', 'device.firewall']) assert.ok(registry.empty[e]?.title, `empty ${e}`)
  for (const code of ['FIREWALL_UNAVAILABLE', 'FIREWALL_ENTRY_NOT_FOUND']) assert.ok(registry.errors[code]?.fix, `error ${code}`)
})

test('@feature:firewall expiry round-trips through datetime-local in local time', () => {
  assert.equal(localToISO(''), null)
  assert.equal(localToISO('not a date'), null)
  const iso = localToISO('2026-12-01T09:30')
  assert.equal(isoToLocal(iso), '2026-12-01T09:30')
  assert.equal(isoToLocal(''), '')
})

test('@feature:firewall owner labels and state tones', () => {
  assert.equal(ownerLabel({ device_id: 'dev_1', device_name: 'Ada laptop' }), 'Device: Ada laptop')
  assert.equal(ownerLabel({ group_id: 'grp_1', group_name: 'Ops' }), 'Group: Ops')
  assert.equal(ownerLabel({}), 'Named entry')
  assert.equal(stateTone('active'), 'success')
  assert.equal(stateTone('inactive'), 'warning')
  assert.equal(stateTone('weird'), 'neutral')
})

test('@feature:firewall blocked-source strings and status headlines', () => {
  assert.equal(sourceAddress('192.0.2.9 (3600s left)'), '192.0.2.9')
  assert.equal(sourceAddress('2001:db8::1'), '2001:db8::1')
  assert.equal(statusHeadline({ configured: false }).tone, 'neutral')
  assert.equal(statusHeadline({ configured: true, reachable: false, error: 'x' }).tone, 'danger')
  assert.equal(statusHeadline({ configured: true, reachable: true, last_push: { error: 'nft: boom' } }).tone, 'warning')
  assert.equal(statusHeadline({ configured: true, reachable: true, mode: 'enforce' }).title, 'Enforcing')
  assert.equal(statusHeadline({ configured: true, reachable: true, mode: 'monitor' }).title, 'Monitoring only')
  assert.equal(countsNote({ configured: true, reachable: true }), null)
  assert.match(countsNote({ configured: true, reachable: true, applying: true }), /being applied/)
})

test('@feature:firewall screens never call fetch or set inline styles', () => {
  for (const f of ['firewall.js', 'firewall-form.js']) {
    const src = readFileSync(join(here, '..', 'screens', f), 'utf8')
    assert.ok(!/\bfetch\(/.test(src), `${f} calls fetch`)
    assert.ok(!/innerHTML|style=/.test(src), `${f} uses innerHTML or inline style`)
  }
})

test('@feature:firewall knock durations and help', async () => {
  const { OPEN_CHOICES, openLabel } = await import('../lib/firewall-data.js')
  assert.equal(openLabel(8 * 3600), '8 h')
  assert.equal(openLabel(1800), '30 min')
  assert.equal(openLabel(0), '—')
  for (const c of OPEN_CHOICES) assert.ok(c.seconds >= 300 && c.seconds <= 86400, `choice ${c.label} within server limits`)
  for (const f of ['knock_label', 'knock_profiles', 'knock_open']) assert.ok(registry.fields[`firewall.${f}`], `field ${f}`)
  for (const e of ['firewall.knocks', 'firewall.openings']) assert.ok(registry.empty[e]?.title, `empty ${e}`)
  for (const c of ['open_seconds', 'last_used_at', 'openings', 'addr', 'opened_at']) assert.ok(registry.screens.firewall.columns[c], `column ${c}`)
  const src = readFileSync(join(here, '..', 'screens', 'knock-form.js'), 'utf8')
  assert.ok(!/\bfetch\(|innerHTML|style=/.test(src))
})

test('@feature:firewall auto-knock credentials get a badge, their own delete text and help', async () => {
  const { knockBadge, knockDeleteBody } = await import('../lib/firewall-data.js')
  assert.equal(knockBadge({ auto: false }), null)
  assert.equal(knockBadge(null), null)
  const b = knockBadge({ auto: true })
  assert.equal(b.text, 'Auto')
  assert.match(b.title, /created at enrollment/i)
  assert.match(knockDeleteBody({ auto: true }), /next time it is enrolled/)
  assert.match(knockDeleteBody({ auto: false }), /commands stop working/)
  const s = registry.screens.firewall
  assert.ok(s.how_to.some(x => x.includes('**Auto**')), 'how-to explains Auto')
  assert.ok(s.troubleshooting.some(x => /knock by itself/.test(x.problem)), 'troubleshooting for auto-knock')
  const src = readFileSync(join(here, '..', 'screens', 'firewall.js'), 'utf8')
  assert.match(src, /knockBadge\(k\)/, 'the knock grid shows the badge')
})
