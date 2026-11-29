// Device page "Seen from" table: pure helpers and help wiring.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { seenRows, seenNote } from '../lib/device-data.js'

const here = dirname(fileURLToPath(import.meta.url))
const registry = JSON.parse(readFileSync(join(here, '..', 'help', 'registry.json'), 'utf8'))

test('@feature:devices seen addresses are listed newest first', () => {
  const d = { seen_addrs: [
    { addr: '203.0.113.7', last_seen: '2026-11-01T10:00:00Z', enrol: true },
    { addr: '198.51.100.5', last_seen: '2026-11-03T10:00:00Z' },
    { addr: '192.0.2.9', last_seen: '2026-11-02T10:00:00Z' },
  ] }
  assert.deepEqual(seenRows(d).map(s => s.addr), ['198.51.100.5', '192.0.2.9', '203.0.113.7'])
  assert.deepEqual(seenRows({}), [])
  assert.deepEqual(seenRows(null), [])
})

test('@feature:devices seen-address notes', () => {
  const s = { addr: '203.0.113.7', enrol: true }
  assert.equal(seenNote(s, { last_ip: '203.0.113.7', online: true }), 'Enrolled from here · Connected now')
  assert.equal(seenNote(s, { last_ip: '203.0.113.7', online: false }), 'Enrolled from here · Last address')
  assert.equal(seenNote({ addr: '192.0.2.1' }, { last_ip: '203.0.113.7' }), '')
})

test('@feature:devices seen-address help exists', () => {
  for (const c of ['addr', 'first_seen', 'last_seen', 'connects', 'seen_note']) assert.ok(registry.screens.device.columns[c], `column ${c}`)
  assert.ok(registry.fields['device.seen_addrs'])
  assert.ok(registry.empty['device.seen_addrs']?.title)
})
