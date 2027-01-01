// Automatic client updates (ADR-0023): phases and device states match the server, the status line
// says where a rollout stands, Pause and Resume show only when they apply, and the settings, help
// and user guide cover every field.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { PHASES, DEVICE_STATES, phaseLine, countsLine, actionsFor, visibleRollouts, normalizeCanaries, deviceState, sortRolloutDevices } from '../lib/client-rollout-data.js'

const here = dirname(fileURLToPath(import.meta.url))
const root = join(here, '..', '..', '..')
const read = (...p) => readFileSync(join(root, ...p), 'utf8')
const registry = JSON.parse(read('web', 'ui', 'help', 'registry.json'))

test('@feature:settings rollout phases and device states match the server', () => {
  const go = read('internal', 'model', 'model.go')
  const consts = (prefix) => [...go.matchAll(new RegExp(`^\\t${prefix}\\w*\\s+= "(\\w+)"`, 'gm'))].map(m => m[1])
  assert.deepEqual(consts('Rollout(?:Canary|Soak|Batches|Done|Ended)').sort(), Object.keys(PHASES).sort())
  const states = consts('Rollout(?:Updating|Updated|Failed|Skipped)')
  assert.deepEqual([...states, 'waiting'].sort(), Object.keys(DEVICE_STATES).sort())
  assert.match(read('internal', 'rollout', 'status.go'), /"waiting"/, 'the status adds waiting')
})

test('@feature:settings the status line says where a rollout stands', () => {
  assert.deepEqual(phaseLine({ phase: 'canary', waiting_for: '' }).label, 'Canaries')
  assert.match(phaseLine({ phase: 'canary', waiting_for: 'a canary: none of the canary devices takes client v17' }).detail, /^Waiting for a canary/)
  const soak = phaseLine({ phase: 'soak', soak_until: '2027-01-01T09:00:00Z' })
  assert.equal(soak.label, 'Soaking')
  assert.equal(soak.until, '2027-01-01T09:00:00Z')
  assert.equal(phaseLine({ phase: 'batches', batch: 2, batches: 5 }).label, 'Batch 2 of 5')
  assert.equal(phaseLine({ phase: 'batches', batch: 3, batches: 2 }).label, 'Batch 3 of 3', 'never "3 of 2"')
  const paused = phaseLine({ phase: 'batches', paused: true, paused_by: 'system', paused_reason: 'the update to client v17 failed on box-a' })
  assert.equal(paused.label, 'Paused')
  assert.equal(paused.tone, 'warning')
  assert.match(paused.detail, /failed on box-a\.$/)
  assert.equal(phaseLine({ phase: 'soak', paused: true, paused_by: 'a@example.com', paused_reason: 'paused by a@example.com' }).detail, 'Paused by a@example.com.')
  assert.equal(phaseLine({ phase: 'done' }).tone, 'success')
  assert.equal(phaseLine({ phase: 'ended', end_reason: 'client v18 replaced it' }).detail, 'Client v18 replaced it.')
  assert.equal(phaseLine({ phase: 'ended', paused: true, paused_by: 'system', paused_reason: 'x' }).label, 'Ended', 'an ended rollout keeps its pause but shows as ended')
  assert.deepEqual(actionsFor({ phase: 'ended', paused: true }), [])
  assert.equal(countsLine({ done: 2, updating: 1, waiting: 3, skipped: 1 }), '2 updated, 1 updating, 3 waiting, 1 skipped, 0 failed')
})

test('@feature:settings Pause and Resume show only when they apply', () => {
  assert.deepEqual(actionsFor({ phase: 'canary' }), ['pause'])
  assert.deepEqual(actionsFor({ phase: 'batches', paused: true }), ['resume'])
  assert.deepEqual(actionsFor({ phase: 'done' }), [])
  assert.deepEqual(actionsFor({ phase: 'ended', paused: true }), [])
  assert.deepEqual(visibleRollouts([{ id: 'a', phase: 'ended' }, { id: 'b', phase: 'soak' }]).map(r => r.id), ['b'])
  assert.deepEqual(visibleRollouts([{ id: 'a', phase: 'ended' }, { id: 'c', phase: 'ended' }]).map(r => r.id), ['a'], 'the newest ended one')
  assert.deepEqual(visibleRollouts(undefined), [])
})

test('@feature:settings canaries are compared as the server stores them; problems sort first', () => {
  assert.deepEqual(normalizeCanaries(['dev_b', ' dev_a', 'dev_b', '']), ['dev_a', 'dev_b'])
  assert.deepEqual(sortRolloutDevices([{ state: 'done', name: 'b' }, { state: 'failed', name: 'z' }, { state: 'done', name: 'a' }]).map(d => d.name), ['z', 'a', 'b'])
  assert.equal(deviceState('new').label, 'new')
})

test('@feature:settings every automatic update field has help, a guide entry, and goes through the API', () => {
  const screen = read('web', 'ui', 'screens', 'settings.js')
  const panel = read('web', 'ui', 'screens', 'client-rollout.js')
  const guide = read('docs', 'user', 'settings.md')
  for (const k of ['client_updates_auto', 'client_updates_soak_hours', 'client_updates_batch']) {
    assert.ok(screen.includes(`k: '${k}'`), k)
    assert.ok(registry.fields[`settings.${k}`], `help for ${k}`)
  }
  assert.ok(registry.fields['settings.client_updates_canaries'])
  assert.ok(registry.empty['settings.client_rollouts'])
  assert.match(panel, /o\.fields\.client_updates_canaries = /, 'saved through the Settings save bar')
  assert.doesNotMatch(panel, /\bfetch\(/, 'only lib/api.js calls fetch')
  assert.match(panel, /\/api\/v1\/client-updates\/rollouts\/\$\{encodeURIComponent\(ro\.id\)\}\/\$\{what\}/)
  for (const s of ['Update clients automatically', 'Canary devices', 'Pause rollout', 'Resume rollout', 'soak']) assert.ok(guide.includes(s), s)
  // The server's bounds are the form's.
  const go = read('internal', 'model', 'model.go')
  assert.match(go, /ClientSoakMax\s+= 168/)
  assert.match(go, /ClientBatchMax\s+= 50/)
  assert.match(screen, /k: 'client_updates_soak_hours'.*min: 1, max: 168/)
  assert.match(screen, /k: 'client_updates_batch'.*min: 1, max: 50/)
})
