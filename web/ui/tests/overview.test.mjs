import { test } from 'node:test'
import assert from 'node:assert/strict'
import { checklistDone, checklistSteps, showChecklist } from '../lib/overview-data.js'

const STEPS = [
  { id: 'integration' }, { id: 'enroll' }, { id: 'connect' },
  { id: 'passkey', admin: true }, { id: 'email', admin: true }, { id: 'team', admin: true },
]

test('checklistDone reads each step from the overview and the signed-in person', () => {
  assert.deepEqual(checklistDone({}, {}), { integration: false, group: false, enroll: false, connect: false, passkey: false, email: false, team: false })
  const d = checklistDone({ guacamole: 'ok', devices_total: 0, enrollments_open: 1, sessions_24h: 2, users_total: 2, groups_total: 1 },
    { step_up: { passkeys: 1 }, notifications: { configured: true } })
  assert.deepEqual(d, { integration: true, group: true, enroll: true, connect: true, passkey: true, email: true, team: true })
  assert.equal(checklistDone({ users_total: 1 }, {}).team, false)
})

test('checklistSteps shows admin steps to admins only, and the team step only when users were counted', () => {
  assert.deepEqual(checklistSteps(STEPS, {}, { role: 'operator' }).map(s => s.id), ['integration', 'enroll', 'connect'])
  assert.deepEqual(checklistSteps(STEPS, { users_total: 1 }, { role: 'admin' }).map(s => s.id), STEPS.map(s => s.id))
  assert.deepEqual(checklistSteps(STEPS, {}, { role: 'admin' }).map(s => s.id), ['integration', 'enroll', 'connect', 'passkey', 'email'])
})

test('showChecklist stays until every visible step is done or it is hidden', () => {
  const steps = STEPS.slice(0, 3)
  assert.equal(showChecklist(steps, { integration: true, enroll: true, connect: false }, false), true)
  assert.equal(showChecklist(steps, { integration: true, enroll: true, connect: true }, false), false)
  assert.equal(showChecklist(steps, {}, true), false)
  assert.equal(showChecklist([], {}, false), false)
})
