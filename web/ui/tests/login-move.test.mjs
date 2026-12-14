// @kind:unit
// @feature:devices
import test from 'node:test'
import assert from 'node:assert/strict'
import { enrolledNote, enrolledTwice, loginText, moveOffers, movedSummary } from '../lib/login-move-data.js'

test('only a machine that looks enrolled twice asks for logins to move', () => {
  assert.equal(enrolledTwice({ identity_warnings: [{ code: 'DUPLICATE_HOST' }] }), true)
  assert.equal(enrolledTwice({ identity_warnings: [{ code: 'DUPLICATE_SERIAL' }] }), true)
  assert.equal(enrolledTwice({ identity_warnings: [{ code: 'NAME_OS_MISMATCH' }] }), false)
  assert.equal(enrolledTwice({}), false)
  assert.equal(enrolledTwice(null), false)
})

test('an entry is offered only when a login can move, at most three', () => {
  const ok = { logins: [{ stays: 'HAS_LOGIN' }, {}] }
  assert.deepEqual(moveOffers([{ logins: [{ stays: 'NO_SERVICE' }] }, ok, { logins: [] }]), [ok])
  assert.equal(moveOffers([ok, ok, ok, ok]).length, 3)
  assert.deepEqual(moveOffers(undefined), [])
})

test('a login says whose it is and why it stays', () => {
  assert.equal(loginText({ service: 'ssh', scope: 'personal', username: 'ada' }), 'SSH · ada (your own)')
  assert.equal(loginText({ service: 'rdp', scope: 'shared', username: '' }), 'RDP · no username (shared by everyone)')
  assert.match(loginText({ service: 'ssh', scope: 'shared', username: 'svc', stays: 'HAS_LOGIN' }), /already has a login$/)
  assert.match(loginText({ service: 'ssh', scope: 'shared', username: 'svc', stays: 'SOMETHING_NEW' }), /: cannot move$/)
})

test('the dialog warns when someone else enrolled the new entry', () => {
  assert.equal(enrolledNote({ new_enrolled_by_you: true }), '')
  assert.match(enrolledNote({ new_enrolled_by: 'bob@example.com' }), /^bob@example\.com enrolled the new entry/)
  assert.match(enrolledNote({}), /^You did not enroll/)
})

test('the result names the count and the old entry', () => {
  assert.equal(movedSummary({ from_device_name: 'box-old', moved: [{}] }), 'Moved 1 login from box-old')
  assert.equal(movedSummary({ from_device_name: 'box-old', moved: [{}, {}] }), 'Moved 2 logins from box-old')
})
