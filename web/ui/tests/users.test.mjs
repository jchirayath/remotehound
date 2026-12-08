import { test } from 'node:test'
import assert from 'node:assert/strict'
import { ownedSummary, sharedEmailNote } from '../lib/users-data.js'

test('ownedSummary names what a user created, singular and plural, and nothing when empty', () => {
  assert.equal(ownedSummary(null), '')
  assert.equal(ownedSummary({ notify_channels: 0, provisioning_codes: 0, knock_commands: 0 }), '')
  assert.equal(ownedSummary({ notify_channels: 1, provisioning_codes: 0, knock_commands: 0 }), '1 notification channel')
  assert.equal(ownedSummary({ notify_channels: 2, provisioning_codes: 1, knock_commands: 3 }), '2 notification channels, 1 provisioning code, 3 knock commands')
})

test('sharedEmailNote explains what is kept because another user has the same e-mail', () => {
  assert.equal(sharedEmailNote(null), '')
  assert.equal(sharedEmailNote({ shared_email: 0 }), '')
  assert.match(sharedEmailNote({ shared_email: 1 }), /^1 more was made .* so it is kept\./)
  assert.match(sharedEmailNote({ shared_email: 3 }), /^3 more were made .* so they are kept\./)
})
