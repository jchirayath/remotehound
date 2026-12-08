import { test } from 'node:test'
import assert from 'node:assert/strict'
import { ownedSummary } from '../lib/users-data.js'

test('ownedSummary names what a user created, singular and plural, and nothing when empty', () => {
  assert.equal(ownedSummary(null), '')
  assert.equal(ownedSummary({ notify_channels: 0, provisioning_codes: 0, knock_commands: 0 }), '')
  assert.equal(ownedSummary({ notify_channels: 1, provisioning_codes: 0, knock_commands: 0 }), '1 notification channel')
  assert.equal(ownedSummary({ notify_channels: 2, provisioning_codes: 1, knock_commands: 3 }), '2 notification channels, 1 provisioning code, 3 knock commands')
})
