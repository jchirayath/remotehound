// @kind:unit
// @feature:devices
import test from 'node:test'
import assert from 'node:assert/strict'
import { mayReinstall, reinstallSteps } from '../lib/reinstall-data.js'

test('offered only for active script devices on macOS and Linux', () => {
  const d = { status: 'active', transport: 'ssh-r', os: 'linux' }
  assert.equal(mayReinstall(d), true)
  assert.equal(mayReinstall({ ...d, os: 'macos' }), true)
  for (const no of [{ os: 'windows' }, { status: 'disabled' }, { transport: 'ssh-manual' }, { transport: 'ssh-attended' }]) {
    assert.equal(mayReinstall({ ...d, ...no }), false, JSON.stringify(no))
  }
})

test('says which account runs the command', () => {
  const at = '2026-12-20T18:00:00Z'
  assert.match(reinstallSteps({ expires_at: at }).body, /sudo/)
  assert.match(reinstallSteps({ expires_at: at, user: 'ada' }).body, /as ada, without sudo/)
})
