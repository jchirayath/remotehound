// E-mail notification preferences (ADR-0008): categories match the server, labels and help exist.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { NOTIFY_CATEGORIES, NOTIFY_LABELS, toggledOff } from '../lib/notify-data.js'

const here = dirname(fileURLToPath(import.meta.url))
const root = join(here, '..', '..', '..')
const registry = JSON.parse(readFileSync(join(here, '..', 'help', 'registry.json'), 'utf8'))

test('@feature:notifications categories match the server and every one has a label', () => {
  const go = readFileSync(join(root, 'internal', 'notify', 'notify.go'), 'utf8')
  for (const c of NOTIFY_CATEGORIES) {
    assert.ok(go.includes(`= "${c}"`), `server lacks category ${c}`)
    assert.ok(NOTIFY_LABELS[c], `no label for ${c}`)
  }
})

test('@feature:notifications toggling keeps a clean, ordered opt-out list', () => {
  assert.deepEqual(toggledOff([], 'security', false), ['security'])
  assert.deepEqual(toggledOff(['security', 'devices'], 'firewall', false), ['devices', 'firewall', 'security'])
  assert.deepEqual(toggledOff(['security'], 'security', true), [])
  assert.deepEqual(toggledOff(['bogus'], 'devices', true), [])
})

test('@feature:notifications help and docs exist', () => {
  assert.ok(registry.fields['profile.notifications'])
  assert.ok(registry.errors.NOTIFICATIONS_UNAVAILABLE?.fix)
  for (const d of ['profile.md', 'settings.md']) assert.match(readFileSync(join(root, 'docs', 'user', d), 'utf8'), /E-mail notifications/)
})

test('@feature:notifications every server category can be chosen in the UI', () => {
  const go = readFileSync(join(root, 'internal', 'notify', 'notify.go'), 'utf8')
  const consts = Object.fromEntries([...go.matchAll(/^\s*(Cat\w+)\s*=\s*"([a-z_]+)"/gm)].map(m => [m[1], m[2]]))
  const list = go.match(/var Categories = \[\]string\{([^}]*)\}/)[1].split(',').map(s => consts[s.trim()])
  assert.ok(list.includes('accounts'), 'server lacks the accounts category')
  for (const c of list) assert.ok(NOTIFY_CATEGORIES.includes(c), `UI lacks category ${c}`)
  assert.doesNotMatch(NOTIFY_LABELS.accounts, /e-mail/, 'new text spells "email"')
})
