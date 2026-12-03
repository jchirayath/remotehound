// SSH sign-in with a passkey (ADR-0012): which login Connect SSH uses and asks for, the 24-hour rule,
// the command for the machine, and opening the session only after the passkey prompt.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  connectPlan, connectBody, mayUsePasskey, passkeyReady, loginCommand, accountProblem, suggestedAccount, clientTooOld, whoLabel, STATES, SETTLED_MS,
} from '../lib/passkey-login-data.js'

const ui = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (...p) => readFileSync(join(ui, ...p), 'utf8')
const NOW = Date.parse('2026-12-03T12:00:00Z')
const OLD = { created_at: '2026-12-01T12:00:00Z', usable: true }
const NEW = { created_at: '2026-12-03T11:00:00Z', usable: true }
const admin = (a) => a === 'device.passkey_login'
const operator = () => false
const dev = (o = {}) => ({ os: 'linux', passkey_login: { supported: true, state: 'on', account: 'ada', who: 'admins', ...o } })
const plan = (o) => connectPlan({ kind: 'ssh', device: dev(), mine: undefined, passkeys: [OLD], isAllowed: admin, now: NOW, ...o })

test('@feature:passkeys Connect SSH uses the passkey when it applies, and asks for exactly that', () => {
  assert.deepEqual(plan({}), { login: 'passkey', account: 'ada', other: 'password', body: { service: 'ssh', login: 'passkey' } })
  // your own saved login comes first; the passkey is the other way
  assert.deepEqual(plan({ mine: { username: 'me' } }), { login: 'own', account: 'ada', other: 'passkey', body: { service: 'ssh', login: 'password' } })
  assert.deepEqual(connectBody('passkey'), { service: 'ssh', login: 'passkey' })
  assert.deepEqual(connectBody('password'), { service: 'ssh', login: 'password' })
})

test('@feature:passkeys Connect SSH does not offer a passkey that would be refused', () => {
  const password = { login: 'password', account: 'ada', other: '', body: { service: 'ssh', login: 'password' } }
  assert.deepEqual(plan({ passkeys: [] }), password)
  assert.deepEqual(plan({ passkeys: null }), password, 'the list could not be loaded')
  assert.deepEqual(plan({ passkeys: [NEW] }), password, 'added less than 24 hours ago')
  assert.deepEqual(plan({ passkeys: [{ ...OLD, usable: false }] }), password, 'made for another address')
  assert.deepEqual(plan({ isAllowed: operator }), password, 'admins only')
  assert.equal(plan({ isAllowed: operator, device: dev({ who: 'operators' }) }).login, 'passkey')
})

test('@feature:passkeys every other connection is sent as before', () => {
  for (const state of ['off', 'waiting']) assert.deepEqual(plan({ device: dev({ state }) }), { login: 'password', account: '', other: '', body: { service: 'ssh' } }, state)
  assert.deepEqual(plan({ device: {} }).body, { service: 'ssh' })
  for (const kind of ['rdp', 'vnc']) assert.deepEqual(plan({ kind }), { login: 'password', account: '', other: '', body: { service: kind } })
})

test('@feature:passkeys the 24-hour rule: ready, none, or when the first passkey is old enough', () => {
  assert.equal(passkeyReady([NEW, OLD], NOW), 'ready')
  assert.equal(passkeyReady([], NOW), 'none')
  assert.equal(passkeyReady(null, NOW), 'none')
  assert.equal(passkeyReady([{ created_at: 'x', usable: true }], NOW), 'none')
  assert.equal(passkeyReady([NEW], NOW).toISOString(), '2026-12-04T11:00:00.000Z')
  assert.equal(passkeyReady([NEW], Date.parse(NEW.created_at) + SETTLED_MS), 'ready')
})

test('@feature:passkeys who may use it', () => {
  assert.equal(mayUsePasskey(dev(), admin), true)
  assert.equal(mayUsePasskey(dev(), operator), false)
  assert.equal(mayUsePasskey(dev({ who: 'operators' }), operator), true)
  assert.equal(mayUsePasskey(dev({ who: 'off' }), admin), false)
  assert.equal(mayUsePasskey(dev({ state: 'waiting' }), admin), false)
  assert.equal(mayUsePasskey(undefined, admin), false)
  assert.equal(whoLabel('admins'), 'Admins only')
  assert.match(whoLabel('operators'), /operators/)
  assert.equal(whoLabel('off'), 'Nobody')
  assert.deepEqual(Object.keys(STATES), ['off', 'waiting', 'on'])
})

test('@feature:passkeys the command for the machine never carries anything but a plain account name', () => {
  assert.equal(loginCommand('linux', 'enable', 'ada'), 'sudo sh /etc/remotehound/remotehound-login enable ada')
  assert.equal(loginCommand('macos', 'enable', 'ada'), 'sudo sh "/Library/Application Support/RemoteHound/remotehound-login" enable ada')
  assert.equal(loginCommand('linux', 'enable'), 'sudo sh /etc/remotehound/remotehound-login enable ACCOUNT')
  assert.equal(loginCommand('linux', 'disable', 'ada'), 'sudo sh /etc/remotehound/remotehound-login disable')
  for (const v of ['ada', 'a.b-c_1', '_svc', '']) assert.equal(accountProblem(v), '', v)
  for (const v of ['root', 'a b', 'ada;reboot', '$(id)', '-x', '1ada', 'a'.repeat(33), 'DOMAIN\\ada']) assert.ok(accountProblem(v), v)
  assert.equal(suggestedAccount({ console_user: 'ada', services: [] }), 'ada')
  assert.equal(suggestedAccount({ console_user: 'root', services: [{ kind: 'ssh', username: 'bob' }] }), 'bob')
  assert.equal(suggestedAccount({ console_user: '$(id)', services: [{ kind: 'ssh', username: 'root' }] }), '')
  assert.equal(suggestedAccount({}), '')
  for (const v of ['5', '', undefined]) assert.equal(clientTooOld({ client_version: v }), true, String(v))
  for (const v of ['6', '7']) assert.equal(clientTooOld({ client_version: v }), false, v)
})

test('@feature:passkeys the card: help for every row, busy buttons, error with request ID, admin actions only', () => {
  const registry = JSON.parse(read('help', 'registry.json'))
  for (const k of ['login', 'state', 'account', 'enable_account', 'who', 'ca']) assert.ok(registry.fields[`device.passkey_${k}`], k)
  const card = read('screens', 'device-passkey.js')
  assert.match(card, /can\('device\.passkey_login'\)/)
  assert.match(card, /formError\(err\)/)
  assert.match(card, /confirmDialog\(/)
  assert.doesNotMatch(card, /fetch\(/)
  const docs = readFileSync(join(ui, '..', '..', 'docs', 'user', 'devices.md'), 'utf8')
  assert.match(docs, /at least 24 hours ago/)
  assert.match(docs, /Wait a minute/)
  assert.match(docs, /clock/)
})

test('@feature:passkeys the tab opens only after the passkey prompt', () => {
  const src = read('lib', 'connect.js')
  assert.match(src, /compact \|\| o\.askFirst \? null : blankTab\(\)/)
  assert.ok(src.indexOf('await request()') < src.indexOf('if (o.askFirst && !compact)'))
  assert.match(read('screens', 'device-detail.js'), /askFirst: body\.login === 'passkey'/)
})
