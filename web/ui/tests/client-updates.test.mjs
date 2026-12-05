// Signed client updates (ADR-0013): states, kinds and setting values match the server, a private key
// never leaves the browser, and help exists for every field.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { UPDATE_STATES, KIND_LABELS, updateState, stateSummary, sortDevices, readSigned, publicKeyProblem } from '../lib/client-updates-data.js'

const here = dirname(fileURLToPath(import.meta.url))
const root = join(here, '..', '..', '..')
const read = (...p) => readFileSync(join(root, ...p), 'utf8')
const registry = JSON.parse(read('web', 'ui', 'help', 'registry.json'))
const PRIVATE = ['-----BEGIN OPENSSH', 'PRIVATE KEY-----\nAAAA\n'].join(' ')

test('@feature:settings client update states, kinds and choices match the server', () => {
  const states = [...read('internal', 'clientupdate', 'clientupdate.go').matchAll(/^\t\w+\s+State = "(\w+)"/gm)].map(m => m[1])
  assert.deepEqual(states.sort(), Object.keys(UPDATE_STATES).sort())
  const kinds = read('internal', 'clientsign', 'clientsign.go').match(/Kinds = \[\]string\{(.*)\}/)[1].match(/\w+/g)
  assert.deepEqual(kinds.sort(), Object.keys(KIND_LABELS).sort())
  const go = read('internal', 'model', 'model.go')
  const screen = read('web', 'ui', 'screens', 'settings.js')
  for (const v of ['releases', 'urgent', 'all', 'project', 'own']) {
    assert.match(go, new RegExp(`Client(Kinds|Signer)\\w+\\s+= "${v}"`))
    assert.ok(screen.includes(`value: '${v}'`), v)
  }
})

test('@feature:settings the device summary starts with what needs something', () => {
  assert.equal(stateSummary({ current: 3, ready: 2, no_key: 1 }), '2 updates ready, 1 no key, 3 up to date')
  assert.equal(stateSummary({ ready: 1, old_client: 1 }), '1 update ready, 1 needs a visit')
  assert.equal(stateSummary({ old_client: 3 }), '3 need a visit')
  assert.equal(stateSummary({}), '')
  assert.deepEqual(sortDevices([{ state: 'current' }, { state: 'new-state' }, { state: 'ready' }]).map(d => d.state), ['ready', 'current', 'new-state'])
  assert.equal(updateState('new-state').label, 'new-state')
})

test('@feature:settings the wrong file or key is refused before it is sent', () => {
  assert.ok(readSigned('{"format":"remotehound-client-signed v1","manifest":"x"}').body)
  assert.match(readSigned(PRIVATE).error, /private key/)
  for (const bad of ['', 'null', '[]', '{"format":"other"}', 'ssh-rsa AAAA', ' '.repeat(2 * 1024 * 1024 + 1)]) assert.ok(readSigned(bad).error, bad.slice(0, 20))
  assert.equal(publicKeyProblem('ssh-rsa AAAAB3 ada@example.com\n'), '')
  assert.match(publicKeyProblem(PRIVATE), /private key/)
  for (const bad of ['', 'ssh-ed25519 AAAA', 'ssh-rsa AAAA\nssh-rsa BBBB']) assert.ok(publicKeyProblem(bad), bad)
})

test('@feature:settings client update help exists and the card only uses lib/api.js', () => {
  for (const f of ['client_updates_offer', 'client_updates_kinds', 'client_updates_signer', 'client_update_keys', 'client_update_spare', 'client_update_key']) assert.ok(registry.fields[`settings.${f}`], f)
  assert.ok(registry.empty['settings.client_versions']?.title)
  assert.ok(!/\bfetch\(|innerHTML|style=/.test(read('web', 'ui', 'screens', 'client-updates-form.js')))
  const doc = read('docs', 'user', 'settings.md')
  for (const s of Object.values(UPDATE_STATES)) assert.ok(doc.includes(`| ${s.label} |`), s.label)
})
