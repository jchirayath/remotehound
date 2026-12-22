// Passkeys and step-up in the UI data layer (ADR-0009): base64url, WebAuthn option decoding,
// the STEPUP_REQUIRED → dialog → retry loop in lib/api.js, and the pure helpers.
import { test, beforeEach } from 'node:test'
import assert from 'node:assert/strict'
import { api, config, passkeys, b64url, fromB64url, creationOptions, requestOptions, setCsrfToken } from '../lib/api.js'
import { actionLabel, passkeyFailure, shouldNudge, passkeyKind, POLICIES } from '../lib/stepup-data.js'

let calls = []
let queue = []
const res = (status, body) => new Response(body === null ? null : JSON.stringify(body), {
  status, headers: { 'Content-Type': status >= 400 ? 'application/problem+json' : 'application/json' },
})
globalThis.fetch = async (url, init) => {
  calls.push({ url, init, body: init.body ? JSON.parse(init.body) : undefined })
  return queue.shift()
}
const stepupProblem = (id = 'chl_1') => res(403, {
  status: 403, code: 'STEPUP_REQUIRED', title: 'Forbidden', request_id: 'r1',
  stepup: { challenge_id: id, action: 'device.delete', public_key: { challenge: 'AAEC', rpId: 'rh.example.com', allowCredentials: [{ type: 'public-key', id: '_-8', transports: ['internal'] }], userVerification: 'required', timeout: 120000 } },
})
function setNavigator(credentials) {
  Object.defineProperty(globalThis, 'navigator', { value: { credentials }, configurable: true, writable: true })
}
beforeEach(() => { calls = []; queue = []; config.onStepUp = null; config.onUnauthorized = () => {}; setCsrfToken('csrf-1') })

test('@feature:passkeys base64url round-trips and refuses other alphabets', () => {
  const bytes = new Uint8Array([0, 1, 2, 250, 251, 252, 253, 254, 255])
  const s = b64url(bytes)
  assert.equal(s, 'AAEC-vv8_f7_')
  assert.deepEqual([...fromB64url(s)], [...bytes])
  assert.deepEqual([...fromB64url('AAE=')], [0, 1], 'padding tolerated')
  assert.equal(b64url(bytes.buffer), s, 'ArrayBuffer accepted')
  assert.equal(b64url(new Uint8Array([9, 0, 1, 2]).subarray(1)), 'AAEC', 'views respect their offset')
  assert.throws(() => fromB64url('a+b/'), TypeError)
  assert.throws(() => fromB64url(42), TypeError)
})

test('@feature:passkeys server options become WebAuthn options with buffers', () => {
  const c = creationOptions({ challenge: 'AAEC', rp: { id: 'rh.example.com', name: 'RemoteHound' }, user: { id: 'dXNyX2FkYQ', name: 'ada@example.com', displayName: 'Ada' },
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }], excludeCredentials: [{ type: 'public-key', id: '_-8' }], authenticatorSelection: { userVerification: 'required' } })
  assert.deepEqual([...c.challenge], [0, 1, 2])
  assert.equal(new TextDecoder().decode(c.user.id), 'usr_ada')
  assert.deepEqual([...c.excludeCredentials[0].id], [255, 239])
  assert.equal(c.authenticatorSelection.userVerification, 'required')
  const r = requestOptions({ challenge: 'AAEC', rpId: 'rh.example.com', allowCredentials: [{ type: 'public-key', id: '_-8' }], userVerification: 'required' })
  assert.deepEqual([...r.allowCredentials[0].id], [255, 239])
  assert.equal(r.rpId, 'rh.example.com')
})

test('@feature:passkeys STEPUP_REQUIRED opens the dialog, then the request is sent again', async () => {
  let seen = null
  config.onStepUp = async (err) => { seen = err; return 'retry' }
  queue.push(stepupProblem(), new Response(null, { status: 204 }))
  const r = await api.del('/api/v1/devices/dev_1')
  assert.equal(r.status, 204)
  assert.equal(calls.length, 2)
  assert.equal(seen.code, 'STEPUP_REQUIRED')
  assert.equal(seen.stepup.challenge_id, 'chl_1')
  assert.equal(seen.stepup.action, 'device.delete')
  assert.equal(calls[1].init.method, 'DELETE')
  assert.equal(calls[1].init.headers['X-CSRF-Token'], 'csrf-1')
})

test('@feature:passkeys canceling the dialog rejects with the step-up error', async () => {
  config.onStepUp = async () => false
  queue.push(stepupProblem())
  await assert.rejects(api.post('/api/v1/firewall/knocks', { label: 'x' }), (e) => e.code === 'STEPUP_REQUIRED' && e.stepup?.challenge_id === 'chl_1')
  assert.equal(calls.length, 1)
})

test('@feature:passkeys at most three step-up rounds, then the error surfaces', async () => {
  let rounds = 0
  config.onStepUp = async () => { rounds++; return 'retry' }
  queue.push(stepupProblem('a'), stepupProblem('b'), stepupProblem('c'), stepupProblem('d'))
  await assert.rejects(api.del('/api/v1/users/usr_1'), (e) => e.code === 'STEPUP_REQUIRED')
  assert.equal(rounds, 3)
  assert.equal(calls.length, 4)
})

test('@feature:passkeys without a dialog hook the error is thrown as is', async () => {
  queue.push(stepupProblem())
  await assert.rejects(api.del('/api/v1/users/usr_1'), (e) => e.code === 'STEPUP_REQUIRED')
})

test('@feature:passkeys other problems never carry a challenge', async () => {
  queue.push(res(403, { status: 403, code: 'STEPUP_NO_PASSKEY', stepup: { challenge_id: 'x' } }))
  await assert.rejects(api.del('/api/v1/users/usr_1'), (e) => e.code === 'STEPUP_NO_PASSKEY' && e.stepup === null)
})

test('@feature:passkeys confirm() runs navigator.credentials.get and posts the assertion', async () => {
  let asked = null
  const buf = (a) => new Uint8Array(a).buffer
  setNavigator({ get: async (o) => { asked = o; return { id: '_-8', type: 'public-key', response: { clientDataJSON: buf([1]), authenticatorData: buf([2]), signature: buf([3]), userHandle: buf([]) } } } })
  queue.push(res(200, { data: { confirmed_until: '2026-11-29T12:05:00Z' } }))
  await passkeys.confirm({ challenge_id: 'chl_9', public_key: { challenge: 'AAEC', rpId: 'rh.example.com', allowCredentials: [{ type: 'public-key', id: '_-8' }], userVerification: 'required' } })
  assert.deepEqual([...asked.publicKey.challenge], [0, 1, 2])
  assert.equal(asked.publicKey.userVerification, 'required')
  assert.equal(calls[0].url, '/api/v1/me/stepup')
  assert.deepEqual(calls[0].body, { challenge_id: 'chl_9', credential: { id: '_-8', type: 'public-key', response: { client_data_json: 'AQ', authenticator_data: 'Ag', signature: 'Aw', user_handle: '' } } })
})

test('@feature:passkeys a failed confirmation never opens another prompt from inside itself', async () => {
  let rounds = 0
  config.onStepUp = async () => { rounds++; return 'retry' }
  setNavigator({ get: async () => ({ id: 'x', type: 'public-key', response: { clientDataJSON: new ArrayBuffer(1), authenticatorData: new ArrayBuffer(1), signature: new ArrayBuffer(1), userHandle: null } }) })
  queue.push(stepupProblem())
  await assert.rejects(passkeys.confirm({ challenge_id: 'c', public_key: { challenge: 'AA' } }), (e) => e.code === 'STEPUP_REQUIRED')
  assert.equal(rounds, 0)
})

test('@feature:passkeys register() runs options → create → save', async () => {
  const buf = (a) => new Uint8Array(a).buffer
  let made = null
  setNavigator({ create: async (o) => { made = o; return { id: 'Y3JlZA', type: 'public-key', response: { clientDataJSON: buf([7]), attestationObject: buf([8]), getTransports: () => ['internal', 'hybrid'] } } } })
  queue.push(res(200, { data: { challenge_id: 'chl_r', public_key: { challenge: 'AAEC', rp: { id: 'rh.example.com', name: 'RemoteHound' }, user: { id: 'dXNy', name: 'ada@example.com', displayName: 'Ada' }, pubKeyCredParams: [], excludeCredentials: [] } } }))
  queue.push(res(201, { data: { id: 'pk_1', name: 'Work laptop' } }))
  const r = await passkeys.register('Work laptop')
  assert.equal(r.data.id, 'pk_1')
  assert.equal(calls[0].url, '/api/v1/me/passkeys/options')
  assert.deepEqual([...made.publicKey.challenge], [0, 1, 2])
  assert.deepEqual(calls[1].body, { challenge_id: 'chl_r', name: 'Work laptop', credential: { id: 'Y3JlZA', type: 'public-key', response: { client_data_json: 'Bw', attestation_object: 'CA', transports: ['internal', 'hybrid'] } } })
})

test('@feature:passkeys helpers: labels, failures, nudge, kinds, policies', () => {
  const actions = [{ id: 'device.delete', label: 'Delete a device' }]
  assert.equal(actionLabel('device.delete', actions), 'Delete a device')
  assert.equal(actionLabel('unknown', actions), 'This action')
  assert.equal(actionLabel('settings.stepup_required', actions), 'Require passkeys for everyone')
  assert.match(passkeyFailure({ name: 'NotAllowedError' }).title, /closed/)
  assert.match(passkeyFailure({ name: 'SecurityError' }).detail, /public URL/)
  assert.match(passkeyFailure({ name: 'InvalidStateError' }).title, /already registered/)
  assert.equal(passkeyFailure({ name: 'ApiError', title: 'Bad', detail: 'd' }).title, 'Bad')
  assert.equal(shouldNudge({ stepup: { need: 'nudge' } }), true)
  assert.equal(shouldNudge({ stepup: { need: 'assertion' } }), false)
  assert.equal(shouldNudge(null), false)
  assert.equal(passkeyKind({ transports: ['internal'], backed_up: true }), 'This device · synced')
  assert.equal(passkeyKind({ transports: ['usb', 'nfc'] }), 'Security key')
  assert.equal(passkeyKind({ transports: [] }), 'Passkey')
  assert.deepEqual(POLICIES.map(p => p.value), ['off', 'admins', 'required'])
  assert.equal(passkeys.supported(), false, 'no PublicKeyCredential in Node')
})

test('what one confirmation covers', async () => {
  const { coverage } = await import('../lib/stepup-data.js')
  assert.match(coverage('device.public_link_create'), /this one action only/)
  assert.match(coverage('user.terminal_open'), /this one action only/)
  assert.match(coverage('device.delete'), /5 minutes/)
})
