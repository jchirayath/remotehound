// @feature:passkeys
// ADR-0021 5c: the key pair made in the browser for a terminal-access certificate.
import test from 'node:test'
import assert from 'node:assert/strict'
import { publicLine, privateKeyFile, newJumpKey, keyFileNames, agentCommand } from '../lib/ssh-cert-data.js'

const bytes = (s) => Uint8Array.from(atob(s), c => c.charCodeAt(0))
function readStr(b, i) {
  const n = (b[i] << 24 | b[i + 1] << 16 | b[i + 2] << 8 | b[i + 3]) >>> 0
  return [b.slice(i + 4, i + 4 + n), i + 4 + n]
}
const text = (b) => new TextDecoder().decode(b)

test('public line is string("ssh-ed25519") string(pub)', () => {
  const pub = new Uint8Array(32).fill(7)
  const line = publicLine(pub, 'rh')
  const [alg, blob, comment] = line.split(' ')
  assert.equal(alg, 'ssh-ed25519')
  assert.equal(comment, 'rh')
  const b = bytes(blob)
  const [name, i] = readStr(b, 0)
  const [key, end] = readStr(b, i)
  assert.equal(text(name), 'ssh-ed25519')
  assert.deepEqual(key, pub)
  assert.equal(end, b.length)
  assert.throws(() => publicLine(new Uint8Array(31)))
})

test('private key file is unencrypted openssh-key-v1 holding seed and public key', () => {
  const seed = new Uint8Array(32).fill(1)
  const pub = new Uint8Array(32).fill(2)
  const pem = privateKeyFile(seed, pub, 'rh-test', 0x01020304)
  assert.match(pem, /^-----BEGIN OPENSSH PRIVATE KEY-----\n/)
  assert.match(pem, /\n-----END OPENSSH PRIVATE KEY-----\n$/)
  const lines = pem.trim().split('\n').slice(1, -1)
  assert.ok(lines.every(l => l.length <= 70))
  const b = bytes(lines.join(''))
  const magic = 'openssh-key-v1\0'
  assert.equal(text(b.slice(0, magic.length)), magic)
  let i = magic.length, v
  ;[v, i] = readStr(b, i); assert.equal(text(v), 'none') // cipher
  ;[v, i] = readStr(b, i); assert.equal(text(v), 'none') // kdf
  ;[v, i] = readStr(b, i); assert.equal(v.length, 0) // kdf options
  assert.equal((b[i] << 24 | b[i + 1] << 16 | b[i + 2] << 8 | b[i + 3]) >>> 0, 1); i += 4
  ;[, i] = readStr(b, i) // public blob
  const [priv, end] = readStr(b, i)
  assert.equal(end, b.length)
  assert.equal(priv.length % 8, 0)
  assert.deepEqual([...priv.slice(0, 8)], [1, 2, 3, 4, 1, 2, 3, 4])
  let j = 8
  ;[v, j] = readStr(priv, j); assert.equal(text(v), 'ssh-ed25519')
  ;[v, j] = readStr(priv, j); assert.deepEqual(v, pub)
  ;[v, j] = readStr(priv, j); assert.deepEqual(v, Uint8Array.from([...seed, ...pub]))
  ;[v, j] = readStr(priv, j); assert.equal(text(v), 'rh-test')
  assert.deepEqual([...priv.slice(j)], [...priv.slice(j)].map((_, k) => k + 1))
})

test('newJumpKey makes a matching pair with WebCrypto', async () => {
  const k = await newJumpKey('rh')
  assert.match(k.publicLine, /^ssh-ed25519 [A-Za-z0-9+/=]+ rh$/)
  const pubB64 = k.publicLine.split(' ')[1]
  // The private file carries the same public blob.
  const body = bytes(k.privateKey.trim().split('\n').slice(1, -1).join(''))
  let i = 'openssh-key-v1\0'.length
  for (let n = 0; n < 3; n++) [, i] = readStr(body, i)
  const [blob] = readStr(body, i + 4)
  assert.equal(btoa(String.fromCharCode(...blob)), pubB64)
})

test('newJumpKey explains a browser without ed25519', async () => {
  const subtle = { generateKey: async () => { throw new Error('NotSupportedError') } }
  await assert.rejects(newJumpKey('rh', subtle), /cannot make ed25519 keys/)
  await assert.rejects(newJumpKey('rh', null), /WebCrypto/)
})

test('file names and the ssh-add command', () => {
  const n = keyFileNames('rh.example.com', '2026-12-22T18:05:00Z')
  assert.deepEqual(n, { key: 'rh-rh.example.com-20261222-1805', cert: 'rh-rh.example.com-20261222-1805-cert.pub' })
  assert.equal(keyFileNames('a b/c', 'x').key, 'rh-a-b-c-key')
  const cmd = agentCommand(n, '2026-12-22T18:05:00Z', Date.parse('2026-12-22T17:05:00Z'))
  assert.equal(cmd, 'chmod 600 ~/Downloads/rh-rh.example.com-20261222-1805 && ssh-add -t 3600 ~/Downloads/rh-rh.example.com-20261222-1805 && rm ~/Downloads/rh-rh.example.com-20261222-1805 ~/Downloads/rh-rh.example.com-20261222-1805-cert.pub')
  assert.match(agentCommand(n, '2026-12-22T18:05:00Z', Date.parse('2026-12-23T00:00:00Z')), /-t 60 /)
})
