// Terminal access (ADR-0020 §4): which services a person's own SSH client can reach, the OpenSSH
// commands for them, and the named calls in lib/api.js.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  terminalUsable, terminalTargets, terminalCommand, exampleCommand, jumpSpec, shellWord, localPortFor, windowOpen,
  TERMINAL_HOURS, DEFAULT_HOURS, MAX_SSH_KEYS,
} from '../lib/terminal-data.js'
import { terminal, setCsrfToken } from '../lib/api.js'

const view = { enabled: true, allowed: true, open: true, until: '2099-01-01T00:00:00Z', login: 'usr_abc+jump', host: 'rh.example.com', port: 2222, keys: [] }
const device = {
  id: 'dev_k7q2',
  services: [{ kind: 'ssh', remote_port: 22, username: 'pi' }, { kind: 'rdp', remote_port: 3389 }, { kind: 'vnc', remote_port: 5901 }],
  extra_services: [
    { id: 'svc_nas', name: 'NAS shell', kind: 'ssh', identity: 10003, state: 'approved' },
    { id: 'svc_pc', name: 'Office PC', kind: 'rdp', identity: 10004, state: 'approved' },
    { id: 'svc_web', name: 'Router', kind: 'https', identity: 10005, state: 'approved' },
    { id: 'svc_wait', name: 'Waiting', kind: 'vnc', identity: 10006, state: 'waiting' },
  ],
}

test('@feature:passkeys shown only to admins on a server with terminal access on', () => {
  assert.equal(terminalUsable(view), true)
  assert.equal(terminalUsable({ ...view, enabled: false }), false)
  assert.equal(terminalUsable({ ...view, allowed: false }), false)
  assert.equal(terminalUsable(null), false)
  assert.deepEqual(TERMINAL_HOURS, [1, 2, 4, 8, 12])
  assert.equal(DEFAULT_HOURS, 8)
  assert.equal(MAX_SSH_KEYS, 5)
})

test('@feature:devices targets: own ssh/rdp/vnc by device ID and port, approved added non-web services by ID and identity', () => {
  const t = terminalTargets(device)
  assert.deepEqual(t.map(x => [x.key, x.target, x.port, x.extra]), [
    ['ssh', 'dev_k7q2.rh', 22, false],
    ['rdp', 'dev_k7q2.rh', 3389, false],
    ['vnc', 'dev_k7q2.rh', 5901, false],
    ['svc_nas', 'svc_nas.rh', 10003, true],
    ['svc_pc', 'svc_pc.rh', 10004, true],
  ], 'web pages and services waiting for approval are never listed')
  assert.equal(t[0].label, 'SSH')
  assert.equal(t[3].label, 'NAS shell')
  assert.deepEqual(terminalTargets({ services: [] }), [])
  assert.deepEqual(terminalTargets(null), [])
})

test('@feature:devices ssh goes through -J; -p only when the port is not 22', () => {
  const [own, , , nas] = terminalTargets(device)
  assert.deepEqual(terminalCommand(view, own, { account: 'pi' }), { command: 'ssh -J usr_abc+jump@rh.example.com:2222 pi@dev_k7q2.rh', local: '' })
  assert.equal(terminalCommand(view, nas).command, 'ssh -J usr_abc+jump@rh.example.com:2222 -p 10003 svc_nas.rh', 'no account: ssh uses the local user name')
  assert.equal(terminalCommand({ ...view, port: 22 }, own).command, 'ssh -J usr_abc+jump@rh.example.com dev_k7q2.rh')
  assert.equal(terminalCommand(view, own, { account: 'my user' }).command, "ssh -J usr_abc+jump@rh.example.com:2222 'my user'@dev_k7q2.rh")
})

test('@feature:devices rdp and vnc forward a local port through the jump login itself', () => {
  const [, rdp, vnc, , pc] = terminalTargets(device)
  assert.deepEqual(terminalCommand(view, rdp), { command: 'ssh -p 2222 -N -L 13389:dev_k7q2.rh:3389 usr_abc+jump@rh.example.com', local: 'localhost:13389' })
  assert.equal(terminalCommand(view, vnc).command, 'ssh -p 2222 -N -L 15900:dev_k7q2.rh:5901 usr_abc+jump@rh.example.com')
  assert.equal(terminalCommand(view, pc).command, 'ssh -p 2222 -N -L 10004:svc_pc.rh:10004 usr_abc+jump@rh.example.com', 'an added service listens locally on its identity')
  assert.equal(terminalCommand({ ...view, port: 22 }, rdp).command, 'ssh -N -L 13389:dev_k7q2.rh:3389 usr_abc+jump@rh.example.com')
  assert.equal(localPortFor(pc), 10004)
})

test('@feature:devices the host falls back to the console host; IPv6 is bracketed for -J', () => {
  assert.equal(jumpSpec({ ...view, host: '' }, 'console.example.com'), 'usr_abc+jump@console.example.com:2222')
  assert.equal(jumpSpec({ ...view, host: '2001:db8::1' }), 'usr_abc+jump@[2001:db8::1]:2222')
  assert.equal(exampleCommand(view), 'ssh -J usr_abc+jump@rh.example.com:2222 ACCOUNT@DEVICE_ID.rh')
})

test('@feature:devices shell words are quoted only when needed', () => {
  assert.equal(shellWord('pi'), 'pi')
  assert.equal(shellWord('a.b-c_d'), 'a.b-c_d')
  assert.equal(shellWord("o'neil"), `'o'\\''neil'`)
  assert.equal(shellWord('$(rm -rf /)'), "'$(rm -rf /)'")
})

test('@feature:passkeys the window is open only before its end', () => {
  const now = Date.parse('2026-12-22T12:00:00Z')
  assert.equal(windowOpen({ open: true, until: '2026-12-22T13:00:00Z' }, now), true)
  assert.equal(windowOpen({ open: true, until: '2026-12-22T11:00:00Z' }, now), false)
  assert.equal(windowOpen({ open: false }, now), false)
  assert.equal(windowOpen(null, now), false)
})

test('@feature:passkeys api.js terminal calls use the right methods, paths and bodies', async () => {
  const calls = []
  globalThis.fetch = async (url, init) => {
    calls.push({ url, method: init.method, body: init.body ? JSON.parse(init.body) : undefined })
    return new Response(JSON.stringify({ data: view }), { status: 200, headers: { 'Content-Type': 'application/json' } })
  }
  setCsrfToken('csrf-1')
  await terminal.get()
  await terminal.addKey('Laptop', 'ssh-ed25519 AAAA')
  await terminal.removeKey('ssk_1/x')
  await terminal.open(4)
  await terminal.close()
  assert.deepEqual(calls, [
    { url: '/api/v1/me/terminal', method: 'GET', body: undefined },
    { url: '/api/v1/me/ssh-keys', method: 'POST', body: { name: 'Laptop', public_key: 'ssh-ed25519 AAAA' } },
    { url: '/api/v1/me/ssh-keys/ssk_1%2Fx', method: 'DELETE', body: undefined },
    { url: '/api/v1/me/terminal', method: 'POST', body: { hours: 4 } },
    { url: '/api/v1/me/terminal', method: 'DELETE', body: undefined },
  ])
})
