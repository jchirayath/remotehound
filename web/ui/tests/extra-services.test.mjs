// Services added on the device (ADR-0020): states, targets, the command for the machine, which
// approvals ask for a passkey, and the Connect bar's entries (approved added services only).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  stateOf, targetLabel, approveNeedsPasskey, servicesCommand, canAddOnDevice, clientTooOld, minClient, MIN_WINDOWS_CLIENT, countByState, connectEntries, labelFor, MAX_EXTRA,
  isWeb, webOff, MIN_WEB_CLIENT, certState,
} from '../lib/extra-services-data.js'

const local = { id: 'svc_a', name: 'SSH on port 2222', kind: 'ssh', identity: 10000, target_host: 'localhost', target_port: 2222, local: true, state: 'approved', forwarded: true }
const lan = { id: 'svc_b', name: 'NAS', kind: 'rdp', identity: 10001, target_host: '192.168.1.20', target_port: 3389, local: false, state: 'waiting', forwarded: false }
const gone = { id: 'svc_c', name: 'Printer', kind: 'vnc', identity: 10002, target_host: 'printer.lan', target_port: 5900, local: false, state: 'refused' }
const device = { os: 'linux', transport: 'ssh-r', install_scope: 'system', client_version: '13',
  services: [{ kind: 'rdp', remote_port: 3389, forwarded: true }], extra_services: [local, lan, gone] }

test('@feature:devices states and targets read plainly', () => {
  assert.equal(stateOf('waiting').label, 'Waiting for approval')
  assert.equal(stateOf('approved').tone, 'success')
  assert.equal(stateOf('nonsense').label, 'nonsense')
  assert.equal(targetLabel(local), 'this device, port 2222')
  assert.equal(targetLabel(lan), '192.168.1.20:3389')
  assert.deepEqual(countByState(device.extra_services), { waiting: 1, approved: 1, refused: 1 })
  assert.equal(MAX_EXTRA, 16)
})

test('@feature:devices only a target on the network asks for a passkey to approve', () => {
  assert.equal(approveNeedsPasskey(local), false)
  assert.equal(approveNeedsPasskey(lan), true)
  assert.equal(approveNeedsPasskey(null), false)
})

test('@feature:devices the command runs on the machine, quoted for the Mac folder', () => {
  assert.equal(servicesCommand('linux', 'add', 'rdp 192.168.1.20:3389'), 'sudo sh /etc/remotehound/remotehound-services add rdp 192.168.1.20:3389')
  assert.equal(servicesCommand('macos', 'list'), 'sudo sh "/Library/Application Support/RemoteHound/remotehound-services" list')
  assert.equal(servicesCommand('linux', 'remove', '10001'), 'sudo sh /etc/remotehound/remotehound-services remove 10001')
  // Windows (ADR-0021 5e): an Administrator PowerShell
  assert.equal(servicesCommand('windows', 'add', 'rdp 192.168.1.20:3389'), 'powershell -ExecutionPolicy Bypass -File "C:\\ProgramData\\RemoteHound\\remotehound-services.ps1" add rdp 192.168.1.20:3389')
  assert.equal(servicesCommand('windows', 'remove'), 'powershell -ExecutionPolicy Bypass -File "C:\\ProgramData\\RemoteHound\\remotehound-services.ps1" remove IDENTITY')
})

test('@feature:devices only system-scope macOS, Linux and Windows script installs can add services', () => {
  assert.equal(canAddOnDevice(device), true)
  assert.equal(canAddOnDevice({ ...device, install_scope: 'user' }), false)
  assert.equal(canAddOnDevice({ ...device, os: 'windows' }), true)
  assert.equal(canAddOnDevice({ ...device, os: 'windows', install_scope: 'user' }), false)
  assert.equal(canAddOnDevice({ ...device, os: 'unknown' }), false)
  assert.equal(canAddOnDevice({ ...device, transport: 'ssh-manual' }), false)
  assert.equal(clientTooOld({ client_version: '12' }), true)
  assert.equal(clientTooOld({ client_version: '13' }), false)
  assert.equal(clientTooOld({}), true)
  assert.equal(clientTooOld({ os: 'windows', client_version: '7' }), true)
  assert.equal(clientTooOld({ os: 'windows', client_version: '8' }), false)
  assert.equal(minClient({ os: 'windows' }), MIN_WINDOWS_CLIENT)
  assert.equal(MIN_WINDOWS_CLIENT, 8)
})

test('@feature:devices the Connect bar lists approved added services after the primary ones', () => {
  const e = connectEntries(device)
  assert.deepEqual(e.map(x => x.key), ['rdp', 'svc_a'])
  assert.equal(e[1].label, 'SSH on port 2222')
  assert.equal(e[1].kind, 'ssh')
  assert.equal(e[1].extra, true)
  assert.equal(labelFor(device, 'svc_b'), 'NAS')
  assert.equal(labelFor(device, 'vnc'), 'VNC')
  assert.deepEqual(connectEntries({}), [])
})

test('web pages: recognized, kept out of the Connect bar, off without a service domain', () => {
  const web = { id: 'svc_web', kind: 'http', state: 'approved', name: 'Home Assistant', local: true, target_port: 8123, forwarded: true, web_url: 'https://abcde23456.rh-services.net' }
  const off = { ...web, id: 'svc_off', web_url: undefined }
  const ssh = { id: 'svc_ssh', kind: 'ssh', state: 'approved', name: 'NAS', local: false, target_host: '192.168.1.20', target_port: 22, forwarded: true }
  assert.equal(isWeb(web), true)
  assert.equal(isWeb({ kind: 'https' }), true)
  assert.equal(isWeb(ssh), false)
  assert.equal(webOff(web), false)
  assert.equal(webOff(off), true)
  assert.equal(webOff(ssh), false)
  const ids = connectEntries({ services: [{ kind: 'ssh' }], extra_services: [web, off, ssh] }).map(x => x['key'])
  assert.deepEqual(ids, ['ssh', 'svc_ssh'])
  assert.equal(MIN_WEB_CLIENT, 14)
})

test('@feature:devices an https page\'s certificate: pinned wins, then any, then a change, then remembered (ADR-0021 5b)', () => {
  const fp = 'aa:'.repeat(31) + 'aa'
  const nw = 'bb:'.repeat(31) + 'bb'
  assert.equal(certState({ kind: 'http' }), null)
  assert.equal(certState({ kind: 'https' }).label, 'Not seen yet')
  assert.deepEqual([certState({ kind: 'https', cert_seen: fp }).label, certState({ kind: 'https', cert_seen: fp }).fingerprint], ['Remembered', fp])
  const changed = certState({ kind: 'https', cert_seen: fp, cert_changed: nw })
  assert.deepEqual([changed.label, changed.tone, changed.fingerprint], ['Changed', 'warning', nw])
  assert.equal(certState({ kind: 'https', cert_seen: fp, cert_changed: nw, cert_any: true }).label, 'Any certificate')
  assert.equal(certState({ kind: 'https', cert_seen: fp, cert_changed: nw, cert_any: true, cert_fingerprint: fp }).label, 'Pinned')
})
