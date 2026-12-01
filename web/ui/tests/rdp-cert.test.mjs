// RDP certificate checking on the device page and in Settings: pure helpers, help wiring,
// and the screen's states (loading/busy, empty, error with request ID, data).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { normalizeFingerprint, certSummary, CERT_MODES } from '../lib/device-data.js'

const here = dirname(fileURLToPath(import.meta.url))
const ui = join(here, '..')
const registry = JSON.parse(readFileSync(join(ui, 'help', 'registry.json'), 'utf8'))
const detail = readFileSync(join(ui, 'screens', 'device-detail.js'), 'utf8')
const settings = readFileSync(join(ui, 'screens', 'settings.js'), 'utf8')

const FP = 'aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99'

test('@feature:devices fingerprints are normalised like the server does', () => {
  const run = FP.replaceAll(':', '')
  for (const v of [FP, FP.toUpperCase(), FP.toUpperCase().replaceAll(':', '-'), run, `  ${run}\n`]) assert.equal(normalizeFingerprint(v), FP, v)
  for (const v of ['', run.slice(0, 62), run + 'aa', 'sha256:' + FP, 'aa-' + FP.slice(3), FP.replaceAll(':', ' '), run.replace('a', 'g'), null, undefined]) {
    assert.equal(normalizeFingerprint(v), null, String(v))
  }
})

test('@feature:devices certificate summary: not checked, verified, verify with nothing pinned', () => {
  assert.equal(certSummary(undefined).label, 'Not reported')
  assert.equal(certSummary({ mode: 'inherit', server: 'ignore', effective: 'ignore', fingerprint: '' }).tone, 'neutral')
  const ok = certSummary({ mode: 'verify', server: 'ignore', effective: 'verify', fingerprint: FP })
  assert.equal(ok.tone, 'success')
  assert.match(ok.detail, /set for this device/)
  const warn = certSummary({ mode: 'inherit', server: 'verify', effective: 'verify', fingerprint: '' })
  assert.equal(warn.tone, 'warning')
  assert.match(warn.detail, /server setting: verify/)
  assert.deepEqual(CERT_MODES.map(m => m.value), ['inherit', 'verify', 'ignore'])
})

test('@feature:devices @feature:settings help exists for the new fields and the error code', () => {
  for (const k of ['device.rdp_certificate', 'device.rdp_cert_mode', 'device.rdp_cert_fingerprint', 'settings.rdp_certs']) assert.ok(registry.fields[k], k)
  assert.ok(registry.errors.RDP_CERT_UNVERIFIABLE?.fix)
  assert.equal(registry.fields['device.option_ignore_cert'], undefined, 'ignore-cert is no longer a service option')
  const docs = readFileSync(join(ui, '..', '..', 'docs', 'user', 'devices.md'), 'utf8')
  assert.match(docs, /RDP certificate/)
  assert.match(docs, /SHA256/, 'the PowerShell line that prints the fingerprint')
})

test('@feature:devices the certificate form: admin-only, one API call, busy, error with request ID, empty pin', () => {
  assert.doesNotMatch(detail, /'ignore-cert'/, 'operators cannot set ignore-cert from the service form')
  assert.match(detail, /can\('device\.certificates'\)/)
  assert.match(detail, /api\.put\(`\$\{path\}\/services\/rdp\/certificate`/)
  assert.match(detail, /aria-busy/)
  assert.match(detail, /formError\(err\)/) // problem detail + request ID
  assert.match(detail, /None pinned/) // empty
  assert.doesNotMatch(detail, /fetch\(/)
  assert.match(settings, /k: 'rdp_certs'/)
})

test('@feature:passkeys the new step-up actions need no screen code: lib/api.js answers STEPUP_REQUIRED for any request', () => {
  const api = readFileSync(join(ui, 'lib', 'api.js'), 'utf8')
  assert.match(api, /lastErr\.code === 'STEPUP_REQUIRED' && lastErr\.stepup && config\.onStepUp/)
})
