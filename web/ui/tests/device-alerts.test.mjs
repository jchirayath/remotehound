// Device online/offline alerts: the switches' bulk body, applying it to a selection, the outcome
// text, and that the category, help, settings fields and docs exist.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { ALERT_SWITCHES, bulkBody, alertsSummary, applyBulk, bulkOutcome, alertsPath } from '../lib/alerts-data.js'
import { NOTIFY_CATEGORIES, NOTIFY_LABELS } from '../lib/notify-data.js'

const here = dirname(fileURLToPath(import.meta.url))
const root = join(here, '..', '..', '..')
const registry = JSON.parse(readFileSync(join(here, '..', 'help', 'registry.json'), 'utf8'))

test('@feature:device-alerts the bulk body only carries the switches that change', () => {
  assert.deepEqual(ALERT_SWITCHES.map(s => s.key), ['notify_online', 'notify_offline'])
  assert.equal(bulkBody({ notify_online: '', notify_offline: '' }), null)
  assert.equal(bulkBody(undefined), null)
  assert.deepEqual(bulkBody({ notify_online: 'on', notify_offline: '' }), { notify_online: true })
  assert.deepEqual(bulkBody({ notify_online: 'off', notify_offline: 'on' }), { notify_online: false, notify_offline: true })
  assert.deepEqual(bulkBody({ notify_online: 'maybe', notify_offline: 'off' }), { notify_offline: false })
})

test('@feature:device-alerts summary for the device list', () => {
  assert.equal(alertsSummary({}), 'Off')
  assert.equal(alertsSummary({ notify_online: true }), 'Coming online')
  assert.equal(alertsSummary({ notify_offline: true }), 'Going offline')
  assert.equal(alertsSummary({ notify_online: true, notify_offline: true }), 'Online and offline')
})

test('@feature:device-alerts applying to a selection keeps order and reports what failed', async () => {
  const calls = []
  let inFlight = 0, peak = 0
  const patch = async (path, body) => {
    calls.push([path, body])
    inFlight++; peak = Math.max(peak, inFlight)
    await Promise.resolve() // yield: lets the other workers start before this one finishes
    inFlight--
    if (path.includes('dev_hidden')) { const e = new Error('nf'); e.status = 404; throw e }
    if (path.includes('dev_boom')) { const e = new Error('boom'); e.status = 500; e.requestId = 'req_1'; throw e }
    return { data: {} }
  }
  const ids = ['dev_a', 'dev_hidden', 'dev_b', 'dev_boom', 'dev_c', 'dev/x']
  const res = await applyBulk(ids, { notify_offline: true }, patch, 2)
  assert.deepEqual(res.map(r => r.ok), [true, false, true, false, true, true])
  assert.ok(peak <= 2, 'at most `concurrency` requests at once')
  assert.ok(calls.every(([, b]) => b.notify_offline === true))
  assert.equal(alertsPath('dev/x'), '/api/v1/devices/dev%2Fx/alerts')
  const out = bulkOutcome(res)
  assert.equal(out.done, 4)
  assert.equal(out.failed, 2)
  assert.equal(out.hidden, 1)
  assert.equal(out.firstError.requestId, 'req_1')
  assert.match(out.text, /^Alerts updated on 4 devices\. 1 device could not be changed: you cannot edit it/)
  assert.match(out.text, /1 device failed; try again\.$/)
  assert.equal(bulkOutcome([{ id: 'a', ok: true }]).text, 'Alerts updated on 1 device.')
  assert.deepEqual(await applyBulk([], { notify_online: true }, patch), [])
})

test('@feature:device-alerts @feature:notifications the device_status category matches the server and has a label', () => {
  const go = readFileSync(join(root, 'internal', 'notify', 'notify.go'), 'utf8')
  assert.ok(NOTIFY_CATEGORIES.includes('device_status'))
  assert.ok(go.includes('= "device_status"'))
  assert.match(NOTIFY_LABELS.device_status, /online\/offline/)
})

test('@feature:device-alerts help, settings fields and docs exist', () => {
  for (const k of ['device.alerts', 'devices.bulk_alerts', 'devices.bulk_notify_online', 'devices.bulk_notify_offline',
    'settings.alert_online_after_minutes', 'settings.alert_offline_after_minutes']) assert.ok(registry.fields[k], `help ${k}`)
  assert.ok(registry.screens.devices.columns.alerts)
  const settings = readFileSync(join(here, '..', 'screens', 'settings.js'), 'utf8')
  for (const k of ['alert_online_after_minutes', 'alert_offline_after_minutes']) assert.ok(settings.includes(`k: '${k}'`), `settings field ${k}`)
  const api = readFileSync(join(root, 'api', 'openapi.yaml'), 'utf8')
  assert.ok(api.includes('/api/v1/devices/{id}/alerts:') && api.includes('alert_offline_after_minutes'))
  assert.match(readFileSync(join(root, 'docs', 'user', 'devices.md'), 'utf8'), /Online\/offline alerts/)
  assert.match(readFileSync(join(root, 'docs', 'user', 'settings.md'), 'utf8'), /device online\/offline/i)
  assert.match(readFileSync(join(root, 'docs', 'user', 'profile.md'), 'utf8'), /Device online\/offline/)
})
