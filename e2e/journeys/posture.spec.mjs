// @kind:e2e
// @feature:posture
// Device security posture (ADR-0015) through the real UI against the live bundle. The e2e devices never
// connect, so none runs the check: the journey covers what an admin sees and does — turning checks on in
// Settings (the server schedule appears under Tasks, kept by Settings), marking a device at risk from its
// Health tab (banner, list badge and filter), Clear asking for a passkey every time (the e2e admin has none,
// so it is refused and the device stays at risk) — and the denied paths (operators cannot mark, clear or
// connect anyway; another group's device is 404).
import { test, expect, open, api, ADMIN, OPERATOR, enrollDevice } from '../fixtures.mjs'

const NAME = `e2e-posture-${Date.now().toString(36)}`

async function auditCount(request, event) {
  const r = await api(request, ADMIN, 'GET', `/api/v1/audit?page_size=500&event=${encodeURIComponent(event)}`)
  return r.body.data.filter(e => e.event === event).length
}

/** Like fixtures' api(), with extra headers (If-Match): the CSRF token comes from /me as the UI's does. */
async function call(request, origin, method, path, body, headers = {}) {
  const csrf = (await (await request.get(origin + '/api/v1/me', { ignoreHTTPSErrors: true })).json()).data?.csrf_token
  const res = await request.fetch(origin + path, { method, data: body, ignoreHTTPSErrors: true, headers: { 'X-CSRF-Token': csrf || '', 'Content-Type': 'application/json', ...headers } })
  return res.status()
}

async function setCollect(request, on) {
  const s = (await api(request, ADMIN, 'GET', '/api/v1/settings')).body.data
  expect(await call(request, ADMIN, 'PATCH', '/api/v1/settings', { posture_collect: on }, { 'If-Match': s.etag })).toBe(200)
}

const made = []
test.afterAll(async ({ request }) => {
  await setCollect(request, false)
  for (const id of made) await call(request, ADMIN, 'DELETE', `/api/v1/devices/${id}`) // a device at risk would stay so
})

test('@feature:posture admin turns on posture checks in Settings; the server schedule is kept by Settings', async ({ page, request }) => {
  await setCollect(request, false)
  const before = await auditCount(request, 'task.create')
  await open(page, '/settings')
  await page.getByLabel('Check device security posture').check({ force: true })
  await page.getByLabel('How often').selectOption('24')
  await page.getByRole('region', { name: 'Unsaved changes' }).getByRole('button', { name: /Save/ }).click()
  await expect.poll(() => auditCount(request, 'task.create')).toBe(before + 1)
  const s = (await api(request, ADMIN, 'GET', '/api/v1/settings')).body.data
  expect(s.posture_collect).toBe(true)
  expect(s.posture_interval_hours).toBe(24)

  await open(page, '/tasks?tab=scheduled')
  const row = page.getByRole('row', { name: /Check device security posture/ }).filter({ hasText: 'active' })
  await expect(row).toContainText('Every 24 hours')
  await expect(row.getByRole('link', { name: 'Change in Settings' })).toBeVisible()
  await expect(row.getByRole('button', { name: /^Pause |^Stop / })).toHaveCount(0)

  await setCollect(request, false)
})

test('@feature:posture @feature:devices admin marks a device at risk: banner, badge, filter; Clear needs a passkey', async ({ page, request }) => {
  const id = await enrollDevice(request, { name: NAME, os: 'linux' })
  made.push(id)
  await open(page, `/devices/${id}?tab=health`)
  const card = page.getByRole('region', { name: 'Security posture' })
  await expect(card).toContainText('Not checked')
  await card.getByRole('button', { name: 'Mark at risk…' }).click()
  const d = page.getByRole('dialog', { name: `Mark ${NAME} at risk` })
  await d.getByLabel('Note').fill('e2e: seen beaconing on the proxy')
  await d.getByRole('button', { name: 'Mark at risk' }).click()
  await expect(page.getByRole('alert').filter({ hasText: 'At risk: new sessions are refused' })).toBeVisible()
  expect((await api(request, ADMIN, 'GET', `/api/v1/devices/${id}/posture`)).body.data.at_risk).toBe(true)

  await open(page, `/devices?posture=at_risk`)
  await page.getByLabel('Search devices').fill(NAME)
  const row = page.getByRole('row', { name: new RegExp(NAME) })
  await expect(row).toContainText('At risk')
  await page.getByRole('combobox', { name: 'Posture' }).selectOption('ok')
  await expect(page.getByRole('row', { name: new RegExp(NAME) })).toHaveCount(0)
  // The server takes ?posture=incomplete (no 400); a device at risk is not in it.
  await page.getByRole('combobox', { name: 'Posture' }).selectOption({ label: 'Threat check incomplete' })
  await expect(page).toHaveURL(/posture=incomplete/)
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0)
  await expect(page.getByRole('row', { name: new RegExp(NAME) })).toHaveCount(0)
  await expect(page.getByRole('alert').filter({ hasText: /request/i })).toHaveCount(0)

  // Clear asks for a passkey every time, whatever the step-up policy; this admin has none.
  await open(page, `/devices/${id}`)
  await page.getByRole('alert').filter({ hasText: 'At risk' }).getByRole('button', { name: 'Clear…' }).click()
  const c = page.getByRole('dialog', { name: `Clear ${NAME}` })
  await c.getByRole('button', { name: 'Clear (passkey)' }).click()
  await expect(c).toContainText('Say why this is safe to clear.') // the note is checked first
  await c.getByRole('textbox', { name: 'Note' }).fill('e2e: checked')
  page.allowedErrors = [/403/] // STEPUP_NO_PASSKEY, expected
  await c.getByRole('button', { name: 'Clear (passkey)' }).click()
  await expect(c.getByRole('alert')).toContainText(/passkey/i)
  expect((await api(request, ADMIN, 'GET', `/api/v1/devices/${id}/posture`)).body.data.at_risk).toBe(true)
})

test('@feature:posture denied paths: operators cannot mark, clear or connect anyway; another group\'s device is 404', async ({ request }) => {
  const e2e = (await api(request, ADMIN, 'GET', '/api/v1/groups')).body.data.find(g => g.name === 'E2E') // the operator's group (global-setup)
  const own = await enrollDevice(request, { name: `${NAME}-own`, os: 'linux', groupId: e2e.id })
  made.push(own)
  expect(await call(request, OPERATOR, 'GET', `/api/v1/devices/${own}/posture`)).toBe(200)
  expect(await call(request, OPERATOR, 'POST', `/api/v1/devices/${own}/posture/quarantine`, { note: 'x' })).toBe(403)
  expect(await call(request, OPERATOR, 'POST', `/api/v1/devices/${own}/posture/clear`, { note: 'x' })).toBe(403)
  expect(await call(request, OPERATOR, 'POST', `/api/v1/devices/${own}/connect`, { service: 'ssh', posture_override: true })).toBe(403)

  const grp = (await api(request, ADMIN, 'POST', '/api/v1/groups', { name: `${NAME}-lab` })).body.data
  const lab = await enrollDevice(request, { name: `${NAME}-lab`, os: 'linux', groupId: grp.id })
  made.push(lab)
  expect(await call(request, OPERATOR, 'GET', `/api/v1/devices/${lab}/posture`)).toBe(404)
  expect(await call(request, OPERATOR, 'POST', `/api/v1/devices/${lab}/posture/quarantine`, { note: 'x' })).toBe(404)

  const s = (await api(request, ADMIN, 'GET', '/api/v1/settings')).body.data
  expect(await call(request, OPERATOR, 'PATCH', '/api/v1/settings', { posture_collect: true }, { 'If-Match': s.etag })).toBe(403)
  expect(await call(request, ADMIN, 'PATCH', '/api/v1/settings', { posture_interval_hours: 5 }, { 'If-Match': s.etag })).toBe(400)
  expect(await call(request, ADMIN, 'POST', '/api/v1/tasks/schedules', { task: 'security.posture', target: { all: true }, when: { kind: 'every', every_hours: 1 } })).toBe(400)
})
