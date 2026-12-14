// @kind:e2e
// @feature:health
// Device health (ADR-0010) through the real UI against the live bundle. The e2e devices never connect,
// so none runs the inventory: the journey checks what an admin sees and does — the Health column and
// filter, a device's Health tab saying why there is no inventory, turning daily collection on in
// Settings (the fleet schedule appears under Tasks, kept by Settings), the Overview card, the one-click
// fix opening the Run dialog prefilled (power.set sleep 0 on AC, from a forced report) — and the denied
// paths (an operator cannot switch collection; another group's device is 404).
import { test, expect, open, api, ADMIN, OPERATOR, enrollDevice } from '../fixtures.mjs'

const NAME = `e2e-health-${Date.now().toString(36)}`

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
  expect(await call(request, ADMIN, 'PATCH', '/api/v1/settings', { health_collect: on }, { 'If-Match': s.etag })).toBe(200)
}

test.afterAll(async ({ request }) => { await setCollect(request, false) })

test('@feature:health @feature:devices the device list shows health and filters on it; the Health tab says why there is no inventory', async ({ page, request }) => {
  const id = await enrollDevice(request, { name: NAME, os: 'linux' })
  await open(page, '/devices')
  await page.getByLabel('Search devices').fill(NAME)
  const row = page.getByRole('row', { name: new RegExp(NAME) })
  const cell = row.getByRole('link', { name: /Healthy|Info|Needs attention|Critical/ })
  await expect(cell).toBeVisible()
  const filter = page.getByRole('combobox', { name: 'Health' })
  await filter.selectOption('ok')
  await expect(page).toHaveURL(/health=ok/)
  await expect(row).toBeVisible() // a device that never connected and is not offline long is healthy
  await filter.selectOption('critical')
  await expect(page.getByRole('row', { name: new RegExp(NAME) })).toHaveCount(0)
  await filter.selectOption('')

  await open(page, `/devices/${id}?tab=health`)
  await expect(page.getByRole('tab', { name: 'Health' })).toHaveAttribute('aria-selected', 'true')
  await expect(page.getByText('No inventory (tasks off)', { exact: true }).first()).toBeVisible()
  await expect(page.getByRole('region', { name: 'Checks' }).locator('.state--empty')).toBeVisible()
})

test('@feature:health admin turns on daily collection in Settings; the fleet schedule is kept by Settings', async ({ page, request }) => {
  await setCollect(request, false)
  const before = await auditCount(request, 'task.create')
  await open(page, '/settings')
  const sw = page.getByLabel('Collect device health daily')
  await sw.check({ force: true })
  await page.getByRole('region', { name: 'Unsaved changes' }).getByRole('button', { name: /Save/ }).click()
  await expect.poll(() => auditCount(request, 'task.create')).toBe(before + 1)

  await open(page, '/tasks?tab=scheduled')
  const row = page.getByRole('row', { name: /Collect device health \(daily\)/ }).filter({ hasText: 'active' })
  await expect(row).toContainText('Daily')
  await expect(row.getByRole('link', { name: 'Change in Settings' })).toBeVisible()
  await expect(row.getByRole('button', { name: /^Pause |^Stop / })).toHaveCount(0)

  await open(page, '/')
  const card = page.getByRole('region', { name: 'Health' })
  await expect(card.getByRole('list', { name: 'Devices by health' })).toBeVisible()
  await expect(card).not.toContainText('Daily health collection is off')

  await setCollect(request, false)
  await expect.poll(() => auditCount(request, 'task.delete')).toBeGreaterThanOrEqual(1)
})

test('@feature:health a fix opens the Run dialog prefilled: Power settings, sleep 0 on AC', async ({ page, request }) => {
  const id = await enrollDevice(request, { name: `${NAME}-fix`, os: 'linux' })
  await page.route(url => url.pathname === `/api/v1/devices/${id}/health`, route => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ data: {
    device_id: id, status: 'warning', inventory: 'fresh', collect_enabled: false, evaluated_at: new Date().toISOString(), history: [],
    issues: [{ rule: 'sleep_on_ac', level: 'warning', title: 'Sleeps on AC power', reason: 'The device will drop its tunnel when idle.', fix: 'Turn computer sleep off on AC power.',
      fix_task: { task: 'power.set', params: { on: 'ac', sleep_minutes: '0' }, available: true } }],
  } }) }))
  await open(page, `/devices/${id}?tab=health`)
  await page.getByRole('list', { name: 'Health issues' }).getByRole('button', { name: 'Run task…' }).click()
  const d = page.getByRole('dialog', { name: 'Run a task' })
  await expect(d.getByLabel('Task', { exact: true })).toHaveValue('power.set')
  await expect(d.locator('#f-tasks-param_sleep_minutes')).toHaveValue('0')
  await expect(d.locator('#f-tasks-param_on')).toHaveValue('ac')
  await expect(d.getByRole('checkbox', { name: new RegExp(`${NAME}-fix`) })).toBeChecked()
  await d.getByRole('button', { name: 'Cancel' }).click()
})

test('@feature:health denied paths: operators cannot switch collection; another group\'s device is 404', async ({ request }) => {
  const grp = (await api(request, ADMIN, 'POST', '/api/v1/groups', { name: `${NAME}-lab` })).body.data
  const id = await enrollDevice(request, { name: `${NAME}-lab`, os: 'linux', groupId: grp.id })
  expect(await call(request, OPERATOR, 'GET', `/api/v1/devices/${id}/health`)).toBe(404)
  const s = (await api(request, ADMIN, 'GET', '/api/v1/settings')).body.data
  expect(await call(request, OPERATOR, 'PATCH', '/api/v1/settings', { health_collect: true }, { 'If-Match': s.etag })).toBe(403)
  expect((await api(request, ADMIN, 'GET', '/api/v1/settings')).body.data.health_collect).toBe(false)
  expect(await call(request, OPERATOR, 'GET', '/api/v1/health/summary')).toBe(200)
  expect(await call(request, ADMIN, 'POST', '/api/v1/tasks/schedules', { task: 'system.inventory', target: { all: true } })).toBe(400)
})
