// @kind:e2e
// @feature:connections
// Connection history (ADR-0016) through the real UI against the live bundle, with the server's own
// answers. The e2e devices never connect (recording a real tunnel is covered by internal/integration),
// so the journey checks what surrounds it: finding a device on the Connections screen and opening its
// history, changing how long history is kept (audited), and the denied paths (another group's device is
// 404 and not listed; an operator cannot change the setting).
import { test, expect, open, api, ADMIN, OPERATOR, enrollDevice } from '../fixtures.mjs'

const STAMP = Date.now().toString(36)
const NAME = `e2e-conn-${STAMP}`
const settings = async (request) => (await api(request, ADMIN, 'GET', '/api/v1/settings')).body.data

async function patchSettings(request, origin, body) {
  const etag = (await settings(request)).etag
  const csrf = (await (await request.get(origin + '/api/v1/me', { ignoreHTTPSErrors: true })).json()).data?.csrf_token
  return (await request.fetch(origin + '/api/v1/settings', { method: 'PATCH', data: body, ignoreHTTPSErrors: true,
    headers: { 'X-CSRF-Token': csrf || '', 'Content-Type': 'application/json', 'If-Match': etag } })).status()
}

test.afterAll(async ({ request }) => { await patchSettings(request, ADMIN, { connection_retention_days: 90 }) })

test('@feature:connections from the menu to one device: search, range, then its history', async ({ page, request }) => {
  const id = await enrollDevice(request, { name: NAME, os: 'linux' })
  await open(page, '/')
  await page.getByRole('navigation').getByRole('link', { name: 'Connections' }).first().click()
  await expect(page).toHaveURL(/\/connections/)
  await page.getByLabel('Search devices').fill(NAME)
  const row = page.getByRole('row', { name: new RegExp(NAME) })
  await expect(row).toBeVisible()
  await expect(page).toHaveURL(new RegExp(`q=${NAME}`))
  await page.getByText('7 days', { exact: true }).click()
  await expect(page.getByRole('img', { name: new RegExp(`^${NAME}, last 7 days`) })).toBeVisible()
  await row.getByRole('link', { name: NAME }).click()
  await expect(page).toHaveURL(new RegExp(`/devices/${id}\\?tab=connections&range=7d`))
  await expect(page.getByRole('tab', { name: 'Connections' })).toHaveAttribute('aria-selected', 'true')
  await expect(page.getByRole('img', { name: new RegExp(`^${NAME}, last 7 days`) })).toBeVisible()
  await expect(page.getByText('No connections recorded yet')).toBeVisible()
})

test('@feature:connections @feature:settings an admin changes how long history is kept; it is saved and audited', async ({ page, request }) => {
  expect((await settings(request)).connection_retention_days).toBe(90)
  await open(page, '/settings')
  await page.getByLabel('Keep connection history for').fill('30')
  await page.getByRole('region', { name: 'Unsaved changes' }).getByRole('button', { name: /Save/ }).click()
  await expect.poll(async () => (await settings(request)).connection_retention_days).toBe(30)
  const audit = await api(request, ADMIN, 'GET', '/api/v1/audit?page_size=50&event=settings.update')
  expect(JSON.stringify(audit.body.data[0].attrs)).toContain('connection_retention_days')
  expect(await patchSettings(request, ADMIN, { connection_retention_days: 1 })).toBe(400)
  expect(await patchSettings(request, OPERATOR, { connection_retention_days: 7 })).toBe(403)
})

test('@feature:connections another group\'s device is 404 and not listed for an operator', async ({ request }) => {
  const g = await api(request, ADMIN, 'POST', '/api/v1/groups', { name: `Conn ${STAMP}` })
  const id = await enrollDevice(request, { name: `${NAME}-hidden`, groupId: g.body.data.id })
  for (const what of ['timeline', 'connections']) {
    expect((await api(request, OPERATOR, 'GET', `/api/v1/devices/${id}/${what}`)).status).toBe(404)
    expect((await api(request, ADMIN, 'GET', `/api/v1/devices/${id}/${what}`)).status).toBe(200)
  }
  const list = await api(request, OPERATOR, 'GET', `/api/v1/connections/timeline?q=${NAME}-hidden`)
  expect(list.status).toBe(200)
  expect(list.body.data).toEqual([])
})
