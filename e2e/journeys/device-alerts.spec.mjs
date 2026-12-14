// @kind:e2e
// @feature:device-alerts
// Online/offline alerts through the real UI against the live bundle: an operator turns an alert on
// for a device in their group and it is audited; another group's device is not found for them; the
// admin sees the two thresholds in Settings and a notification category on the Profile. The e2e
// devices never connect, so delivery is covered by the integration tests.
import { test, expect, open, api, ADMIN, OPERATOR, enrollDevice, auditFor } from '../fixtures.mjs'
import { SEED_DEVICE } from '../global-setup.mjs'

const NAME = `e2e-alerts-${Date.now().toString(36)}`

test('@feature:device-alerts an operator turns on "goes offline" for a device in their group', async ({ browser, request }) => {
  const seed = (await api(request, ADMIN, 'GET', `/api/v1/devices?q=${SEED_DEVICE}`)).body.data.find(d => d.name === SEED_DEVICE)
  await api(request, ADMIN, 'PATCH', `/api/v1/devices/${seed.id}/alerts`, { notify_online: false, notify_offline: false })
  const before = (await auditFor(request, 'device.update', `device:${seed.id}`)).length
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, baseURL: OPERATOR })
  const page = await ctx.newPage()
  try {
    await page.goto(`/devices/${seed.id}`)
    await expect(page.locator('h1').first()).toHaveText(SEED_DEVICE)
    const card = page.getByRole('region', { name: 'Alerts', exact: true })
    await card.getByText('Notify when it goes offline', { exact: true }).click()
    await expect(page.getByText('Notify when it goes offline: on')).toBeVisible()
    await expect.poll(async () => (await api(request, ADMIN, 'GET', `/api/v1/devices/${seed.id}`)).body.data.notify_offline).toBe(true)
    const recs = await auditFor(request, 'device.update', `device:${seed.id}`)
    expect(recs.length).toBe(before + 1)
    expect(recs.some(e => e.attrs?.fields === 'notify_offline' && e.user_email === 'op@example.com')).toBe(true)
    // The list shows it and offers the bulk action to the operator.
    await page.goto(`/devices?q=${SEED_DEVICE}`)
    await expect(page.getByRole('button', { name: 'Alerts…' })).toBeDisabled()
    await expect(page.getByRole('cell', { name: 'Going offline', exact: true })).toBeVisible()
  } finally {
    await ctx.close()
    await api(request, ADMIN, 'PATCH', `/api/v1/devices/${seed.id}/alerts`, { notify_offline: false })
  }
})

test('@feature:device-alerts denied path: another group\'s device is not found for an operator', async ({ request }) => {
  const grp = (await api(request, ADMIN, 'POST', '/api/v1/groups', { name: `${NAME}-lab` })).body.data
  const id = await enrollDevice(request, { name: `${NAME}-lab`, groupId: grp.id })
  try {
    const r = await api(request, OPERATOR, 'PATCH', `/api/v1/devices/${id}/alerts`, { notify_online: true })
    expect(r.status).toBe(404)
    expect((await api(request, ADMIN, 'GET', `/api/v1/devices/${id}`)).body.data.notify_online).toBe(false)
  } finally {
    await api(request, ADMIN, 'DELETE', `/api/v1/devices/${id}`)
    await api(request, ADMIN, 'DELETE', `/api/v1/groups/${grp.id}`)
  }
})

test('@feature:device-alerts Settings shows the thresholds; the Profile has the category', async ({ page }) => {
  await open(page, '/settings')
  await expect(page.getByRole('heading', { name: 'Notifications: device online/offline' })).toBeVisible()
  await expect(page.getByLabel('"Came online" only after being offline for')).toHaveValue('5')
  await expect(page.getByLabel('"Went offline" only after staying offline for')).toHaveValue('10')
  await open(page, '/profile')
  const card = page.getByRole('region', { name: 'E-mail notifications' })
  await expect(card.getByRole('switch', { name: /Device online\/offline/ })).toBeChecked()
})
