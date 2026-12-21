// @kind:e2e
// @feature:devices
// Reinstalling a client in place (ADR-0019), through the real UI against the live bundle: the button shows the
// command and when it ends, and it is audited. Denied: a disabled device is 409, an unknown one 404.
import { test, expect, open, api, ADMIN, enrollDevice, auditFor } from '../fixtures.mjs'

const made = []
test.afterAll(async ({ request }) => {
  for (const id of made) await api(request, ADMIN, 'DELETE', `/api/v1/devices/${id}`)
})

test('@feature:devices the device page shows the command that reinstalls its client', async ({ page, request }) => {
  const id = await enrollDevice(request, { name: `e2e-reinstall-${Date.now().toString(36)}` })
  made.push(id)
  await open(page, `/devices/${id}`)
  const card = page.getByRole('region', { name: 'Reinstall the client' })
  await card.getByRole('button', { name: 'Reinstall client' }).click()
  await expect(card.getByText('Run this on the device, in a terminal')).toBeVisible()
  await expect(card.getByLabel('Command text').first()).toContainText(`${id}+install@`)
  expect((await auditFor(request, 'device.reinstall', `device:${id}`)).filter(e => e.outcome === 'success')).toHaveLength(1)

  expect((await api(request, ADMIN, 'POST', '/api/v1/devices/dev_doesnotexist0001/reinstall')).status).toBe(404)
  await api(request, ADMIN, 'POST', `/api/v1/devices/${id}/disable`)
  const refused = await api(request, ADMIN, 'POST', `/api/v1/devices/${id}/reinstall`)
  expect([refused.status, refused.body.code]).toEqual([409, 'DEVICE_DISABLED'])
})
