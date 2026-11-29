// @kind:e2e
// @feature:notifications
// E-mail notification preferences and the Settings card through the real UI (ADR-0008). The test
// bundle has no mail server, so delivery itself is covered by the Azure release suite (mail sink)
// and the integration tests; here: an admin turns a category off and on, and Settings explains
// that e-mail is not set up and offers no test button.
import { test, expect, open, api, ADMIN, auditFor } from '../fixtures.mjs'

test('@feature:notifications an admin chooses which e-mails to get', async ({ page, request }) => {
  await open(page, '/profile')
  const card = page.getByRole('region', { name: 'E-mail notifications' })
  await expect(card).toBeVisible()
  const security = card.getByRole('switch', { name: /Security digest/ })
  await expect(security).toBeChecked()
  await card.getByText(/Security digest/).click()
  await expect(security).not.toBeChecked()
  await expect.poll(async () => (await api(request, ADMIN, 'GET', '/api/v1/me')).body.data.notifications.off).toEqual(['security'])
  const me = (await api(request, ADMIN, 'GET', '/api/v1/me')).body.data
  expect((await auditFor(request, 'user.notifications', `user:${me.id}`)).length).toBeGreaterThanOrEqual(1)
  await card.getByText(/Security digest/).click()
  await expect(security).toBeChecked()
  await expect.poll(async () => (await api(request, ADMIN, 'GET', '/api/v1/me')).body.data.notifications.off).toEqual([])
})

test('@feature:notifications Settings shows that e-mail is not set up', async ({ page }) => {
  await open(page, '/settings')
  const card = page.getByRole('region', { name: 'E-mail notifications' })
  await expect(card.getByText('E-mail is not set up')).toBeVisible()
  await expect(card.getByRole('button', { name: /test e-mail/i })).toHaveCount(0)
})
