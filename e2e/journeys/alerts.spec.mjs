// @kind:e2e
// @feature:devices @feature:firewall @feature:notifications
// Alerts and automatic firewall rules through the real UI against the live bundle: the device page's
// "Seen from" table.
import { test, expect, open } from '../fixtures.mjs'
import { SEED_DEVICE } from '../global-setup.mjs'

test('@feature:devices the device page shows where the device was seen from', async ({ page }) => {
  await open(page, '/devices')
  await page.getByRole('searchbox', { name: 'Search devices' }).fill(SEED_DEVICE)
  await page.getByRole('row', { name: new RegExp(SEED_DEVICE) }).click()
  const card = page.getByRole('region', { name: 'Seen from' })
  await expect(card).toBeVisible()
  // The seed device enrolled through the API and never connected: one row, its enrolment address.
  await expect(card.getByRole('row', { name: /Enrolled from here/ })).toBeVisible()
})
