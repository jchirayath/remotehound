// @kind:e2e
// @feature:firewall
// Host firewall allowlist through the real UI against the live bundle, whose rh-firewall helper runs
// in MONITOR mode (deploy/test/compose.e2e.yml): add an entry, see it applied by the helper, edit it,
// remove it — one audit event per change — and the device page's Firewall tab.
import { test, expect, open, api, auditFor, ADMIN } from '../fixtures.mjs'
import { SEED_DEVICE } from '../global-setup.mjs'

const ADDR = '203.0.113.77'

test('@feature:firewall allow an address, see it applied, edit and remove it', async ({ page, request }) => {
  await open(page, '/firewall')
  await expect(page.getByText('Monitoring only')).toBeVisible()
  await expect(page.getByRole('heading', { name: /^tunnel\b/, level: 3 })).toBeVisible()

  await page.getByRole('button', { name: 'Allow an address' }).first().click()
  const d = page.getByRole('dialog', { name: 'Allow an address' })
  await d.getByLabel('IP address or range').fill(ADDR)
  await d.getByLabel('Name').fill('e2e office')
  await d.getByRole('button', { name: 'Add to allowlist' }).click()
  const row = page.getByRole('row', { name: /e2e office/ })
  await expect(row).toBeVisible()
  await expect(row.getByText(`${ADDR}/32`)).toBeVisible()

  // The helper reports it applied (the tunnel profile now holds one allowlisted address).
  const st = (await api(request, ADMIN, 'GET', '/api/v1/firewall')).body
  expect(st.data.reachable).toBe(true)
  expect(st.data.profiles.find(p => p.name === 'tunnel').entries).toBeGreaterThanOrEqual(1)

  const list = (await api(request, ADMIN, 'GET', '/api/v1/firewall/entries')).body
  const id = list.data.find(e => e.cidr === `${ADDR}/32`).id
  expect((await auditFor(request, 'firewall.entry_create', `firewall_entry:${id}`)).length).toBe(1)

  // Edit: rename.
  await row.getByRole('button', { name: 'Edit e2e office' }).click()
  const e = page.getByRole('dialog', { name: /Edit e2e office/ })
  await e.getByLabel('Name').fill('e2e office 2')
  await e.getByRole('button', { name: 'Save entry' }).click()
  await expect(page.getByRole('row', { name: /e2e office 2/ })).toBeVisible()
  expect((await auditFor(request, 'firewall.entry_update', `firewall_entry:${id}`)).length).toBe(1)

  // Remove.
  await page.getByRole('row', { name: /e2e office 2/ }).getByRole('button', { name: 'Remove e2e office 2' }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Remove entry' }).click()
  await expect(page.getByRole('row', { name: /e2e office 2/ })).toHaveCount(0)
  expect((await auditFor(request, 'firewall.entry_delete', `firewall_entry:${id}`)).length).toBe(1)
})

test('@feature:firewall a too-broad range is refused next to the field', async ({ page }) => {
  page.allowedErrors = [/status of 400/] // the refused save
  await open(page, '/firewall')
  await page.getByRole('button', { name: 'Allow an address' }).first().click()
  const d = page.getByRole('dialog', { name: 'Allow an address' })
  await d.getByLabel('IP address or range').fill('10.0.0.0/8')
  await d.getByLabel('Name').fill('too wide')
  await d.getByRole('button', { name: 'Add to allowlist' }).click()
  // The error next to the field (the field's help text also mentions /16).
  await expect(d.locator('.field__error').getByText(/at most \/16/i)).toBeVisible()
})

test('@feature:firewall create a knock command for a device, see it once, then delete it', async ({ page, request }) => {
  await open(page, '/devices')
  await page.getByRole('searchbox', { name: 'Search devices' }).fill(SEED_DEVICE)
  await page.getByRole('row', { name: new RegExp(SEED_DEVICE) }).click()
  await page.getByRole('tab', { name: /firewall/i }).click()
  await page.getByRole('button', { name: 'Create knock command' }).click()
  const d = page.getByRole('dialog', { name: 'New knock command' })
  await d.getByLabel('Name').fill('e2e knock')
  await d.getByRole('button', { name: 'Create knock command' }).click()
  const shown = page.getByRole('dialog', { name: /Knock command for e2e knock/ })
  // The secret is read from a here-document, never put on a command line (`ps`).
  await expect(shown.getByText(/openssl dgst -sha256 -binary/)).toBeVisible()
  await expect(shown.getByText(/-hmac/)).toHaveCount(0)
  await expect(shown.getByText(/HMACSHA256/)).toBeVisible()
  // The Windows command asks for the key (kept out of PowerShell's history and logs); the key is shown apart.
  await expect(shown.getByText(/Read-Host 'Knock key' -AsSecureString/)).toBeVisible()
  await expect(shown.getByRole('button', { name: 'Copy knock key' })).toBeVisible()
  await expect(shown.locator('code').filter({ hasText: /^[0-9a-f]{64}$/ })).toBeVisible()
  await shown.getByRole('button', { name: 'Done' }).click()

  const list = (await api(request, ADMIN, 'GET', '/api/v1/firewall/knocks')).body
  const kc = list.data.find(k => k.label === 'e2e knock')
  expect(kc).toBeTruthy()
  expect(kc.commands).toBeUndefined() // the secret is never shown again
  expect((await auditFor(request, 'firewall.knock_create', `knock:${kc.id}`)).length).toBe(1)

  await open(page, '/firewall')
  await expect(page.getByText(/Knocks arrive on udp\/40000-40063/)).toBeVisible()
  await page.getByRole('button', { name: 'Delete e2e knock' }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Delete credential' }).click()
  await expect(page.getByRole('button', { name: 'Delete e2e knock' })).toHaveCount(0)
  expect((await auditFor(request, 'firewall.knock_delete', `knock:${kc.id}`)).length).toBe(1)
})

test('@feature:firewall the device page has a Firewall tab', async ({ page }) => {
  await open(page, '/devices')
  await page.getByRole('searchbox', { name: 'Search devices' }).fill(SEED_DEVICE)
  await page.getByRole('row', { name: new RegExp(SEED_DEVICE) }).click()
  await page.getByRole('tab', { name: /firewall/i }).click()
  await expect(page.getByRole('button', { name: 'Allow another address' })).toBeVisible()
})
