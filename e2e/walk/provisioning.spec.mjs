// Provisioning codes walkthrough (ADR-0011): the Enroll screen's provisioning form and the
// Provisioning codes list in all four states (loading finishes; empty, error with request ID, data),
// light and dark with axe, and every target at least 44 px (desktop and phone).
// @kind:walkthrough
// @feature:provisioning
import { test, expect, open, a11y } from '../fixtures.mjs'

const MIN = 44
const LIST = (url) => url.pathname === '/api/v1/provisioning-codes'
const ROWS = {
  data: [
    { id: 'prv_walk000000000001', label: 'AVD session hosts', group_id: '', os: 'windows', code_hint: 'k7q2', max_uses: 10, uses: 3, uses_left: 7, state: 'open',
      task_cap: 'catalog', replace: true, keep_newest: 3, expires_at: new Date(Date.now() + 80 * 864e5).toISOString(), last_used_at: new Date(Date.now() - 36e5).toISOString(),
      last_device_id: 'dev_walk', last_addr: '203.0.113.7', created_by: 'usr_x', created_by_name: 'E2E Admin', created_at: new Date(Date.now() - 864e6).toISOString(),
      command_unattended: "irm -Headers @{ 'X-RemoteHound-Code' = $env:RH_PROVISION_CODE } https://localhost:8443/e | iex" },
    { id: 'prv_walk000000000002', label: 'Linux servers', group_id: '', os: 'linux', code_hint: '', max_uses: 2, uses: 2, uses_left: 0, state: 'used_up',
      task_cap: 'off', replace: false, keep_newest: 0, expires_at: new Date(Date.now() + 864e5).toISOString(), last_used_at: null, last_device_id: '', last_addr: '',
      created_by: 'usr_y', created_by_name: '', created_at: new Date(Date.now() - 864e5).toISOString(), command_unattended: '' },
  ],
  meta: { total: 2 },
}

async function small(page, scope) {
  return page.locator(scope).evaluate((root, min) => {
    const out = []
    for (const el of root.querySelectorAll('a[href], button, input:not([type=hidden]):not(.switch__input), select, [role=button], [role=tab], label.switch')) {
      const r = el.getBoundingClientRect()
      if (r.width === 0 || r.height === 0 || el.closest('[hidden]')) continue
      if (r.width + 0.5 < min || r.height + 0.5 < min) out.push(`${el.tagName} "${(el.textContent || el.getAttribute('aria-label') || '').trim().slice(0, 30)}" ${Math.round(r.width)}×${Math.round(r.height)}`)
    }
    return out
  }, MIN)
}

test('@feature:provisioning the provisioning form and the list with data, light and dark, targets', async ({ page }, info) => {
  await page.route(LIST, route => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(ROWS) }))
  for (const scheme of ['light', 'dark']) {
    await page.emulateMedia({ colorScheme: scheme })
    await open(page, '/enroll?mode=provisioning')
    await expect(page.getByRole('heading', { name: 'Create a provisioning code' })).toBeVisible()
    const list = page.getByRole('region', { name: 'Provisioning codes' })
    await expect(list.locator('[aria-busy="true"]')).toHaveCount(0)
    await expect(list.getByRole('row').filter({ hasText: 'AVD session hosts' })).toContainText('7 of 10 left')
    await expect(list.getByRole('row').filter({ hasText: 'AVD session hosts' })).toContainText('keeps newest 3')
    await expect(page.getByRole('spinbutton', { name: 'Keep only the newest machines' })).toHaveValue('') // off by default
    await expect(list.getByRole('row').filter({ hasText: 'Linux servers' })).toContainText('Used up') // words, not only colour
    await expect(page.getByRole('combobox', { name: 'Device tasks allowed' }).locator('option')).toHaveText(['Off: no device tasks', 'Catalog: built-in tasks only'])
    await a11y(page)
    expect(await small(page, '.enroll')).toEqual([])
    expect(await small(page, '[aria-labelledby="prov-h"]')).toEqual([])
    await page.screenshot({ path: info.outputPath(`provisioning-${scheme}.png`), fullPage: true })
  }
  // The form checks itself before sending: machine type is required.
  await page.getByRole('textbox', { name: 'Label' }).fill('Walk')
  await page.getByRole('button', { name: 'Create provisioning code' }).click()
  await expect(page.getByText('Choose the machine type: Linux, Windows or macOS.')).toBeVisible()
  // Keep only the newest machines: 1 to 100, checked before sending.
  await page.getByRole('combobox', { name: 'Machine type' }).selectOption('windows')
  await page.getByRole('spinbutton', { name: 'Keep only the newest machines' }).fill('101')
  await page.getByRole('button', { name: 'Create provisioning code' }).click()
  await expect(page.getByText('Between 1 and 100, or leave it empty to keep every machine.')).toBeVisible()
  // Back returns to the one-time code wizard.
  await page.getByRole('button', { name: 'Back' }).click()
  await expect(page.getByRole('button', { name: 'Create code', exact: true })).toBeVisible()
})

test('@feature:provisioning the list: empty state', async ({ page }) => {
  await page.route(LIST, route => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ data: [], meta: { total: 0 } }) }))
  await open(page, '/enroll')
  const list = page.getByRole('region', { name: 'Provisioning codes' })
  await expect(list.getByText('No provisioning codes')).toBeVisible()
  await a11y(page)
})

test('@feature:provisioning the list: error state shows the request ID and retries', async ({ page }) => {
  page.allowedErrors = [/500/]
  await page.route(LIST, route => route.fulfill({
    status: 500, headers: { 'Content-Type': 'application/problem+json', 'X-Request-Id': 'e2e-prov-0001' },
    body: JSON.stringify({ type: 'about:blank', title: 'Internal Server Error', status: 500, code: 'INTERNAL', detail: 'Forced by the e2e test.', request_id: 'e2e-prov-0001' }),
  }))
  await open(page, '/enroll')
  const list = page.getByRole('region', { name: 'Provisioning codes' })
  const err = list.getByRole('alert').filter({ hasText: 'e2e-prov-0001' })
  await expect(err).toBeVisible()
  await a11y(page)
  await page.unrouteAll()
  await err.getByRole('button', { name: 'Try again' }).click()
  await expect(list.getByRole('alert').filter({ hasText: 'e2e-prov-0001' })).toHaveCount(0)
})
