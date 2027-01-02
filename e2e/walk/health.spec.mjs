// Device health walkthrough (ADR-0010): the device page's Health tab and the Overview Health card in
// all four states (loading finishes; empty, error with request ID, data), light and dark with axe,
// and every target at least 44 px. The data state is the server's answer for a device that never
// connects, plus a forced answer with issues (the e2e devices cannot run the inventory).
// @kind:walkthrough
// @feature:health
import { test, expect, open, a11y, api, ADMIN, enrollDevice } from '../fixtures.mjs'

const NAME = `e2e-health-walk-${Date.now().toString(36)}`
const MIN = 44

const REPORT = (id) => ({
  data: {
    device_id: id, status: 'critical', inventory: 'fresh', collect_enabled: true, collected_at: new Date().toISOString(),
    evaluated_at: new Date().toISOString(),
    issues: [
      { rule: 'disk_low', level: 'critical', title: 'Low disk space (3% free)', reason: '2.9 GiB free of 95.4 GiB on /.', fix: 'Free space on the machine.' },
      { rule: 'sleep_on_ac', level: 'warning', title: 'Sleeps on AC power', reason: 'The computer sleeps after 30 minutes idle on AC power: the device will drop its tunnel when idle.',
        fix: 'Turn computer sleep off on AC power with the Power settings task (sleep 0 on AC).', fix_task: { task: 'power.set', params: { on: 'ac', sleep_minutes: '0' }, available: true } },
      { rule: 'client_old', level: 'info', title: 'Client update available', reason: 'The device runs client v1; this server ships v2.', fix: 'Update the client.',
        fix_task: { task: 'client.update', params: {}, available: false, why: 'needs task level custom (the device is at catalog)' } },
    ],
    latest: { collected_at: new Date().toISOString(), run_id: 'run_e2ewalk01', os_name: 'Ubuntu', os_version: '22.04', os_build: '6.8.0-45-generic', updates_pending: 3,
      updates_security: 0, disk_total_kb: 100000000, disk_free_kb: 3000000, uptime_seconds: 90000, battery_present: false, sleep_ac_minutes: 30, sleep_battery_minutes: 30,
      encryption: 'on', firewall: 'off', probe_errors: ['firewall'] },
    history: [{ collected_at: new Date().toISOString(), run_id: 'run_e2ewalk01', os_name: 'Ubuntu', os_version: '22.04', updates_pending: 3, disk_total_kb: 100000000, disk_free_kb: 3000000 }],
  },
})

async function small(page, scope) {
  return page.locator(scope).evaluate((root, min) => {
    const out = []
    for (const el of root.querySelectorAll('a[href], button, input:not([type=hidden]), select, [role=button], [role=tab]')) {
      const r = el.getBoundingClientRect()
      if (r.width === 0 || r.height === 0 || el.closest('[hidden]')) continue
      if (r.width + 0.5 < min || r.height + 0.5 < min) out.push(`${el.tagName} "${(el.textContent || el.getAttribute('aria-label') || '').trim().slice(0, 30)}" ${Math.round(r.width)}×${Math.round(r.height)}`)
    }
    return out
  }, MIN)
}

test('@feature:health device Health tab: data state with issues and fixes, light and dark, targets', async ({ page, request }, info) => {
  const id = await enrollDevice(request, { name: NAME, os: 'linux' })
  await page.route(url => url.pathname === `/api/v1/devices/${id}/health`, route => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(REPORT(id)) }))
  for (const scheme of ['light', 'dark']) {
    await page.emulateMedia({ colorScheme: scheme })
    await open(page, `/devices/${id}?tab=health`)
    await expect(page.locator('[aria-busy="true"]')).toHaveCount(0)
    const issues = page.getByRole('list', { name: 'Health issues' })
    await expect(issues.getByRole('listitem')).toHaveCount(3)
    await expect(issues.getByRole('listitem').first()).toContainText('Critical') // words, not only color
    await expect(page.getByText('Disk encryption (LUKS)')).toBeVisible()
    await expect(page.getByRole('list', { name: 'Inventory history, newest first' }).getByRole('listitem')).toHaveCount(1)
    await a11y(page)
    expect(await small(page, '.health')).toEqual([])
    await page.screenshot({ path: info.outputPath(`device-health-${scheme}.png`), fullPage: true })
  }
  // A fix the device cannot run says why instead of offering a button.
  await expect(page.getByText(/not on this device now: needs task level custom/)).toBeVisible()
})

test('@feature:health device Health tab: Mute a finding, the Muted card and Unmute, light and dark, targets', async ({ page, request }, info) => {
  const id = await enrollDevice(request, { name: `${NAME}-mute`, os: 'linux' })
  const rep = REPORT(id)
  rep.data.muted = [{ rule: 'battery_service', level: 'warning', title: 'Battery needs service', reason: 'The battery condition is Service Recommended.', fix: 'Replace the battery.',
    muted_by: 'Ada Admin', muted_at: new Date(Date.now() - 3600e3).toISOString(), muted_until: new Date(Date.now() + 89 * 86400e3).toISOString() }]
  const calls = []
  await page.route(url => url.pathname === `/api/v1/devices/${id}/health`, route => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(rep) }))
  await page.route(url => url.pathname.startsWith(`/api/v1/devices/${id}/health/mutes`), route => {
    const r = route.request()
    calls.push(`${r.method()} ${new URL(r.url()).pathname.replace(`/api/v1/devices/${id}`, '')} ${r.postData() || ''}`.trim())
    return r.method() === 'DELETE' ? route.fulfill({ status: 204 }) : route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(rep) })
  })
  for (const scheme of ['light', 'dark']) {
    await page.emulateMedia({ colorScheme: scheme })
    await open(page, `/devices/${id}?tab=health`)
    await expect(page.locator('[aria-busy="true"]')).toHaveCount(0)
    const issues = page.getByRole('list', { name: 'Health issues' })
    await expect(issues.getByRole('button', { name: 'Mute' })).toHaveCount(3) // one per finding
    const muted = page.getByRole('list', { name: 'Muted health findings' })
    await expect(muted.getByRole('listitem')).toHaveCount(1)
    await expect(muted).toContainText('Muted by Ada Admin')
    await expect(muted).toContainText('until')
    await expect(muted.getByRole('button', { name: 'Unmute' })).toBeVisible()
    await a11y(page)
    expect(await small(page, '.health')).toEqual([])
    await page.screenshot({ path: info.outputPath(`device-health-muted-${scheme}.png`), fullPage: true })
  }
  // Mute asks first, then posts the finding's rule.
  await page.getByRole('list', { name: 'Health issues' }).getByRole('listitem').nth(1).getByRole('button', { name: 'Mute' }).click()
  const dlg = page.getByRole('alertdialog')
  await expect(dlg).toContainText('90 days')
  await dlg.getByRole('button', { name: 'Mute' }).click()
  await expect(page.getByText('Finding muted')).toBeVisible()
  await page.getByRole('list', { name: 'Muted health findings' }).getByRole('button', { name: 'Unmute' }).click()
  await expect(page.getByText('Finding shows again')).toBeVisible()
  expect(calls).toEqual(['POST /health/mutes {"rule":"sleep_on_ac"}', 'DELETE /health/mutes/battery_service'])
})

test('@feature:health device Health tab: a security posture finding offers no Mute', async ({ page, request }) => {
  const id = await enrollDevice(request, { name: `${NAME}-posture`, os: 'linux' })
  const rep = REPORT(id)
  rep.data.issues.unshift({ rule: 'posture_protection', level: 'warning', title: 'Malware protection weak', reason: 'Real-time protection is off.', fix: 'Turn it on.' })
  await page.route(url => url.pathname === `/api/v1/devices/${id}/health`, route => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(rep) }))
  await open(page, `/devices/${id}?tab=health`)
  const issues = page.getByRole('list', { name: 'Health issues' })
  await expect(issues.getByRole('listitem')).toHaveCount(4)
  await expect(issues.getByRole('listitem').first().getByRole('button', { name: 'Mute' })).toHaveCount(0)
  await expect(issues.getByRole('button', { name: 'Mute' })).toHaveCount(3)
})

test('@feature:health device Health tab: the server\'s answer for a device without tasks (empty facts, how to enable)', async ({ page, request }) => {
  const id = await enrollDevice(request, { name: `${NAME}-off`, os: 'linux' })
  await open(page, `/devices/${id}?tab=health`)
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0)
  await expect(page.getByText('No inventory (tasks off)', { exact: true }).first()).toBeVisible()
  const facts = page.getByRole('region', { name: 'Latest inventory' })
  await expect(facts.locator('.state--empty')).toBeVisible()
  await a11y(page)
})

test('@feature:health device Health tab: error state shows the request ID and retries', async ({ page, request }) => {
  const id = await enrollDevice(request, { name: `${NAME}-err`, os: 'linux' })
  page.allowedErrors = [/500/]
  await page.route(url => url.pathname === `/api/v1/devices/${id}/health`, route => route.fulfill({
    status: 500, headers: { 'Content-Type': 'application/problem+json', 'X-Request-Id': 'e2e-health-0001' },
    body: JSON.stringify({ type: 'about:blank', title: 'Internal Server Error', status: 500, code: 'INTERNAL', detail: 'Forced by the e2e test.', request_id: 'e2e-health-0001' }),
  }))
  await open(page, `/devices/${id}?tab=health`)
  const err = page.getByRole('alert').filter({ hasText: 'e2e-health-0001' })
  await expect(err).toBeVisible()
  await page.unrouteAll()
  await err.getByRole('button', { name: 'Try again' }).click()
  await expect(page.getByRole('alert').filter({ hasText: 'e2e-health-0001' })).toHaveCount(0)
  await expect(page.getByRole('heading', { name: 'Health', exact: true })).toBeVisible()
})

test('@feature:health Overview Health card: data, empty and error states', async ({ page, request }) => {
  const live = (await api(request, ADMIN, 'GET', '/api/v1/health/summary')).body.data
  await open(page, '/')
  const card = page.getByRole('region', { name: 'Health' })
  await expect(card.getByRole('list', { name: 'Devices by health' }).getByRole('link')).toHaveCount(4)
  await expect(card.getByRole('link', { name: new RegExp(`^${live.by_status.ok}\\s*Healthy`) })).toBeVisible()
  expect(await small(page, '.health-summary')).toEqual([])

  await page.route(url => url.pathname === '/api/v1/health/summary', route => route.fulfill({ status: 200, contentType: 'application/json',
    body: JSON.stringify({ data: { devices: 0, by_status: {}, inventory: {}, top_issues: [], collect_enabled: false } }) }))
  await open(page, '/')
  await expect(page.getByRole('region', { name: 'Health' }).locator('.state--empty')).toBeVisible()

  page.allowedErrors = [/500/]
  await page.unrouteAll()
  await page.route(url => url.pathname === '/api/v1/health/summary', route => route.fulfill({
    status: 500, headers: { 'Content-Type': 'application/problem+json' },
    body: JSON.stringify({ type: 'about:blank', title: 'Internal Server Error', status: 500, code: 'INTERNAL', request_id: 'e2e-health-0002' }),
  }))
  await open(page, '/')
  await expect(page.getByRole('region', { name: 'Health' }).getByRole('alert')).toContainText('e2e-health-0002')
})
