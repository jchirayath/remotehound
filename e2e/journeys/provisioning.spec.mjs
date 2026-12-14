// @kind:e2e
// @feature:provisioning
// Provisioning codes (ADR-0011) through the real UI and API: an admin creates one on Enroll
// (Connection type → Provisioning), sees it once with the build-script command, a "build" enrolls
// twice with it through the header form (the second rebuild replaces the first, offline entry), the
// device page names the code, it refuses a third machine, and the admin revokes it. An operator
// never sees the option or the API.
import { test, expect, open, api, ADMIN, OPERATOR, sshPublicKey, auditFor, a11y } from '../fixtures.mjs'

async function redeem(request, code, hostname) {
  const res = await request.post(ADMIN + '/api/v1/enroll', { ignoreHTTPSErrors: true,
    data: { code, public_key: await sshPublicKey(), hostname, os: 'linux', client_version: '4', services: [{ kind: 'ssh', remote_port: 22 }] } })
  return { status: res.status(), body: await res.json() }
}

test('@feature:provisioning create a provisioning code, enroll two rebuilds with it, revoke it', async ({ page, request }) => {
  const stamp = Date.now().toString(36)
  const label = `E2E builds ${stamp}`
  const host = `e2e-prov-${stamp}`
  await open(page, '/enroll')
  await page.getByRole('combobox', { name: 'Connection type' }).selectOption('provisioning')
  await expect(page.getByRole('heading', { name: 'Create a provisioning code' })).toBeVisible()
  await expect(page.getByText('Treat a provisioning code like a password').first()).toBeVisible()
  await page.getByRole('textbox', { name: 'Label' }).fill(label)
  await page.getByRole('combobox', { name: 'Machine type' }).selectOption('linux')
  await page.getByRole('spinbutton', { name: 'Enrollments allowed' }).fill('2')
  await page.getByRole('combobox', { name: 'Device tasks allowed' }).selectOption('catalog')
  await page.getByText('Replace the old entry of a rebuilt machine').click()
  await page.getByRole('button', { name: 'Create provisioning code' }).click()

  // Shown once, with the build-script command that reads it from the environment.
  await expect(page.getByRole('heading', { name: `Provisioning code “${label}”` })).toBeVisible()
  const blocks = page.locator('.code pre')
  const code = (await blocks.nth(0).textContent()).trim()
  expect(code).toMatch(/^rhp_[a-hjkmnp-z2-9]{32}$/)
  const script = await blocks.nth(1).textContent()
  expect(script).toContain('X-RemoteHound-Code')
  expect(script).toContain('$RH_PROVISION_CODE')
  expect(script).toContain('--tasks=catalog')
  expect(script).not.toContain(code)
  expect(await blocks.nth(2).textContent()).toContain(`/e/${code}`)
  await a11y(page)
  await page.getByRole('button', { name: 'Done, I stored the code' }).click()
  const list = page.getByRole('region', { name: 'Provisioning codes' })
  const row = list.getByRole('row').filter({ hasText: label })
  await expect(row).toContainText('2 of 2 left')
  const prov = (await api(request, ADMIN, 'GET', '/api/v1/provisioning-codes')).body.data.find(p => p.label === label)
  expect(prov.code).toBeUndefined()
  expect(await auditFor(request, 'provisioning.create', `provisioning:${prov.id}`)).toHaveLength(1)

  // The build fetches the script with the code in a header: never in the URL.
  const sh = await request.get(ADMIN + '/e', { ignoreHTTPSErrors: true, headers: { 'X-RemoteHound-Code': code, 'User-Agent': 'curl/8.6.0' } })
  expect(await sh.text()).toContain(`RH_CODE='${code}'`)

  // Two rebuilds of the same machine: the second replaces the first (offline) entry.
  const first = await redeem(request, code, host)
  expect(first.status).toBe(201)
  const second = await redeem(request, code, host)
  expect(second.status).toBe(201)
  expect((await api(request, ADMIN, 'GET', `/api/v1/devices/${first.body.data.device_id}`)).status).toBe(404)
  const del = await auditFor(request, 'device.delete', `device:${first.body.data.device_id}`)
  expect(del).toHaveLength(1)
  expect(del[0].attrs.reason).toBe(`replaced by ${second.body.data.device_id}`)
  const third = await redeem(request, code, `${host}-3`)
  expect(third.status).toBe(410)
  expect(third.body.code).toBe('ENROLL_CODE_USED')

  await open(page, `/devices/${second.body.data.device_id}`)
  await expect(page.getByText(`Enrolled with provisioning code “${label}”`)).toBeVisible()

  await open(page, '/enroll')
  await expect(row).toContainText('0 of 2 left')
  await expect(row).toContainText('Used up')
  await row.getByRole('button', { name: 'Revoke' }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Revoke' }).click()
  await expect(page.getByText('Provisioning code revoked')).toBeVisible()
  await expect(row).toHaveCount(0)
  expect(await auditFor(request, 'provisioning.revoke', `provisioning:${prov.id}`)).toHaveLength(1)
  // Clean up the enrolled device so later runs start from the same state.
  expect((await api(request, ADMIN, 'DELETE', `/api/v1/devices/${second.body.data.device_id}`)).status).toBe(204)
})

// Keep only the newest machines (ADR-0011 addendum) through the real UI: the option is stored and
// shown; two rebuilds with new hostnames moments apart are both kept, because a machine enrolled in
// the last 15 minutes is never trimmed (the trim itself is covered in internal/integration).
test('@feature:provisioning keep only the newest machines: created, listed, recent machines kept', async ({ page, request }) => {
  const stamp = Date.now().toString(36)
  const label = `E2E pool ${stamp}`
  await open(page, '/enroll?mode=provisioning')
  await page.getByRole('textbox', { name: 'Label' }).fill(label)
  await page.getByRole('combobox', { name: 'Machine type' }).selectOption('linux')
  await page.getByRole('spinbutton', { name: 'Enrollments allowed' }).fill('100')
  await page.getByRole('spinbutton', { name: 'Keep only the newest machines' }).fill('1')
  await page.getByRole('button', { name: 'Create provisioning code' }).click()
  await expect(page.getByText('keeps only the newest 1 machines')).toBeVisible()
  const code = (await page.locator('.code pre').nth(0).textContent()).trim()
  await page.getByRole('button', { name: 'Done, I stored the code' }).click()
  const row = page.getByRole('region', { name: 'Provisioning codes' }).getByRole('row').filter({ hasText: label })
  await expect(row).toContainText('keeps newest 1')
  const prov = (await api(request, ADMIN, 'GET', '/api/v1/provisioning-codes')).body.data.find(p => p.label === label)
  expect(prov.keep_newest).toBe(1)
  const audit = await auditFor(request, 'provisioning.create', `provisioning:${prov.id}`)
  expect(audit[0].attrs.keep_newest).toBe(1)

  const a = await redeem(request, code, `avdh${stamp}a`)
  const b = await redeem(request, code, `avdh${stamp}b`)
  expect(a.status).toBe(201)
  expect(b.status).toBe(201)
  for (const d of [a, b]) expect((await api(request, ADMIN, 'GET', `/api/v1/devices/${d.body.data.device_id}`)).status).toBe(200)
  expect(await auditFor(request, 'device.delete', `device:${a.body.data.device_id}`)).toHaveLength(0)

  expect((await api(request, ADMIN, 'DELETE', `/api/v1/provisioning-codes/${prov.id}`)).status).toBe(204)
  for (const d of [a, b]) expect((await api(request, ADMIN, 'DELETE', `/api/v1/devices/${d.body.data.device_id}`)).status).toBe(204)
})

test('@feature:provisioning an operator gets neither the option nor the API', async ({ page, request }) => {
  page.allowedErrors = [/status of 403/]
  expect((await api(request, OPERATOR, 'GET', '/api/v1/provisioning-codes')).status).toBe(403)
  expect((await api(request, OPERATOR, 'POST', '/api/v1/provisioning-codes', { label: 'Nope', os: 'linux' })).status).toBe(403)
  await page.goto(OPERATOR + '/enroll')
  await expect(page.locator('h1').first()).toBeVisible()
  await expect(page.getByRole('combobox', { name: 'Connection type' }).locator('option[value=provisioning]')).toHaveCount(0)
  await expect(page.getByRole('region', { name: 'Provisioning codes' })).toHaveCount(0)
})
