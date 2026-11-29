// @kind:e2e
// @feature:devices @feature:firewall @feature:notifications
// Alerts and automatic firewall rules through the real UI against the live bundle: the device page's
// "Seen from" table.
import { test, expect, open, api, auditFor, enrolDevice, ADMIN } from '../fixtures.mjs'
import { SEED_DEVICE } from '../global-setup.mjs'

/** Turn a settings switch on or off on the Settings screen and save. */
async function setSwitch(page, label, on) {
  await open(page, '/settings')
  const sw = page.getByRole('switch', { name: label })
  if ((await sw.isChecked()) !== on) {
    await page.getByText(label, { exact: true }).click()
    await page.getByRole('button', { name: 'Save changes' }).click()
    await expect(page.getByText('Settings saved')).toBeVisible()
  }
}

test('@feature:firewall turning on "allow the enrolment address" allowlists a new device', async ({ page, request }) => {
  await setSwitch(page, 'Allow the address a device enrols from', true)
  try {
    const id = await enrolDevice(request, { name: 'e2e-ada-autoallow' })
    await expect.poll(async () => (await api(request, ADMIN, 'GET', `/api/v1/firewall/entries?device_id=${id}`)).body.data.length).toBe(1)
    const e = (await api(request, ADMIN, 'GET', `/api/v1/firewall/entries?device_id=${id}`)).body.data[0]
    expect(e.label).toBe('enrolment address')
    expect(e.created_by).toBe('system')
    expect(e.profiles).toEqual(['tunnel'])
    expect(e.expires_at).toBeTruthy()
    expect((await auditFor(request, 'firewall.entry_create', `firewall_entry:${e.id}`)).length).toBe(1)

    // The device's Firewall tab shows it.
    await open(page, `/devices/${id}?tab=firewall`)
    await expect(page.getByRole('row', { name: /enrolment address/ })).toBeVisible()
    await api(request, ADMIN, 'DELETE', `/api/v1/devices/${id}`)
  } finally {
    await setSwitch(page, 'Allow the address a device enrols from', false)
  }
})

// Bans themselves are covered by the integration tests (a real ban here would block this test
// machine's address on the shared Docker host); this checks the admin UI around them.
test('@feature:firewall the Firewall screen shows Banned now and follows the Settings switch', async ({ page, request }) => {
  await open(page, '/firewall')
  const card = page.getByRole('region', { name: 'Banned now' })
  await expect(card).toBeVisible()
  await expect(card.getByText('Automatic bans are off')).toBeVisible()
  await expect(card.getByText('Nobody is banned')).toBeVisible()
  await setSwitch(page, 'Ban sources that keep failing', true)
  try {
    const s = (await api(request, ADMIN, 'GET', '/api/v1/settings')).body.data
    expect(s.firewall_auto_ban).toBe(true)
    expect(s.firewall_ban_tunnel_failures).toBe(10)
    expect(s.firewall_ban_repeat_minutes).toBe(1440)
    await open(page, '/firewall')
    await expect(page.getByRole('region', { name: 'Banned now' }).getByText('Automatic bans are off')).toHaveCount(0)
    expect((await api(request, ADMIN, 'GET', '/api/v1/firewall/bans')).status).toBe(200)
  } finally {
    await setSwitch(page, 'Ban sources that keep failing', false)
  }
})

test('@feature:devices the device page shows where the device was seen from', async ({ page }) => {
  await open(page, '/devices')
  await page.getByRole('searchbox', { name: 'Search devices' }).fill(SEED_DEVICE)
  await page.getByRole('row', { name: new RegExp(SEED_DEVICE) }).click()
  const card = page.getByRole('region', { name: 'Seen from' })
  await expect(card).toBeVisible()
  // The seed device enrolled through the API and never connected: one row, its enrolment address.
  await expect(card.getByRole('row', { name: /Enrolled from here/ })).toBeVisible()
})
