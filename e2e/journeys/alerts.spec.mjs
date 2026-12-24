// @kind:e2e
// @feature:devices @feature:firewall @feature:notifications
// Alerts and automatic firewall rules through the real UI against the live bundle: the device page's
// "Seen from" table.
import { test, expect, open, api, auditFor, enrollDevice, ADMIN } from '../fixtures.mjs'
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

test('@feature:firewall turning on "allow the enrollment address" allowlists a new device', async ({ page, request }) => {
  await setSwitch(page, 'Allow the address a device enrolls from', true)
  try {
    const id = await enrollDevice(request, { name: 'e2e-ada-autoallow' })
    await expect.poll(async () => (await api(request, ADMIN, 'GET', `/api/v1/firewall/entries?device_id=${id}`)).body.data.length).toBe(1)
    const e = (await api(request, ADMIN, 'GET', `/api/v1/firewall/entries?device_id=${id}`)).body.data[0]
    expect(e.label).toBe('enrollment address')
    expect(e.created_by).toBe('system')
    expect(e.profiles).toEqual(['tunnel'])
    expect(e.expires_at).toBeTruthy()
    expect((await auditFor(request, 'firewall.entry_create', `firewall_entry:${e.id}`)).length).toBe(1)

    // The device's Firewall tab shows it.
    await open(page, `/devices/${id}?tab=firewall`)
    await expect(page.getByRole('row', { name: /enrollment address/ })).toBeVisible()
    await api(request, ADMIN, 'DELETE', `/api/v1/devices/${id}`)
  } finally {
    await setSwitch(page, 'Allow the address a device enrolls from', false)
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

test('@feature:notifications an admin adds a Slack channel, tests it and removes it; the URL is never shown again', async ({ page, request }) => {
  const url = 'https://hooks.slack.example/services/T0ADA/B0ADA/e2eSecretPart'
  page.allowedErrors = [/status of 502/] // the test send fails (.example never resolves)
  for (const c of (await api(request, ADMIN, 'GET', '/api/v1/notifications/channels')).body.data) {
    if (c.label === 'e2e Ada Slack') await api(request, ADMIN, 'DELETE', `/api/v1/notifications/channels/${c.id}`) // a previous run's leftover
  }
  await open(page, '/settings')
  const card = page.getByRole('region', { name: 'Push and chat notifications' })
  await expect(card.getByText('No push or chat channels')).toBeVisible()
  await card.getByRole('button', { name: 'Add channel' }).click()
  const d = page.getByRole('dialog', { name: 'Add a notification channel' })
  await d.getByLabel('Channel').selectOption('slack')
  await d.getByLabel('Name').fill('e2e Ada Slack')
  await d.getByLabel('URL').fill(url)
  await d.getByRole('button', { name: 'Add channel' }).click()
  await expect(card.getByText('e2e Ada Slack')).toBeVisible()
  await expect(card.getByText('hooks.slack.example')).toBeVisible()
  await expect(page.getByText('e2eSecretPart')).toHaveCount(0)

  const list = (await api(request, ADMIN, 'GET', '/api/v1/notifications/channels')).body
  const ch = list.data.find(c => c.label === 'e2e Ada Slack')
  expect(JSON.stringify(list)).not.toContain('e2eSecretPart')
  expect((await auditFor(request, 'notify.channel_create', `notify_channel:${ch.id}`)).length).toBe(1)

  // .example never resolves, so the test fails — with the host, never the URL.
  await card.getByRole('button', { name: 'Test' }).click()
  await expect(card.getByText('Test failed')).toBeVisible()
  await expect(page.getByText('e2eSecretPart')).toHaveCount(0)
  expect((await auditFor(request, 'notify.channel_test', `notify_channel:${ch.id}`)).length).toBe(1)

  // The error toast names the host only; dismiss it so it does not cover the list.
  const alert = page.getByRole('alert').filter({ hasText: 'hooks.slack.example' })
  await expect(alert).toBeVisible()
  await alert.getByRole('button', { name: 'Dismiss notification' }).click()
  await card.getByRole('button', { name: 'Remove e2e Ada Slack' }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Remove channel' }).click()
  await expect(card.getByText('e2e Ada Slack')).toHaveCount(0)
  expect((await auditFor(request, 'notify.channel_delete', `notify_channel:${ch.id}`)).length).toBe(1)
})

test('@feature:notifications a private webhook address is refused next to the field', async ({ page }) => {
  page.allowedErrors = [/status of 400/] // the refused save
  await open(page, '/settings')
  const card = page.getByRole('region', { name: 'Push and chat notifications' })
  await card.getByRole('button', { name: 'Add channel' }).click()
  const d = page.getByRole('dialog', { name: 'Add a notification channel' })
  await d.getByLabel('Channel').selectOption('discord')
  await d.getByLabel('Name').fill('internal')
  await d.getByLabel('URL').fill('https://169.254.169.254/latest/meta-data')
  await d.getByRole('button', { name: 'Add channel' }).click()
  await expect(d.getByText(/private, loopback and link-local addresses are not allowed/i)).toBeVisible()
})

test('@feature:devices the device page shows where the device was seen from', async ({ page }) => {
  await open(page, '/devices')
  await page.getByRole('searchbox', { name: 'Search devices' }).fill(SEED_DEVICE)
  await page.getByRole('row', { name: new RegExp(SEED_DEVICE) }).click()
  const card = page.getByRole('region', { name: 'Seen from', exact: true })
  await expect(card).toBeVisible()
  // The seed device enrolled through the API and never connected: one row, its enrollment address.
  await expect(card.getByRole('row', { name: /Enrolled from here/ })).toBeVisible()
})
