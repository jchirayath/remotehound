// Script-free enrollment (ADR-0005): both connection types show their ssh
// commands in light and dark, pass axe, and a one-time code never offers a
// script. Screenshots are the THEME-9 evidence.
// @kind:walkthrough
// @feature:enroll
import { test, expect, open, a11y } from '../fixtures.mjs'

async function createCode(page, mode) {
  await open(page, '/enroll')
  await page.getByLabel('Connection type').selectOption(mode)
  await page.getByRole('button', { name: 'Create code' }).click()
  await expect(page.getByRole('heading', { name: /type this on the device/i })).toBeVisible()
}

for (const scheme of ['light', 'dark']) {
  test(`@feature:enroll one-time code shows only ssh commands (${scheme})`, async ({ page }, info) => {
    await page.emulateMedia({ colorScheme: scheme })
    await createCode(page, 'attended')
    await expect(page.getByText('One-time session')).toBeVisible()
    await expect(page.getByRole('tab', { name: /powershell/i })).toHaveCount(0) // no script for a one-time code
    await expect(page.getByText(/StrictHostKeyChecking=yes/).first()).toBeVisible()
    await expect(page.getByText(/Server key fingerprint \(the command pins it\)/)).toContainText('SHA256:')
    await a11y(page)
    await page.screenshot({ path: info.outputPath(`enroll-onetime-unix-${scheme}.png`), fullPage: true })
    await page.getByRole('tab', { name: 'Windows' }).click()
    await expect(page.getByText(/host=%COMPUTERNAME%/).first()).toBeVisible()
    await expect(page.getByText(/Command Prompt/).first()).toBeVisible()
    await a11y(page)
    await page.screenshot({ path: info.outputPath(`enroll-onetime-windows-${scheme}.png`), fullPage: true })
  })

  test(`@feature:enroll install code offers a No script (ssh) tab (${scheme})`, async ({ page }, info) => {
    await page.emulateMedia({ colorScheme: scheme })
    await createCode(page, 'persistent')
    await expect(page.getByRole('tab', { name: /powershell/i })).toHaveCount(1) // the scripts are still there
    await page.getByRole('tab', { name: /no script/i }).click()
    await expect(page.getByText(/ssh-keygen -q -t ed25519/).first()).toBeVisible()
    await expect(page.getByText(/macOS \/ Linux: paste into Terminal/)).toBeVisible()
    await expect(page.getByText(/Windows: paste into Command Prompt/)).toBeVisible()
    // OS X 10.9/10.10 (no ed25519 or ECDSA): the older-Mac command pins the RSA host key and makes an RSA key.
    await expect(page.getByText(/Older Mac \(OS X 10\.9 Mavericks or 10\.10 Yosemite\)/)).toBeVisible()
    await expect(page.getByText(/ssh-keygen -q -t rsa -b 3072 -m PEM/).first()).toBeVisible()
    await expect(page.getByRole('button', { name: 'Copy older-Mac command' })).toBeVisible()
    await a11y(page)
    await page.screenshot({ path: info.outputPath(`enroll-install-ssh-${scheme}.png`), fullPage: true })
  })
}

// Revoking, from the list, the code the page is waiting on stops the wait at
// once: no more polling of a code that is gone (it used to fetch a 404 within
// 3 s, which the browser logs — and failed the journeys now and then).
test('@feature:enroll revoking the waited-on code from the list stops polling it', async ({ page }) => {
  const name = `poll-${Date.now()}`
  await open(page, '/enroll')
  await page.getByLabel('Device name (optional)').first().fill(name)
  await page.getByRole('button', { name: 'Create code' }).click()
  await expect(page.getByText('Waiting for the device…')).toBeVisible()
  const polls = []
  const onePath = /^\/api\/v1\/enrollments\/enr_[A-Za-z0-9]+$/
  page.on('request', r => { if (r.method() === 'GET' && onePath.test(new URL(r.url()).pathname)) polls.push(Date.now()) })
  const codes = page.getByRole('region', { name: 'Enrollment codes' }).or(page.locator('section[aria-labelledby=codes-h]'))
  await codes.getByRole('row').filter({ hasText: name }).first().getByRole('button', { name: 'Revoke' }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Revoke' }).click()
  await expect(page.getByText('Code revoked')).toBeVisible()
  const revokedAt = Date.now()
  await expect(page.getByRole('button', { name: 'Create code' })).toBeVisible() // back to step 1
  await page.waitForTimeout(4000) // nosemgrep: std.web.test-fixed-sleep -- proving an absence: no poll within one 3 s interval
  expect(polls.filter(t => t >= revokedAt)).toEqual([])
})
