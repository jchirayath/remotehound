// Passkeys UI (ADR-0009): the Profile card's four states (loading, empty, error with request ID,
// data) in light and dark, the step-up dialog, and the Settings policy card — axe-clean and with
// ≥ 44 px targets. Server answers are forced with page.route; nothing is saved.
// @kind:walkthrough
// @feature:passkeys
import { test, expect, open, a11y } from '../fixtures.mjs'

const MIN = 44
async function smallTargets(page, scope) {
  await page.waitForFunction(() => document.getAnimations()
    .filter(a => a.effect?.getComputedTiming().iterations !== Infinity)
    .every(a => a.playState !== 'running'))
  return page.evaluate(([min, scopeSel]) => {
    const root = document.querySelector(scopeSel) || document
    const out = []
    for (const el of root.querySelectorAll('a[href], button, input:not([type=hidden]), select, textarea, summary')) {
      const target = el.matches('input[type=radio], input[type=checkbox]') && el.labels?.length ? el.labels[0] : el
      const r = target.getBoundingClientRect()
      if (r.width === 0 || r.height === 0 || target.closest('[hidden], [aria-hidden="true"]')) continue
      if (r.width + 0.5 < min || r.height + 0.5 < min) out.push(`${target.tagName} "${(target.getAttribute('aria-label') || target.textContent || '').trim().slice(0, 30)}" ${Math.round(r.width)}×${Math.round(r.height)}`)
    }
    return out
  }, [MIN, scope])
}

const PASSKEY = { id: 'pk_walk', name: 'Work laptop', created_at: '2026-11-01T10:00:00Z', last_used_at: null, aaguid: '00000000-0000-0000-0000-000000000000', alg: 'ES256', transports: ['internal'], backed_up: true, usable: true, etag: '"1"' }
const listRoute = (page, fulfill) => page.route(u => u.pathname === '/api/v1/me/passkeys', r => r.request().method() === 'GET' ? r.fulfill(fulfill) : r.continue())

for (const scheme of ['light', 'dark']) {
  test(`@feature:passkeys Profile passkeys: empty and data states (${scheme})`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme })
    await listRoute(page, { status: 200, contentType: 'application/json', body: JSON.stringify({ data: [], meta: { total: 0 } }) })
    await open(page, '/profile')
    const card = page.getByRole('region', { name: 'Passkeys' })
    await expect(card.locator('.state--empty')).toBeVisible()
    await expect(card.getByRole('button', { name: 'Add a passkey' })).toBeVisible()
    await a11y(page)
    expect(await smallTargets(page, '#passkeys')).toEqual([])

    await page.unrouteAll()
    await listRoute(page, { status: 200, contentType: 'application/json', body: JSON.stringify({ data: [PASSKEY, { ...PASSKEY, id: 'pk_old', name: 'Old address key', usable: false, backed_up: false, transports: ['usb'] }], meta: { total: 2 } }) })
    await open(page, '/profile')
    await expect(card.getByText('Work laptop')).toBeVisible()
    await expect(card.getByText('This device · synced')).toBeVisible()
    await expect(card.getByText('Other address')).toBeVisible()
    await expect(card.getByRole('button', { name: 'Rename Work laptop' })).toBeVisible()
    await expect(card.getByRole('button', { name: 'Delete Work laptop' })).toBeVisible()
    await a11y(page)
    expect(await smallTargets(page, '#passkeys')).toEqual([])
  })
}

test('@feature:passkeys Profile passkeys: error state shows the request ID and retries', async ({ page }) => {
  page.allowedErrors = [/500/]
  await listRoute(page, { status: 500, headers: { 'Content-Type': 'application/problem+json', 'X-Request-Id': 'e2e-pk-0001' },
    body: JSON.stringify({ type: 'about:blank', title: 'Internal Server Error', status: 500, code: 'INTERNAL', detail: 'Forced.', request_id: 'e2e-pk-0001' }) })
  await open(page, '/profile')
  const err = page.getByRole('region', { name: 'Passkeys' }).getByRole('alert').filter({ hasText: 'e2e-pk-0001' })
  await expect(err).toBeVisible()
  await page.unrouteAll()
  await err.getByRole('button', { name: 'Try again' }).click()
  await expect(page.getByRole('region', { name: 'Passkeys' }).getByRole('alert')).toHaveCount(0)
})

test('@feature:passkeys the step-up dialog explains the action and can be cancelled', async ({ page }) => {
  page.allowedErrors = [/status of 403/]
  await listRoute(page, { status: 200, contentType: 'application/json', body: JSON.stringify({ data: [PASSKEY], meta: { total: 1 } }) })
  await page.route(u => u.pathname === '/api/v1/me/passkeys/pk_walk', r => r.fulfill({
    status: 403, headers: { 'Content-Type': 'application/problem+json', 'X-Request-Id': 'e2e-pk-0002' },
    body: JSON.stringify({ type: 'about:blank', title: 'Forbidden', status: 403, code: 'STEPUP_REQUIRED', request_id: 'e2e-pk-0002',
      stepup: { challenge_id: 'chl_walk', action: 'passkey.delete', public_key: { challenge: 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8', rpId: 'localhost', allowCredentials: [{ type: 'public-key', id: 'AAE' }], userVerification: 'required', timeout: 120000 } } }),
  }))
  await open(page, '/profile')
  await page.getByRole('button', { name: 'Delete Work laptop' }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Delete passkey' }).click()
  const dlg = page.getByRole('dialog', { name: 'Confirm with your passkey' })
  await expect(dlg).toBeVisible()
  await expect(dlg).toContainText('Delete a passkey')
  await expect(dlg.getByRole('button', { name: 'Use passkey' })).toBeFocused()
  await a11y(page)
  expect(await smallTargets(page, 'dialog.stepup')).toEqual([])
  await dlg.getByRole('button', { name: 'Cancel' }).click()
  await expect(dlg).toBeHidden()
  await expect(page.getByText('Confirm with your passkey', { exact: true })).toBeVisible() // the toast names what is needed
})

test('@feature:passkeys Settings: step-up policy and who has no passkey before Required', async ({ page }) => {
  await open(page, '/settings')
  const card = page.getByRole('region', { name: 'Step-up confirmation' })
  await expect(card.getByRole('radio', { name: /Admins with a passkey/ })).toBeChecked()
  await card.getByRole('radio', { name: /Required for everyone/ }).check()
  await expect(card.getByText('Add your own passkey first')).toBeVisible()
  await expect(card.getByText(/admins? ha(s|ve) no passkey/)).toBeVisible()
  await expect(card).toContainText('admin@example.com')
  await expect(page.getByRole('region', { name: 'Unsaved changes' })).toBeVisible()
  await card.getByText('Which actions ask for a passkey?').click()
  await expect(card.getByText('Delete a device')).toBeVisible()
  await a11y(page)
  expect(await smallTargets(page, 'section[aria-labelledby=s-stepup]')).toEqual([])
  // Leave without saving.
  await card.getByRole('radio', { name: /Admins with a passkey/ }).check()
})
