// "Move saved logins" walkthrough (ADR-0017): the offer on the device page and its dialog, the blocked and
// error states, light and dark with axe, and targets at least 44 px. The answers are forced, so every state
// is reachable without a connected machine; the journey covers the real move.
// @kind:walkthrough
// @feature:devices
import { test, expect, open, a11y, enrollDevice } from '../fixtures.mjs'

const NAME = `e2e-move-walk-${Date.now().toString(36)}`
const SOURCE = {
  device_id: 'dev_e2eoldentry001', device_name: 'studio-old', hostname: 'studio.local', last_ip: '203.0.113.7',
  last_seen_at: new Date(Date.now() - 3 * 86400e3).toISOString(), created_at: new Date(Date.now() - 90 * 86400e3).toISOString(),
  new_enrolled_by_you: false, new_enrolled_by: 'bob@example.com',
  logins: [
    { service: 'ssh', scope: 'personal', username: 'ada' },
    { service: 'ssh', scope: 'shared', username: 'svc', stays: 'HAS_LOGIN' },
    { service: 'rdp', scope: 'personal', username: 'STUDIO\\ada', stays: 'NO_SERVICE' },
  ],
}

async function force(page, id, answer) {
  await page.route(url => url.pathname === `/api/v1/devices/${id}`, async route => {
    const res = await route.fetch()
    const body = await res.json()
    body.data.identity_warnings = [{ code: 'DUPLICATE_HOST', message: '"studio-old" reports the same machine.', other_device_id: SOURCE.device_id, other_device_name: 'studio-old' }]
    await route.fulfill({ response: res, body: JSON.stringify(body) })
  })
  await page.route(url => url.pathname === `/api/v1/devices/${id}/login-moves`, route => route.fulfill(answer))
}
const json = (status, body) => ({ status, contentType: status < 400 ? 'application/json' : 'application/problem+json', body: JSON.stringify(body) })

test('@feature:devices Move saved logins: offer and dialog, light and dark, targets', async ({ page, request }, info) => {
  const id = await enrollDevice(request, { name: NAME })
  await force(page, id, json(200, { data: [SOURCE] }))
  for (const scheme of ['light', 'dark']) {
    await page.emulateMedia({ colorScheme: scheme })
    await open(page, `/devices/${id}`)
    const go = page.getByRole('button', { name: 'Move saved logins' })
    await expect(go).toBeVisible()
    expect((await go.boundingBox()).height).toBeGreaterThanOrEqual(43.5)
    await a11y(page)
    await page.screenshot({ path: info.outputPath(`offer-${scheme}.png`), fullPage: true })
    await go.click()
    const dialog = page.getByRole('alertdialog')
    await expect(dialog).toContainText('203.0.113.7')
    await expect(dialog).toContainText('bob@example.com enrolled the new entry, not you.')
    await expect(dialog.getByRole('list', { name: 'Logins that stay' }).getByRole('listitem')).toHaveCount(2)
    for (const b of await dialog.getByRole('button').all()) await expect.poll(async () => (await b.boundingBox()).height).toBeGreaterThanOrEqual(43.5) // the dialog scales in
    await a11y(page)
    await page.screenshot({ path: info.outputPath(`dialog-${scheme}.png`) })
    await dialog.getByRole('button', { name: 'Cancel' }).click()
  }
})

test('@feature:devices Move saved logins: a connected old entry says why, without a button', async ({ page, request }) => {
  const id = await enrollDevice(request, { name: `${NAME}-blocked` })
  await force(page, id, json(200, { data: [{ ...SOURCE, blocked: 'studio-old is connected right now.' }] }))
  await open(page, `/devices/${id}`)
  await expect(page.getByText('studio-old is connected right now.')).toBeVisible()
  await expect(page.getByRole('button', { name: 'Move saved logins' })).toHaveCount(0)
  await a11y(page)
})

test('@feature:devices Move saved logins: a failed check shows the request ID and a retry; the page still works', async ({ page, request }) => {
  const id = await enrollDevice(request, { name: `${NAME}-error` })
  page.allowedErrors = [/status of 500/]
  await force(page, id, json(500, { title: 'Internal error', status: 500, code: 'INTERNAL', detail: 'Something broke.', request_id: 'req_e2emove001' }))
  await open(page, `/devices/${id}`)
  const warn = page.getByRole('status').filter({ hasText: 'Could not check the older entry' })
  await expect(warn).toContainText('req_e2emove001')
  await expect(warn.getByRole('button', { name: 'Try again' })).toBeVisible()
  await expect(page.getByRole('tab', { name: 'Overview' })).toBeVisible()
  await a11y(page)
})
