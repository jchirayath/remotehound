// Online/offline alerts walkthrough: the device page's Alerts card (both switches toggle and persist
// across a reload; a failed save puts the switch back and shows the request ID) and the device list's
// bulk Alerts… drawer (On / Off / Leave as it is applied to a selection), light and dark with axe,
// every target at least 44 px. The e2e devices never connect, so no notice is sent here: the
// debounce and delivery are covered by the integration tests.
// @kind:walkthrough
// @feature:device-alerts
import { test, expect, open, a11y, api, ADMIN, enrollDevice, auditFor } from '../fixtures.mjs'

const NAME = `e2e-alerts-walk-${Date.now().toString(36)}`
const MIN = 44
const ONLINE = 'Notify when it comes online'
const OFFLINE = 'Notify when it goes offline'

/** Visible controls under scope smaller than MIN px (a switch or checkbox counts through its label). */
async function small(page, scope) {
  await page.waitForFunction(() => document.getAnimations()
    .filter(a => a.effect?.getComputedTiming().iterations !== Infinity)
    .every(a => a.playState !== 'running'))
  return page.locator(scope).first().evaluate((root, min) => {
    const out = []
    for (const el of root.querySelectorAll('a[href], button, input:not([type=hidden]), select, [role=button], [role=switch]')) {
      const t = el.matches('input[type=checkbox], input[type=radio]') && el.labels?.length ? el.labels[0] : el
      const r = t.getBoundingClientRect()
      if (r.width === 0 || r.height === 0 || t.closest('[hidden]')) continue
      if (r.width + 0.5 < min || r.height + 0.5 < min) out.push(`${t.tagName} "${(t.textContent || t.getAttribute('aria-label') || '').trim().slice(0, 30)}" ${Math.round(r.width)}×${Math.round(r.height)}`)
    }
    return out
  }, MIN)
}

const device = async (request, id) => (await api(request, ADMIN, 'GET', `/api/v1/devices/${id}`)).body.data

test('@feature:device-alerts device Alerts card: both switches toggle and persist, light and dark, targets', async ({ page, request }, info) => {
  const id = await enrollDevice(request, { name: NAME })
  try {
    for (const scheme of ['light', 'dark']) {
      await page.emulateMedia({ colorScheme: scheme })
      await open(page, `/devices/${id}`)
      const card = page.getByRole('region', { name: 'Alerts', exact: true })
      await expect(card).toBeVisible()
      const want = scheme === 'light' // light turns them on, dark turns them off again
      for (const label of [ONLINE, OFFLINE]) {
        await expect(card.getByRole('switch', { name: label })).toBeChecked({ checked: !want })
        await card.getByText(label, { exact: true }).click()
        await expect(page.getByText(`${label}: ${want ? 'on' : 'off'}`)).toBeVisible()
        await expect(card.getByRole('switch', { name: label })).toBeEnabled() // the save finished
      }
      await expect.poll(async () => { const d = await device(request, id); return [d.notify_online, d.notify_offline] }).toEqual([want, want])
      await page.reload()
      const again = page.getByRole('region', { name: 'Alerts', exact: true })
      await expect(again.getByRole('switch', { name: ONLINE })).toBeChecked({ checked: want })
      await expect(again.getByRole('switch', { name: OFFLINE })).toBeChecked({ checked: want })
      await a11y(page)
      expect(await small(page, 'section[aria-labelledby="alerts-h"]')).toEqual([])
      await page.screenshot({ path: info.outputPath(`device-alerts-${scheme}.png`), fullPage: true })
    }
    // Each change was one device.update; turning both on and both off is four.
    expect((await auditFor(request, 'device.update', `device:${id}`)).filter(e => /notify_/.test(e.attrs?.fields || '')).length).toBe(4)
  } finally {
    await api(request, ADMIN, 'DELETE', `/api/v1/devices/${id}`)
  }
})

test('@feature:device-alerts device Alerts card: a failed save puts the switch back and shows the request ID', async ({ page, request }) => {
  const id = await enrollDevice(request, { name: `${NAME}-err` })
  try {
    page.allowedErrors = [/500/]
    await page.route(url => url.pathname === `/api/v1/devices/${id}/alerts`, route => route.fulfill({
      status: 500, headers: { 'Content-Type': 'application/problem+json', 'X-Request-Id': 'e2e-alerts-0001' },
      body: JSON.stringify({ type: 'about:blank', title: 'Internal Server Error', status: 500, code: 'INTERNAL', detail: 'Forced by the e2e test.', request_id: 'e2e-alerts-0001' }),
    }))
    await open(page, `/devices/${id}`)
    const card = page.getByRole('region', { name: 'Alerts', exact: true })
    await card.getByText(OFFLINE, { exact: true }).click()
    await expect(page.getByText('e2e-alerts-0001')).toBeVisible()
    await expect(card.getByRole('switch', { name: OFFLINE })).not.toBeChecked()
    expect((await device(request, id)).notify_offline).toBe(false)
  } finally {
    await api(request, ADMIN, 'DELETE', `/api/v1/devices/${id}`)
  }
})

test('@feature:device-alerts device list: the bulk Alerts… drawer applies a choice to the selection, light and dark, targets', async ({ page, request }) => {
  const ids = [await enrollDevice(request, { name: `${NAME}-a` }), await enrollDevice(request, { name: `${NAME}-b` })]
  try {
    await api(request, ADMIN, 'PATCH', `/api/v1/devices/${ids[1]}/alerts`, { notify_online: true }) // kept by "Leave as it is"
    for (const scheme of ['light', 'dark']) {
      await page.emulateMedia({ colorScheme: scheme })
      await open(page, `/devices?q=${NAME}-`)
      for (const n of ['a', 'b']) {
        const box = page.getByRole('checkbox', { name: `Select ${NAME}-${n}` })
        await expect(box).toBeVisible()
        await page.locator('label.check', { has: box }).click()
        await expect(box).toBeChecked()
      }
      await page.getByRole('button', { name: 'Alerts for 2…' }).click()
      const d = page.getByRole('dialog', { name: 'Online/offline alerts' })
      await expect(d.getByText('Applies to 2 selected devices.')).toBeVisible()
      // Nothing chosen: said next to the field, nothing sent.
      await d.getByRole('button', { name: 'Apply' }).click()
      await expect(d.getByText('Choose On or Off for at least one alert.')).toBeVisible()
      await a11y(page)
      expect(await small(page, 'dialog[open]')).toEqual([])
      const on = scheme === 'light'
      await d.getByLabel(OFFLINE).selectOption(on ? 'on' : 'off')
      await d.getByRole('button', { name: 'Apply' }).click()
      await expect(d).toHaveCount(0)
      await expect(page.getByText('Alerts updated on 2 devices.')).toBeVisible()
      await expect.poll(async () => Promise.all(ids.map(async id => (await device(request, id)).notify_offline))).toEqual([on, on])
      expect((await device(request, ids[0])).notify_online).toBe(false)
      expect((await device(request, ids[1])).notify_online).toBe(true)
    }
  } finally {
    for (const id of ids) await api(request, ADMIN, 'DELETE', `/api/v1/devices/${id}`)
  }
})
