// Connection history walkthrough (ADR-0016): the fleet screen and the device page's Connections tab
// with a made-up answer holding every state (the e2e devices never connect), light and dark with axe
// and 44 px targets; pointing at a bar shows its times; the range is kept in the address; the empty
// and error states (with request ID). Recording itself is covered by internal/integration.
// @kind:walkthrough
// @feature:connections
import { test, expect, open, a11y, enrollDevice } from '../fixtures.mjs'

const NAME = `e2e-conn-walk-${Date.now().toString(36)}`
const H = 3600e3
const MIN = 44

function answer(id) {
  const to = Date.now()
  const at = (h) => new Date(to - 24 * H + h * H).toISOString()
  return {
    device_id: id, name: NAME, group_id: '', online: true, status: 'active', from: at(0), to: at(24),
    summary: { uptime_percent: 81.24, online_seconds: 50400, offline_seconds: 11640, unknown_seconds: 24360, drops: 9, longest_offline_seconds: 7200 },
    segments: [
      { state: 'unknown', start: at(0), end: at(6) }, { state: 'online', start: at(6), end: at(12) },
      { state: 'offline', start: at(12), end: at(12.01) }, { state: 'online', start: at(12.01), end: at(16) },
      { state: 'unstable', start: at(16), end: at(18), drops: 7 }, { state: 'offline', start: at(18), end: at(20) },
      { state: 'online', start: at(20), end: at(24) },
    ],
  }
}
const json = (data, meta) => ({ status: 200, contentType: 'application/json', body: JSON.stringify({ data, meta }) })

async function small(page, scope) {
  return page.locator(scope).first().evaluate((root, min) => [...root.querySelectorAll('a[href], button, input:not([type=hidden]), select')].flatMap(el => {
    const t = el.matches('input[type=radio]') && el.labels?.length ? el.labels[0] : el
    const r = t.getBoundingClientRect()
    return r.width === 0 || t.closest('[hidden]') || (r.width + 0.5 >= min && r.height + 0.5 >= min) ? [] : [`${t.tagName} "${(t.textContent || '').trim().slice(0, 30)}" ${Math.round(r.width)}×${Math.round(r.height)}`]
  }), MIN)
}

test('@feature:connections fleet screen: every state, figures, pointing, range in the address, light and dark', async ({ page, request }, info) => {
  const id = await enrollDevice(request, { name: NAME, os: 'linux' })
  const ranges = []
  await page.route(u => u.pathname === '/api/v1/connections/timeline', route => {
    ranges.push(new URL(route.request().url()).searchParams.get('range'))
    return route.fulfill(json([answer(id)], { next_page_token: '', total: 1 }))
  })
  for (const scheme of ['light', 'dark']) {
    await page.emulateMedia({ colorScheme: scheme })
    await open(page, '/connections')
    const chart = page.getByRole('img', { name: new RegExp(`^${NAME}, last 24 hours\\. Connected 81\\.24%`) })
    await expect(chart).toBeVisible()
    await expect(page.getByRole('list', { name: 'Legend' }).getByRole('listitem')).toHaveText(['Connected', 'Unstable', 'Not connected', 'Not recorded'])
    await expect(page.getByText('81.24%', { exact: true })).toBeVisible()
    await chart.locator('.tl__cell--unstable').dispatchEvent('pointerdown')
    await expect(page.locator('.tl-readout')).toContainText(`${NAME}: Unstable, 7 drops · 2 h`)
    const box = await chart.boundingBox()
    expect(box.width).toBeGreaterThan(150)
    await a11y(page)
    expect(await small(page, '.grid')).toEqual([])
    await page.screenshot({ path: info.outputPath(`connections-${scheme}.png`), fullPage: true })
  }
  await page.getByText('30 days', { exact: true }).click()
  await expect(page).toHaveURL(/range=30d/)
  await expect.poll(() => ranges.at(-1)).toBe('30d')
  await page.getByRole('link', { name: NAME }).click()
  await expect(page).toHaveURL(new RegExp(`/devices/${id}\\?tab=connections&range=30d`))
})

test('@feature:connections device tab: figures, list with reasons, light and dark', async ({ page, request }, info) => {
  const id = await enrollDevice(request, { name: `${NAME}-tab`, os: 'linux' })
  const a = answer(id)
  await page.route(u => u.pathname === `/api/v1/devices/${id}/timeline`, route => route.fulfill(json(a)))
  await page.route(u => u.pathname === `/api/v1/devices/${id}/connections`, route => route.fulfill(json([
    { id: 'con_2', started_at: a.segments[6].start, ended_at: null, client_address: '198.51.100.7', client_version: '11' },
    { id: 'con_1', started_at: a.segments[1].start, ended_at: a.segments[1].end, reason: 'keepalive_lost', client_address: '2001:db8::1', client_version: '11' },
  ], { next_page_token: '', total: 2 })))
  for (const scheme of ['light', 'dark']) {
    await page.emulateMedia({ colorScheme: scheme })
    await open(page, `/devices/${id}?tab=connections`)
    const card = page.getByRole('region', { name: 'Connection history' })
    await expect(card.getByText('81.24%', { exact: true })).toBeVisible()
    await expect(page.getByText('Stopped answering', { exact: true })).toBeVisible()
    await expect(page.getByText('Connected now', { exact: true })).toBeVisible()
    await a11y(page)
    expect(await small(page, 'section[aria-labelledby="conn-h"]')).toEqual([])
    await page.screenshot({ path: info.outputPath(`device-connections-${scheme}.png`), fullPage: true })
  }
})

test('@feature:connections device tab: the server\'s own answer for a device that never connected, and the error state', async ({ page, request }) => {
  const id = await enrollDevice(request, { name: `${NAME}-new`, os: 'linux' })
  await open(page, `/devices/${id}?tab=connections`)
  await expect(page.getByText('No connections recorded yet')).toBeVisible()
  await expect(page.getByRole('img', { name: /last 24 hours/ })).toBeVisible()
  await a11y(page)

  page.allowedErrors = [/500|Internal Server Error/]
  await page.route(u => u.pathname === `/api/v1/devices/${id}/timeline`, route => route.fulfill({ status: 500, contentType: 'application/problem+json',
    body: JSON.stringify({ title: 'Internal error', status: 500, code: 'INTERNAL', request_id: 'req_connwalk' }) }))
  await page.getByText('7 days', { exact: true }).click()
  await expect(page.getByText(/req_connwalk/)).toBeVisible()
})
