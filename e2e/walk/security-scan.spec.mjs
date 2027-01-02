// Security scan walkthrough (ADR-0025): the cards on a device's Health tab in all states (empty, error
// with request ID, findings with gaps, incomplete without findings, clean), a subject that looks like
// HTML, the Run dialog's level and tool choices, and the Settings card; light and dark with axe, and
// every target at least 44 px. The data states are forced answers (the e2e devices never connect).
// @kind:walkthrough
// @feature:security-scan
import { test, expect, open, a11y, enrollDevice } from '../fixtures.mjs'

const NAME = `e2e-scan-walk-${Date.now().toString(36)}`
const MIN = 44
const now = () => new Date().toISOString()
const ago = (days) => new Date(Date.now() - days * 86400e3).toISOString()
const NONE = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
const HOSTILE = '/tmp/<img src=x onerror=alert(1)>.sh'

const finding = (id, area, severity, title, subject, more = {}) => ({ id, area, severity, title, subject, why: `${title}: why it matters.`, fix: `${title}: what to do.`, status: 'existing', ...more })
const COVER = [
  { area: 'signin', title: 'Sign-ins', status: 'ok' }, { area: 'account', title: 'Accounts', status: 'ok' },
  { area: 'persist', title: 'Startup', status: 'ok' }, { area: 'config', title: 'Settings', status: 'ok' },
]

const FOUND = (id) => {
  const counts = { ...NONE, critical: 1, high: 1, medium: 1, low: 2 }
  return { data: {
    device_id: id, state: 'findings', complete: false, checked_at: now(), level: 2, counts, compared_at: ago(7),
    latest: {
      run_id: 'run_e2escan01', collected_at: now(), started_at: now(), level: 2, window_days: 14, baseline: 'known', ended: true, capped: true, files: 48213, lynis_index: 67,
      findings: [
        finding('malware.detected', 'malware', 'critical', 'Malware was detected', 'clamav|Unix.Trojan.Mirai-1|active', { status: 'new', last_at: now() }),
        finding('persist.temp_path', 'persist', 'high', 'A startup item runs from a temporary folder', HOSTILE, { status: 'new' }),
        finding('signin.failed_burst', 'signin', 'medium', 'Many failed sign-ins', '203.0.113.9', { count: 412, last_at: ago(1) }),
        finding('signin.new_source', 'signin', 'low', 'Sign-in from a new address', 'ana from 198.51.100.4'),
        finding('config.wide_listener', 'config', 'low', 'A program listens on all addresses', 'tcp/8080 node'),
      ],
      coverage: [...COVER, { area: 'malware', title: 'Malware', status: 'partial', reason: 'timeout' }, { area: 'harden', title: 'Hardening', status: 'skipped', reason: 'not_allowed' }],
      tools: [{ id: 'clamav', version: '1.5.2' }], dropped: [],
    },
    resolved: [finding('config.firewall_off', 'config', 'medium', 'The firewall is off', 'firewall', { status: 'resolved' })],
    history: [
      { run_id: 'run_e2escan01', collected_at: now(), level: 2, state: 'findings', complete: false, counts },
      { run_id: 'run_e2escan00', collected_at: ago(7), level: 2, state: 'ok', complete: true, counts: NONE },
    ],
  } }
}

const PLAIN = (id, complete) => ({ data: {
  device_id: id, state: complete ? 'ok' : 'incomplete', complete, checked_at: now(), level: 1, counts: NONE,
  latest: { run_id: 'run_e2escan02', collected_at: now(), level: 1, window_days: 14, baseline: 'new', ended: true, capped: false, findings: [], tools: [], dropped: [],
    coverage: complete ? COVER : [{ area: 'signin', title: 'Sign-ins', status: 'unavailable', reason: 'no_log' }, ...COVER.slice(1)] },
  resolved: [], history: [{ run_id: 'run_e2escan02', collected_at: now(), level: 1, state: complete ? 'ok' : 'incomplete', complete, counts: NONE }],
} })

const json = (body) => ({ status: 200, contentType: 'application/json', body: JSON.stringify(body) })

async function forceScan(page, id, body) {
  await page.route(url => url.pathname === `/api/v1/devices/${id}/scan`, route => route.fulfill(json(body)))
}
/** Make an enrolled e2e device look like a system install whose client can scan. */
async function forceReady(page, id, fields = {}) {
  await page.route(url => url.pathname === `/api/v1/devices/${id}`, async route => {
    const res = await route.fetch()
    const body = await res.json()
    Object.assign(body.data, { install_scope: 'system', agent_protocol: 2, task_level: 'catalog', task_effective: 'catalog', client_version: '18' }, fields)
    await route.fulfill({ response: res, body: JSON.stringify(body) })
  })
}

async function small(page, scope) {
  return page.locator(scope).first().evaluate((root, min) => {
    const out = []
    for (const el of root.querySelectorAll('a[href], button, summary, label.check, label.stepup-policy__opt, select')) {
      const r = el.getBoundingClientRect()
      if (r.width === 0 || r.height === 0 || el.closest('[hidden]')) continue
      if (r.width + 0.5 < min || r.height + 0.5 < min) out.push(`${el.tagName} "${(el.textContent || el.getAttribute('aria-label') || '').trim().slice(0, 30)}" ${Math.round(r.width)}×${Math.round(r.height)}`)
    }
    return out
  }, MIN)
}

// One device for the file: enrolling is rate limited, and every scan here is a forced answer.
let id
test.beforeAll(async ({ request }) => { id = await enrollDevice(request, { name: NAME, os: 'linux' }) })

test('@feature:security-scan findings, coverage, resolved and history, light and dark, targets; subjects stay text', async ({ page }, info) => {
  await forceReady(page, id)
  await forceScan(page, id, FOUND(id))
  for (const scheme of ['light', 'dark']) {
    await page.emulateMedia({ colorScheme: scheme })
    await open(page, `/devices/${id}?tab=health`)
    await expect(page.locator('[aria-busy="true"]')).toHaveCount(0)
    const card = page.getByRole('region', { name: 'Security scan', exact: true })
    await expect(card).toContainText('5 findings, incomplete scan') // words, not only color
    await expect(card).toContainText('1 critical')
    await expect(card.getByRole('status')).toContainText('Not fully checked: Malware, Hardening advice (Lynis).')
    await expect(card.getByRole('button', { name: 'Scan now…' })).toBeVisible()
    const found = page.getByRole('region', { name: 'Findings (5)' })
    await expect(found.getByText(HOSTILE)).toBeVisible()
    await expect(page.locator('.scan img')).toHaveCount(0)
    await expect(found.getByText('New', { exact: true })).toHaveCount(2)
    await expect(found).toContainText('Unix.Trojan.Mirai-1 (ClamAV, active)')
    await expect(found).toContainText('412 times')
    await expect(found).toContainText('Many failed sign-ins: what to do.')
    await found.getByText('Security settings').click() // advice alone starts closed
    await expect(found.getByText('tcp/8080 node')).toBeVisible()
    const cover = page.getByRole('region', { name: 'What was checked' })
    await expect(cover).toContainText('It ran out of time before it finished.')
    await expect(cover).toContainText('ClamAV 1.5.2')
    await expect(page.getByRole('region', { name: 'Gone since the earlier scan (1)' })).toContainText('The firewall is off')
    await expect(page.getByRole('list', { name: 'Security scans, newest first' }).getByRole('listitem')).toHaveCount(2)
    await a11y(page)
    expect(await small(page, '.scan')).toEqual([])
    expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true)
    await page.screenshot({ path: info.outputPath(`device-scan-${scheme}.png`), fullPage: true })
  }
})

test('@feature:security-scan an incomplete scan never reads as clean; a clean one says a machine can lie', async ({ page }) => {
  await forceReady(page, id)
  await forceScan(page, id, PLAIN(id, false))
  await open(page, `/devices/${id}?tab=health`)
  const card = page.getByRole('region', { name: 'Security scan', exact: true })
  await expect(card.locator('.badge').first()).toHaveText('Incomplete scan')
  await expect(card.locator('.badge').first()).toHaveClass(/badge--warning/)
  await expect(card).toContainText('That does not mean the device is clean.')
  await expect(card).toContainText('This scan started the baseline')
  await a11y(page)
  await page.unrouteAll()
  await forceReady(page, id)
  await forceScan(page, id, PLAIN(id, true))
  await open(page, `/devices/${id}?tab=health`)
  await expect(card.locator('.badge').first()).toHaveText('No findings')
  await expect(card).toContainText('can lie about itself')
})

test('@feature:security-scan never scanned, and why a device cannot scan yet', async ({ page }) => {
  await forceReady(page, id, { client_version: '17' })
  await open(page, `/devices/${id}?tab=health`)
  const card = page.getByRole('region', { name: 'Security scan', exact: true })
  await expect(card.locator('.state--empty')).toContainText('Not scanned yet')
  await expect(card).toContainText('needs version 18 or later')
  await expect(card.getByRole('button', { name: 'Scan now…' })).toHaveCount(0)
  await page.unrouteAll()
  await forceReady(page, id, { task_level: 'off', task_effective: 'off' })
  await open(page, `/devices/${id}?tab=health`)
  await expect(card).toContainText('Tasks are off on the device')
  await expect(card).toContainText('remotehound-tasks enable catalog')
  await a11y(page)
})

test('@feature:security-scan error state shows the request ID and retries', async ({ page }) => {
  page.allowedErrors = [/500/]
  await page.route(url => url.pathname === `/api/v1/devices/${id}/scan`, route => route.fulfill({
    status: 500, headers: { 'Content-Type': 'application/problem+json', 'X-Request-Id': 'e2e-scan-0001' },
    body: JSON.stringify({ type: 'about:blank', title: 'Internal Server Error', status: 500, code: 'INTERNAL', detail: 'Forced by the e2e test.', request_id: 'e2e-scan-0001' }),
  }))
  await open(page, `/devices/${id}?tab=health`)
  const err = page.getByRole('alert').filter({ hasText: 'e2e-scan-0001' })
  await expect(err).toBeVisible()
  await page.unrouteAll()
  await err.getByRole('button', { name: 'Try again' }).click()
  await expect(page.getByRole('region', { name: 'Security scan', exact: true })).toBeVisible()
})

test('@feature:security-scan the Run dialog explains each level and its tools, light and dark, targets', async ({ page }, info) => {
  await forceReady(page, id)
  for (const scheme of ['light', 'dark']) {
    await page.emulateMedia({ colorScheme: scheme })
    await open(page, `/devices/${id}?tab=health`)
    await page.getByRole('region', { name: 'Security scan', exact: true }).getByRole('button', { name: 'Scan now…' }).click()
    const d = page.getByRole('dialog', { name: 'Run a task' })
    await expect(d.getByRole('radio', { name: /^Level 1/ })).toBeVisible()
    await expect(d).toContainText('up to 15 minutes')
    await d.getByRole('radio', { name: /^Level 1/ }).check()
    await expect(d.getByRole('group', { name: 'Tools this scan may use' })).toHaveCount(0)
    await d.getByRole('radio', { name: /^Level 3/ }).check()
    const tools = d.getByRole('group', { name: 'Tools this scan may use' })
    await expect(tools.getByRole('checkbox', { name: /ClamAV/ })).toBeChecked()
    await expect(tools.getByRole('checkbox', { name: /Hayabusa/ })).toHaveCount(0) // Windows only
    await a11y(page)
    expect(await small(page, '#task-run-form .task-params')).toEqual([])
    await page.screenshot({ path: info.outputPath(`scan-run-${scheme}.png`) })
  }
})

test('@feature:security-scan @feature:settings the Settings card lists every approved tool, light and dark, targets', async ({ page }, info) => {
  for (const scheme of ['light', 'dark']) {
    await page.emulateMedia({ colorScheme: scheme })
    await open(page, '/settings')
    const card = page.getByRole('region', { name: 'Security scan' })
    await expect(card.getByRole('checkbox')).toHaveCount(5)
    await expect(card).toContainText('GPL-2.0')
    await card.scrollIntoViewIfNeeded()
    await a11y(page)
    await card.screenshot({ path: info.outputPath(`scan-settings-${scheme}.png`) })
  }
})
