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
  const findings = [
    finding('malware.detected', 'malware', 'critical', 'Malware was detected', 'clamav|Unix.Trojan.Mirai-1|active', { status: 'new', last_at: now() }),
    finding('persist.temp_path', 'persist', 'high', 'A startup item runs from a temporary folder', HOSTILE, { status: 'new' }),
    finding('signin.failed_burst', 'signin', 'medium', 'Many failed sign-ins', '203.0.113.9', { count: 412, last_at: ago(1) }),
    finding('signin.new_source', 'signin', 'low', 'Sign-in from a new address', 'ana from 198.51.100.4'),
    finding('config.wide_listener', 'config', 'low', 'A program listens on all addresses', 'tcp/8080 node'),
  ]
  return { data: {
    device_id: id, state: 'findings', complete: false, checked_at: now(), level: 2, counts, findings, compared_at: ago(7),
    latest: {
      run_id: 'run_e2escan01', collected_at: now(), started_at: now(), level: 2, window_days: 14, baseline: 'known', ended: true, capped: true, files: 48213, lynis_index: 67,
      findings,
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
  device_id: id, state: complete ? 'ok' : 'incomplete', complete, checked_at: now(), level: 1, counts: NONE, findings: [],
  latest: { run_id: 'run_e2escan02', collected_at: now(), level: 1, window_days: 14, baseline: 'new', ended: true, capped: false, findings: [], tools: [], dropped: [],
    coverage: complete ? COVER : [{ area: 'signin', title: 'Sign-ins', status: 'unavailable', reason: 'no_log' }, ...COVER.slice(1)] },
  resolved: [], history: [{ run_id: 'run_e2escan02', collected_at: now(), level: 1, state: complete ? 'ok' : 'incomplete', complete, counts: NONE }],
} })

/** A complete level 1 scan after a level 3 scan that found malware and a vulnerable package. */
const CARRIED = (id) => {
  const d = PLAIN(id, true).data
  const counts = { ...NONE, critical: 1, low: 1 }
  const old = { status: 'not_rechecked', seen_at: ago(5) }
  return { data: { ...d, state: 'findings', counts, compared_at: ago(5), findings: [
    finding('malware.detected', 'malware', 'critical', 'Malware was detected', 'clamav|Unix.Trojan.Mirai-1|active', old),
    finding('vuln.package', 'vuln', 'low', 'A package has a known vulnerability', 'openssl 3.0.1: CVE-2026-0001', old),
  ] } }
}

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
    await expect(page.getByText(/too many findings/)).toHaveCount(1) // capped: said once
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

test('@feature:security-scan findings a shallower scan did not check again stay, with their date, light and dark', async ({ page }, info) => {
  await forceReady(page, id)
  await forceScan(page, id, CARRIED(id))
  for (const scheme of ['light', 'dark']) {
    await page.emulateMedia({ colorScheme: scheme })
    await open(page, `/devices/${id}?tab=health`)
    const card = page.getByRole('region', { name: 'Security scan', exact: true })
    await expect(card.locator('.badge').first()).toHaveText('2 findings')
    await expect(card.locator('.badge').first()).not.toHaveClass(/badge--success/)
    await expect(card).not.toContainText('nothing was found')
    const found = page.getByRole('region', { name: 'Findings (2)' })
    await expect(found).toContainText('2 findings are from an earlier scan')
    await expect(found.getByText(/^Not checked again since .*20\d\d/).first()).toBeVisible()
    await expect(found.getByText('New', { exact: true })).toHaveCount(0)
    await a11y(page)
    await page.screenshot({ path: info.outputPath(`scan-carried-${scheme}.png`), fullPage: true })
  }
})

test('@feature:security-scan expired findings have a line, also when nothing else is left', async ({ page }, info) => {
  await forceReady(page, id)
  const body = PLAIN(id, true)
  body.data.expired = 3
  await forceScan(page, id, body)
  const card = page.getByRole('region', { name: 'Security scan', exact: true })
  for (const scheme of ['light', 'dark']) {
    await page.emulateMedia({ colorScheme: scheme })
    await open(page, `/devices/${id}?tab=health`)
    await expect(card.locator('.badge').first()).toHaveText('No current findings')
    await expect(card.locator('.badge').first()).not.toHaveClass(/badge--success/)
    await expect(card).toContainText('3 older findings are no longer shown: no scan checked them again for 30 days.')
    await expect(card).not.toContainText('nothing was found')
    await a11y(page)
    await card.screenshot({ path: info.outputPath(`scan-expired-${scheme}.png`) })
  }
  const some = CARRIED(id)
  some.data.expired = 1
  await page.unrouteAll()
  await forceReady(page, id)
  await forceScan(page, id, some)
  await open(page, `/devices/${id}?tab=health`)
  await expect(card.locator('.badge').first()).toHaveText('2 findings')
  await expect(card).toContainText('1 older finding is no longer shown')
})

test('@feature:security-scan normal limits are listed with their reason, and the scan stays complete', async ({ page }, info) => {
  await forceReady(page, id)
  const body = PLAIN(id, true)
  Object.assign(body.data, { level: 2 })
  body.data.latest.level = 2
  body.data.latest.coverage = [...COVER.map(c => ({ ...c, note: false })), { area: 'malware', title: 'Malware', status: 'partial', reason: 'cloud_files', note: true }]
  await forceScan(page, id, body)
  const card = page.getByRole('region', { name: 'Security scan', exact: true })
  for (const scheme of ['light', 'dark']) {
    await page.emulateMedia({ colorScheme: scheme })
    await open(page, `/devices/${id}?tab=health`)
    await expect(card.locator('.badge').first()).toHaveText('No findings')
    await expect(card).not.toContainText('This scan is incomplete')
    await expect(card).toContainText('Some things were left out, which is normal')
    const cover = page.getByRole('region', { name: 'What was checked' })
    await expect(cover.getByRole('listitem').first()).toContainText('Checked, with limits')
    await expect(cover.getByRole('listitem').first()).toContainText('iCloud Drive')
    await expect(cover.locator('.badge--warning')).toHaveCount(0)
    await a11y(page)
    await cover.screenshot({ path: info.outputPath(`scan-note-${scheme}.png`) })
  }
})

test('@feature:security-scan a part this system cannot have checked is named, and the result is not green', async ({ page }, info) => {
  await forceReady(page, id)
  const body = PLAIN(id, true)
  body.data.level = body.data.latest.level = 3
  body.data.latest.coverage = [...COVER, { area: 'vuln', title: 'Vulnerabilities', status: 'skipped', reason: 'unsupported_os', note: true }]
  body.data.history = [{ ...body.data.history[0], level: 3, not_checked: ['vuln'] }, { run_id: 'run_e2escan01', collected_at: ago(3), level: 3, state: 'ok', complete: true, counts: NONE, not_checked: ['vuln'] }, { run_id: 'run_e2escan00', collected_at: ago(7), level: 1, state: 'ok', complete: true, counts: NONE }]
  await forceScan(page, id, body)
  const card = page.getByRole('region', { name: 'Security scan', exact: true })
  for (const scheme of ['light', 'dark']) {
    await page.emulateMedia({ colorScheme: scheme })
    await open(page, `/devices/${id}?tab=health`)
    await expect(card.locator('.badge').first()).toHaveText('No findings in what was checked')
    await expect(card.locator('.badge').first()).not.toHaveClass(/badge--success/)
    await expect(card).toContainText('Not checked on this system: Known vulnerabilities.')
    await expect(card).not.toContainText('This scan is incomplete')
    const row = page.getByRole('region', { name: 'What was checked' }).getByRole('listitem').first()
    await expect(row.locator('.badge')).toHaveText('Not checked')
    await expect(row.locator('.badge')).not.toHaveClass(/badge--success/)
    await expect(row).toContainText('the tool (Trivy) does not support this system')
    const hist = page.getByRole('list', { name: 'Security scans, newest first' }).getByRole('listitem')
    for (const i of [0, 1]) await expect(hist.nth(i)).toContainText('Not checked on this system: Known vulnerabilities.')
    await expect(hist.last()).not.toContainText('Not checked on this system')
    await a11y(page)
    await card.screenshot({ path: info.outputPath(`scan-unsupported-${scheme}.png`) })
  }
})

test('@feature:security-scan a scan that did not finish is incomplete and says how it ended', async ({ page }) => {
  await forceReady(page, id)
  const body = PLAIN(id, false)
  body.data.latest.run_status = 'timed_out'
  await forceScan(page, id, body)
  await open(page, `/devices/${id}?tab=health`)
  const card = page.getByRole('region', { name: 'Security scan', exact: true })
  await expect(card.locator('.badge').first()).toHaveText('Incomplete scan')
  await expect(card).toContainText('The scan ran out of time and was stopped. This is only what it had found by then.')
})

test('@feature:security-scan a refused report: when and why, and the older result does not look current', async ({ page }, info) => {
  await forceReady(page, id)
  const refused = { run_id: 'run_e2escan03', at: now(), level: 2, reason: 'bad_head' }
  const older = PLAIN(id, true)
  Object.assign(older.data, { state: 'incomplete', complete: false, checked_at: ago(7), refused })
  await forceScan(page, id, older)
  const card = page.getByRole('region', { name: 'Security scan', exact: true })
  for (const scheme of ['light', 'dark']) {
    await page.emulateMedia({ colorScheme: scheme })
    await open(page, `/devices/${id}?tab=health`)
    await expect(card.locator('.badge').first()).toHaveText('Last scan gave no usable result')
    await expect(card).toContainText('The start of the report was missing or damaged. What you see here is older')
    await expect(card).toContainText('Result shown is from')
    await expect(card).not.toContainText('nothing was found')
    await a11y(page)
    await page.screenshot({ path: info.outputPath(`scan-refused-${scheme}.png`), fullPage: true })
  }
  // The very first report was refused: nothing older to show, and not "Not scanned yet" either.
  await page.unrouteAll()
  await forceReady(page, id)
  await forceScan(page, id, { data: { device_id: id, state: 'none', complete: false, level: 0, counts: NONE, findings: [], latest: null, resolved: [], history: [], refused } })
  await open(page, `/devices/${id}?tab=health`)
  await expect(card).toContainText('So nothing is known about this device yet.')
  await expect(card).not.toContainText('Not scanned yet')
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

test('@feature:security-scan a Windows device is offered Hayabusa and no YARA at level 3', async ({ page, request }) => {
  const win = await enrollDevice(request, { name: `${NAME}-win`, os: 'windows' })
  await forceReady(page, win)
  await open(page, `/devices/${win}?tab=health`)
  await page.getByRole('region', { name: 'Security scan', exact: true }).getByRole('button', { name: 'Scan now…' }).click()
  const d = page.getByRole('dialog', { name: 'Run a task' })
  await d.getByRole('radio', { name: /^Level 3/ }).check()
  const tools = d.getByRole('group', { name: 'Tools this scan may use' })
  await expect(tools.getByRole('checkbox')).toHaveCount(1)
  await expect(tools.getByRole('checkbox', { name: /Hayabusa/ })).toBeChecked()
  await expect(d).toContainText('YARA rules (macOS and Linux)')
  await expect(d).toContainText('Microsoft Defender may act on what it finds')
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
