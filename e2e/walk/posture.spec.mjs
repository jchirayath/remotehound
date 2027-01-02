// Device security posture walkthrough (ADR-0015): the Security posture card on the device's Health tab
// in all four states (loading finishes; empty, error with request ID, data), the at-risk banner and the
// open-sessions card, light and dark with axe, and every target at least 44 px. The data states are
// forced answers (the e2e devices never connect, so none runs the check).
// @kind:walkthrough
// @feature:posture
import { test, expect, open, a11y, enrollDevice } from '../fixtures.mjs'

const NAME = `e2e-posture-walk-${Date.now().toString(36)}`
const MIN = 44
const now = () => new Date().toISOString()

const AT_RISK = (id) => ({
  data: {
    device_id: id, state: 'at_risk', at_risk: true, since: now(), checked_at: now(),
    findings: [
      { key: 'clamav|Unix.Trojan.Mirai-1|active|1765000000', reason: 'threat', threat: { source: 'clamav', name: 'Unix.Trojan.Mirai-1', state: 'active', count: 1, last_at: now() } },
      { key: 'manual|1765000100', reason: 'manual', note: 'seen beaconing on the proxy' },
      { key: 'more|1', reason: 'more', note: '+151 more detections. Clear acknowledges them too.', more: ['clamav|X|active|1765000000'] },
    ],
    latest: { collected_at: now(), run_id: 'run_e2epost01', av_product: 'ClamAV', clamd: 'on', av_sig_age_hours: 5, firewall: 'on', encryption: 'off',
      rkhunter_age_hours: 20, rkhunter_warnings: 2, threats_total: 1, window_days: 14, probe_errors: ['chkrootkit'],
      threats: [{ source: 'clamav', name: 'Unix.Trojan.Mirai-1', state: 'active', count: 1 }] },
    history: [{ collected_at: now(), run_id: 'run_e2epost01', av_product: 'ClamAV', threats: [{}] }, { collected_at: now(), run_id: 'run_e2epost00', av_product: 'ClamAV' }],
  },
})

async function small(page, scope) {
  return page.locator(scope).evaluate((root, min) => {
    const out = []
    for (const el of root.querySelectorAll('a[href], button, input:not([type=hidden]), select, [role=button], [role=tab]')) {
      const r = el.getBoundingClientRect()
      if (r.width === 0 || r.height === 0 || el.closest('[hidden]')) continue
      if (r.width + 0.5 < min || r.height + 0.5 < min) out.push(`${el.tagName} "${(el.textContent || el.getAttribute('aria-label') || '').trim().slice(0, 30)}" ${Math.round(r.width)}×${Math.round(r.height)}`)
    }
    return out
  }, MIN)
}

test('@feature:posture Security posture card: at risk with findings, report, history and open sessions, light and dark, targets', async ({ page, request }, info) => {
  const id = await enrollDevice(request, { name: NAME, os: 'linux' })
  await page.route(url => url.pathname === `/api/v1/devices/${id}/posture`, route => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(AT_RISK(id)) }))
  await page.route(url => url.pathname === `/api/v1/devices/${id}`, async route => {
    const res = await route.fetch()
    const body = await res.json()
    body.data.posture = { state: 'at_risk', since: now(), checked_at: now() }
    await route.fulfill({ response: res, body: JSON.stringify(body) })
  })
  await page.route(url => url.pathname === '/api/v1/sessions', route => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({
    data: [{ id: 'ses_e2ewalk01', device_id: id, device_name: NAME, service: 'ssh', user_email: 'op@example.com', started_at: now(), active: true, can_terminate: true, shares: [] }],
  }) }))
  for (const scheme of ['light', 'dark']) {
    await page.emulateMedia({ colorScheme: scheme })
    await open(page, `/devices/${id}?tab=health`)
    await expect(page.locator('[aria-busy="true"]')).toHaveCount(0)
    await expect(page.getByRole('alert').filter({ hasText: 'At risk: new sessions are refused' })).toBeVisible()
    const card = page.getByRole('region', { name: 'Security posture' })
    await expect(card).toContainText('At risk') // words, not only color
    const findings = card.getByRole('list', { name: 'Posture findings' })
    await expect(findings.getByRole('listitem')).toHaveCount(3)
    await expect(findings).toContainText('+151 more detections')
    await expect(findings).toContainText('Unix.Trojan.Mirai-1 (ClamAV, active')
    await expect(findings).toContainText('Marked at risk by an admin: seen beaconing on the proxy')
    await expect(page.getByRole('region', { name: 'Open sessions' }).getByRole('button', { name: 'End' })).toBeVisible()
    await expect(page.getByText('Disk encryption (LUKS)')).toBeVisible()
    await expect(page.getByRole('list', { name: 'Posture reports, newest first' }).getByRole('listitem')).toHaveCount(2)
    await a11y(page)
    expect(await small(page, '.posture')).toEqual([])
    await page.screenshot({ path: info.outputPath(`device-posture-${scheme}.png`), fullPage: true })
  }
})

test('@feature:posture Security posture card: the server\'s answer for a device never checked (empty report)', async ({ page, request }) => {
  const id = await enrollDevice(request, { name: `${NAME}-new`, os: 'linux' })
  await open(page, `/devices/${id}?tab=health`)
  await expect(page.locator('[aria-busy="true"]')).toHaveCount(0)
  await expect(page.getByRole('region', { name: 'Security posture' })).toContainText('Not checked')
  await expect(page.getByRole('region', { name: 'Latest posture report' }).locator('.state--empty')).toBeVisible()
  await expect(page.getByRole('alert').filter({ hasText: 'At risk' })).toHaveCount(0)
  await a11y(page)
})

test('@feature:posture Security posture card: a report that could not read detections is "Threat check incomplete", never "No threats reported"', async ({ page, request }, info) => {
  const id = await enrollDevice(request, { name: `${NAME}-inc`, os: 'linux' })
  const latest = { collected_at: now(), run_id: 'run_e2epostinc', av_product: 'ClamAV', clamd: 'on', av_sig_age_hours: 5, firewall: 'on', probe_errors: ['clamd_journal'] }
  await page.route(url => url.pathname === `/api/v1/devices/${id}/posture`, route => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({
    data: { device_id: id, state: 'incomplete', at_risk: false, checked_at: now(), findings: [], latest, history: [latest] },
  }) }))
  for (const scheme of ['light', 'dark']) {
    await page.emulateMedia({ colorScheme: scheme })
    await open(page, `/devices/${id}?tab=health`)
    await expect(page.locator('[aria-busy="true"]')).toHaveCount(0)
    const card = page.getByRole('region', { name: 'Security posture' })
    // The state badge, in words (not only color); the card's help text names every state, so check the badge itself.
    const state = card.locator('.badge').first()
    await expect(state).toHaveText('Threat check incomplete')
    await expect(state).toHaveClass(/badge--warning/)
    // What could not be read, in the report's facts.
    await expect(page.getByRole('region', { name: 'Latest posture report' })).toContainText('Could not read')
    await expect(page.getByRole('region', { name: 'Latest posture report' })).toContainText('clamd_journal')
    await expect(page.getByRole('alert').filter({ hasText: 'At risk' })).toHaveCount(0)
    await a11y(page)
    expect(await small(page, '.posture')).toEqual([])
    await page.screenshot({ path: info.outputPath(`device-posture-incomplete-${scheme}.png`), fullPage: true })
  }
})

test('@feature:posture Security posture card: error state shows the request ID and retries', async ({ page, request }) => {
  const id = await enrollDevice(request, { name: `${NAME}-err`, os: 'linux' })
  page.allowedErrors = [/500/]
  await page.route(url => url.pathname === `/api/v1/devices/${id}/posture`, route => route.fulfill({
    status: 500, headers: { 'Content-Type': 'application/problem+json', 'X-Request-Id': 'e2e-posture-0001' },
    body: JSON.stringify({ type: 'about:blank', title: 'Internal Server Error', status: 500, code: 'INTERNAL', detail: 'Forced by the e2e test.', request_id: 'e2e-posture-0001' }),
  }))
  await open(page, `/devices/${id}?tab=health`)
  const err = page.getByRole('alert').filter({ hasText: 'e2e-posture-0001' })
  await expect(err).toBeVisible()
  await page.unrouteAll()
  await err.getByRole('button', { name: 'Try again' }).click()
  await expect(page.getByRole('alert').filter({ hasText: 'e2e-posture-0001' })).toHaveCount(0)
  await expect(page.getByRole('heading', { name: 'Security posture', exact: true })).toBeVisible()
})
