// SSH sign-in with a passkey (ADR-0012) on the device page: the Passkey sign-in card in its states
// (off, old client, waiting, on, passkey too new, error with request ID) and Connect SSH asking for the
// passkey before it opens the session, light and dark with axe, every target at least 44 px. The
// device's answers are forced with page.route: the real sign-in is covered by internal/integration.
// @kind:walkthrough
// @feature:passkeys
import { test, expect, open, a11y, api, ADMIN, enrollDevice } from '../fixtures.mjs'

const NAME = `e2e-pklogin-${Date.now().toString(36)}`
const MIN = 44
const CARD = 'Passkey sign-in (SSH)'
const ON = { supported: true, state: 'on', account: 'ada', who: 'admins', enabled_at: '2026-12-01T10:00:00Z', ca_fingerprint: 'SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg' }
const PASSKEY = { id: 'pk_walk', name: 'Work laptop', created_at: '2026-11-01T10:00:00Z', last_used_at: null, alg: 'ES256', transports: ['internal'], backed_up: true, usable: true, etag: '"1"' }

/** The device page with this passkey_login (and an online, forwarded SSH service); the rest is the real device. */
async function fake(page, request, id, login, { passkeys = [PASSKEY], client = '6' } = {}) {
  const real = (await api(request, ADMIN, 'GET', `/api/v1/devices/${id}`)).body.data
  const state = { login }
  const view = () => ({ ...real, status: 'active', online: true, client_version: client, install_scope: 'system', passkey_login: state.login,
    services: real.services.map(s => ({ ...s, forwarded: true })) })
  const json = (data) => ({ status: 200, contentType: 'application/json', body: JSON.stringify({ data }) })
  await page.route(u => u.pathname === `/api/v1/devices/${id}`, r => r.request().method() === 'GET' ? r.fulfill(json(view())) : r.continue())
  await page.route(u => u.pathname === '/api/v1/me/passkeys', r => r.fulfill(json(passkeys)))
  await page.route(u => u.pathname === `/api/v1/devices/${id}/passkey-login`, r => {
    const { who } = r.request().postDataJSON()
    state.login = who === 'off' ? { supported: true, state: 'off', account: '', who: 'off', enabled_at: null, ca_fingerprint: '' } : { ...state.login, who }
    return r.fulfill(json(view()))
  })
}

async function small(page, scope) {
  await page.waitForFunction(() => document.getAnimations()
    .filter(a => a.effect?.getComputedTiming().iterations !== Infinity)
    .every(a => a.playState !== 'running'))
  return page.locator(scope).first().evaluate((root, min) => [...root.querySelectorAll('a[href], button, input:not([type=hidden])')]
    .map(el => [el, el.getBoundingClientRect()])
    .filter(([el, r]) => r.width && r.height && !el.closest('[hidden]') && !el.matches('.tip, .info-tip') && (r.width + 0.5 < min || r.height + 0.5 < min))
    .map(([el, r]) => `${el.className} "${(el.getAttribute('aria-label') || el.textContent || '').trim().slice(0, 30)}" ${Math.round(r.width)}×${Math.round(r.height)}`), MIN)
}

const card = (page) => page.getByRole('region', { name: CARD })

for (const scheme of ['light', 'dark']) {
  test(`@feature:passkeys passkey sign-in card: off shows the command, on shows who and how to stop it (${scheme})`, async ({ page, request }, info) => {
    const id = await enrollDevice(request, { name: `${NAME}-${scheme}` })
    try {
      await page.emulateMedia({ colorScheme: scheme })
      await fake(page, request, id, { supported: true, state: 'off', account: '', who: 'off', enabled_at: null, ca_fingerprint: '' })
      await open(page, `/devices/${id}`)
      const account = card(page).getByLabel('Account on the machine')
      await account.fill('ada')
      await expect(card(page).getByText('sudo sh /etc/remotehound/remotehound-login enable ada')).toBeVisible()
      await account.fill('root')
      await expect(card(page).getByText('root cannot be used')).toBeVisible()
      await expect(card(page).getByText('enable ACCOUNT')).toBeVisible()
      await a11y(page)
      expect(await small(page, 'section[aria-labelledby="pklogin-h"]')).toEqual([])
      await page.screenshot({ path: info.outputPath(`pklogin-off-${scheme}.png`), fullPage: true })

      await page.unrouteAll()
      await fake(page, request, id, ON)
      await open(page, `/devices/${id}`)
      await expect(card(page).getByText('ada', { exact: true })).toBeVisible()
      await expect(card(page).getByText('Admins only', { exact: true })).toBeVisible()
      await expect(page.getByRole('button', { name: /Connect SSH.*as ada, with your passkey/ })).toBeVisible()
      await expect(page.getByRole('button', { name: 'Connect with a password instead' })).toBeVisible()
      await expect(page.getByRole('button', { name: 'Use my own login' })).toBeVisible()
      await a11y(page)
      expect(await small(page, 'section[aria-labelledby="pklogin-h"]')).toEqual([])
      expect(await small(page, '.connect')).toEqual([])
      await page.screenshot({ path: info.outputPath(`pklogin-on-${scheme}.png`), fullPage: true })

      await card(page).getByRole('button', { name: 'Allow operators too' }).click()
      await expect(card(page).getByText('Admins and operators who can connect to this device')).toBeVisible()
      await card(page).getByRole('button', { name: 'Turn off' }).click()
      await page.getByRole('alertdialog').getByRole('button', { name: 'Turn off' }).click()
      await expect(card(page).getByLabel('Account on the machine')).toBeVisible()
      await expect(page.getByText('with your passkey')).toHaveCount(0)
    } finally {
      await api(request, ADMIN, 'DELETE', `/api/v1/devices/${id}`)
    }
  })
}

test('@feature:passkeys passkey sign-in card: waiting, old client, new passkey, and a failed change with its request ID', async ({ page, request }) => {
  page.allowedErrors = [/500/]
  const id = await enrollDevice(request, { name: `${NAME}-states` })
  try {
    await fake(page, request, id, { ...ON, state: 'waiting' })
    await open(page, `/devices/${id}`)
    await expect(card(page).getByText('The device has not confirmed it yet')).toBeVisible()
    await expect(card(page).getByText('remotehound-login status')).toBeVisible()
    await expect(page.getByText('with your passkey')).toHaveCount(0)

    await page.unrouteAll()
    await fake(page, request, id, { ...ON, state: 'off' }, { client: '5' })
    await open(page, `/devices/${id}`)
    await expect(card(page).getByText('This device needs a newer client')).toBeVisible()

    await page.unrouteAll()
    await fake(page, request, id, ON, { passkeys: [{ ...PASSKEY, created_at: new Date().toISOString() }] })
    await open(page, `/devices/${id}`)
    await expect(card(page).getByText('Your passkey is too new')).toBeVisible()
    await expect(page.getByText('with your passkey')).toHaveCount(0)

    await page.route(u => u.pathname === `/api/v1/devices/${id}/passkey-login`, r => r.fulfill({
      status: 500, headers: { 'Content-Type': 'application/problem+json', 'X-Request-Id': 'e2e-pkl-0001' },
      body: JSON.stringify({ type: 'about:blank', title: 'Internal Server Error', status: 500, code: 'INTERNAL', detail: 'Forced.', request_id: 'e2e-pkl-0001' }),
    }))
    await card(page).getByRole('button', { name: 'Allow operators too' }).click()
    await expect(card(page).getByText('e2e-pkl-0001')).toBeVisible()
    await expect(card(page).getByText('Admins only', { exact: true })).toBeVisible()
  } finally {
    await api(request, ADMIN, 'DELETE', `/api/v1/devices/${id}`)
  }
})

test('@feature:passkeys Connect SSH asks for the passkey on this page before any tab opens; the other way sends a password login', async ({ page, request, context }) => {
  page.allowedErrors = [/status of 403/, /status of 409/]
  const id = await enrollDevice(request, { name: `${NAME}-connect` })
  try {
    await fake(page, request, id, ON)
    const sent = []
    await page.route(u => u.pathname === `/api/v1/devices/${id}/connect`, r => {
      const body = r.request().postDataJSON()
      sent.push(body)
      const passkey = body.login === 'passkey'
      return r.fulfill({ status: passkey ? 403 : 409, headers: { 'Content-Type': 'application/problem+json', 'X-Request-Id': 'e2e-pkl-0002' },
        body: JSON.stringify(passkey
          ? { type: 'about:blank', title: 'Forbidden', status: 403, code: 'STEPUP_REQUIRED', request_id: 'e2e-pkl-0002',
            stepup: { challenge_id: 'chl_walk', action: 'session.passkey_login', public_key: { challenge: 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8', rpId: 'localhost', allowCredentials: [{ type: 'public-key', id: 'AAE' }], userVerification: 'required', timeout: 120000 } } }
          : { type: 'about:blank', title: 'Conflict', status: 409, code: 'DEVICE_OFFLINE', request_id: 'e2e-pkl-0002' }) })
    })
    await open(page, `/devices/${id}`)
    await page.getByRole('button', { name: /Connect SSH.*with your passkey/ }).click()
    const dlg = page.getByRole('dialog', { name: 'Confirm with your passkey' })
    await expect(dlg).toBeVisible()
    await expect(dlg).toContainText('Sign in to a machine over SSH')
    expect(context.pages()).toHaveLength(1)
    await dlg.getByRole('button', { name: 'Cancel' }).click()
    await expect(dlg).toBeHidden()
    expect(context.pages()).toHaveLength(1)
    await page.getByRole('button', { name: 'Connect with a password instead' }).click()
    await expect.poll(() => sent).toEqual([{ service: 'ssh', login: 'passkey' }, { service: 'ssh', login: 'password' }])
  } finally {
    await api(request, ADMIN, 'DELETE', `/api/v1/devices/${id}`)
  }
})
