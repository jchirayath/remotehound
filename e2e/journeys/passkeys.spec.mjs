// @kind:e2e
// @feature:passkeys
// Passkey step-up (ADR-0009) through the real UI with Chrome's virtual authenticator (CDP
// WebAuthn domain): register a passkey on Profile, then delete a device — the step-up dialog asks
// for the passkey, the virtual authenticator answers (user verified), and the delete goes through.
// The test removes its passkey at the end so later tests run with the admin's usual state.
import { test, expect, open, api, ADMIN, enrollDevice, auditFor, a11y } from '../fixtures.mjs'

/** A platform authenticator with user verification, answering prompts on its own. */
async function virtualAuthenticator(page) {
  const cdp = await page.context().newCDPSession(page)
  await cdp.send('WebAuthn.enable')
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  })
  return { cdp, authenticatorId }
}

test('@feature:passkeys register a passkey, then confirm with it to delete a device', async ({ page, request }) => {
  // The step-up answer is a 403 by design; Chrome logs that as a failed resource load.
  page.allowedErrors = [/status of 403/]
  const { cdp, authenticatorId } = await virtualAuthenticator(page)
  const stamp = Date.now().toString(36)
  const name = `pk-box-${stamp}`
  const id = await enrollDevice(request, { name })
  const me = (await api(request, ADMIN, 'GET', '/api/v1/me')).body.data
  expect(me.stepup.policy).toBe('admins') // a new install's default
  expect(me.stepup.passkeys).toBe(0)

  // Register.
  await open(page, '/profile')
  const card = page.getByRole('region', { name: 'Passkeys' })
  await expect(card.getByText('No passkeys yet')).toBeVisible()
  await card.getByRole('textbox', { name: 'Name for a new passkey' }).fill('E2E virtual key')
  await card.getByRole('button', { name: 'Add a passkey' }).click()
  await expect(page.getByText('Passkey added', { exact: true })).toBeVisible()
  await expect(card.getByText('E2E virtual key')).toBeVisible()
  const { credentials } = await cdp.send('WebAuthn.getCredentials', { authenticatorId })
  expect(credentials).toHaveLength(1)
  expect((await api(request, ADMIN, 'GET', '/api/v1/me')).body.data.stepup.need).toBe('assertion')
  await a11y(page)

  // Delete a device: the typed confirmation, then the passkey.
  await open(page, `/devices/${id}`)
  await page.getByRole('button', { name: 'Delete', exact: true }).click()
  const typed = page.getByRole('alertdialog')
  await typed.getByRole('textbox').fill(name)
  await typed.getByRole('button', { name: 'Delete device' }).click()
  const stepup = page.getByRole('dialog', { name: 'Confirm with your passkey' })
  await expect(stepup).toBeVisible()
  await expect(stepup).toContainText('Delete a device')
  await a11y(page)
  await stepup.getByRole('button', { name: 'Use passkey' }).click()
  await expect(stepup).toBeHidden()
  await expect(page).toHaveURL(/\/devices$/)
  expect((await api(request, ADMIN, 'GET', `/api/v1/devices/${id}`)).status).toBe(404)
  expect(await auditFor(request, 'device.delete', `device:${id}`)).toHaveLength(1)
  const pk = (await api(request, ADMIN, 'GET', '/api/v1/me/passkeys')).body.data[0]
  expect(await auditFor(request, 'passkey.register', `passkey:${pk.id}`)).toHaveLength(1)
  const oks = await auditFor(request, 'stepup.ok', `passkey:${pk.id}`)
  expect(oks).toHaveLength(1)
  expect(oks[0].attrs.action).toBe('device.delete')

  // Clean up: remove the passkey (still within the 5-minute confirmation, so no second prompt).
  await open(page, '/profile')
  await card.getByRole('button', { name: 'Remove E2E virtual key' }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Remove passkey' }).click()
  await expect(page.getByText('Passkey removed', { exact: true })).toBeVisible()
  await expect(card.getByText('No passkeys yet')).toBeVisible()
  expect((await api(request, ADMIN, 'GET', '/api/v1/me')).body.data.stepup.passkeys).toBe(0)
  expect(await auditFor(request, 'passkey.delete', `passkey:${pk.id}`)).toHaveLength(1)
})
