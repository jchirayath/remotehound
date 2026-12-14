// @kind:e2e
// @feature:devices
// Moving saved logins to a machine that was enrolled again (ADR-0017), through the real UI against the live
// bundle: the new entry offers them, Cancel changes nothing, Move logins moves the shared and the person's
// own one, and it is audited once. Denied paths: another machine is 409, an unknown entry 404.
import { test, expect, open, api, ADMIN, enrollDevice, sshPublicKey, auditFor } from '../fixtures.mjs'

const RUN = Date.now().toString(36)
const made = []

/** Enroll a second entry named `name` that reports `hostname`. */
async function enrollAs(request, name, hostname) {
  const enr = (await api(request, ADMIN, 'POST', '/api/v1/enrollments', { name })).body.data
  const res = await request.post(ADMIN + '/api/v1/enroll', { ignoreHTTPSErrors: true, data: { code: enr.code, public_key: await sshPublicKey(), hostname, os: 'linux', services: [{ kind: 'ssh', remote_port: 22 }] } })
  expect(res.status()).toBe(201)
  return (await res.json()).data.device_id
}

test.afterAll(async ({ request }) => {
  for (const id of made) await api(request, ADMIN, 'DELETE', `/api/v1/devices/${id}`)
})

test('@feature:devices a machine enrolled again takes over the saved logins of its old entry', async ({ page, request }) => {
  const host = `e2e-again-${RUN}`
  const oldId = await enrollDevice(request, { name: host })
  const pw = `e2e-${RUN}` // throwaway: these devices never connect
  expect((await api(request, ADMIN, 'PUT', `/api/v1/me/credentials/${oldId}/ssh`, { username: 'ada', password: pw })).status).toBe(200)
  expect((await api(request, ADMIN, 'PUT', `/api/v1/devices/${oldId}/services/ssh`, { remote_port: 22, username: 'svc', password: pw })).status).toBe(200)
  const newId = await enrollAs(request, `${host}-new`, host)
  const other = await enrollAs(request, `${host}-other`, `${host}-elsewhere`)
  made.push(oldId, newId, other)

  // Denied: another machine, and an entry that does not exist.
  const refused = await api(request, ADMIN, 'POST', `/api/v1/devices/${other}/login-moves`, { from: oldId })
  expect([refused.status, refused.body.code]).toEqual([409, 'LOGIN_MOVE_REFUSED'])
  expect((await api(request, ADMIN, 'POST', `/api/v1/devices/${newId}/login-moves`, { from: 'dev_doesnotexist0001' })).status).toBe(404)

  await open(page, `/devices/${newId}`)
  const offer = page.getByRole('status').filter({ hasText: `Logins are saved on ${host}` })
  await offer.getByRole('button', { name: 'Move saved logins' }).click()
  const dialog = page.getByRole('alertdialog')
  await expect(dialog.getByRole('list', { name: 'Logins that move' }).getByRole('listitem')).toHaveText(['SSH · ada (your own)', 'SSH · svc (shared by everyone)'])
  await expect(dialog).not.toContainText('Enrolled by someone else') // this admin made the code
  await dialog.getByRole('button', { name: 'Cancel' }).click()
  expect((await api(request, ADMIN, 'GET', `/api/v1/devices/${newId}/login-moves`)).body.data).toHaveLength(1)

  await offer.getByRole('button', { name: 'Move saved logins' }).click()
  await dialog.getByRole('button', { name: 'Move logins' }).click()
  await expect(page.getByText(`Moved 2 logins from ${host}`)).toBeVisible()
  await expect(offer).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Using my own login · change' })).toBeVisible()

  const mine = (await api(request, ADMIN, 'GET', '/api/v1/me/credentials')).body.data
  expect(mine.filter(c => c.device_id === newId).map(c => c.username)).toEqual(['ada'])
  expect(mine.filter(c => c.device_id === oldId)).toEqual([])
  const svc = (await api(request, ADMIN, 'GET', `/api/v1/devices/${newId}`)).body.data.services[0]
  expect([svc.username, svc.has_credential]).toEqual(['svc', true])
  expect((await auditFor(request, 'device.logins_move', `device:${newId}`)).filter(e => e.outcome === 'success')).toHaveLength(1)
})
