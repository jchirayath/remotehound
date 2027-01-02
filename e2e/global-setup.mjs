// Seeds the live bundle: an E2E group, an operator (op@example.com) in it, and
// one enrolled (offline) device in it, so list and detail journeys never depend
// on state left behind by an earlier run.
import { request } from '@playwright/test'
import { ADMIN, api, enrollDevice } from './fixtures.mjs'

export const SEED_DEVICE = 'e2e-seed-box'

export default async function () {
  const rq = await request.newContext({ ignoreHTTPSErrors: true })
  // The suite enrolls its devices from one address, faster than the 30 a minute
  // one address may by default (then random tests fail with 429). Tests only.
  const st = (await api(rq, ADMIN, 'GET', '/api/v1/settings')).body.data
  const me = (await (await rq.get(ADMIN + '/api/v1/me')).json()).data
  const set = await rq.fetch(ADMIN + '/api/v1/settings', { method: 'PATCH', data: { rate_limit_public_per_minute: 1000 }, headers: { 'X-CSRF-Token': me.csrf_token, 'If-Match': st.etag } })
  if (!set.ok()) throw new Error('could not raise the enrollment limit of the test bundle: ' + set.status() + ' ' + await set.text())
  const groups = await api(rq, ADMIN, 'GET', '/api/v1/groups')
  let g = groups.body.data.find(x => x.name === 'E2E')
  if (!g) g = (await api(rq, ADMIN, 'POST', '/api/v1/groups', { name: 'E2E', color: 'violet' })).body.data
  const users = await api(rq, ADMIN, 'GET', '/api/v1/users?q=op@example.com')
  if (!users.body.data.length) await api(rq, ADMIN, 'POST', '/api/v1/users', { email: 'op@example.com', role: 'operator', group_ids: [g.id] })
  const devs = await api(rq, ADMIN, 'GET', `/api/v1/devices?q=${SEED_DEVICE}`)
  if (!devs.body.data.some(d => d.name === SEED_DEVICE)) await enrollDevice(rq, { name: SEED_DEVICE, groupId: g.id })
  await rq.dispose()
}
