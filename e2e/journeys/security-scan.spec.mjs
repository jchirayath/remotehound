// @kind:e2e
// @feature:security-scan
// Security scan (ADR-0025) through the real UI and server. The e2e devices never connect, so no scan
// runs: the journey covers what an admin sets up (the default level and tools in Settings, a weekly scan
// of a group with a chosen level and tools) and the denied paths (operators get 403 for their own
// device's scan, 404 for another group's, and may not start one).
import { test, expect, open, api, ADMIN, OPERATOR, enrollDevice } from '../fixtures.mjs'
import { SEED_DEVICE } from '../global-setup.mjs'

const NAME = `e2e-scan-${Date.now().toString(36)}`

/** Like fixtures' api(), with extra headers (If-Match): the CSRF token comes from /me as the UI's does. */
async function call(request, origin, method, path, body, headers = {}) {
  const csrf = (await (await request.get(origin + '/api/v1/me', { ignoreHTTPSErrors: true })).json()).data?.csrf_token
  const res = await request.fetch(origin + path, { method, data: body, ignoreHTTPSErrors: true, headers: { 'X-CSRF-Token': csrf || '', 'Content-Type': 'application/json', ...headers } })
  return res.status()
}
const settings = async (request) => (await api(request, ADMIN, 'GET', '/api/v1/settings')).body.data
async function setScan(request, patch) {
  const s = await settings(request)
  expect(await call(request, ADMIN, 'PATCH', '/api/v1/settings', patch, { 'If-Match': s.etag })).toBe(200)
}
const ALL = ['clamav', 'hayabusa', 'lynis', 'trivy', 'yara']

test.afterAll(async ({ request }) => {
  await setScan(request, { security_scan_level: 1, security_scan_tools: ALL })
  const list = (await api(request, ADMIN, 'GET', '/api/v1/tasks/schedules')).body.data
  for (const s of list.filter(x => x.name?.startsWith(NAME) && x.state !== 'finished')) await call(request, ADMIN, 'DELETE', `/api/v1/tasks/schedules/${s.id}`)
})

test('@feature:security-scan @feature:settings @feature:tasks admin sets the defaults, then schedules a weekly scan of a group', async ({ page, request }) => {
  await setScan(request, { security_scan_level: 1, security_scan_tools: ALL })
  const grp = (await api(request, ADMIN, 'POST', '/api/v1/groups', { name: `${NAME}-group` })).body.data
  await enrollDevice(request, { name: `${NAME}-linux`, os: 'linux', groupId: grp.id })

  await open(page, '/settings')
  const card = page.getByRole('region', { name: 'Security scan' })
  await card.getByLabel('Default level').selectOption('2')
  await card.getByRole('checkbox', { name: /Trivy/ }).uncheck({ force: true })
  await page.getByRole('region', { name: 'Unsaved changes' }).getByRole('button', { name: /Save/ }).click()
  await expect.poll(async () => (await settings(request)).security_scan_level).toBe(2)
  expect((await settings(request)).security_scan_tools).toEqual(ALL.filter(t => t !== 'trivy'))

  await open(page, '/tasks?tab=targeted')
  await page.getByRole('button', { name: 'Run Security scan…' }).click()
  const d = page.getByRole('dialog', { name: 'Run a task' })
  await expect(d.getByRole('radio', { name: /^Level 2/ })).toBeChecked() // the default from Settings
  await d.getByText('Group', { exact: true }).first().click()
  await d.getByRole('combobox', { name: 'Group' }).selectOption({ label: `${NAME}-group` })
  await d.getByRole('radio', { name: /^Level 3/ }).check()
  await expect(d).toContainText('Known vulnerabilities (Trivy)') // not allowed in Settings: said before the scan
  const tools = d.getByRole('group', { name: 'Tools this scan may use' })
  const boxes = tools.getByRole('checkbox')
  await expect(boxes).toHaveCount(3) // the group has only Linux devices: no Hayabusa
  for (let i = 0; i < 3; i++) await boxes.nth(i).uncheck({ force: true })
  await d.getByText('Weekly', { exact: true }).click()
  await d.getByLabel('Name (optional)').fill(`${NAME} weekly`)
  await d.getByRole('button', { name: 'Run task' }).click()
  await expect(d).toContainText('Choose at least one tool, or choose level 1')
  await tools.getByRole('checkbox', { name: /ClamAV/ }).check({ force: true })
  await d.getByRole('button', { name: 'Run task' }).click()
  await expect(d).toHaveCount(0)
  const s = (await api(request, ADMIN, 'GET', '/api/v1/tasks/schedules')).body.data.find(x => x.name === `${NAME} weekly`)
  expect(s.task).toBe('security.scan')
  expect(s.target).toEqual({ group_id: grp.id })
  expect(s.when.kind).toBe('weekly')
  expect(s.params.level).toBe('3')
  expect(s.params.tools.split(',')).toContain('clamav')
  expect(s.params.tools.split(',')).not.toContain('lynis')
})

test('@feature:security-scan denied paths: admins only, another group\'s device is 404', async ({ request }) => {
  const e2e = (await api(request, ADMIN, 'GET', '/api/v1/groups')).body.data.find(g => g.name === 'E2E') // the operator's group (global-setup)
  const own = await enrollDevice(request, { name: `${NAME}-own`, os: 'linux', groupId: e2e.id })
  const grp = (await api(request, ADMIN, 'POST', '/api/v1/groups', { name: `${NAME}-lab` })).body.data
  const lab = await enrollDevice(request, { name: `${NAME}-lab`, os: 'linux', groupId: grp.id })
  const scan = await api(request, ADMIN, 'GET', `/api/v1/devices/${own}/scan`)
  expect(scan.status).toBe(200)
  expect(scan.body.data).toMatchObject({ state: 'none', complete: false, latest: null, findings: [], expired: 0 }) // findings: never null
  expect(scan.body.data.refused).toBeUndefined()
  expect(await call(request, OPERATOR, 'GET', `/api/v1/devices/${own}/scan`)).toBe(403)
  expect(await call(request, OPERATOR, 'GET', `/api/v1/devices/${lab}/scan`)).toBe(404)
  expect(await call(request, OPERATOR, 'GET', '/api/v1/security-scan/catalog')).toBe(403)
  expect(await call(request, OPERATOR, 'POST', '/api/v1/tasks/schedules', { task: 'security.scan', params: { level: '1' }, target: { device_ids: [own] }, when: { kind: 'once' } })).toBe(403)
  const s = await settings(request)
  expect(await call(request, ADMIN, 'PATCH', '/api/v1/settings', { security_scan_level: 4 }, { 'If-Match': s.etag })).toBe(400)
  expect(await call(request, ADMIN, 'PATCH', '/api/v1/settings', { security_scan_tools: ['nmap'] }, { 'If-Match': s.etag })).toBe(400)
  expect(await call(request, OPERATOR, 'PATCH', '/api/v1/settings', { security_scan_level: 2 }, { 'If-Match': s.etag })).toBe(403)
})

test('@feature:security-scan an operator does not see the card', async ({ browser, request }) => {
  const list = (await api(request, ADMIN, 'GET', `/api/v1/devices?q=${SEED_DEVICE}`)).body.data // in the operator's group
  const id = list.find(d => d.name === SEED_DEVICE).id
  const ctx = await browser.newContext({ baseURL: OPERATOR, ignoreHTTPSErrors: true })
  const page = await ctx.newPage()
  await open(page, `/devices/${id}?tab=health`)
  await expect(page.getByRole('region', { name: 'Security posture' })).toBeVisible()
  await expect(page.getByRole('region', { name: 'Security scan' })).toHaveCount(0)
  await ctx.close()
})
