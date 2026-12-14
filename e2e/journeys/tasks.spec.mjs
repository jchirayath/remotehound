// @kind:e2e
// @feature:tasks
// Device tasks (ADR-0007) through the real UI against the live bundle. The e2e devices never connect,
// so none of them runs tasks: the journey checks what an admin sees and does — the catalog tabs, the Run
// dialog with its eligibility preview (a device that never connected is not eligible, with the reason),
// a one-off run recorded as not eligible in History, a weekly schedule paused, resumed and stopped, the
// device list's multi-select, audit events — and the operator's denied path (no Scripts, no Run).
import { test, expect, open, api, ADMIN, OPERATOR, enrollDevice } from '../fixtures.mjs'

const NAME = `e2e-tasks-${Date.now().toString(36)}`

// The Run dialog paints its device list again once the devices and the catalog have loaded, and a
// click that lands just before that repaint is lost: check until the box stays checked.
async function checkSettled(box) {
  await expect(async () => {
    await box.check({ force: true, timeout: 2_000 })
    await expect(box).toBeChecked({ timeout: 1_000 })
  }).toPass({ timeout: 15_000 })
}

async function auditCount(request, event) {
  const r = await api(request, ADMIN, 'GET', `/api/v1/audit?page_size=500&event=${encodeURIComponent(event)}`)
  return r.body.data.filter(e => e.event === event).length
}

test('@feature:tasks admin runs power.set on a device that cannot take it, and sees why', async ({ page, request }) => {
  const id = await enrollDevice(request, { name: NAME, os: 'linux' })
  const before = await auditCount(request, 'task.create')

  await open(page, '/tasks')
  await expect(page.getByRole('tab', { name: 'Software' })).toHaveAttribute('aria-selected', 'true')
  await expect(page.getByRole('list', { name: 'Software tasks' }).getByText('software.install')).toBeVisible()
  await page.getByRole('tab', { name: 'Platform updates' }).click()
  await expect(page.getByRole('list', { name: 'Platform update tasks' }).getByText('os.patch')).toBeVisible()
  await expect(page.getByRole('tab', { name: 'Scripts' })).toBeVisible() // admins manage scripts

  await page.getByRole('tab', { name: 'Targeted' }).click()
  const cards = page.getByRole('list', { name: 'Targeted tasks' })
  await expect(cards.getByText('power.set')).toBeVisible()
  await cards.getByRole('button', { name: /^Run .*…$/ }).first().click()

  const d = page.getByRole('dialog', { name: 'Run a task' })
  await expect(d.getByLabel('Task', { exact: true })).toHaveValue('power.set')
  await d.locator('#f-tasks-param_sleep_minutes').fill('10')
  await checkSettled(d.getByRole('checkbox', { name: new RegExp(NAME) }))
  // Live preview: the device never connected (no agent v2), so it is not eligible, with a reason.
  const notEligible = d.getByRole('list', { name: 'Devices that are not eligible' })
  await expect(notEligible).toContainText(NAME)
  await expect(notEligible.getByRole('listitem').filter({ hasText: NAME })).toContainText(/: .+/)

  await d.getByRole('button', { name: 'Run task' }).click()
  await expect(d).toBeHidden()
  await expect.poll(() => auditCount(request, 'task.create')).toBe(before + 1)

  // History shows the run as not eligible (runs for "now" are created at once; poll a scheduler tick to be safe).
  await page.getByRole('tab', { name: 'History' }).click()
  await expect(async () => {
    const runs = (await api(request, ADMIN, 'GET', `/api/v1/tasks/runs?device_id=${id}`)).body.data
    expect(runs.some(r => r.task === 'power.set' && r.status === 'not_eligible')).toBe(true)
  }).toPass({ timeout: 35_000 })
  await page.getByRole('tab', { name: 'Scheduled' }).click()
  await page.getByRole('tab', { name: 'History' }).click()
  const row = page.getByRole('row', { name: new RegExp(NAME) }).filter({ hasText: 'power.set' }).first()
  await expect(row).toContainText('Not eligible')
  await row.getByRole('button', { name: 'Output' }).click()
  const viewer = page.getByRole('dialog', { name: new RegExp(`power.set on ${NAME}`) })
  await expect(viewer).toContainText('Not eligible')
  await expect(viewer.getByRole('button', { name: 'Retry' })).toHaveCount(0) // not eligible: fix the reason first
  await page.keyboard.press('Escape')

  // The device page's Tasks tab explains why and shows the run.
  await open(page, `/devices/${id}?tab=tasks`)
  await expect(page.getByRole('heading', { name: 'Task level' })).toBeVisible()
  await expect(page.getByText('This device cannot run tasks now')).toBeVisible()
  await expect(page.getByRole('region', { name: `Last task runs on ${NAME}` }).getByText('power.set')).toBeVisible()
})

test('@feature:tasks admin schedules a weekly task, pauses, resumes and stops it', async ({ page, request }) => {
  await open(page, '/tasks')
  await page.getByRole('button', { name: 'Run a task' }).first().click()
  const d = page.getByRole('dialog', { name: 'Run a task' })
  await d.getByLabel('Task', { exact: true }).selectOption('os.patch')
  await checkSettled(d.getByRole('checkbox').first())
  await d.getByText('Weekly', { exact: true }).click()
  await d.getByLabel('Day of the week').selectOption('6')
  await d.getByLabel('Time of day').fill('03:30')
  await d.getByLabel('Time zone').fill('UTC')
  await d.getByLabel('Name (optional)').fill(`${NAME} weekly patch`)
  await d.getByRole('button', { name: 'Run task' }).click()
  await expect(d).toBeHidden()

  await expect(page.getByRole('tab', { name: 'Scheduled' })).toHaveAttribute('aria-selected', 'true')
  const row = () => page.getByRole('row', { name: new RegExp(`${NAME} weekly patch`) })
  await expect(row()).toContainText('Weekly on Saturday at 03:30')
  await expect(row()).toContainText('active')

  await row().getByRole('button', { name: `Pause ${NAME} weekly patch` }).click()
  await expect(row()).toContainText('paused')
  await row().getByRole('button', { name: `Resume ${NAME} weekly patch` }).click()
  await expect(row()).toContainText('active')
  await row().getByRole('button', { name: `Stop ${NAME} weekly patch` }).click()
  await page.getByRole('alertdialog').getByRole('button', { name: 'Stop' }).click()
  await expect(row()).toContainText('finished')
  await expect(row().getByRole('button', { name: /^Pause |^Resume |^Stop / })).toHaveCount(0)
  for (const ev of ['task.create', 'task.pause', 'task.resume', 'task.delete']) expect(await auditCount(request, ev), ev).toBeGreaterThanOrEqual(1)
})

test('@feature:tasks @feature:devices device list multi-select opens the Run dialog with the devices chosen', async ({ page, request }) => {
  // Its own device: the module (and NAME) is evaluated again when a worker restarts.
  const name = `${NAME}-sel`
  await enrollDevice(request, { name, os: 'linux' })
  await open(page, '/devices')
  const run = page.getByRole('button', { name: /^Run task/ })
  await expect(run).toBeDisabled()
  await page.getByLabel('Search devices').fill(name)
  await page.getByRole('checkbox', { name: `Select ${name}` }).check({ force: true })
  await expect(run).toHaveText(/Run task on 1…/)
  await run.click()
  await expect(page).toHaveURL(/\/tasks\?devices=dev_/)
  const d = page.getByRole('dialog', { name: 'Run a task' })
  await expect(d.getByRole('checkbox', { name: new RegExp(name) })).toBeChecked()
  await d.getByRole('button', { name: 'Cancel' }).click()
})

test('@feature:tasks operator sees tasks but no Scripts tab and no Run buttons (denied path)', async ({ browser, request }) => {
  const ctx = await browser.newContext({ ignoreHTTPSErrors: true, baseURL: OPERATOR })
  const page = await ctx.newPage()
  await page.goto('/tasks')
  await expect(page.locator('h1').first()).toHaveText('Tasks')
  await expect(page.getByRole('tab', { name: 'Software' })).toBeVisible()
  await expect(page.getByRole('tab', { name: 'Scripts' })).toHaveCount(0)
  await expect(page.getByRole('list', { name: 'Software tasks' })).toBeVisible()
  await expect(page.getByRole('button', { name: /^Run / })).toHaveCount(0)
  await ctx.close()
  // The server refuses too: creating a schedule and listing scripts as the operator.
  const create = await api(request, OPERATOR, 'POST', '/api/v1/tasks/schedules', { task: 'system.restart', target: { tag: 'nobody' } })
  expect(create.status).toBe(403)
  const scripts = await api(request, OPERATOR, 'GET', '/api/v1/tasks/scripts')
  expect(scripts.status).toBe(403)
})
