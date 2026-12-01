// Walkthrough: the running server version is visible in the app chrome for every signed-in user —
// the sidebar foot on wide screens, the More sheet on a phone — in light and dark, with no serious
// accessibility findings, and it matches GET /api/v1/me (the same string /readyz shows).
// @kind:walkthrough
// @feature:help
import { test, expect, open, a11y, ADMIN, OPERATOR } from '../fixtures.mjs'

async function serverVersion(request, origin) {
  const res = await request.get(origin + '/api/v1/me', { ignoreHTTPSErrors: true })
  const v = (await res.json()).data?.version
  expect(v, '/api/v1/me carries version').toBeTruthy()
  return v
}

/** The version line in the chrome: the sidebar on desktop, the More sheet on a phone. */
async function versionLine(page, isPhone) {
  if (isPhone) {
    await page.locator('.tabbar').getByRole('button', { name: 'More' }).click()
    const sheet = page.getByRole('dialog')
    await expect(sheet).toBeVisible()
    return sheet.locator('.appversion')
  }
  return page.locator('.sidebar .appversion')
}

async function checkChrome(page, request, origin, who, info) {
  const isPhone = info.project.name === 'phone'
  const version = await serverVersion(request, origin)
  for (const scheme of ['light', 'dark']) {
    await page.emulateMedia({ colorScheme: scheme })
    await open(page, '/')
    await expect(page.locator('[aria-busy="true"]')).toHaveCount(0)
    const line = await versionLine(page, isPhone)
    await expect(line).toBeVisible()
    await expect(line).toHaveText(`RemoteHound ${version}`)
    // Copyable: plain selectable text, not a control.
    expect(await line.evaluate(el => getComputedStyle(el).userSelect)).not.toBe('none')
    await a11y(page)
    await page.screenshot({ path: info.outputPath(`version-${who}-${scheme}.png`), fullPage: true })
    if (isPhone) {
      await page.keyboard.press('Escape')
      await expect(page.getByRole('dialog')).toHaveCount(0)
    }
  }
}

test('@feature:help admin sees the server version in the app chrome', async ({ page, request }, info) => {
  await checkChrome(page, request, ADMIN, 'admin', info)
})

test('@feature:help operator sees the server version in the app chrome', async ({ browser, request }, info) => {
  const { viewport, deviceScaleFactor, isMobile, hasTouch, userAgent } = info.project.use
  const ctx = await browser.newContext({ viewport, deviceScaleFactor, isMobile, hasTouch, userAgent, ignoreHTTPSErrors: true, baseURL: OPERATOR })
  const page = await ctx.newPage()
  const problems = []
  page.on('pageerror', e => problems.push(e.message))
  page.on('console', m => { if (m.type() === 'error') problems.push(m.text()) })
  await checkChrome(page, request, OPERATOR, 'operator', info)
  expect(problems).toEqual([])
  await ctx.close()
})

test('@feature:help the collapsed sidebar hides the version line, expanding shows it again', async ({ page }, info) => {
  await open(page, '/')
  if (info.project.name === 'phone') {
    // The phone has no sidebar: the line lives only in the More sheet.
    await expect(page.locator('.sidebar')).toBeHidden()
    return
  }
  const line = page.locator('.sidebar .appversion')
  await expect(line).toBeVisible()
  await page.getByRole('button', { name: 'Collapse sidebar' }).click()
  await expect(line).toHaveCSS('position', 'absolute') // visually hidden, still in the accessibility tree
  await page.getByRole('button', { name: 'Expand sidebar' }).click()
  await expect(line).not.toHaveCSS('position', 'absolute')
  await expect(line).toBeVisible()
})
