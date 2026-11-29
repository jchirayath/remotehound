// Browser checks for the Azure e2e suite (e2e/azure/run.sh), against the bundle
// through the SSH tunnel. Each check prints PASS/FAIL; any FAIL exits 1.
//
//   node azure/browser.mjs <base_url> <out_dir> <live_rdp_device> <live_ssh_device> <ended_device> [more_rdp_device…]
//
// @kind:e2e
// @feature:enroll @feature:devices @feature:sessions
import { chromium } from '@playwright/test'

const [base, outDir, rdpDev, sshDev, endedDev, ...moreRdp] = process.argv.slice(2)
const say = (s) => process.stdout.write(s + '\n')
let failed = 0
const check = async (what, fn) => {
  try { await fn(); say(`PASS ${what}`) } catch (e) { failed++; say(`FAIL ${what}: ${String(e.message || e).split('\n')[0]}`) }
}

const browser = await chromium.launch({ channel: 'chrome' })
const ctx = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 720 } })
const page = await ctx.newPage()
const errors = []
page.on('pageerror', (e) => errors.push(e.message))

async function deviceJSON(id) {
  return (await (await page.request.get(`${base}/api/v1/devices/${id}`)).json()).data
}

const targets = [[rdpDev, 'RDP', 'RDP'], [sshDev, 'SSH', 'SSH'], ...moreRdp.map((id, i) => [id, 'RDP', `RDP${i + 2}`])]
for (const [id, kind, tag] of targets) {
  const d = await deviceJSON(id)
  // Typed (ssh) sessions have a connection code; script installs do not.
  const shows = d.connection_code ? `connection code ${d.connection_code}` : 'its name'
  await check(`${d.name}: device page shows ${shows}`, async () => {
    await page.goto(`${base}/devices/${id}`)
    await page.getByText(d.connection_code ? `Connection code ${d.connection_code}` : d.name).first().waitFor({ timeout: 15000 })
    await page.screenshot({ path: `${outDir}/${tag}-device.png` })
  })
  await check(`${d.name}: Run probe shows results in view and a summary`, async () => {
    await page.goto(`${base}/devices/${id}?tab=diagnostics`)
    await page.getByRole('button', { name: 'Run probe' }).click()
    await page.getByText(/Probe finished: \d+ reachable/).waitFor({ timeout: 20000 })
    await page.locator('.probe').getByText(/Reachable|Failed/).first().waitFor({ timeout: 5000 }) // result rows rendered
    await page.waitForFunction(() => { // results scrolled into the viewport
      const el = document.querySelector('.probe')
      const r = el && el.getBoundingClientRect()
      return r && r.top < window.innerHeight && r.bottom > 0
    }, null, { timeout: 5000 })
    await page.screenshot({ path: `${outDir}/${tag}-probe.png` })
  })
  await check(`${d.name}: Connect ${kind} opens a Guacamole session that draws`, async () => {
    await page.goto(`${base}/devices/${id}`)
    const [tab] = await Promise.all([ctx.waitForEvent('page'), page.getByRole('button', { name: new RegExp(`Connect ${kind}`) }).first().click()])
    try {
      // Guacamole has drawn: a large canvas with opaque pixels. Opacity, not colour: an SSH
      // terminal is almost all black, while a canvas nothing was drawn on is transparent.
      await tab.waitForFunction(() => [...document.querySelectorAll('canvas')].some((c) => {
        if (c.width < 200 || c.height < 200) return false
        const px = c.getContext('2d').getImageData(0, 0, c.width, c.height).data
        let opaque = 0
        for (let i = 3; i < px.length; i += 400) if (px[i] === 255) opaque++
        return opaque > px.length / 400 / 2 // over half the samples
      }), null, { timeout: 60000, polling: 1000 })
    } finally {
      await tab.screenshot({ path: `${outDir}/${tag}-session.png` }) // also on failure: shows what Guacamole did
      await tab.close()
    }
  })
}

await check('ended one-time device shows the "session has ended" banner', async () => {
  await page.goto(`${base}/devices/${endedDev}`)
  await page.getByText('This one-time session has ended').waitFor({ timeout: 15000 })
  await page.screenshot({ path: `${outDir}/ended-device.png` })
})
await check('no uncaught page errors', async () => { if (errors.length) throw new Error(errors.join('; ')) })

await browser.close()
process.exit(failed ? 1 : 0)
