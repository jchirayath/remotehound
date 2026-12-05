// Live check with Guacamole's real web app (not part of `npm test`: it needs a device):
// text copied on this computer pastes into an SSH session with Cmd+V, however it was copied.
// Run it after .claude/commands/smoke.md has enrolled "live-box" with a local user rh/rh-demo-pass:
//   node live/paste.mjs
// Each paste runs `touch <file>`, checked on the device itself (docker exec into RH_LIVE_DEVICE, default rh-device).
// Guacamole 1.6 alone reads the clipboard only when its window gains focus; the first two checks fail without
// RemoteHound's extension (deploy/guacamole/clipboard).
import { execFileSync } from 'node:child_process'
import { setTimeout as pause } from 'node:timers/promises'
import { chromium, request } from '@playwright/test'
import { api, ADMIN } from '../fixtures.mjs'

const container = process.env.RH_LIVE_DEVICE || 'rh-device'
let failed = 0
const check = (cond, msg) => { if (!cond) failed++; process.stdout.write(`${cond ? 'PASS' : 'FAIL'} ${msg}\n`) }
const onDevice = (file) => { try { execFileSync('docker', ['exec', container, 'test', '-e', file]); return true } catch { return false } }

const rq = await request.newContext({ ignoreHTTPSErrors: true })
const dev = (await api(rq, ADMIN, 'GET', '/api/v1/devices?q=live-box')).body.data.find(d => d.online)
if (!dev) { check(false, 'live-box is online'); process.exit(1) }
await api(rq, ADMIN, 'PUT', `/api/v1/me/credentials/${dev.id}/ssh`, { username: 'rh', password: 'rh-demo-pass' })

const b = await chromium.launch({ channel: 'chrome' })
const ctx = await b.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 800 } })
await ctx.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: new URL(ADMIN).origin })
const page = await ctx.newPage()
await page.goto(ADMIN + '/devices/' + dev.id)
const popup = ctx.waitForEvent('page')
await page.getByRole('button', { name: /ssh in a new tab|connect ssh/i }).first().click()
const s = await popup
await s.waitForFunction(() => [...document.querySelectorAll('canvas')].some(c => c.width > 100), null, { timeout: 30000 })

let n = 0
/** Copies `touch <file>` with copy(text), pastes it with paste() and waits up to 6 s for it to run on the device. */
async function pastes(copy, paste) {
  const file = `/tmp/rh-paste-${process.pid}-${++n}`
  await s.bringToFront()
  await copy(`touch ${file}`)
  await pause(300)
  await s.mouse.click(640, 400)
  await paste()
  await s.keyboard.press('Enter')
  for (let i = 0; i < 24; i++) {
    if (onDevice(file)) return true
    await pause(250)
  }
  return false
}
// As a person types it: Cmd goes down a moment before the V.
const cmdV = async () => { await s.keyboard.down('Meta'); await pause(60); await s.keyboard.press('v'); await s.keyboard.up('Meta') }
const inSession = (t) => s.evaluate(x => navigator.clipboard.writeText(x), t)
const inOtherTab = async (t) => {
  const other = await ctx.newPage()
  await other.goto(ADMIN + '/devices/' + dev.id)
  await other.evaluate(x => navigator.clipboard.writeText(x), t)
  await s.bringToFront()
  await other.close()
}
const thenFocus = async (t) => { await inSession(t); await s.evaluate(() => window.dispatchEvent(new FocusEvent('focus'))) }

check(await pastes(inSession, cmdV), 'Cmd+V pastes text copied while the session had focus')
check(await pastes(inOtherTab, cmdV), 'Cmd+V pastes text copied in another tab')
check(await pastes(thenFocus, cmdV), 'Cmd+V pastes text copied in another app (the window gained focus)')
check(await pastes(thenFocus, () => s.mouse.click(640, 400, { button: 'right' })), 'right-click pastes')
await b.close()
process.exit(failed ? 1 : 0)
