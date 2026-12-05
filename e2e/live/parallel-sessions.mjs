// Live proof with Guacamole's real web app (not part of `npm test`: it needs a device):
// several sessions stay open side by side in one browser. Run it after
// .claude/commands/smoke.md has enrolled "live-box" with a local user rh/rh-demo-pass:
//   node live/parallel-sessions.mjs <screenshot-dir>
// Guacamole's app ends its previous sign-in when a new one starts, and that used to
// close the first terminal. Keystrokes are checked on the device itself (docker exec
// into the smoke container, RH_LIVE_DEVICE, default rh-device).
import { execFileSync } from 'node:child_process'
import { setTimeout as pause } from 'node:timers/promises'
import { chromium, request } from '@playwright/test'
import { api, ADMIN } from '../fixtures.mjs'

const out = process.argv[2] || '.'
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
const page = await ctx.newPage()
await page.goto(ADMIN + '/devices/' + dev.id)

async function connect() {
  const popup = ctx.waitForEvent('page')
  await page.getByRole('button', { name: /ssh in a new tab|connect ssh/i }).first().click()
  const p = await popup
  await p.waitForFunction(() => [...document.querySelectorAll('canvas')].some(c => c.width > 100), null, { timeout: 30000 })
  return p
}
let n = 0
/** Types a command in the session of p until it has run on the device; false after 15 s. */
async function works(p) {
  const file = `/tmp/rh-parallel-${process.pid}-${++n}`
  await p.bringToFront()
  for (const end = Date.now() + 15000; Date.now() < end;) {
    await p.mouse.click(640, 400)
    await p.keyboard.type(`touch ${file}`)
    await p.keyboard.press('Enter')
    for (let i = 0; i < 8; i++) {
      if (onDevice(file)) return true
      await pause(250)
    }
  }
  return false
}

const first = await connect()
check(await works(first), 'the first session works')
const second = await connect()
check(await works(second), 'the second session works')
check(await works(first), 'the first session still works after the second one opened')
const third = await connect()
check(await works(third) && await works(second) && await works(first), 'three sessions work side by side')
await first.screenshot({ path: `${out}/parallel-1.png` })
// Its link signs in again, and the app then asks to end the newest session (the third).
await Promise.all([second.waitForResponse(r => r.request().method() === 'DELETE' && r.url().endsWith('/api/session')), second.reload()])
check(await works(first) && await works(third), 'reloading one tab leaves the others open')
await second.screenshot({ path: `${out}/parallel-2-reloaded.png` })
await first.close()
check(await works(third), 'closing one tab leaves another open')

// Behind a sign-in proxy all browsers of a user share one RemoteHound session, so a sign-in in another browser
// can make RemoteHound answer this log out itself. The app must close the terminal all the same.
const other = await b.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1280, height: 800 } })
const sockets = []
const last = ctx.waitForEvent('page')
ctx.on('page', p => p.on('websocket', ws => sockets.push(ws)))
await page.getByRole('button', { name: /ssh in a new tab|connect ssh/i }).first().click()
const leaving = await last
check(await works(leaving), 'a fourth session works')
const op = await other.newPage()
await op.goto(ADMIN + '/devices/' + dev.id)
const elsewhere = other.waitForEvent('page')
await op.getByRole('button', { name: /ssh in a new tab|connect ssh/i }).first().click()
check(await works(await elsewhere), 'a session in another browser works')
await leaving.evaluate(() => { globalThis.angular.element(document.body).injector().get('authenticationService').logout() })
for (const end = Date.now() + 10000; Date.now() < end && !(sockets.length && sockets.every(s => s.isClosed()));) await pause(250)
check(sockets.length > 0 && sockets.every(s => s.isClosed()), 'logging out of Guacamole closes that terminal')
check(await works(third), 'and leaves the others open')
await b.close()
process.exit(failed ? 1 : 0)
