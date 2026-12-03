/**
 * Pure helpers for SSH sign-in with a passkey (ADR-0012): the Connect button's plan and the device
 * page's Passkey sign-in card. No DOM and no network, so node:test can import them
 * (tests/passkey-login.test.mjs). The server decides again at every connect.
 */
import { installDir } from './tasks-data.js'

/** A passkey opens SSH sessions only this long after it was added (stepup.SettledAfter). */
export const SETTLED_MS = 24 * 60 * 60 * 1000

/** The first client version that can turn it on. */
export const MIN_CLIENT = 6

/** Account names the device accepts (CLIENT_PROTOCOL §13.1); root is always refused. */
export const ACCOUNT_RE = /^[A-Za-z_][A-Za-z0-9._-]{0,31}$/

export const STATES = Object.freeze({
  off: { label: 'Off', tone: 'neutral' },
  waiting: { label: 'Waiting for the device', tone: 'warning' },
  on: { label: 'On', tone: 'success' },
})

/** Who may use it, as the card says it. */
export function whoLabel(who) {
  return { off: 'Nobody', admins: 'Admins only', operators: 'Admins and operators who can connect to this device' }[who] || String(who || 'Nobody')
}

/**
 * When the user's passkeys can open SSH sessions: 'ready', 'none', or the Date the first one can.
 * @param {Array<{created_at:string, usable:boolean}>|null} passkeys  GET /api/v1/me/passkeys
 */
export function passkeyReady(passkeys, now = Date.now()) {
  const from = (passkeys || []).filter(p => p.usable).map(p => Date.parse(p.created_at) + SETTLED_MS).filter(Number.isFinite)
  if (!from.length) return 'none'
  const first = Math.min(...from)
  return first <= now ? 'ready' : new Date(first)
}

/** Whether the device's setting lets this user sign in with a passkey (they can already connect). */
export function mayUsePasskey(device, isAllowed) {
  const pl = device?.passkey_login
  return pl?.state === 'on' && (pl.who === 'operators' || (pl.who === 'admins' && isAllowed('device.passkey_login')))
}

/**
 * How a Connect button signs in, and the other way it offers. The same order as the server's
 * `login: auto`: your own saved login, then your passkey, then the shared login or a prompt.
 * `body` is the request: the screen always asks for exactly what the button says.
 * @returns {{login:'own'|'passkey'|'password', account:string, other:''|'passkey'|'password', body:object}}
 */
export function connectPlan({ kind, device, mine, passkeys, isAllowed, now }) {
  const plain = { service: kind }
  if (kind !== 'ssh' || device?.passkey_login?.state !== 'on') return { login: mine ? 'own' : 'password', account: '', other: '', body: plain }
  const account = device.passkey_login.account
  const ok = mayUsePasskey(device, isAllowed) && passkeyReady(passkeys, now) === 'ready'
  const login = mine ? 'own' : ok ? 'passkey' : 'password'
  return { login, account, other: !ok ? '' : login === 'passkey' ? 'password' : 'passkey', body: connectBody(login) }
}

/** The request for an SSH connect: a certificate or an error, or never a certificate. */
export function connectBody(login) {
  return { service: 'ssh', login: login === 'passkey' ? 'passkey' : 'password' }
}

/** The command someone with root runs on the machine. The console can never turn this on. */
export function loginCommand(os, action, account = '') {
  const dir = installDir(os)
  const script = os === 'macos' ? `"${dir}/remotehound-login"` : `${dir}/remotehound-login`
  return `sudo sh ${script} ${action}${action === 'enable' ? ` ${account || 'ACCOUNT'}` : ''}`
}

/** '' when the account can be named in the command, else what is wrong with it. */
export function accountProblem(v) {
  const a = String(v || '').trim()
  if (!a) return ''
  if (a === 'root') return 'root cannot be used. Choose an ordinary account.'
  return ACCOUNT_RE.test(a) ? '' : 'Enter the short account name on the machine: letters, digits, dot, dash or underscore, up to 32.'
}

/** An account to suggest: who was at the Mac's screen, else the SSH service's shared username. */
export function suggestedAccount(device) {
  const ssh = (device?.services || []).find(s => s.kind === 'ssh')
  return [device?.console_user, ssh?.username].find(a => a && a !== 'root' && ACCOUNT_RE.test(a)) || ''
}

/** Whether the device's client is too old to have the command. */
export function clientTooOld(device) {
  return !(Number(device?.client_version) >= MIN_CLIENT)
}
