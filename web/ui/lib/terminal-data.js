/**
 * Pure helpers for terminal access (ADR-0020 §4): which services a person's own SSH client can reach
 * through RemoteHound's jump login, and the OpenSSH commands for them. No DOM and no network, so
 * node:test can import them (tests/terminal.test.mjs). The server decides again on every sign-in
 * and every connection.
 *
 * The view is GET /api/v1/me/terminal: {enabled, allowed, open, until, login, host, port, keys[]}.
 * Targets: a device's own service is `<device ID>.rh` at its port on the device (22, 3389, 5900…);
 * an approved added service is `<service ID>.rh` at its identity (10000–10999). Web pages are opened
 * from the console only.
 */
import { serviceLabel } from './format.js'

/** Hours a terminal window can stay open; the server takes 1 to 12. */
export const TERMINAL_HOURS = Object.freeze([1, 2, 4, 8, 12])
export const DEFAULT_HOURS = 8

/** At most this many SSH keys per person (model.MaxSSHKeys). */
export const MAX_SSH_KEYS = 5

/** Kinds a terminal can reach (never http/https). */
export const TERMINAL_KINDS = Object.freeze(['ssh', 'rdp', 'vnc'])

/** The local port an RDP or VNC tunnel listens on, for the device's own service. */
const LOCAL_PORT = Object.freeze({ rdp: 13389, vnc: 15900 })

/** Whether the command can be shown at all: an admin (terminal.use) on a server with it turned on. */
export function terminalUsable(view) {
  return !!view && !!view.allowed && !!view.enabled
}

/** A word safe for a POSIX shell as is, or single-quoted. */
export function shellWord(s) {
  const v = String(s ?? '')
  return /^[A-Za-z0-9@%+=:,./_-]+$/.test(v) ? v : `'${v.replace(/'/g, `'\\''`)}'`
}

/** The public SSH host: the server's setting, else the console's own host. */
function hostOf(view, fallbackHost = '') {
  return String(view?.host || fallbackHost || '')
}

/** `login@host[:port]` for -J; an IPv6 literal is bracketed, port 22 left out. */
export function jumpSpec(view, fallbackHost = '') {
  let host = hostOf(view, fallbackHost)
  const port = Number(view?.port) || 22
  if (host.includes(':') && port !== 22) host = `[${host}]`
  return `${view?.login || ''}@${host}${port !== 22 ? `:${port}` : ''}`
}

/**
 * The services on this device a terminal can reach: its own SSH, RDP and VNC, then approved added
 * services that are not web pages.
 * @returns {Array<{key:string, kind:string, label:string, target:string, port:number, extra:boolean}>}
 */
export function terminalTargets(device) {
  if (!device?.id) return []
  const out = []
  for (const s of device.services || []) {
    if (!TERMINAL_KINDS.includes(s.kind) || !s.remote_port) continue
    out.push({ key: s.kind, kind: s.kind, label: serviceLabel(s.kind), target: `${device.id}.rh`, port: Number(s.remote_port), extra: false, username: s.username || '' })
  }
  for (const e of device.extra_services || []) {
    if (e.state !== 'approved' || !TERMINAL_KINDS.includes(e.kind) || !e.identity) continue
    out.push({ key: e.id, kind: e.kind, label: e.name || serviceLabel(e.kind), target: `${e.id}.rh`, port: Number(e.identity), extra: true, username: e.username || '' })
  }
  return out
}

/** The local port an RDP or VNC tunnel listens on: the identity for an added service (10000–10999). */
export function localPortFor(t) {
  return t.extra ? t.port : (LOCAL_PORT[t.kind] || 10000 + (t.port % 1000))
}

/**
 * The command for one target.
 *  - ssh: `ssh -J <login>@<host>:<port> [-p <port>] [<account>@]<target>` (OpenSSH 7.3 or later).
 *  - rdp, vnc: a local forward through the jump login itself, which is an SSH server:
 *    `ssh [-p <port>] -N -L <local>:<target>:<port> <login>@<host>`; then point the RDP or VNC
 *    app at localhost:<local>.
 * @param {object} view GET /api/v1/me/terminal
 * @param {{kind:string, target:string, port:number, extra?:boolean}} t a terminalTargets() entry
 * @param {{account?:string, fallbackHost?:string}} [o] account: the user name on the machine (SSH only;
 *   left out, ssh uses your local one)
 * @returns {{command:string, local:string}} local: `localhost:<port>` for rdp/vnc, '' for ssh
 */
export function terminalCommand(view, t, { account = '', fallbackHost = '' } = {}) {
  if (t.kind === 'ssh') {
    const p = t.port && t.port !== 22 ? ` -p ${t.port}` : ''
    const who = account ? `${shellWord(account)}@` : ''
    return { command: `ssh -J ${jumpSpec(view, fallbackHost)}${p} ${who}${t.target}`, local: '' }
  }
  const local = localPortFor(t)
  const port = Number(view?.port) || 22
  const p = port !== 22 ? `-p ${port} ` : ''
  return { command: `ssh ${p}-N -L ${local}:${t.target}:${t.port} ${view?.login || ''}@${hostOf(view, fallbackHost)}`, local: `localhost:${local}` }
}

/** The generic example on the Profile: SSH to a device's own port 22. */
export function exampleCommand(view, fallbackHost = '') {
  return `ssh -J ${jumpSpec(view, fallbackHost)} ACCOUNT@DEVICE_ID.rh`
}

/** Whether the window is open at `now` (the server's `open` is the truth when the view was read). */
export function windowOpen(view, now = Date.now()) {
  if (!view?.open) return false
  const until = Date.parse(view.until || '')
  return Number.isNaN(until) ? true : until > now
}
