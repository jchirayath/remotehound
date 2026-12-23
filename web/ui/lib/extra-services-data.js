/**
 * Pure helpers for services added on the device (ADR-0020, CLIENT_PROTOCOL §14): states, labels,
 * the command root runs on the machine, and the Connect bar's entries. No DOM and no network, so
 * node:test can import them (tests/extra-services.test.mjs). The server decides again every time.
 */
import { installDir } from './tasks-data.js'
import { serviceLabel } from './format.js'

/** The first client version that has remotehound-services (macOS, Linux). */
export const MIN_CLIENT = 13

/** The first Windows client version that has remotehound-services.ps1, web pages and public links (ADR-0021 5e). */
export const MIN_WINDOWS_CLIENT = 8

/** The first client version that can add web pages (http, https; ADR-0020 §2). */
export const MIN_WEB_CLIENT = 14

/** Whether an added service is a web page, opened in a new tab rather than through Guacamole. */
export function isWeb(ex) {
  return !!ex && (ex.kind === 'http' || ex.kind === 'https')
}

/** Whether the server can open web pages at all (it has a service domain): an approved one then has a web_url. */
export function webOff(ex) {
  return isWeb(ex) && !ex.web_url
}

/** At most this many per device (CLIENT_PROTOCOL §14). */
export const MAX_EXTRA = 16

export const STATES = Object.freeze({
  waiting: { label: 'Waiting for approval', tone: 'warning', icon: 'status.warning' },
  approved: { label: 'Approved', tone: 'success', icon: 'status.success' },
  refused: { label: 'Refused', tone: 'neutral', icon: 'status.danger' },
})

/** How a state reads; an unknown one reads as itself, neutral. */
export function stateOf(state) {
  return STATES[state] || { label: String(state || 'Unknown'), tone: 'neutral', icon: 'status.info' }
}

/** Where the device forwards it: "this device, port 3390" or "192.168.1.20:3389". */
export function targetLabel(ex) {
  if (!ex) return ''
  return ex.local ? `this device, port ${ex.target_port}` : `${ex.target_host}:${ex.target_port}`
}

/** Approving a target that is not the device itself always asks for a passkey (ADR-0020). */
export function approveNeedsPasskey(ex) {
  return !!ex && !ex.local
}

/** Where the Windows command lives (an Administrator install). */
export const WINDOWS_SERVICES = 'C:\\ProgramData\\RemoteHound\\remotehound-services.ps1'

/**
 * The command someone with root (on Windows, an Administrator PowerShell) runs on the machine.
 * The console can never add a service.
 */
export function servicesCommand(os, action = 'add', arg = '') {
  if (os === 'windows') {
    const rest = action === 'add' ? ` ${arg || 'rdp 192.168.1.20:3389'}` : action === 'remove' ? ` ${arg || 'IDENTITY'}` : ''
    return `powershell -ExecutionPolicy Bypass -File "${WINDOWS_SERVICES}" ${action}${rest}`
  }
  const dir = installDir(os)
  const script = os === 'macos' ? `"${dir}/remotehound-services"` : `${dir}/remotehound-services`
  const rest = action === 'add' ? ` ${arg || 'rdp 192.168.1.20:3389'}` : action === 'remove' ? ` ${arg || 'IDENTITY'}` : ''
  return `sudo sh ${script} ${action}${rest}`
}

/** Whether this device can add services at all: macOS, Linux or Windows, a system-scope script install. */
export function canAddOnDevice(device) {
  return !!device && ['macos', 'linux', 'windows'].includes(device.os) && device.transport === 'ssh-r' && device.install_scope === 'system'
}

/** The first client version with the command on this device's OS. */
export function minClient(device) {
  return device?.os === 'windows' ? MIN_WINDOWS_CLIENT : MIN_CLIENT
}

/** Whether the device's client is too old to have the command. */
export function clientTooOld(device) {
  return !(Number(device?.client_version) >= minClient(device))
}

/** Who runs the command on the device: root, or on Windows an Administrator. */
export function deviceAdmin(os) {
  return os === 'windows' ? 'An Administrator on the device' : 'Root on the device'
}

/** Counts per state, for the tab's heading. */
export function countByState(extras) {
  const out = { waiting: 0, approved: 0, refused: 0 }
  for (const e of extras || []) if (e.state in out) out[e.state]++
  return out
}

/**
 * The Connect bar's entries: the primary services first, then the approved added ones (web pages are
 * opened from the Services tab instead). `key` is
 * what POST /connect takes as `service`; `kind` is the protocol (the icon, the login rules).
 * @returns {Array<{key:string, kind:string, label:string, forwarded:boolean, remote_port:number|undefined, username:string, has_credential:boolean, options:object, local:boolean, extra:boolean}>}
 */
export function connectEntries(device) {
  const out = (device?.services || []).map(s => ({ key: s.kind, kind: s.kind, label: serviceLabel(s.kind), forwarded: !!s.forwarded,
    remote_port: s.remote_port, username: s.username || '', has_credential: !!s.has_credential, options: s.options || {}, local: true, extra: false }))
  for (const e of device?.extra_services || []) {
    if (e.state !== 'approved' || isWeb(e)) continue // web pages are opened from the Services tab, not connected
    out.push({ key: e.id, kind: e.kind, label: e.name || serviceLabel(e.kind), forwarded: !!e.forwarded, remote_port: undefined,
      username: e.username || '', has_credential: !!e.has_credential, options: e.options || {}, local: !!e.local, extra: true, target: targetLabel(e) })
  }
  return out
}

/** The label for a service key (a kind, or an added service's ID) on this device. */
export function labelFor(device, key) {
  const e = (device?.extra_services || []).find(x => x.id === key)
  return e ? (e.name || serviceLabel(e.kind)) : serviceLabel(key)
}

/**
 * How an https page's certificate is checked (ADR-0021 5b): pinned by an admin, any by an admin's choice,
 * changed (waiting for an admin), remembered on first use, or not yet seen.
 * @param {{kind:string, cert_fingerprint?:string, cert_any?:boolean, cert_seen?:string, cert_changed?:string}} ex
 * @returns {{label:string, tone:string, icon:string, fingerprint:string, detail:string}|null}  null when not https
 */
export function certState(ex) {
  if (ex.kind !== 'https') return null
  if (ex.cert_fingerprint) return { label: 'Pinned', tone: 'success', icon: 'object.lock', fingerprint: ex.cert_fingerprint,
    detail: 'The page opens only while it presents this certificate.' }
  if (ex.cert_any) return { label: 'Any certificate', tone: 'neutral', icon: 'status.info', fingerprint: '',
    detail: 'An admin chose to accept any certificate, for a page that makes a new one at every start.' }
  if (ex.cert_changed) return { label: 'Changed', tone: 'warning', icon: 'status.warning', fingerprint: ex.cert_changed,
    detail: 'The page presents a different certificate from the one remembered. People see a warning before it opens, and its public links are stopped.' }
  if (ex.cert_seen) return { label: 'Remembered', tone: 'success', icon: 'status.success', fingerprint: ex.cert_seen,
    detail: 'The certificate the page presented the first time it was opened. A different one shows a warning.' }
  return { label: 'Not seen yet', tone: 'neutral', icon: 'status.info', fingerprint: '',
    detail: 'Remembered the first time someone opens the page.' }
}
