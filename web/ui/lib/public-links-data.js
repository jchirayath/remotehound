/**
 * Pure helpers for public links (ADR-0020 §5): a device's approved web page shared with anyone who
 * has the link, for 1 to 168 hours. No DOM and no network, so node:test can import them
 * (tests/public-links.test.mjs). The server decides again on every request.
 *
 * Three agreements are needed: an admin turned on Settings → public_links; root on the device allowed
 * it (`remotehound-services public <identity> on`, the extra service's `public`); and a person with
 * device.update makes the link, confirmed with a passkey at least a day old (one confirmation per link).
 *
 * The link view (GET /api/v1/devices/{id}/public-links): {id, device_id, service_id, service_name,
 * host, url (only on create), created_by, created_by_name, created_at, expires_at, live, ended_at?,
 * end_reason?}.
 */
import { isWeb, servicesCommand, deviceAdmin, MIN_WINDOWS_CLIENT } from './extra-services-data.js'
import { relativeTime, absoluteTime } from './format.js'

export const MIN_HOURS = 1
export const MAX_HOURS = 168
export const DEFAULT_HOURS = 24

/** Live links allowed per service and per server (model.PublicLinksPerSvc, PublicLinksPerServer). */
export const PER_SERVICE = 5
export const PER_SERVER = 50

/** The first client version that has `remotehound-services public` (CLIENT_PROTOCOL §14.1a). */
export const MIN_PUBLIC_CLIENT = 15

/** Quick picks for the hours field. */
export const HOUR_CHOICES = Object.freeze([1, 4, 8, 24, 72, 168])

/** Why a link ended, in plain words. */
export const END_REASONS = Object.freeze({
  revoked: 'Revoked',
  expired: 'Expired',
  consent_withdrawn: 'The device stopped allowing it',
  public_links_off: 'Public links were turned off in Settings',
  device_at_risk: 'The device was put at risk',
  device_disabled: 'The device was disabled',
  device_deleted: 'The device was deleted',
  service_gone: 'The web page was removed or changed on the device',
  not_approved: 'The web page is no longer approved',
  creator_gone: 'The person who made it was removed or disabled',
  creator_no_access: 'The person who made it lost access to the device',
  web_off: 'Web pages were turned off on the server',
})

/** A reason code as words; an unknown one reads as "Ended". */
export function reasonLabel(code) {
  return END_REASONS[code] || (code ? 'Ended' : '')
}

/** The command root runs on the device to allow (or withdraw) public links for one web page. */
export function publicCommand(os, identity, on = true) {
  return `${servicesCommand(os, 'public')} ${identity || 'IDENTITY'} ${on ? 'on' : 'off'}`
}

/** "1 hour", "24 hours", "7 days". */
export function hoursLabel(n) {
  const v = Number(n)
  if (v === 168) return '7 days'
  if (v >= 48 && v % 24 === 0) return `${v / 24} days`
  return v === 1 ? '1 hour' : `${v} hours`
}

/**
 * Check the hours a person typed. Empty means the default.
 * @returns {{ok:true, hours:number}|{ok:false, error:string}}
 */
export function validateHours(raw) {
  if (raw === null || raw === undefined || String(raw).trim() === '') return { ok: true, hours: DEFAULT_HOURS }
  const s = String(raw).trim()
  if (!/^\d+$/.test(s)) return { ok: false, error: `Enter a whole number of hours, ${MIN_HOURS} to ${MAX_HOURS}.` }
  const n = Number(s)
  if (n < MIN_HOURS || n > MAX_HOURS) return { ok: false, error: `A public link lasts ${MIN_HOURS} to ${MAX_HOURS} hours (7 days).` }
  return { ok: true, hours: n }
}

/**
 * Whether a link is live at `now`: the server's `live` is the truth when the list was read, and a link
 * past its expiry reads as ended even before the next reload.
 */
export function isLive(link, now = Date.now()) {
  if (!link?.live) return false
  const t = Date.parse(link.expires_at || '')
  return Number.isNaN(t) ? true : t > now
}

/**
 * How a link's state reads.
 * @returns {{label:string, tone:'success'|'neutral', icon:string, detail:string}}
 */
export function linkState(link, now = Date.now(), locale) {
  if (isLive(link, now)) {
    return { label: 'Live', tone: 'success', icon: 'state.check', detail: `Ends ${relativeTime(link.expires_at, now, locale)} (${absoluteTime(link.expires_at, locale)})` }
  }
  const reason = link?.live ? 'expired' : (link?.end_reason || 'expired')
  const at = link?.ended_at || (reason === 'expired' ? link?.expires_at : '')
  return { label: reason === 'expired' ? 'Expired' : 'Ended', tone: 'neutral', icon: 'status.info',
    detail: [reasonLabel(reason), at ? relativeTime(at, now, locale) : ''].filter(Boolean).join(', ') }
}

/** Live links of one service in a list. */
export function liveFor(links, serviceId, now = Date.now()) {
  return (links || []).filter(l => l.service_id === serviceId && isLive(l, now)).length
}

/** Live links first, then newest first (as the server sends them; kept for a list changed in place). */
export function sortLinks(links, now = Date.now()) {
  return [...(links || [])].sort((a, b) => {
    const la = isLive(a, now); const lb = isLive(b, now)
    if (la !== lb) return la ? -1 : 1
    return Date.parse(b.created_at || 0) - Date.parse(a.created_at || 0)
  })
}

/**
 * Whether the Share action is available for an added service, and why not.
 * @param {object} ex a device view's extra_services[] entry
 * @param {{os?:string, canUpdate?:boolean, linksOn?:boolean|null, links?:object[], now?:number}} o
 *   linksOn: Settings → public_links when known (admins can read it), null when not known (the server
 *   then answers PUBLIC_LINKS_OFF if it is off).
 * @returns {{show:boolean, ok:boolean, reason:string, title:string, detail:string, command:string}}
 *   show: whether the page shows sharing at all for this service (web pages only).
 */
export function shareState(ex, { os = '', canUpdate = false, linksOn = null, links = [], now = Date.now() } = {}) {
  const no = (reason, title, detail = '', command = '') => ({ show: true, ok: false, reason, title, detail, command })
  if (!isWeb(ex)) return { show: false, ok: false, reason: 'not_web', title: 'Only web pages can be shared', detail: 'Public links are for http and https services.', command: '' }
  if (!ex.web_url) return no('web_off', 'Web pages are off on this server', 'An admin gives the server a service domain (RH_SERVICE_DOMAIN) first.')
  if (linksOn === false) return no('setting_off', 'Public links are off on this server', 'An admin turns them on in Settings → Public links.')
  if (!ex.public) return no('device_not_allowed', 'The device does not allow public links to this page', `${deviceAdmin(os)} allows it with this command (client version ${os === 'windows' ? MIN_WINDOWS_CLIENT : MIN_PUBLIC_CLIENT} or later):`, publicCommand(os, ex.identity, true))
  if (ex.state !== 'approved') return no('not_approved', 'Approve the page first', 'Only an approved web page can be shared.')
  if (!canUpdate) return no('no_permission', 'You cannot share this page', 'Sharing needs an operator or admin of the device’s group.')
  if (liveFor(links, ex.id, now) >= PER_SERVICE) return no('limit', `This page has ${PER_SERVICE} live links`, 'Revoke one to make another.')
  return { show: true, ok: true, reason: '', title: '', detail: '', command: '' }
}

/** The badge for whether the device allows sharing a web page. */
export function consentBadge(ex) {
  return ex?.public
    ? { label: 'Sharing allowed by the device', tone: 'info', icon: 'object.link' }
    : { label: 'Sharing not allowed by the device', tone: 'neutral', icon: 'object.lock' }
}
