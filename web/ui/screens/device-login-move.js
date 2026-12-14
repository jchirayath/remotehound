/**
 * "Move saved logins": a machine that was enrolled again is a new device with no logins. On its page,
 * offer the ones saved on its older entry (ADR-0017). Never automatic: the person compares the two
 * entries and confirms, with a passkey when the policy asks (lib/api.js).
 * Data: GET and POST /api/v1/devices/{id}/login-moves. Usernames only, never a secret.
 */
import { h } from '../lib/dom.js'
import { api } from '../lib/api.js'
import { absoluteTime, relativeTime } from '../lib/format.js'
import { banner, button, confirmDialog, describeError, kv, toast, toastError } from '../lib/ui.js'
import { enrolledNote, enrolledTwice, loginText, moveOffers, movedSummary } from '../lib/login-move-data.js'

/** The older entries with logins to move. Asks the server only where a machine looks enrolled twice. */
export async function loadLoginMoves(device, signal) {
  if (!enrolledTwice(device)) return { offers: [] }
  try {
    return { offers: moveOffers((await api.get(`/api/v1/devices/${encodeURIComponent(device.id)}/login-moves`, null, { signal })).data) }
  } catch (err) {
    if (err?.name === 'AbortError') throw err
    return { offers: [], error: err }
  }
}

/**
 * Banners for the device page.
 * @param {object} device
 * @param {{offers:Array<object>, error?:Error}} moves  from loadLoginMoves
 * @param {() => void} onMoved  reload the page's data
 */
export function loginMoveBanners(device, moves, onMoved) {
  if (moves.error) {
    const e = describeError(moves.error)
    return [banner('warning', 'Could not check the older entry for saved logins', `${e.detail || e.title}${e.requestId ? ` (request ${e.requestId})` : ''}`,
      button({ label: 'Try again', icon: 'action.refresh', variant: 'secondary', size: 'sm', onClick: onMoved }))]
  }
  return moves.offers.map(src => {
    if (src.blocked) return banner('info', `Logins are saved on ${src.device_name}`, src.blocked)
    return banner('info', `Logins are saved on ${src.device_name}`,
      'If this is the same machine, enrolled again, move them here before you delete that entry.',
      button({ label: 'Move saved logins…', icon: 'domain.object.credential', variant: 'secondary', size: 'sm', onClick: (ev) => move(device, src, onMoved, ev.currentTarget) }))
  })
}

async function move(device, src, onMoved, btn) {
  const list = (items, label) => h('ul', { class: 'health-issues', 'aria-label': label }, items.map(l => h('li', null, loginText(l))))
  const moving = src.logins.filter(l => !l.stays)
  const staying = src.logins.filter(l => l.stays)
  const note = enrolledNote(src)
  const ok = await confirmDialog({
    title: `Move saved logins to ${device.name}?`,
    body: [
      kv([
        ['From', entryText(src.device_name, src.hostname, src.last_ip, src.last_seen_at ? `last seen ${relativeTime(src.last_seen_at)}` : 'never connected')],
        ['To', entryText(device.name, device.hostname, device.last_ip, `enrolled ${absoluteTime(device.created_at)}`)],
        ['Moves', list(moving, 'Logins that move')],
        staying.length ? ['Stays', list(staying, 'Logins that stay')] : null,
      ]),
      note ? banner('warning', 'Enrolled by someone else', note) : null,
      h('p', null, 'Continue only if this is the same machine, enrolled again. From now on these passwords are sent to the new entry when someone connects.'),
    ],
    confirmLabel: 'Move logins',
  })
  if (!ok) return
  btn.disabled = true
  try {
    const r = await api.post(`/api/v1/devices/${encodeURIComponent(device.id)}/login-moves`, { from: src.device_id })
    toast(movedSummary(r.data), { tone: 'success' })
    onMoved()
  } catch (err) {
    btn.disabled = false
    toastError(err)
  }
}

function entryText(name, host, ip, when) {
  return [h('strong', null, name), ` · ${[host, ip || 'no address yet', when].filter(Boolean).join(' · ')}`]
}
