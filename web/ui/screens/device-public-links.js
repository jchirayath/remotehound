/**
 * Device → Services → public links (ADR-0020 §5): an approved web page added on the device, shared
 * with anyone who has the link for 1 to 168 hours. Three agreements: Settings → public_links (an
 * admin), the device allowing it (root: `remotehound-services public <identity> on`, the extra
 * service's `public`), and a person with device.update making the link, confirmed with a passkey at
 * least a day old (lib/api.js runs that prompt on STEPUP_REQUIRED). The link's URL holds its key and
 * is shown only once, right after it is made.
 *
 * Data: lib/api.js `publicLinks` — GET /api/v1/devices/{id}/public-links (device.read), POST
 * …/extra-services/{svc}/public-links {hours}, DELETE …/public-links/{link}. Admins also read
 * GET /api/v1/settings once to know whether public links are on.
 * States: loading, error (with request ID), empty, data; off in Settings.
 *
 * The controller lives as long as the device page; device-detail.js calls `paint(device)` on every
 * repaint of the Services tab and places `rowPart(ex)` in each web page's card and `section()` below.
 */
import { h, replace } from '../lib/dom.js'
import { api, publicLinks as linksApi } from '../lib/api.js'
import { can } from '../lib/session.js'
import { fieldHelp } from '../lib/help.js'
import { icon } from '../lib/icons.js'
import { log } from '../lib/log.js'
import { badge, banner, button, codeBlock, confirmDialog, drawer, emptyState, errorState, field, formError, linkButton, relTime, skeleton, toast, toastError } from '../lib/ui.js'
import { absoluteTime } from '../lib/format.js'
import { isWeb } from '../lib/extra-services-data.js'
import { DEFAULT_HOURS, MAX_HOURS, MIN_HOURS, PER_SERVICE, consentBadge, hoursLabel, linkState, shareState, sortLinks, validateHours } from '../lib/public-links-data.js'

/**
 * @param {{signal?: AbortSignal}} ctx
 * @returns {{paint:(device:object)=>void, rowPart:(ex:object)=>Node|null, section:()=>Node|null}}
 */
export function publicLinksController(ctx = {}) {
  let device = null
  let status = 'idle' // idle → loading → ready | error
  let links = []
  let loadErr = null
  let linksOn = null // Settings → public_links, when this person can read Settings
  let slots = [] // [{el, render}] re-rendered when the list or the setting changes

  const hasWeb = () => (device?.extra_services || []).some(isWeb)
  const opts = () => ({ os: device?.os, canUpdate: can('device.update'), linksOn, links })

  function mount(render) {
    const el = h('div', { class: 'public-links__slot' })
    slots.push({ el, render })
    render(el)
    return el
  }
  function rerender() { for (const s of slots) s.render(s.el) }

  async function load() {
    status = 'loading'
    rerender()
    const settings = can('settings.read')
      ? api.get('/api/v1/settings', null, { signal: ctx.signal }).then(r => { linksOn = !!r.data?.public_links }).catch((err) => { log.warn('public_links.settings_unread', { code: err?.code }) }) // optional: the server still says PUBLIC_LINKS_OFF
      : Promise.resolve()
    try {
      const [r] = await Promise.all([linksApi.list(device.id, { signal: ctx.signal }), settings])
      links = sortLinks(r.data || [])
      status = 'ready'
    } catch (err) {
      if (err?.name === 'AbortError') return
      loadErr = err
      status = 'error'
    }
    rerender()
  }

  /** Call on every repaint of the Services tab, before rowPart and section. */
  function paint(d) {
    const changed = device && d && device.id !== d.id
    device = d
    slots = []
    if (changed) { status = 'idle'; links = []; linksOn = null }
    if (status === 'idle' && hasWeb()) load()
  }

  /** The part of a web page's card about sharing: whether the device allows it, and Share. */
  function rowPart(ex) {
    if (!isWeb(ex)) return null
    return mount((el) => {
      const s = shareState(ex, opts())
      const cb = consentBadge(ex)
      const share = s.ok
        ? button({ label: 'Share…', icon: 'action.share', variant: 'secondary', size: 'sm', onClick: () => shareForm(ex) })
        : null
      const why = !s.ok && s.reason !== 'no_permission' && (s.reason !== 'device_not_allowed' || can('device.update'))
        ? h('div', { class: 'field__help' }, h('strong', null, s.title), s.detail ? ` ${s.detail}` : null,
          s.command ? codeBlock(s.command, { label: 'Copy command' }) : null)
        : null
      replace(el, h('div', { class: 'section' },
        h('div', { class: 'btn-row' }, h('span', null, 'Public links: '), badge(cb.label, cb.tone, cb.icon), share),
        why))
    })
  }

  /** The device's public links: live first, then newest. */
  function section() {
    if (!hasWeb() && !links.length) return null
    return h('section', { class: 'section', 'aria-labelledby': 'pl-h' },
      h('div', { class: 'section-head' },
        h('h2', { id: 'pl-h', class: 'card__title' }, 'Public links'),
        h('p', { class: 'muted' }, fieldHelp('device.public_links'))),
      mount(renderList))
  }

  function renderList(el) {
    const off = linksOn === false
      ? banner('info', 'Public links are off on this server', fieldHelp('device.public_links_off'),
        can('settings.write') ? linkButton({ href: '/settings', label: 'Open Settings', icon: 'action.settings', size: 'sm' }) : null)
      : null
    if (status === 'idle' || status === 'loading') { replace(el, off, skeleton('rows', 2)); return }
    if (status === 'error') { replace(el, off, errorState(loadErr, load)); return }
    if (!links.length) { replace(el, off, emptyState('device.public_links')); return }
    replace(el, off, h('ul', { class: 'passkeys__list', role: 'list' }, links.map(linkRow)))
  }

  function linkRow(l) {
    const st = linkState(l)
    const live = st.tone === 'success'
    return h('li', { class: 'passkey' },
      h('span', { class: 'passkey__mark', 'aria-hidden': 'true' }, icon(live ? 'object.link' : 'domain.object.expiry')),
      h('div', { class: 'passkey__text' },
        h('span', { class: 'passkey__name' }, l.service_name || l.service_id, ' ', badge(st.label, st.tone, st.icon)),
        h('span', { class: 'passkey__sub' }, h('span', { class: 'mono' }, l.host || ''), ' · ', st.detail),
        h('span', { class: 'passkey__sub' }, 'Made by ', l.created_by_name || l.created_by || 'someone', ' ', relTime(l.created_at))),
      live && can('device.update')
        ? button({ label: 'Revoke', icon: 'domain.action.revoke', variant: 'secondary', size: 'sm', onClick: () => revoke(l) })
        : null)
  }

  async function revoke(l) {
    const ok = await confirmDialog({ title: `Revoke the link to ${l.service_name || 'this page'}?`, body: fieldHelp('device.public_link_revoke'), confirmLabel: 'Revoke link', tone: 'danger' })
    if (!ok) return
    try {
      const r = await linksApi.revoke(device.id, l.id)
      links = sortLinks(links.map(x => (x.id === l.id ? r.data : x)))
      toast('Public link revoked', { tone: 'success', detail: 'Anyone using it is cut off now.' })
      rerender()
    } catch (err) {
      if (err?.code === 'PUBLIC_LINK_NOT_FOUND') load()
      toastError(err)
    }
  }

  function shareForm(ex) {
    const hours = field({ id: 'device.public_link_hours', label: 'Lasts for', type: 'number', value: String(DEFAULT_HOURS), min: MIN_HOURS, max: MAX_HOURS, suffix: 'hours', required: true })
    const msg = h('div', { class: 'form__msg' })
    const form = h('form', { class: 'form', novalidate: true, id: 'public-link-form' }, msg,
      h('p', { class: 'muted' }, fieldHelp('device.public_link_share')),
      banner('warning', 'Anyone with the link can open this page', `They do not sign in to RemoteHound. The page asks for its own login, if it has one. At most ${PER_SERVICE} live links per page.`),
      hours.el,
      h('p', { class: 'field__help' }, 'Making the link asks for your passkey, one made at least a day ago, every time.'))
    const make = button({ label: 'Make link', icon: 'action.share', variant: 'primary', type: 'submit' })
    make.setAttribute('form', 'public-link-form')
    const cancel = button({ label: 'Cancel', variant: 'ghost', onClick: () => d.close() })
    const footer = h('div', { class: 'btn-row' }, cancel, make)
    const d = drawer({ title: `Share ${ex.name}`, content: form, footer })
    const closed = () => !d.el.isConnected || d.el.classList.contains('is-closing') // closing starts before onClose runs
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault()
      replace(msg)
      const v = validateHours(hours.input.value)
      if (!v.ok) { hours.setError(v.error); hours.input.focus(); return }
      hours.setError('')
      make.disabled = true
      make.setAttribute('aria-busy', 'true')
      try {
        const r = await linksApi.create(device.id, ex.id, v.hours)
        links = sortLinks([{ ...r.data, url: undefined }, ...links.filter(x => x.id !== r.data.id)])
        status = 'ready'
        rerender()
        if (!closed()) showUrl(d, footer, r.data, v.hours)
        else { // closed while the request (and its passkey prompt) ran: the one-time URL must still be shown
          const again = h('div', { class: 'btn-row' })
          showUrl(drawer({ title: `Link to ${ex.name}`, content: h('div'), footer: again }), again, r.data, v.hours)
        }
      } catch (err) {
        if (err?.code === 'PUBLIC_LINKS_OFF') { linksOn = false; rerender() }
        if (err?.fieldErrors?.hours) hours.setError(err.fieldErrors.hours)
        else replace(msg, formError(err))
      } finally {
        make.disabled = false
        make.removeAttribute('aria-busy')
      }
    })
  }

  /** The one-time URL, with a copy button. It is never sent again. */
  function showUrl(d, footer, link, hours) {
    d.setTitle(`Link to ${link.service_name || 'the page'}`)
    replace(d.body, h('div', { class: 'form' },
      banner('warning', 'Copy the link now', 'It is not shown again: RemoteHound keeps only a fingerprint of it. If you lose it, revoke it and make another.'),
      codeBlock(link.url || '', { label: 'Copy link', wrap: true }),
      h('p', { class: 'muted' }, `Works for ${hoursLabel(hours)}, until `, h('strong', null, absoluteTime(link.expires_at)), '. Visitors first see a page naming this server (never the device), then the web page.'),
      h('p', { class: 'field__help' }, 'Revoke it under Public links on this tab to end it sooner.')))
    replace(footer, button({ label: 'Done', icon: 'state.check', variant: 'primary', onClick: () => d.close() }))
  }

  return { paint, rowPart, section, reload: load }
}
