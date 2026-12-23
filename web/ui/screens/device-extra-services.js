/**
 * Services added on the device (ADR-0020): root on the machine adds them with remotehound-services;
 * here a person approves or refuses them, renames them and sets their shared login. The console can
 * never add one or change its target. Approving a target on the device's network asks for a passkey,
 * which api.js handles (STEPUP_REQUIRED).
 * Data: device.extra_services; POST /devices/{id}/extra-services/{svc}/approve|refuse|open,
 * PUT /devices/{id}/extra-services/{svc} and …/certificate (an https page's certificate: pin, any, or accept a
 * changed one — ADR-0021 5b; admins).
 * Web pages (http, https; ADR-0020 §2) open in a new tab on their own address, through a one-time link.
 * Sharing a web page with a public link (§5) is device-public-links.js; its part sits in the page's card.
 */
import { h, replace } from '../lib/dom.js'
import { api } from '../lib/api.js'
import { can } from '../lib/session.js'
import { fieldHelp } from '../lib/help.js'
import { icon } from '../lib/icons.js'
import { badge, banner, button, codeBlock, confirmDialog, drawer, field, formError, applyFieldErrors, iconButton, kv, toast, toastError } from '../lib/ui.js'
import { serviceLabel } from '../lib/format.js'
import { stateOf, targetLabel, approveNeedsPasskey, servicesCommand, canAddOnDevice, clientTooOld, minClient, countByState, isWeb, webOff, certState, MAX_EXTRA } from '../lib/extra-services-data.js'

/**
 * The Services tab's "Added on the device" section, or null when the device cannot have any and has none.
 * @param {object} device
 * @param {{options: object, onChanged: (device: object) => void, publicLinks?: {rowPart:(ex:object)=>Node|null}}} o  options: SERVICE_OPTIONS;
 *   onChanged gets the new device view; publicLinks: device-public-links.js, for a web page's sharing part (ADR-0020 §5)
 */
export function extraServicesSection(device, { options, onChanged, publicLinks = null }) {
  const extras = device.extra_services || []
  if (!extras.length && !canAddOnDevice(device)) return null
  const path = `/api/v1/devices/${encodeURIComponent(device.id)}/extra-services`
  const editable = can('device.update')
  const n = countByState(extras)

  const decide = async (ex, decision, btn) => {
    if (decision === 'refuse') {
      const ok = await confirmDialog({ title: `Refuse ${ex.name}?`, body: ex.state === 'approved'
        ? 'Open sessions through it end now, and nobody can open it until someone approves it again. The device keeps asking until root removes it there.'
        : 'Nobody can open it. The device keeps reporting it until root removes it there.', confirmLabel: 'Refuse', tone: 'danger' })
      if (!ok) return
    }
    btn.disabled = true
    try {
      const r = await api.post(`${path}/${encodeURIComponent(ex.id)}/${decision}`)
      toast(decision === 'approve' ? `${ex.name} approved` : `${ex.name} refused`, { tone: 'success',
        detail: decision === 'approve' ? (device.online ? 'It can be opened now, from the Connect bar.' : 'It can be opened once the device is online.') : '' })
      onChanged(r.data)
    } catch (err) { toastError(err) } finally { btn.disabled = false }
  }

  // A web page opens in a new tab: the tab is opened now (a popup blocker allows it during the click)
  // and sent to the one-time link once the server has made it.
  const openWeb = async (ex, btn) => {
    const tab = window.open('', '_blank')
    if (tab) tab.opener = null
    btn.disabled = true
    try {
      const r = await api.post(`${path}/${encodeURIComponent(ex.id)}/open`)
      if (tab) tab.location.replace(r.data.url)
      else window.location.assign(r.data.url)
    } catch (err) {
      if (tab) tab.close()
      toastError(err)
    } finally { btn.disabled = false }
  }

  // ADR-0021 5b: make the changed certificate the remembered one (admins; a dangerous action).
  const acceptCert = async (ex, btn) => {
    const ok = await confirmDialog({ title: `Accept the new certificate for ${ex.name}?`,
      body: `From now on ${ex.cert_changed} is the certificate this page is expected to present, and nobody sees the warning. Accept it only if you know why it changed, for example the service was reinstalled or renewed its certificate.`,
      confirmLabel: 'Accept the new certificate', tone: 'danger' })
    if (!ok) return
    btn.disabled = true
    try {
      const r = await api.put(`${path}/${encodeURIComponent(ex.id)}/certificate`, { accept: ex.cert_changed })
      toast('New certificate accepted', { tone: 'success' })
      onChanged(r.data)
    } catch (err) { toastError(err) } finally { btn.disabled = false }
  }

  const certPart = (ex) => {
    const c = certState(ex)
    if (!c) return null
    return h('span', null, badge(c.label, c.tone, c.icon), ' ', c.fingerprint ? h('span', { class: 'mono' }, c.fingerprint) : null)
  }

  const certBanner = (ex) => {
    const c = certState(ex)
    if (!c || c.label !== 'Changed') return null
    let accept = null
    if (can('device.certificates')) {
      accept = button({ label: 'Accept the new certificate', icon: 'status.success', variant: 'secondary', size: 'sm' })
      accept.addEventListener('click', () => acceptCert(ex, accept))
    }
    return h('div', null,
      banner('warning', 'The page\'s certificate changed', `${c.detail} Remembered: ${ex.cert_seen}. Now: ${ex.cert_changed}.`),
      accept ? h('div', { class: 'btn-row' }, accept) : null)
  }

  const row = (ex) => {
    const st = stateOf(ex.state)
    const web = isWeb(ex)
    const actions = []
    if (web && ex.state === 'approved' && !webOff(ex) && can('device.connect')) {
      const b = button({ label: 'Open', icon: 'domain.action.open', variant: 'primary', size: 'sm' })
      b.disabled = !ex.forwarded
      if (!ex.forwarded) b.title = 'The device is not forwarding it now.'
      b.addEventListener('click', () => openWeb(ex, b))
      actions.push(b)
    }
    if (editable && ex.state !== 'approved' && !webOff(ex)) {
      const b = button({ label: approveNeedsPasskey(ex) ? 'Approve (passkey)…' : 'Approve', icon: 'status.success', variant: 'primary', size: 'sm' })
      b.addEventListener('click', () => decide(ex, 'approve', b))
      actions.push(b)
    }
    if (editable && ex.state !== 'refused') {
      const b = button({ label: 'Refuse', icon: 'action.delete', variant: 'secondary', size: 'sm' })
      b.addEventListener('click', () => decide(ex, 'refuse', b))
      actions.push(b)
    }
    if (editable && ex.state === 'approved') actions.push(iconButton({ icon: 'action.edit', label: `Edit ${ex.name}`, onClick: () => editForm(ex) }))
    return h('li', { class: 'svc card' },
      h('div', { class: 'svc__head' },
        h('span', { class: `svc__icon ${ex.forwarded ? 'is-live' : ''}`, 'aria-hidden': 'true' }, icon(`domain.service.${ex.kind}`, { size: 'lg' })),
        h('div', null, h('h3', { class: 'svc__title' }, ex.name),
          badge(st.label, st.tone, st.icon), ' ',
          ex.state === 'approved' ? (ex.forwarded ? badge('Forwarded', 'success', 'domain.presence.online') : badge('Not forwarded', 'neutral', 'domain.presence.offline')) : null),
        actions.length ? h('div', { class: 'svc__actions btn-row' }, actions) : null),
      webOff(ex) ? banner('info', 'Web pages are off on this server', 'An admin gives the server a separate domain for device pages (RH_SERVICE_DOMAIN). Until then this page cannot be approved or opened.') : null,
      kv([
        ['Protocol', serviceLabel(ex.kind)],
        ['Forwards to', h('span', { class: 'mono' }, targetLabel(ex)), fieldHelp(ex.local ? 'device.extra_target_local' : 'device.extra_target_network')],
        ['Identity', h('span', { class: 'mono' }, String(ex.identity)), fieldHelp('device.extra_identity')],
        web && ex.web_url ? ['Address', h('span', { class: 'mono' }, ex.web_url), fieldHelp('device.extra_web_url')] : null,
        ex.kind === 'https' ? ['Certificate', certPart(ex), fieldHelp('device.extra_cert')] : null,
        ex.state === 'approved' && !web ? ['Username', ex.username ? h('span', { class: 'mono' }, ex.username) : null] : null,
        ex.state === 'approved' && !web ? ['Password', ex.has_credential ? badge('Stored', 'info', 'object.lock') : h('span', { class: 'muted' }, 'Asked at connect')] : null,
      ].filter(Boolean)),
      certBanner(ex),
      web && publicLinks ? publicLinks.rowPart(ex) : null)
  }

  const editForm = (ex) => (isWeb(ex) ? webForm(ex) : loginForm(ex))

  const webForm = (ex) => {
    const f = { name: field({ id: 'device.extra_name', label: 'Name', value: ex.name, maxlength: 64, required: true }) }
    const pinnable = ex.kind === 'https' && can('device.certificates')
    if (pinnable) {
      f.fingerprint = field({ id: 'device.extra_cert_fingerprint', label: 'Pinned certificate (SHA-256)', value: ex.cert_fingerprint || '', maxlength: 128, autocomplete: 'off', placeholder: 'Empty: remember the first one' })
      f.any = field({ id: 'device.extra_cert_any', label: 'Accept any certificate (no warning when it changes)', type: 'checkbox', value: !!ex.cert_any })
    }
    const msg = h('div', { class: 'form__msg' })
    const form = h('form', { class: 'form', novalidate: true, id: 'extra-form' }, msg,
      h('p', { class: 'muted' }, `Forwards to ${targetLabel(ex)}. Only root on the device can change that. The page asks for its own login.`),
      f.name.el, f.fingerprint?.el || null, f.any?.el || null)
    const save = button({ label: 'Save', icon: 'action.save', variant: 'primary', type: 'submit' })
    save.setAttribute('form', 'extra-form')
    const d = drawer({ title: `Edit ${ex.name}`, content: form,
      footer: h('div', { class: 'btn-row' }, button({ label: 'Cancel', variant: 'ghost', onClick: () => d.close() }), save) })
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault()
      replace(msg)
      const name = f.name.get().trim()
      if (!name) { f.name.setError('Give it a name.'); f.name.input.focus(); return }
      f.name.setError('')
      if (pinnable && f.fingerprint.get().trim() && f.any.get() && !ex.cert_any) {
        f.any.setError('A pinned certificate is checked exactly. Empty the pin first to accept any certificate.')
        return
      }
      if (pinnable) f.any.setError('')
      save.disabled = true
      try {
        let r = await api.put(`${path}/${encodeURIComponent(ex.id)}`, { name })
        const fp = pinnable ? f.fingerprint.get().trim() : null
        const any = pinnable ? !!f.any.get() : null
        // A pin wins: setting one turns "any" off on the server; "any" on clears the pin.
        if (pinnable && fp && fp !== (ex.cert_fingerprint || '')) r = await api.put(`${path}/${encodeURIComponent(ex.id)}/certificate`, { fingerprint: fp })
        else if (pinnable && any !== !!ex.cert_any) r = await api.put(`${path}/${encodeURIComponent(ex.id)}/certificate`, { any })
        else if (pinnable && fp !== (ex.cert_fingerprint || '')) r = await api.put(`${path}/${encodeURIComponent(ex.id)}/certificate`, { fingerprint: fp })
        d.close()
        toast(`${name} saved`, { tone: 'success' })
        onChanged(r.data)
      } catch (err) {
        if (!applyFieldErrors(f, err)) replace(msg, formError(err))
      } finally { save.disabled = false }
    })
  }

  const loginForm = (ex) => {
    const f = {
      name: field({ id: 'device.extra_name', label: 'Name', value: ex.name, maxlength: 64, required: true }),
      username: field({ id: 'device.username', label: 'Username', value: ex.username || '', maxlength: 128, autocomplete: 'off' }),
      password: field({ id: 'device.password', label: 'Password', type: 'password', maxlength: 512, placeholder: ex.has_credential ? 'Stored — leave empty to keep' : 'Optional' }),
    }
    const clearPw = ex.has_credential ? field({ id: 'device.clear_password', label: 'Remove the stored password', type: 'checkbox', value: false }) : null
    const optFields = {}
    const optWrap = h('fieldset', { class: 'fieldset' }, h('legend', { class: 'field__label' }, 'Options'))
    for (const [name, spec] of Object.entries(options)) {
      if (!spec.kinds.includes(ex.kind)) continue
      const cur = ex.options?.[name]
      optFields[name] = spec.type === 'checkbox'
        ? field({ id: `device.option_${name.replace(/-/g, '_')}`, label: spec.label, type: 'checkbox', value: cur === 'true' })
        : field({ id: `device.option_${name.replace(/-/g, '_')}`, label: spec.label, type: 'select', value: cur || '', options: [{ value: '', label: 'Default' }, ...spec.choices.map(c => ({ value: c, label: c }))] })
      optWrap.append(optFields[name].el)
    }
    const msg = h('div', { class: 'form__msg' })
    const form = h('form', { class: 'form', novalidate: true, id: 'extra-form' }, msg,
      h('p', { class: 'muted' }, `Forwards to ${targetLabel(ex)}. Only root on the device can change that.`),
      f.name.el, f.username.el, f.password.el, clearPw?.el || null, optWrap)
    const save = button({ label: 'Save', icon: 'action.save', variant: 'primary', type: 'submit' })
    save.setAttribute('form', 'extra-form')
    const d = drawer({ title: `Edit ${ex.name}`, content: form,
      footer: h('div', { class: 'btn-row' }, button({ label: 'Cancel', variant: 'ghost', onClick: () => d.close() }), save) })
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault()
      replace(msg)
      const name = f.name.get().trim()
      if (!name) { f.name.setError('Give it a name.'); f.name.input.focus(); return }
      f.name.setError('')
      const body = { name, username: f.username.get().trim(), options: {} }
      const pw = f.password.get()
      if (clearPw?.get()) body.password = ''
      else if (pw) body.password = pw
      for (const [k, fl] of Object.entries(optFields)) {
        const v = fl.get()
        if (options[k].type === 'checkbox') { if (v) body.options[k] = 'true' } else if (v) body.options[k] = v
      }
      save.disabled = true
      try {
        const r = await api.put(`${path}/${encodeURIComponent(ex.id)}`, body)
        f.password.set('')
        d.close()
        toast(`${name} saved`, { tone: 'success' })
        onChanged(r.data)
      } catch (err) {
        if (!applyFieldErrors(f, err)) replace(msg, formError(err))
      } finally { save.disabled = false }
    })
  }

  const howTo = canAddOnDevice(device)
    ? h('div', { class: 'section' }, h('h3', { class: 'card__title' }, 'Add one on the device'),
      h('p', { class: 'muted' }, fieldHelp('device.extra_add')),
      clientTooOld(device) ? banner('info', 'Update the client first', `This device runs client version ${device.client_version || 'unknown'}. Adding services needs version ${minClient(device)} or later.`) : null,
      codeBlock(servicesCommand(device.os, 'add'), { label: 'Copy command' }),
      h('p', { class: 'muted' }, 'To take one away again, on the device:'),
      codeBlock(servicesCommand(device.os, 'remove'), { label: 'Copy command' }))
    : null

  return h('section', { class: 'section', 'aria-labelledby': 'extra-h' },
    h('div', { class: 'section-head' },
      h('h2', { id: 'extra-h', class: 'card__title' }, 'Added on the device'),
      h('p', { class: 'muted' }, `Up to ${MAX_EXTRA} more services that root on the machine added: another port on it, a machine on its network, or a web page on either. `,
        extras.length ? `${n.approved} approved, ${n.waiting} waiting, ${n.refused} refused.` : 'None yet.')),
    n.waiting && editable ? banner('warning', `${n.waiting === 1 ? 'A service is' : `${n.waiting} services are`} waiting for approval`,
      'Nothing can reach them until someone approves. Approve only what you expected: the device chose where they lead.') : null,
    extras.length ? h('ul', { class: 'svc-list', role: 'list' }, extras.map(row)) : null,
    howTo)
}
