/**
 * Firewall allowlist entry form (ADR-0006) — used by the Firewall screen and the device page's
 * Firewall tab. Not a route.
 *
 * Data: POST /api/v1/firewall/entries {cidr, profiles[], label, note?, expires_at?, device_id?, group_id?},
 *       PATCH /api/v1/firewall/entries/{id} (If-Match; owner cannot change; no_expiry:true clears expiry),
 *       DELETE /api/v1/firewall/entries/{id}.
 * The server validates everything (breadth limits, known profiles); this form only shapes the input.
 */
import { h, replace } from '../lib/dom.js'
import { api } from '../lib/api.js'
import { drawer, field, checkList, button, toast, toastError, applyFieldErrors, formError, banner, confirmDialog } from '../lib/ui.js'
import { localToISO, isoToLocal } from '../lib/firewall-data.js'

/**
 * Open the add/edit drawer.
 * @param {{entry?:any, profiles:string[], deviceId?:string, deviceName?:string, groupId?:string,
 *          prefillCidr?:string, prefillLabel?:string, onSaved?:() => void}} o
 */
export function openEntryForm(o) {
  const e = o.entry
  const isNew = !e
  const f = {
    cidr: field({ id: 'firewall.cidr', label: 'IP address or range', value: e?.cidr?.replace(/\/(32|128)$/, '') || o.prefillCidr || '', required: true, mono: true, maxlength: 64, placeholder: '203.0.113.7 or 203.0.113.0/24' }),
    profiles: checkList({ id: 'firewall.profiles', label: 'Protected ports it may reach', options: o.profiles.map(p => ({ value: p, label: p })), value: e?.profiles || (o.profiles.length === 1 ? o.profiles : []) }),
    label: field({ id: 'firewall.label', label: 'Name', value: e?.label || o.prefillLabel || '', required: true, maxlength: 80 }),
    note: field({ id: 'firewall.note', label: 'Note', type: 'textarea', value: e?.note || '', maxlength: 500, rows: 2 }),
    expires_at: field({ id: 'firewall.expires_at', label: 'Expires', type: 'datetime-local', value: isoToLocal(e?.expires_at) }),
  }
  const owner = o.deviceId ? `This entry belongs to ${o.deviceName || 'this device'}: it is removed with the device and not applied while the device is disabled.` : null
  const msg = h('div', { class: 'form__msg' })
  const form = h('form', { class: 'form', novalidate: true, id: 'fw-form' }, msg,
    owner ? h('p', { class: 'muted' }, owner) : null,
    f.cidr.el, f.profiles.el, f.label.el, f.note.el, f.expires_at.el)
  const save = button({ label: isNew ? 'Add to allowlist' : 'Save entry', icon: 'action.save', variant: 'primary', type: 'submit' })
  save.setAttribute('form', 'fw-form')
  const d = drawer({ title: isNew ? 'Allow an address' : `Edit ${e.label}`, content: form,
    footer: h('div', { class: 'btn-row' }, button({ label: 'Cancel', variant: 'ghost', onClick: () => d.close() }), save) })
  f.cidr.input.focus()
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault()
    replace(msg)
    const body = { cidr: f.cidr.get().trim(), profiles: f.profiles.get(), label: f.label.get().trim(), note: f.note.get().trim() }
    const exp = localToISO(f.expires_at.get())
    if (exp) body.expires_at = exp
    else if (!isNew && e.expires_at) body.no_expiry = true
    if (!body.cidr) { f.cidr.setError('Enter an IP address or range.'); f.cidr.input.focus(); return }
    if (!body.profiles.length) { f.profiles.setError('Choose at least one.'); return }
    if (!body.label) { f.label.setError('Give the entry a name.'); f.label.input.focus(); return }
    save.disabled = true
    try {
      let r
      if (isNew) {
        if (o.deviceId) body.device_id = o.deviceId
        if (o.groupId) body.group_id = o.groupId
        r = await api.post('/api/v1/firewall/entries', body)
      } else {
        r = await api.patch(`/api/v1/firewall/entries/${encodeURIComponent(e.id)}`, body, e.etag)
      }
      d.close()
      const title = isNew ? `${body.cidr} allowed` : 'Entry saved'
      if (r?.data?.applied === false) toast(title, { tone: 'warning', detail: 'Saved, but the host firewall has not applied it yet. The Firewall status shows why; it retries every minute.' })
      else toast(title, { tone: 'success', detail: 'Applied on the host firewall for new connections.' })
      o.onSaved?.()
    } catch (err) {
      if (err.status === 412) replace(msg, banner('warning', 'Someone else changed this entry', 'Close this panel and open the entry again to see the latest version.'))
      else if (!applyFieldErrors(f, err)) replace(msg, formError(err))
    } finally { save.disabled = false }
  })
}

/** Confirm and delete an entry. */
export async function deleteEntry(e, onDone) {
  const ok = await confirmDialog({ title: `Remove ${e.cidr} from the allowlist?`,
    body: `${e.label}: it can no longer reach ${e.profiles.join(', ')} once the firewall enforces (unless another entry or a knock allows it).`,
    confirmLabel: 'Remove entry', tone: 'danger' })
  if (!ok) return
  try {
    await api.del(`/api/v1/firewall/entries/${encodeURIComponent(e.id)}`)
    toast(`${e.cidr} removed`, { tone: 'success' })
    onDone?.()
  } catch (err) { toastError(err) }
}
