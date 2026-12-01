/**
 * Device online/offline alerts: the two switches on a device's Overview, and the bulk "Alerts…"
 * drawer of the device list. Data: PATCH /api/v1/devices/{id}/alerts {notify_online?, notify_offline?}
 * (device.update: operators on their groups' devices, admins anywhere). Notices go to the
 * device_status notification category (admins' e-mail per Profile, and channels that take it).
 */
import { h, replace } from '../lib/dom.js'
import { api } from '../lib/api.js'
import { can } from '../lib/session.js'
import { fieldHelp } from '../lib/help.js'
import { button, drawer, field, formError, toast, toastError, toggle, banner } from '../lib/ui.js'
import { ALERT_SWITCHES, BULK_CHOICES, alertsPath, bulkBody, applyBulk, bulkOutcome } from '../lib/alerts-data.js'

/**
 * The Alerts card. Each switch saves on change; a failure puts it back and shows the error.
 * @param {object} device  the device view (notify_online, notify_offline)
 * @param {{onSaved?:(device:object)=>void}} [o]
 */
export function alertsCard(device, o = {}) {
  const editable = can('device.update')
  const switches = ALERT_SWITCHES.map(({ key, label }) => {
    const sw = toggle({ label, checked: !!device[key], disabled: !editable, onChange: async (on, input) => {
      input.disabled = true
      try {
        const r = await api.patch(alertsPath(device.id), { [key]: on })
        Object.assign(device, r.data)
        toast(on ? `${label}: on` : `${label}: off`, { tone: 'success', timeout: 2500 })
        o.onSaved?.(r.data)
      } catch (err) {
        input.checked = !on
        toastError(err, 'The alert was not changed')
      } finally { input.disabled = !editable }
    } })
    return sw.el
  })
  return h('section', { class: 'card', 'aria-labelledby': 'alerts-h' },
    h('h2', { id: 'alerts-h', class: 'card__title' }, 'Alerts'),
    h('p', { class: 'muted' }, fieldHelp('device.alerts')),
    h('div', { class: 'notify-list' }, switches),
    editable ? null : h('p', { class: 'muted' }, 'Your role can see these alerts but not change them.'))
}

/**
 * The bulk drawer: one choice per switch (leave / on / off) applied to every selected device.
 * @param {string[]} ids
 * @param {{onDone?:()=>void}} [o]
 */
export function openBulkAlerts(ids, o = {}) {
  const f = Object.fromEntries(ALERT_SWITCHES.map(({ key, label }) => [key,
    field({ id: `devices.bulk_${key}`, label, type: 'select', value: '', options: BULK_CHOICES })]))
  const msg = h('div', { class: 'form__msg', 'aria-live': 'polite' })
  const form = h('form', { class: 'form', novalidate: true },
    h('p', { class: 'muted' }, `Applies to ${ids.length} selected device${ids.length === 1 ? '' : 's'}. ${fieldHelp('devices.bulk_alerts')}`),
    msg, ALERT_SWITCHES.map(({ key }) => f[key].el))
  const apply = button({ label: 'Apply', icon: 'action.save', variant: 'primary', busyLabel: 'Applying…', onClick: () => submit() })
  // The success toast is shown once the drawer has gone: a toast raised while it is still closing
  // would be placed inside it (toasts join the top-most open dialog) and removed with it.
  let done = null
  const d = drawer({ title: 'Online/offline alerts', content: form, onClose: () => { if (done) toast(done, { tone: 'success' }) },
    footer: h('div', { class: 'btn-row' }, button({ label: 'Cancel', variant: 'ghost', onClick: () => d.close() }), apply) })
  form.addEventListener('submit', (ev) => { ev.preventDefault(); apply.click() })

  async function submit() {
    replace(msg)
    const body = bulkBody(Object.fromEntries(ALERT_SWITCHES.map(({ key }) => [key, f[key].get()])))
    if (!body) { f.notify_online.setError('Choose On or Off for at least one alert.'); return }
    f.notify_online.setError('')
    const out = bulkOutcome(await applyBulk(ids, body, (path, b) => api.patch(path, b)))
    if (!out.failed) {
      done = out.text
      d.close()
      o.onDone?.()
      return
    }
    replace(msg, out.firstError ? formError(out.firstError) : null, banner(out.done ? 'warning' : 'danger', 'Not every device was updated', out.text))
    if (out.done) o.onDone?.()
  }
}
