/**
 * Knock credential form (ADR-0006) — used by the Firewall screen and the device page's Firewall tab.
 * Not a route.
 *
 * Data: POST /api/v1/firewall/knocks {label, profiles[], device_id?, open_seconds} → the credential plus
 *       `commands` {unix, windows, key}: the macOS/Linux one-liner with the secret inside, the Windows one that
 *       asks for the key (so it is not in PowerShell's history or logs) and the key; returned ONLY in this answer;
 *       DELETE /api/v1/firewall/knocks/{id}; DELETE /api/v1/firewall/openings/{id}.
 */
import { h, replace } from '../lib/dom.js'
import { api } from '../lib/api.js'
import { drawer, field, checkList, button, toast, toastError, applyFieldErrors, formError, banner, confirmDialog, codeBlock } from '../lib/ui.js'
import { OPEN_CHOICES, knockDeleteBody } from '../lib/firewall-data.js'

/** Show the one-time commands after creation. */
function showCommands(kc) {
  const content = h('div', { class: 'form' },
    banner('warning', 'Copy these now', 'They contain the credential’s secret and are shown only once. Anyone with them can open this address range on the protected ports (they still need the device’s key to get in).'),
    h('h3', { class: 'card__title' }, 'macOS and Linux (Terminal)'),
    codeBlock(kc.commands.unix, { label: 'Copy macOS/Linux command' }),
    h('h3', { class: 'card__title' }, 'Windows (PowerShell)'),
    h('p', { class: 'muted' }, 'Run the command, then paste the key when it asks for it. The key is kept out of the command so PowerShell does not save it in its history or logs.'),
    codeBlock(kc.commands.windows, { label: 'Copy Windows command' }),
    codeBlock(kc.commands.key, { label: 'Copy knock key' }),
    h('p', { class: 'muted' }, 'Run it on the device, from the network it connects from. It opens that network’s address for the time you chose; then the device can connect.'))
  const d = drawer({ title: `Knock command for ${kc.label}`, content, footer: h('div', { class: 'btn-row' }, button({ label: 'Done', variant: 'primary', onClick: () => d.close() })) })
}

/**
 * @param {{profiles:string[], deviceId?:string, deviceName?:string, onSaved?:() => void}} o
 */
export function openKnockForm(o) {
  const f = {
    label: field({ id: 'firewall.knock_label', label: 'Name', value: o.deviceName || '', required: true, maxlength: 80 }),
    profiles: checkList({ id: 'firewall.knock_profiles', label: 'Protected ports a knock opens', options: o.profiles.map(p => ({ value: p, label: p })), value: o.profiles.includes('tunnel') ? ['tunnel'] : (o.profiles.length === 1 ? o.profiles : []) }),
    open_seconds: field({ id: 'firewall.knock_open', label: 'Open for', type: 'select', value: String(8 * 3600), options: OPEN_CHOICES.map(c => ({ value: String(c.seconds), label: c.label })) }),
  }
  const msg = h('div', { class: 'form__msg' })
  const form = h('form', { class: 'form', novalidate: true, id: 'knock-form' }, msg,
    o.deviceId ? h('p', { class: 'muted' }, `For ${o.deviceName || 'this device'}: it stops working when the device is disabled or deleted.`) : null,
    f.label.el, f.profiles.el, f.open_seconds.el)
  const save = button({ label: 'Create knock command', icon: 'action.add', variant: 'primary', type: 'submit' })
  save.setAttribute('form', 'knock-form')
  const d = drawer({ title: 'New knock command', content: form, footer: h('div', { class: 'btn-row' }, button({ label: 'Cancel', variant: 'ghost', onClick: () => d.close() }), save) })
  f.label.input.focus()
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault()
    replace(msg)
    const body = { label: f.label.get().trim(), profiles: f.profiles.get(), open_seconds: Number(f.open_seconds.get()) }
    if (o.deviceId) body.device_id = o.deviceId
    if (!body.label) { f.label.setError('Give it a name.'); f.label.input.focus(); return }
    if (!body.profiles.length) { f.profiles.setError('Choose at least one.'); return }
    save.disabled = true
    try {
      const r = await api.post('/api/v1/firewall/knocks', body)
      d.close()
      o.onSaved?.()
      if (r.data?.commands) showCommands(r.data)
      else toast('Knock credential created', { tone: 'warning', detail: 'The server could not build the commands (check Settings → SSH public host).' })
    } catch (err) {
      if (!applyFieldErrors(f, err)) replace(msg, formError(err))
    } finally { save.disabled = false }
  })
}

/** Confirm and delete a credential (its open addresses close too). */
export async function deleteKnock(kc, onDone) {
  const ok = await confirmDialog({ title: `Delete the knock credential ${kc.label}?`,
    body: knockDeleteBody(kc), confirmLabel: 'Delete credential', tone: 'danger' })
  if (!ok) return
  try { await api.del(`/api/v1/firewall/knocks/${encodeURIComponent(kc.id)}`); toast(`${kc.label} deleted`, { tone: 'success' }); onDone?.() } catch (err) { toastError(err) }
}

/** Close one knocked opening before it expires. */
export async function closeOpening(op, onDone) {
  const ok = await confirmDialog({ title: `Close ${op.addr}?`, body: `Opened by ${op.label}. New connections from it are refused again (unless it is allowlisted or knocks again).`, confirmLabel: 'Close', tone: 'danger' })
  if (!ok) return
  try { await api.del(`/api/v1/firewall/openings/${encodeURIComponent(op.id)}`); toast(`${op.addr} closed`, { tone: 'success' }); onDone?.() } catch (err) { toastError(err) }
}
