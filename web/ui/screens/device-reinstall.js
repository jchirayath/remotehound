/**
 * "Reinstall the client": repair a broken client on its own entry (ADR-0019). The device proves itself
 * with the key it already has, so the entry and every saved login stay. Opening it is what lets that key
 * fetch the install script, for an hour.
 * Data: POST /api/v1/devices/{id}/reinstall. The command holds no secret.
 */
import { h, replace } from '../lib/dom.js'
import { api } from '../lib/api.js'
import { can } from '../lib/session.js'
import { fieldHelp } from '../lib/help.js'
import { banner, button, codeBlock, formError } from '../lib/ui.js'
import { mayReinstall, reinstallSteps } from '../lib/reinstall-data.js'

/** The device page's card, or null where it does not apply. */
export function reinstallCard(device) {
  if (!can('device.update') || !mayReinstall(device)) return null
  const out = h('div', { 'aria-live': 'polite' })
  const show = button({
    label: 'Reinstall client…', icon: 'action.refresh', variant: 'secondary',
    onClick: async () => {
      show.disabled = true
      try {
        const r = (await api.post(`/api/v1/devices/${encodeURIComponent(device.id)}/reinstall`)).data
        const steps = reinstallSteps(r)
        replace(out, banner('info', steps.title, steps.body), codeBlock(r.command, { label: 'Copy reinstall command' }),
          r.user_command ? h('p', null, 'If RemoteHound was installed there for one account only, run this as that account instead, without sudo:') : null,
          r.user_command ? codeBlock(r.user_command, { label: 'Copy command for one account' }) : null)
      } catch (err) {
        replace(out, formError(err))
      } finally { show.disabled = false }
    },
  })
  return h('section', { class: 'card', 'aria-labelledby': 'reinstall-h' },
    h('h2', { id: 'reinstall-h', class: 'card__title' }, 'Reinstall the client'),
    h('p', { class: 'muted' }, fieldHelp('device.reinstall')),
    show, out)
}
