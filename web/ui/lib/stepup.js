/**
 * The step-up dialog (ADR-0009). lib/api.js calls `openStepUp(err)` when a dangerous action
 * answers 403 STEPUP_REQUIRED; the dialog explains what is being confirmed and, on the user's
 * click (Safari needs a user gesture), runs `passkeys.confirm(err.stepup)`.
 *
 * Resolves 'retry' (send the request again: confirmed, or try again with a fresh challenge) or
 * false (canceled). States: ready → waiting → error (with request ID) or done; no-support.
 */
import { h, uid, replace } from './dom.js'
import { icon } from './icons.js'
import { actionOrder } from './overlay.js'
import { passkeys } from './api.js'
import { session } from './session.js'
import { actionLabel, coverage, passkeyFailure } from './stepup-data.js'

let open = null // one dialog at a time: concurrent prompts share it

/** @param {import('./api.js').ApiError} err */
export function openStepUp(err) {
  if (open) return open
  open = new Promise((resolve) => {
    const titleId = uid('stepup-title')
    const descId = uid('stepup-desc')
    const opener = document.activeElement
    const what = actionLabel(err.stepup?.action, session.me?.stepup?.actions)
    const status = h('div', { class: 'stepup__status', 'aria-live': 'polite' })
    const go = h('button', { type: 'button', class: 'btn btn--primary', onClick: () => useKey() }, icon('object.lock'), h('span', { class: 'btn__label' }, 'Use passkey'))
    const cancel = h('button', { type: 'button', class: 'btn btn--secondary', onClick: () => finish(false) }, 'Cancel')
    const el = h('dialog', { class: 'confirm stepup', 'aria-labelledby': titleId, 'aria-describedby': descId },
      h('div', { class: 'confirm__form' },
        h('div', { class: 'stepup__head' },
          h('span', { class: 'stepup__mark', 'aria-hidden': 'true' }, icon('object.lock', { size: 'lg' })),
          h('h2', { id: titleId, class: 'confirm__title' }, 'Confirm with your passkey')),
        h('div', { id: descId, class: 'confirm__body' },
          h('p', null, h('strong', null, what), ' is a dangerous action.'),
          h('p', null, 'Use the passkey you added to RemoteHound (Touch ID, Windows Hello, your phone or a security key). ' + coverage(err.stepup?.action))),
        status,
        h('div', { class: 'confirm__actions' }, actionOrder({ cancel, primary: go }))))
    let settled = false
    function finish(v) {
      if (settled) return
      settled = true
      el.close()
      el.remove()
      open = null
      if (opener?.focus) opener.focus()
      resolve(v)
    }
    async function useKey() {
      if (go.dataset.mode === 'retry') return finish('retry')
      go.disabled = true
      go.setAttribute('aria-busy', 'true')
      go.querySelector('.btn__label').textContent = 'Waiting for your passkey…'
      replace(status)
      try {
        await passkeys.confirm(err.stepup)
        replace(status, h('p', { class: 'stepup__ok' }, icon('status.success', { size: 'sm' }), ' Confirmed'))
        finish('retry')
      } catch (e) {
        const f = passkeyFailure(e)
        replace(status, h('div', { class: 'banner banner--danger', role: 'alert' }, icon('status.danger'),
          h('div', { class: 'banner__text' }, h('strong', null, f.title), f.detail ? h('p', null, f.detail) : null,
            e?.requestId ? h('p', { class: 'muted' }, 'Request ID ', h('code', null, e.requestId)) : null)))
        // The challenge may be spent: "Try again" re-sends the action for a fresh one.
        go.dataset.mode = 'retry'
        go.disabled = false
        go.removeAttribute('aria-busy')
        go.querySelector('.btn__label').textContent = 'Try again'
        go.focus()
      }
    }
    el.addEventListener('cancel', (ev) => { ev.preventDefault(); finish(false) })
    if (!passkeys.supported()) {
      replace(status, h('div', { class: 'banner banner--warning', role: 'status' }, icon('status.warning'),
        h('div', { class: 'banner__text' }, h('strong', null, 'This browser cannot use passkeys'), h('p', null, 'Open RemoteHound at its public HTTPS address in a current browser to confirm.'))))
      go.disabled = true
    }
    document.body.append(el)
    el.showModal()
    ;(go.disabled ? cancel : go).focus()
  })
  return open
}
