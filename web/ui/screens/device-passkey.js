/**
 * The Passkey sign-in card on a device's Overview (ADR-0012): whether SSH sign-in with a passkey is
 * on, for which account, who may use it, and how to turn it on or off.
 *
 * Turning it ON happens only on the machine, by someone with root: the card shows the command.
 * Data: PUT /api/v1/devices/{id}/passkey-login {who} (admins, device.passkey_login; step-up via
 * lib/api.js). "off" deletes the device's signing key on the server.
 */
import { h, replace } from '../lib/dom.js'
import { api } from '../lib/api.js'
import { can } from '../lib/session.js'
import { fieldHelp } from '../lib/help.js'
import { absoluteTime } from '../lib/format.js'
import { badge, banner, button, codeBlock, confirmDialog, field, formError, kv, toast } from '../lib/ui.js'
import { STATES, whoLabel, loginCommand, accountProblem, suggestedAccount, clientTooOld, mayUsePasskey, passkeyReady } from '../lib/passkey-login-data.js'

/**
 * @param {object} device  the device view (passkey_login)
 * @param {{passkeys:Array<object>|null, onSaved:(device:object)=>void}} o  passkeys: the user's own, null when not loaded
 * @returns {HTMLElement|null} null where it cannot exist (Windows, typed, one-time and per-user installs)
 */
export function passkeyCard(device, o) {
  const pl = device.passkey_login
  if (!pl?.supported) return null
  const state = STATES[pl.state] || STATES.off
  const msg = h('div', { 'aria-live': 'polite' })

  async function setWho(who, done) {
    replace(msg)
    try {
      const r = await api.put(`/api/v1/devices/${encodeURIComponent(device.id)}/passkey-login`, { who })
      toast(done, { tone: 'success' })
      o.onSaved(r.data)
    } catch (err) { replace(msg, formError(err)) }
  }
  async function turnOff() {
    const ok = await confirmDialog({
      title: `Turn off passkey sign-in on ${device.name}?`,
      body: `Nobody can sign in as ${pl.account} with a passkey any more. Open sessions stay open. Only someone with root on the machine can turn it on again.`,
      confirmLabel: 'Turn off', tone: 'danger',
    })
    if (ok) await setWho('off', 'Passkey sign-in turned off')
  }

  const head = [
    h('h2', { id: 'pklogin-h', class: 'card__title' }, 'Passkey sign-in (SSH)'),
    h('p', { class: 'muted' }, fieldHelp('device.passkey_login')),
  ]
  const card = (...body) => h('section', { class: 'card', 'aria-labelledby': 'pklogin-h' }, head, body, msg)

  if (pl.state === 'off') return card(kv([['State', badge(state.label, state.tone)]]), howToTurnOn(device))

  const mine = mayUsePasskey(device, can) ? passkeyReady(o.passkeys) : 'ready'
  return card(
    kv([
      ['State', badge(state.label, state.tone), fieldHelp('device.passkey_state')],
      ['Account on the machine', h('span', { class: 'mono' }, pl.account), fieldHelp('device.passkey_account')],
      ['Who may use it', whoLabel(pl.who), fieldHelp('device.passkey_who')],
      pl.enabled_at ? ['Turned on', absoluteTime(pl.enabled_at)] : null,
      pl.ca_fingerprint ? ['Signing key', h('span', { class: 'mono wrap' }, pl.ca_fingerprint), fieldHelp('device.passkey_ca')] : null,
    ].filter(Boolean)),
    pl.state === 'waiting' ? banner('warning', 'The device has not confirmed it yet',
      'It confirms when its tunnel connects. If this stays for more than a few minutes, run this on the machine to see why:') : null,
    pl.state === 'waiting' ? codeBlock(loginCommand(device.os, 'status'), { label: 'Copy the status command' }) : null,
    mine === 'none' && o.passkeys ? banner('info', 'You have no passkey yet', 'Add one on your Profile. It can sign you in to machines 24 hours later.') : null,
    mine instanceof Date ? banner('info', 'Your passkey is too new', `It can sign you in to machines from ${absoluteTime(mine)}, 24 hours after you added it.`) : null,
    can('device.passkey_login') ? h('div', { class: 'btn-row' },
      pl.who === 'operators'
        ? button({ label: 'Allow admins only', variant: 'secondary', icon: 'object.lock', onClick: () => setWho('admins', 'Only admins can use passkey sign-in now') })
        : button({ label: 'Allow operators too', variant: 'secondary', icon: 'object.users', onClick: () => setWho('operators', 'Operators can use passkey sign-in now') }),
      button({ label: 'Turn off', variant: 'danger', icon: 'domain.action.disable', onClick: turnOff })) : null,
    h('p', { class: 'muted' }, 'To turn it off on the machine, which also removes its line from the account:'),
    codeBlock(loginCommand(device.os, 'disable'), { label: 'Copy the disable command' }))
}

/** The command for the machine, with the account the reader types. */
function howToTurnOn(device) {
  if (clientTooOld(device)) {
    return banner('info', 'This device needs a newer client', `It runs client version ${device.client_version || 'unknown'}; this needs version 6. Run the Update the RemoteHound client task (task level custom), or run a new enrollment command on the machine.`)
  }
  const out = h('div')
  const paint = (account) => replace(out, codeBlock(loginCommand(device.os, 'enable', account), { label: 'Copy the enable command' }))
  const f = field({
    id: 'device.passkey_enable_account', label: 'Account on the machine', value: suggestedAccount(device), maxlength: 32, mono: true, autocomplete: 'off',
    onInput: () => {
      const bad = accountProblem(f.get())
      f.setError(bad)
      paint(bad ? '' : f.get().trim())
    },
  })
  paint(suggestedAccount(device))
  return h('div', { class: 'form' }, f.el,
    h('p', { class: 'muted' }, device.os === 'macos' ? 'Then run this on the Mac, in Terminal, as an administrator:' : 'Then run this on the machine, as someone who can use sudo:'),
    out)
}
