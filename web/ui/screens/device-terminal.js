/**
 * Device → Services → "From your own SSH client" (ADR-0020 §4): the OpenSSH command for each SSH,
 * RDP and VNC service on this device (its own and approved added ones), through RemoteHound's jump
 * login. Shown only to admins on a server with terminal access on; the view is GET
 * /api/v1/me/terminal, loaded once with the device. Web pages are never reachable this way.
 */
import { h } from '../lib/dom.js'
import { fieldHelp } from '../lib/help.js'
import { badge, codeBlock, linkButton } from '../lib/ui.js'
import { absoluteTime } from '../lib/format.js'
import { terminalUsable, terminalTargets, terminalCommand, windowOpen } from '../lib/terminal-data.js'

/**
 * @param {object} device
 * @param {object|null} view the person's terminal view, or null when not loaded
 * @param {{accountFor?: (key: string) => string}} [o] the user name on the machine for an SSH service
 */
export function terminalSection(device, view, { accountFor = () => '' } = {}) {
  if (!terminalUsable(view)) return null
  const targets = terminalTargets(device)
  if (!targets.length) return null
  const host = globalThis.location?.hostname || ''
  const open = windowOpen(view)
  return h('details', { class: 'disclosure section' },
    h('summary', null, 'From your own SSH client ', open ? badge('Open', 'success', 'state.check') : badge('Closed', 'neutral')),
    h('p', { class: 'muted' }, fieldHelp('device.terminal')),
    open
      ? h('p', { class: 'field__help' }, `Your terminal access is open until ${absoluteTime(view.until)}.`)
      : h('div', { class: 'btn-row' }, h('p', { class: 'field__help' }, 'Open terminal access on your Profile first (it asks for your passkey).'),
        linkButton({ href: '/profile', label: 'Open Profile', icon: 'domain.service.ssh', size: 'sm' })),
    targets.map(t => {
      const c = terminalCommand(view, t, { account: t.kind === 'ssh' ? accountFor(t.key) || t.username : '', fallbackHost: host })
      return h('div', { class: 'section' },
        h('h3', { class: 'card__title' }, t.label, t.extra ? null : h('span', { class: 'muted' }, ` · port ${t.port}`)),
        codeBlock(c.command, { label: `Copy the command for ${t.label}` }),
        c.local
          ? h('p', { class: 'field__help' }, `Leave it running, then point your ${t.kind === 'rdp' ? 'Remote Desktop' : 'VNC'} app at `, h('code', null, c.local), '.')
          : null)
    }))
}
