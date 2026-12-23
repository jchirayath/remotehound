/**
 * Profile → Terminal access (ADR-0020 §4, admins only): your SSH public keys, the window during which
 * your own SSH client may use RemoteHound as a jump host, and the command to use.
 *
 * Data: lib/api.js `terminal` — GET /api/v1/me/terminal; POST /api/v1/me/ssh-keys; DELETE
 * /api/v1/me/ssh-keys/{id}; POST and DELETE /api/v1/me/terminal; POST /api/v1/me/terminal/certificates
 * (ADR-0021 5c: a key pair made here, its private half only ever saved to a file). Every call answers the same view, so
 * each change repaints from the response. Adding a key and opening the window always ask for a passkey
 * (opening: one at least 24 hours old); lib/api.js runs that prompt (STEPUP_REQUIRED) and retries.
 * States: loading, error (with request ID), off in Settings, no keys (empty), keys + window.
 */
import { h, replace, saveText } from '../lib/dom.js'
import { icon } from '../lib/icons.js'
import { terminal } from '../lib/api.js'
import { session, can } from '../lib/session.js'
import { fieldHelp } from '../lib/help.js'
import { button, iconButton, linkButton, badge, banner, relTime, confirmDialog, toast, toastError, skeleton, errorState, emptyState, field, formError, applyFieldErrors, codeBlock } from '../lib/ui.js'
import { absoluteTime } from '../lib/format.js'
import { TERMINAL_HOURS, DEFAULT_HOURS, MAX_SSH_KEYS, exampleCommand, windowOpen } from '../lib/terminal-data.js'
import { newJumpKey, keyFileNames, agentCommand } from '../lib/ssh-cert-data.js'

/**
 * The card, or null for people without terminal.use (it is admins only).
 * @param {{signal?: AbortSignal}} ctx
 */
export function terminalCard(ctx) {
  if (!can('terminal.use')) return null
  const body = h('div', { class: 'terminal' })
  const card = h('section', { class: 'card', id: 'terminal', 'aria-labelledby': 'pf-terminal' },
    h('h2', { id: 'pf-terminal', class: 'card__title' }, 'Terminal access'),
    h('p', { class: 'muted' }, fieldHelp('profile.terminal')),
    body)
  const host = () => globalThis.location?.hostname || ''

  async function load() {
    replace(body, skeleton('rows', 2))
    try {
      paint((await terminal.get({ signal: ctx.signal })).data)
    } catch (err) {
      if (err?.name !== 'AbortError') replace(body, errorState(err, load))
    }
  }

  function paint(v) {
    if (!v?.allowed) { card.remove(); return }
    if (!v.enabled) {
      replace(body, banner('info', 'Terminal access is off on this server', fieldHelp('profile.terminal_off'),
        can('settings.write') ? linkButton({ href: '/settings', label: 'Open Settings', icon: 'action.settings', size: 'sm' }) : null))
      return
    }
    const noPasskey = (session.me?.stepup?.passkeys || 0) === 0
    replace(body,
      noPasskey ? banner('warning', 'Add a passkey first', fieldHelp('profile.terminal_no_passkey'),
        button({ label: 'Go to Passkeys', icon: 'object.lock', size: 'sm', onClick: () => document.getElementById('passkeys')?.scrollIntoView({ block: 'start' }) })) : null,
      windowPart(v), certPart(v), commandPart(v), keysPart(v))
  }

  /*
   * Certificates (ADR-0021 5c), while the window is open: make a key pair here, send only the public
   * key, then offer the private key and the certificate as two downloads (one button each, so a
   * browser's "several downloads" prompt cannot drop one). Nothing is kept once the card repaints.
   */
  function certPart(v) {
    if (!windowOpen(v)) return null
    const certs = v.certificates || []
    const out = h('div', { class: 'terminal__cert' })
    const get = button({ label: 'Get a certificate', icon: 'domain.object.credential', variant: 'secondary', busyLabel: 'Waiting for your passkey…',
      onClick: async () => {
        try {
          const key = await newJumpKey(`rh-${host()}`)
          const r = await terminal.issueCert(key.publicLine)
          const names = keyFileNames(host(), r.data.valid_before)
          const files = { [names.key]: key.privateKey, [names.cert]: r.data.certificate + '\n' }
          toast('Certificate issued', { tone: 'success', detail: `Valid until ${absoluteTime(r.data.valid_before)}.` })
          replace(out,
            banner('warning', 'Save both files now', fieldHelp('profile.terminal_cert_files')),
            h('div', { class: 'form__actions' },
              button({ label: 'Download private key', icon: 'action.export', variant: 'primary', onClick: () => saveText(names.key, files[names.key]) }),
              button({ label: 'Download certificate', icon: 'action.export', variant: 'secondary', onClick: () => saveText(names.cert, files[names.cert], 'text/plain') })),
            h('p', { class: 'field__help' }, fieldHelp('profile.terminal_cert_agent')),
            codeBlock(agentCommand(names, r.data.valid_before), { label: 'Copy command' }))
        } catch (err) { toastError(err) }
      } })
    return h('div', { class: 'section' },
      h('h3', { class: 'card__title' }, 'Certificate'),
      h('p', { class: 'muted' }, fieldHelp('profile.terminal_cert')),
      certs.length
        ? h('ul', { class: 'passkeys__list', role: 'list' }, certs.map(c => h('li', { class: 'passkey' },
          h('span', { class: 'passkey__mark', 'aria-hidden': 'true' }, icon('domain.object.credential')),
          h('div', { class: 'passkey__text' },
            h('span', { class: 'passkey__name' }, `Serial ${c.serial}`),
            h('span', { class: 'passkey__sub' }, h('span', { class: 'mono' }, c.fingerprint), ' · issued ', relTime(c.issued_at), ' · until ', absoluteTime(c.valid_before))))))
        : null,
      h('div', { class: 'form__actions' }, get),
      out)
  }

  /* the window: closed → hours + Open; open → until + Close */
  function windowPart(v) {
    const open = windowOpen(v)
    let control
    if (open) {
      control = h('div', { class: 'terminal__row' },
        badge('Open', 'success', 'state.check'),
        h('span', null, 'Open until ', h('strong', null, absoluteTime(v.until)), ' (', relTime(v.until), ')'),
        button({ label: 'Close', icon: 'action.close', variant: 'secondary', busyLabel: 'Closing…', onClick: async () => {
          try {
            const r = await terminal.close()
            toast('Terminal access closed', { tone: 'success', detail: 'Open terminal logins were ended.' })
            paint(r.data)
          } catch (err) { toastError(err) }
        } }))
    } else {
      const hours = field({ id: 'profile.terminal_hours', label: 'Open for', type: 'select', value: String(DEFAULT_HOURS),
        options: TERMINAL_HOURS.map(n => ({ value: String(n), label: n === 1 ? '1 hour' : `${n} hours` })) })
      const none = !v.keys.length
      control = h('div', { class: 'passkeys__add' }, hours.el,
        button({ label: 'Open terminal access', icon: 'domain.service.ssh', variant: 'primary', busyLabel: 'Waiting for your passkey…', disabled: none,
          title: none ? 'Add an SSH key first' : undefined,
          onClick: async () => {
            try {
              const r = await terminal.open(Number(hours.get()))
              toast('Terminal access open', { tone: 'success', detail: `Until ${absoluteTime(r.data.until)}.` })
              paint(r.data)
            } catch (err) {
              if (err.fieldErrors?.hours) hours.setError(err.fieldErrors.hours)
              else toastError(err)
            }
          } }))
    }
    return h('div', { class: 'section' },
      h('h3', { class: 'card__title' }, 'Window'),
      h('p', { class: 'muted' }, fieldHelp('profile.terminal_window')),
      control)
  }

  function commandPart(v) {
    return h('div', { class: 'section' },
      h('h3', { class: 'card__title' }, 'Command'),
      h('p', { class: 'muted' }, fieldHelp('profile.terminal_command')),
      codeBlock(exampleCommand(v, host()), { label: 'Copy command' }),
      h('p', { class: 'field__help' }, 'Each device’s Services tab shows the exact command for each of its services, including ',
        h('code', null, '-p'), ' for added services and port forwards for RDP and VNC. Needs OpenSSH 7.3 or later.'),
      (v.known_hosts || []).length
        ? [h('h3', { class: 'card__title' }, 'Server host key'),
            h('p', { class: 'muted' }, fieldHelp('profile.terminal_known_hosts')),
            codeBlock(v.known_hosts.join('\n'), { label: 'Copy host key line' })]
        : null)
  }

  function keysPart(v) {
    const keys = v.keys || []
    const f = {
      name: field({ id: 'profile.ssh_key_name', label: 'Name', placeholder: 'e.g. Work laptop', maxlength: 60, required: true }),
      public_key: field({ id: 'profile.ssh_key_public', label: 'Public key', type: 'textarea', mono: true, rows: 3, maxlength: 16384, required: true, placeholder: 'ssh-ed25519 AAAA… you@laptop' }),
    }
    const msg = h('div', { class: 'form__msg' })
    const full = keys.length >= MAX_SSH_KEYS
    const add = button({ label: 'Add key', icon: 'action.add', variant: keys.length ? 'secondary' : 'primary', type: 'submit', disabled: full })
    const form = h('form', { class: 'form', novalidate: true, 'aria-label': 'Add an SSH key' }, msg, f.name.el, f.public_key.el,
      full ? h('p', { class: 'field__help' }, `You have ${MAX_SSH_KEYS} keys, the most allowed. Remove one to add another.`) : null,
      h('div', { class: 'form__actions' }, add))
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault()
      replace(msg)
      const name = f.name.get().trim()
      const pub = f.public_key.get().trim()
      f.name.setError(name ? '' : 'Give the key a name.')
      f.public_key.setError(pub ? '' : 'Paste the public key line.')
      if (!name || !pub) return
      if (/PRIVATE KEY/.test(pub)) { f.public_key.setError('That is a private key. Paste the public key (the .pub file) and keep the private one to yourself.'); return }
      add.disabled = true
      add.setAttribute('aria-busy', 'true')
      try {
        const r = await terminal.addKey(name, pub)
        toast('SSH key added', { tone: 'success' })
        paint(r.data)
      } catch (err) {
        if (!applyFieldErrors(f, err)) replace(msg, formError(err))
      } finally {
        add.disabled = full
        add.removeAttribute('aria-busy')
      }
    })
    return h('div', { class: 'section' },
      h('h3', { class: 'card__title' }, 'SSH keys'),
      h('p', { class: 'muted' }, fieldHelp('profile.ssh_keys')),
      keys.length
        ? h('ul', { class: 'passkeys__list', role: 'list' }, keys.map(k => h('li', { class: 'passkey' },
          h('span', { class: 'passkey__mark', 'aria-hidden': 'true' }, icon('domain.object.credential')),
          h('div', { class: 'passkey__text' },
            h('span', { class: 'passkey__name' }, k.name),
            h('span', { class: 'passkey__sub' }, k.type, ' · ', h('span', { class: 'mono' }, k.fingerprint), ' · added ', relTime(k.added_at)),
            k.waiting ? h('span', { class: 'field__help' }, badge('Not yet', 'warning'), ' ', fieldHelp('profile.ssh_key_waiting')) : null),
          iconButton({ icon: 'action.delete', label: `Remove ${k.name}`, onClick: () => removeKey(k) }))))
        : emptyState('profile.ssh_keys'),
      form)
  }

  async function removeKey(k) {
    if (!(await confirmDialog({ title: `Remove ${k.name}?`, body: fieldHelp('profile.ssh_key_remove'), confirmLabel: 'Remove key', tone: 'danger' }))) return
    try {
      const r = await terminal.removeKey(k.id)
      toast('SSH key removed', { tone: 'success' })
      paint(r.data)
    } catch (err) { toastError(err) }
  }

  load()
  return card
}
