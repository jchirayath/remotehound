/**
 * Profile (/profile) — your theme, the sign-in methods linked to your account, and your saved
 * personal logins for devices.
 *
 * Data: session.me (identities[], providers[]) refreshed from GET /api/v1/me; PUT /api/v1/me/preferences;
 * linking is a full navigation to /auth/link/{provider}; DELETE /api/v1/me/identities/{provider}
 * (409 LAST_IDENTITY when it is your only method); GET/PUT/DELETE /api/v1/me/credentials[/{device_id}/{service}].
 * Passkeys (ADR-0009): GET /api/v1/me/passkeys; add = passkeys.register() in lib/api.js; PATCH (rename)
 * and DELETE /api/v1/me/passkeys/{id} (deleting asks for step-up, handled by lib/api.js).
 * Terminal access (ADR-0020 §4, admins): profile-terminal.js.
 */
import { h, replace, append } from '../lib/dom.js'
import { icon } from '../lib/icons.js'
import { api, passkeys } from '../lib/api.js'
import { passkeyFailure, passkeyKind } from '../lib/stepup-data.js'
import { session, can } from '../lib/session.js'
import { fieldHelp, errorHelp } from '../lib/help.js'
import { setTheme, currentTheme, MODES } from '../lib/theme.js'
import { page, segmented, grid, button, iconButton, linkButton, badge, relTime, confirmDialog, toast, toastError, skeleton, errorState, emptyState, banner, deviceLink, toggle, field, drawer, formError, kv, applyFieldErrors } from '../lib/ui.js'
import { serviceLabel, deviceLabels } from '../lib/format.js'
import { openCredentialForm } from './credential-form.js'
import { providerMark } from './login.js'
import { NOTIFY_LABELS, toggledOff } from '../lib/notify-data.js'
import { terminalCard } from './profile-terminal.js'

export default function render(ctx) {
  const me = session.me
  const p = page({ title: 'Profile', subtitle: me.display_name ? `${me.display_name} · ${me.email}` : me.email, helpKey: 'profile' })

  /* theme */
  const themeCard = h('section', { class: 'card', 'aria-labelledby': 'pf-theme' },
    h('h2', { id: 'pf-theme', class: 'card__title' }, 'Appearance'),
    h('p', { class: 'muted' }, fieldHelp('profile.theme')),
    segmented({
      label: 'Theme', value: currentTheme(),
      options: MODES.map(m => ({ value: m, label: m[0].toUpperCase() + m.slice(1), icon: `domain.theme.${m}` })),
      onChange: async (m) => {
        try { await setTheme(m); toast('Theme saved', { tone: 'success', timeout: 2000 }) } catch (err) { toastError(err, 'Theme saved on this device only') }
      },
    }),
    kv([
      ['Role', badge(me.role, me.role === 'admin' ? 'brand' : me.role === 'operator' ? 'info' : 'neutral')],
      ['Signed in with', me.auth_mode === 'proxy' ? 'Your organization’s sign-in proxy' : me.auth_mode === 'dev' ? 'Development sign-in' : 'Your identity provider'],
    ]))

  /* sign-in methods */
  const methodsBody = h('div', { class: 'methods' })
  const methodsCard = h('section', { class: 'card', 'aria-labelledby': 'pf-methods' },
    h('h2', { id: 'pf-methods', class: 'card__title' }, 'Sign-in methods'),
    h('p', { class: 'muted' }, fieldHelp('profile.identities')),
    methodsBody)

  function paintMethods() {
    const providers = me.providers || []
    const identities = me.identities || []
    const nameOf = (id) => providers.find(x => x.id === id)?.name || id
    const kindOf = (id) => providers.find(x => x.id === id)?.kind || 'oidc'
    const linked = new Set(identities.map(i => i.provider))
    if (me.auth_mode !== 'oauth' && !identities.length) {
      replace(methodsBody, banner('info', 'Managed by your organization', fieldHelp('profile.identities_managed')))
      return
    }
    replace(methodsBody,
      h('ul', { class: 'methods__list', role: 'list' },
        identities.map(i => h('li', { class: 'method' },
          providerMark(kindOf(i.provider), nameOf(i.provider)),
          h('div', { class: 'method__text' }, h('span', { class: 'method__name' }, nameOf(i.provider)),
            h('span', { class: 'method__sub' }, i.email || '', i.linked_at ? [i.email ? ' · ' : '', 'linked ', relTime(i.linked_at)] : null)),
          badge('Linked', 'success', 'state.check'),
          button({ label: 'Unlink', icon: 'domain.action.unlink', variant: 'ghost', size: 'sm', onClick: () => unlink(i, nameOf(i.provider)) }))),
        providers.filter(pv => !linked.has(pv.id)).map(pv => h('li', { class: 'method method--available' },
          providerMark(pv.kind, pv.name),
          h('div', { class: 'method__text' }, h('span', { class: 'method__name' }, pv.name), h('span', { class: 'method__sub' }, 'Not linked')),
          linkButton({ href: `/auth/link/${encodeURIComponent(pv.id)}`, label: 'Link', icon: 'object.link', variant: 'secondary', size: 'sm' })))),
      !providers.length && !identities.length ? emptyState('profile.identities') : null)
  }

  async function unlink(i, name) {
    if (!(await confirmDialog({ title: `Unlink ${name}?`, body: `You will no longer be able to sign in with ${name}${i.email ? ` (${i.email})` : ''}. You can link it again later.`, confirmLabel: 'Unlink', tone: 'danger' }))) return
    try {
      await api.del(`/api/v1/me/identities/${encodeURIComponent(i.provider)}`)
      toast(`${name} unlinked`, { tone: 'success' })
      const r = await api.get('/api/v1/me')
      Object.assign(me, { identities: r.data.identities || [], providers: r.data.providers || [] })
      paintMethods()
    } catch (err) {
      // 409 LAST_IDENTITY: this is your only sign-in method. Show the server's message.
      if (err.code === 'LAST_IDENTITY') toast(errorHelp('LAST_IDENTITY')?.title || 'This is your only way to sign in', { tone: 'warning', detail: err.detail || fieldHelp('profile.last_method'), requestId: err.requestId })
      else toastError(err)
    }
  }

  /* passkeys (ADR-0009) */
  const pkBody = h('div', { class: 'passkeys' })
  const pkNote = h('div')
  const pkCard = h('section', { class: 'card', id: 'passkeys', 'aria-labelledby': 'pf-passkeys' },
    h('h2', { id: 'pf-passkeys', class: 'card__title' }, 'Passkeys'),
    h('p', { class: 'muted' }, fieldHelp('profile.passkeys')),
    pkNote, pkBody)

  function paintNote() {
    const su = me.stepup || {}
    replace(pkNote,
      su.recovery ? banner('warning', 'Step-up is switched off for now', fieldHelp('profile.passkeys_recovery')) : null,
      su.need === 'nudge' ? banner('info', 'Add a passkey', fieldHelp('profile.passkeys_nudge')) : null,
      su.need === 'blocked' ? banner('warning', 'A passkey is required', fieldHelp('profile.passkeys_required')) : null,
      !passkeys.supported() ? banner('warning', 'This browser cannot add passkeys', fieldHelp('profile.passkeys_unsupported')) : null)
  }

  async function refreshMe() {
    try {
      const r = await api.get('/api/v1/me')
      me.stepup = r.data.stepup
      paintNote()
    } catch (err) { toastError(err) }
  }

  function renamePasskey(pk) {
    const f = field({ id: 'profile.passkey_rename', label: 'Name', value: pk.name, maxlength: 64, required: true })
    const msg = h('div', { class: 'form__msg' })
    const form = h('form', { class: 'form', novalidate: true, id: 'passkey-rename' }, msg, f.el)
    const save = button({ label: 'Save name', icon: 'action.save', variant: 'primary', type: 'submit' })
    save.setAttribute('form', 'passkey-rename')
    const d = drawer({ title: `Rename ${pk.name}`, content: form, footer: h('div', { class: 'btn-row' }, button({ label: 'Cancel', variant: 'ghost', onClick: () => d.close() }), save) })
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault()
      replace(msg)
      save.disabled = true
      try {
        await api.patch(`/api/v1/me/passkeys/${encodeURIComponent(pk.id)}`, { name: f.get().trim() }, pk.etag)
        d.close()
        toast('Passkey renamed', { tone: 'success', timeout: 2000 })
        loadPasskeys()
      } catch (err) {
        if (!applyFieldErrors({ name: f }, err)) replace(msg, formError(err))
      } finally { save.disabled = false }
    })
  }

  async function deletePasskey(pk) {
    const last = (me.stepup?.passkeys || 0) <= 1
    if (!(await confirmDialog({ title: `Delete ${pk.name}?`, body: last ? fieldHelp('profile.passkey_delete_last') : fieldHelp('profile.passkey_delete'), confirmLabel: 'Delete passkey', tone: 'danger' }))) return
    try {
      await api.del(`/api/v1/me/passkeys/${encodeURIComponent(pk.id)}`)
      toast('Passkey deleted', { tone: 'success' })
      await refreshMe()
      loadPasskeys()
    } catch (err) { toastError(err) }
  }

  function paintPasskeys(list) {
    const name = field({ id: 'profile.passkey_name', label: 'Name for a new passkey', placeholder: 'e.g. Work laptop', maxlength: 64 })
    const add = button({ label: 'Add a passkey', icon: 'action.add', variant: list.length ? 'secondary' : 'primary', busyLabel: 'Waiting for your passkey…', disabled: !passkeys.supported(),
      onClick: async () => {
        try {
          await passkeys.register(name.get().trim())
          toast('Passkey added', { tone: 'success', detail: fieldHelp('profile.passkey_added') })
          await refreshMe()
          loadPasskeys()
        } catch (err) {
          if (err?.name === 'ApiError') {
            if (err.fieldErrors?.name) name.setError(err.fieldErrors.name)
            else toastError(err)
          } else {
            const f = passkeyFailure(err)
            toast(f.title, { tone: 'danger', detail: f.detail })
          }
        }
      } })
    replace(pkBody,
      list.length
        ? h('ul', { class: 'passkeys__list', role: 'list' }, list.map(pk => h('li', { class: 'passkey' },
          h('span', { class: 'passkey__mark', 'aria-hidden': 'true' }, icon('object.lock')),
          h('div', { class: 'passkey__text' },
            h('span', { class: 'passkey__name' }, pk.name),
            h('span', { class: 'passkey__sub' }, passkeyKind(pk), ' · added ', relTime(pk.created_at), ' · last used ', relTime(pk.last_used_at))),
          pk.usable ? null : badge('Other address', 'warning', 'status.warning'),
          h('span', { class: 'btn-row btn-row--tight' },
            iconButton({ icon: 'action.edit', label: `Rename ${pk.name}`, size: 'sm', onClick: () => renamePasskey(pk) }),
            iconButton({ icon: 'action.delete', label: `Delete ${pk.name}`, size: 'sm', onClick: () => deletePasskey(pk) })))))
        : emptyState('profile.passkeys'),
      h('div', { class: 'passkeys__add' }, name.el, add))
  }

  async function loadPasskeys() {
    replace(pkBody, skeleton('rows', 2))
    try {
      const r = await api.get('/api/v1/me/passkeys', null, { signal: ctx.signal })
      paintPasskeys(r.data || [])
    } catch (err) {
      if (err?.name !== 'AbortError') replace(pkBody, errorState(err, loadPasskeys))
    }
  }
  paintNote()
  loadPasskeys()

  /* personal logins */
  const credsCard = h('section', { class: 'section', 'aria-labelledby': 'pf-creds' },
    h('div', { class: 'section-head' },
      h('div', null, h('h2', { id: 'pf-creds', class: 'section__title' }, 'My saved logins'), h('p', { class: 'muted' }, fieldHelp('profile.credentials'))),
      can('device.connect') ? button({ label: 'Save a login', icon: 'action.add', variant: 'primary', onClick: () => openCredentialForm({ onSaved: () => creds.reload() }) }) : null))
  // Logins for two devices with the same name get labels that tell them apart (deviceLabels).
  let credLabels = new Map()
  const labeled = (c) => ({ ...c, device_name: credLabels.get(c.device_id) || c.device_name })
  const creds = grid({
    label: 'My saved logins',
    helpScreen: 'profile',
    emptyKey: 'profile.credentials',
    searchable: false,
    rowKey: (c) => `${c.device_id}/${c.service}`,
    initialSort: { id: 'device_name', dir: 'asc' },
    onRowClick: (c) => openCredentialForm({ existing: labeled(c), onSaved: () => creds.reload() }),
    load: async ({ signal }) => {
      const r = await api.get('/api/v1/me/credentials', null, { signal })
      credLabels = deviceLabels((r.data || []).map(c => ({ id: c.device_id, name: c.device_name })))
      return r
    },
    columns: [
      { id: 'device_name', label: 'Device', primary: true, value: (c) => labeled(c).device_name, render: (c) => deviceLink(labeled(c)) },
      { id: 'service', label: 'Service', value: (c) => serviceLabel(c.service), render: (c) => h('span', { class: 'os' }, icon(`domain.service.${['ssh', 'rdp', 'vnc'].includes(c.service) ? c.service : 'ssh'}`, { size: 'sm' }), serviceLabel(c.service)) },
      { id: 'username', label: 'Username', className: 'mono' },
      { id: 'updated_at', label: 'Saved', render: (c) => relTime(c.updated_at) },
      { id: 'actions', label: 'Actions', sortable: false, exportable: false, help: false, render: (c) => button({ label: 'Edit', icon: 'action.edit', variant: 'ghost', size: 'sm', onClick: () => openCredentialForm({ existing: labeled(c), onSaved: () => creds.reload() }) }) },
    ],
  })
  credsCard.append(creds.el)

  async function loadMethods() {
    replace(methodsBody, skeleton('rows', 2))
    try {
      const r = await api.get('/api/v1/me', null, { signal: ctx.signal })
      Object.assign(me, { identities: r.data.identities || [], providers: r.data.providers || [] })
      paintMethods()
    } catch (err) {
      if (err?.name !== 'AbortError') replace(methodsBody, errorState(err, loadMethods))
    }
  }
  loadMethods()

  /* notifications (ADR-0008): admins only receive them */
  const n = me.notifications || {}
  let wantOff = [...(n.off || [])]
  let saving = Promise.resolve()
  const notifyCard = n.receives ? h('section', { class: 'card', 'aria-labelledby': 'pf-notify' },
    h('h2', { id: 'pf-notify', class: 'card__title' }, 'E-mail notifications'),
    n.configured
      ? h('p', { class: 'muted' }, `Sent to ${me.email}. ${fieldHelp('profile.notifications')}`)
      : banner('info', 'E-mail is not set up on this server', 'Your choices are kept and apply once an admin sets up e-mail (RH_SMTP_HOST).'),
    h('div', { class: 'notify-list' }, (n.categories || []).map(cat => toggle({
      label: NOTIFY_LABELS[cat] || cat,
      checked: !(n.off || []).includes(cat),
      onChange: (on, input) => {
        // Saves run one at a time, each with every switch as now set, so a quick second flip cannot
        // overwrite the first; a refused save puts its switch back.
        wantOff = toggledOff(wantOff, cat, on)
        saving = saving.then(async () => {
          const body = { off: wantOff } // built when it runs: an earlier save put back after a failure is not sent again
          try {
            const r = await api.put('/api/v1/me/notifications', body)
            n.off = r.data.notifications.off
            toast(on ? `${NOTIFY_LABELS[cat]}: on` : `${NOTIFY_LABELS[cat]}: off`, { tone: 'success', timeout: 2000 })
          } catch (err) {
            toastError(err)
            input.checked = !on
            wantOff = toggledOff(wantOff, cat, !on)
          }
        })
      },
    }).el))) : null

  append(p.body, h('div', { class: 'split' }, themeCard, methodsCard), pkCard, terminalCard(ctx), notifyCard, credsCard)
  if (location.hash === '#passkeys') requestAnimationFrame(() => pkCard.scrollIntoView({ block: 'start' }))
  return p.el
}
