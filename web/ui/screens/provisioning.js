/**
 * Provisioning codes on the Enroll screen (ADR-0011): reusable enrollment codes for build scripts that
 * rebuild machines unattended. Admins only (provisioning.manage); creating and revoking ask for the
 * passkey when step-up is on (api.js handles STEPUP_REQUIRED).
 *
 * Data: POST /api/v1/provisioning-codes (the only answer that carries `code`), GET for the list,
 * DELETE /provisioning-codes/{id} to revoke. The plain code lives only in this screen's memory.
 */
import { h, replace } from '../lib/dom.js'
import { api } from '../lib/api.js'
import { groups, groupMap } from '../lib/session.js'
import { fieldHelp } from '../lib/help.js'
import {
  field, button, codeBlock, badge, grid, relTime, groupPill, confirmDialog, toast, toastError, applyFieldErrors, formError, banner, optionsUnavailable,
} from '../lib/ui.js'
import { osLabel } from '../lib/format.js'
import {
  PROV_LIMITS, PROV_OS, PROV_TASKS, PROV_EXPIRY, PROV_STATE, PROV_ENV, validateProvision, provisionBody, usesText, buildScriptExample, optionsText,
} from '../lib/provisioning-data.js'

/** The "treat it like a password" warning, shown on the form and with the new code. */
function secretWarning() {
  return banner('warning', 'Treat a provisioning code like a password',
    `Anyone who has it can enroll machines into its group, unattended, until it is used up or expires. Store it in a secret manager (for example Azure Key Vault) and give it to the build script as ${PROV_ENV}; never put it in a script, a repository, a ticket or a log. If it leaks, revoke it here.`)
}

/**
 * Step 1 for a provisioning code: the options.
 * @param {{onCreated:(p:any)=>void, onBack:()=>void}} o
 */
export function provisioningForm(o) {
  const f = {
    label: field({ id: 'provisioning.label', label: 'Label', maxlength: 64, required: true, placeholder: 'e.g. AVD session hosts' }),
    group_id: field({ id: 'provisioning.group_id', label: 'Group', type: 'select', options: [{ value: '', label: 'Default group' }] }),
    os: field({ id: 'provisioning.os', label: 'Machine type', type: 'select', required: true, value: '', options: [{ value: '', label: 'Choose…' }, ...PROV_OS] }),
    max_uses: field({ id: 'provisioning.max_uses', label: 'Enrollments allowed', type: 'number', min: 1, max: PROV_LIMITS.maxUses, value: String(PROV_LIMITS.defaultUses) }),
    ttl_days: field({ id: 'provisioning.ttl_days', label: 'Valid for', type: 'select', value: String(PROV_LIMITS.defaultDays), options: PROV_EXPIRY.map(([v, l]) => ({ value: String(v), label: l })) }),
    task_cap: field({ id: 'provisioning.task_cap', label: 'Device tasks allowed', type: 'select', value: 'off', options: PROV_TASKS }),
    replace: field({ id: 'provisioning.replace', label: 'Replace the old entry of a rebuilt machine', type: 'checkbox', value: false }),
    keep_newest: field({ id: 'provisioning.keep_newest', label: 'Keep only the newest machines', type: 'number', min: 1, max: PROV_LIMITS.maxKeep, value: '', placeholder: 'Off: keep every machine' }),
  }
  groups().then(list => { for (const g of list) f.group_id.input.append(h('option', { value: g.id }, g.name)) })
    .catch((err) => f.group_id.setError(optionsUnavailable('Groups', err, 'the default group will be used')))
  const msg = h('div', { class: 'form__msg' })
  const form = h('form', { class: 'form', novalidate: true },
    h('h2', { id: 'enroll-h', class: 'card__title' }, h('span', { class: 'step-num', 'aria-hidden': 'true' }, '1'), 'Create a provisioning code'),
    h('p', { class: 'muted' }, 'A reusable code for build scripts that enroll machines without anyone watching, such as a VM rebuilt from a template. Admins only.'),
    secretWarning(),
    msg,
    h('div', { class: 'form__grid' }, f.label.el, f.group_id.el, f.os.el, f.max_uses.el, f.ttl_days.el, f.task_cap.el, f.keep_newest.el),
    f.replace.el,
    h('div', { class: 'form__actions' },
      button({ label: 'Back', icon: 'action.back', variant: 'ghost', onClick: o.onBack }),
      button({ label: 'Create provisioning code', icon: 'domain.nav.enroll', variant: 'primary', type: 'submit', size: 'lg' })))
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault()
    replace(msg)
    const vals = { label: f.label.get(), group_id: f.group_id.get(), os: f.os.get(), max_uses: f.max_uses.get(), ttl_days: f.ttl_days.get(), task_cap: f.task_cap.get(), replace: f.replace.get(), keep_newest: f.keep_newest.get() }
    const errs = validateProvision(vals)
    for (const [k, fl] of Object.entries(f)) fl.setError(errs[k] || '')
    const first = Object.keys(errs)[0]
    if (first) { f[first].input.focus(); return }
    const submit = form.querySelector('button[type=submit]')
    submit.disabled = true
    try {
      const r = await api.post('/api/v1/provisioning-codes', provisionBody(vals))
      o.onCreated(r.data)
    } catch (err) {
      if (!applyFieldErrors(f, err)) replace(msg, formError(err))
      submit.disabled = false
    }
  })
  return form
}

/**
 * Step 2: the code, shown once, with the commands.
 * @param {any} p the create answer (with `code`, `command`, `command_unattended`)
 * @param {{onDone:()=>void}} o
 */
export function provisioningCreated(p, o) {
  const os = p.os
  return h('div', null,
    h('h2', { id: 'enroll-h', class: 'card__title', tabindex: '-1' }, h('span', { class: 'step-num', 'aria-hidden': 'true' }, '2'), `Provisioning code “${p.label}”`),
    secretWarning(),
    h('h3', { class: 'cmd-choice' }, 'The code: shown only once, copy it into your secret manager now'),
    codeBlock(p.code || '', { label: 'Copy code' }),
    h('p', { class: 'muted' }, `${osLabel(os)} machines only · ${usesText(p)} · expires `, relTime(p.expires_at),
      p.task_cap === 'catalog' ? ' · devices may run built-in tasks if their build script allows them' : ' · device tasks off',
      p.replace ? ' · replaces the old entry of a rebuilt machine' : '',
      p.keep_newest > 0 ? ` · keeps only the newest ${p.keep_newest} machines (older offline entries are deleted)` : ''),
    h('h3', { class: 'cmd-choice' }, badge('Recommended', 'success'), ` For a build script: reads the code from ${PROV_ENV}`),
    h('p', { class: 'muted' }, fieldHelp('provisioning.command_unattended')),
    codeBlock(buildScriptExample(os, p.command_unattended), { label: 'Copy script' }),
    h('h3', { class: 'cmd-choice' }, 'To try it by hand: the code is in the address'),
    h('p', { class: 'muted' }, fieldHelp('provisioning.command')),
    codeBlock(p.command || '', { label: 'Copy command' }),
    h('div', { class: 'btn-row' }, button({ label: 'Done, I stored the code', icon: 'state.check', variant: 'primary', onClick: o.onDone })))
}

/** The list of provisioning codes (admins only), or null when the viewer cannot manage them. */
export function provisioningList() {
  let gmap = new Map()
  const g = grid({
    label: 'Provisioning codes',
    helpScreen: 'provisioning',
    emptyKey: 'provisioning.codes',
    exportName: 'provisioning-codes',
    initialSort: { id: 'created_at', dir: 'desc' },
    load: async ({ signal }) => {
      gmap = await groupMap()
      return api.get('/api/v1/provisioning-codes', null, { signal })
    },
    columns: [
      { id: 'label', label: 'Label', primary: true, render: (p) => h('span', null, h('strong', null, p.label), p.code_hint ? h('span', { class: 'muted mono' }, ` ••••${p.code_hint}`) : null) },
      { id: 'os', label: 'For', value: (p) => osLabel(p.os) },
      { id: 'group', label: 'Group', value: (p) => gmap.get(p.group_id)?.name || '', render: (p) => (p.group_id ? groupPill(gmap.get(p.group_id)) : h('span', { class: 'muted' }, 'No group')) },
      { id: 'uses_left', label: 'Uses left', value: (p) => p.uses_left, render: (p) => usesText(p) },
      { id: 'last_used_at', label: 'Last used', value: (p) => p.last_used_at || '', render: (p) => (p.last_used_at ? h('span', null, relTime(p.last_used_at), p.last_addr ? h('span', { class: 'muted' }, ` from ${p.last_addr}`) : null) : h('span', { class: 'muted' }, 'Never')) },
      { id: 'expires_at', label: 'Expires', render: (p) => relTime(p.expires_at) },
      { id: 'state', label: 'State', value: (p) => PROV_STATE[p.state]?.label || p.state, render: (p) => badge(PROV_STATE[p.state]?.label || p.state, PROV_STATE[p.state]?.tone || 'neutral') },
      { id: 'options', label: 'Options', sortable: false, value: optionsText },
      { id: 'created_at', label: 'Created', render: (p) => h('span', null, relTime(p.created_at), p.created_by_name ? h('span', { class: 'muted' }, ` by ${p.created_by_name}`) : null) },
      { id: 'actions', label: 'Actions', sortable: false, exportable: false, help: false, render: (p) => h('span', { class: 'btn-row btn-row--tight' },
        button({ label: 'Revoke', icon: 'domain.action.revoke', variant: 'ghost', size: 'sm', onClick: () => revoke(p) })) },
    ],
  })
  async function revoke(p) {
    const ok = await confirmDialog({ title: `Revoke provisioning code “${p.label}”?`,
      body: 'It stops working at once: every build script that uses it fails to enroll until you give it a new code. Devices it already enrolled stay.', confirmLabel: 'Revoke', tone: 'danger' })
    if (!ok) return
    try {
      await api.del(`/api/v1/provisioning-codes/${encodeURIComponent(p.id)}`)
      toast('Provisioning code revoked', { tone: 'success' })
      g.refresh()
    } catch (err) { toastError(err) }
  }
  const el = h('section', { class: 'section', 'aria-labelledby': 'prov-h' },
    h('h2', { id: 'prov-h', class: 'section__title' }, 'Provisioning codes'),
    h('p', { class: 'muted' }, 'Reusable codes for build scripts. Choose Provisioning under Connection type above to create one.'),
    g.el)
  return { el, refresh: () => g.refresh() }
}

