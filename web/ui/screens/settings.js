/**
 * Settings (/settings) — runtime behavior stored in the database (public address, enrollment,
 * sessions, recording, logging, retention, role mapping). Infrastructure settings (listeners,
 * secrets, identity provider) are environment config and are not shown here.
 *
 * Data: GET /api/v1/settings; PATCH (JSON Merge Patch, If-Match: etag) with only the changed fields.
 * Turning health_collect on or off makes or ends the daily system.inventory schedule (server side).
 * Security posture (ADR-0015): posture_collect / posture_interval_hours (an int select) / posture_ignore
 * (one name per line, sent as an array); changing them may ask for a passkey (settings.security).
 * Security scan (ADR-0025): security_scan_level (an int select) and security_scan_tools (a checkbox per
 * approved tool, an array compared by value; scan-options.js loads the list).
 * Removed roles_map rows are sent as null (merge-patch delete). 412 → conflict banner + reload.
 * Step-up confirmation (ADR-0009): step_up_policy off | admins | required; the response's step_up
 * member lists admins without a passkey (shown before switching to required) and any recovery.
 * Saving auth-related fields may ask for a passkey; lib/api.js runs that prompt and retries.
 * Notification channels (ntfy, webhooks): channel-form.js. Keys and versions of signed client updates
 * (ADR-0013): client-updates-form.js; automatic updates (ADR-0023: client_updates_auto, _soak_hours,
 * _batch, and client_updates_canaries, an array compared by value) and the rollout status: client-rollout.js. Country rules (ADR-0014): the plain fields are below; the state,
 * country picker (geo_countries, an array: compared by value) and blocked list are geo-rules.js.
 * Terminal access (ADR-0020 §4): terminal_access, a boolean; turning it on may ask for a passkey.
 * Public links (ADR-0020 §5): public_links, a boolean; turning it on may ask for a passkey, off ends every link.
 */
import { h, replace, uid, append } from '../lib/dom.js'
import { api } from '../lib/api.js'
import { can, groups, session } from '../lib/session.js'
import { POLICIES } from '../lib/stepup-data.js'
import { fieldHelp } from '../lib/help.js'
import { page, field, button, linkButton, iconButton, skeleton, errorState, toast, toastError, applyFieldErrors, formError, banner, confirmDialog, kv, relTime, optionsUnavailable } from '../lib/ui.js'
import { absoluteTime } from '../lib/format.js'
import { icon } from '../lib/icons.js'
import { channelsCard } from './channel-form.js'
import { clientUpdatesCard } from './client-updates-form.js'
import { clientRolloutPanel } from './client-rollout.js'
import { geoStatus as geoStatusOf, CREDIT, LICENSE } from '../lib/geo-data.js'
import { geoRulesPanel } from './geo-rules.js'
import { scanToolsField } from './scan-options.js'
import { POSTURE_INTERVALS, parseIgnore } from '../lib/posture-data.js'

/** IP location: where the databases stand, with DB-IP's credit and license. */
function geoStatus(geo) {
  const s = geoStatusOf(geo)
  const credit = h('div', { class: 'btn-row' },
    linkButton({ href: CREDIT.href, label: CREDIT.label, icon: 'domain.action.open', variant: 'ghost', size: 'sm', newTab: true }),
    linkButton({ href: LICENSE.href, label: `License: ${LICENSE.label}`, icon: 'domain.action.open', variant: 'ghost', size: 'sm', newTab: true }))
  const line = s.tone === 'neutral' ? h('p', { class: 'muted' }, s.text) : banner(s.tone, 'Location data', s.text)
  return h('div', { class: 'geo-status' }, line,
    h('p', { class: 'field__help' }, 'Locations are approximate, and VPNs hide the real one.'), credit)
}

/** Form layout: section title → field specs. `k` is the Settings property. */
export const SECTIONS = (writable = false, ctx = {}) => [
  ['Public address', 'How devices and browsers reach this server.', [
    { k: 'public_url', label: 'Public URL', type: 'url', mono: true, placeholder: 'https://rh.example.com' },
    { k: 'ssh_public_host', label: 'SSH tunnel host', mono: true, placeholder: 'rh.example.com' },
    { k: 'ssh_public_port', label: 'SSH tunnel port', type: 'number', min: 1, max: 65535, mono: true },
  ]],
  ['Enrollment and connections', 'Defaults for new devices and for opening sessions.', [
    { k: 'enrollment_ttl_minutes', label: 'Enrollment code lifetime', type: 'number', min: 5, max: 10080, suffix: 'minutes' },
    { k: 'connect_token_ttl_seconds', label: 'Connect link lifetime', type: 'number', min: 15, max: 600, suffix: 'seconds' },
    { k: 'default_group_id', label: 'Default group', type: 'group' },
    { k: 'vnc_enabled', label: 'Allow VNC connections', type: 'checkbox' },
  ]],
  ['Operator sessions', 'How long people stay signed in to RemoteHound.', [
    { k: 'session_idle_minutes', label: 'Sign out after inactivity', type: 'number', min: 5, max: 1440, suffix: 'minutes' },
    { k: 'session_absolute_hours', label: 'Maximum sign-in length', type: 'number', min: 1, max: 168, suffix: 'hours' },
  ]],
  ['Remote desktop', 'How Guacamole checks the certificate of RDP machines. Admins can override it per device.', [
    { k: 'rdp_certs', label: 'RDP certificates', type: 'select', options: [{ value: 'ignore', label: 'Ignore: accept any certificate' }, { value: 'verify', label: 'Verify: CA-valid or the pinned fingerprint' }] },
  ]],
  ['Terminal access', 'Let admins reach devices from their own SSH client, through RemoteHound, with an SSH key and a window of up to 12 hours they open on their Profile (ADR-0020). Turning it on may ask for your passkey; turning it off ends every open terminal login at once.', [
    { k: 'terminal_access', label: 'Allow terminal access (admins only)', type: 'checkbox' },
  ]],
  ['Public links', 'Let operators and admins share a device\'s web page with anyone who has a link, for 1 hour to 7 days (ADR-0020). The device must allow it too, and every link is confirmed with a passkey. Turning it on may ask for your passkey; turning it off ends every public link at once.', [
    { k: 'public_links', label: 'Allow public links to device web pages', type: 'checkbox' },
  ]],
  ['Recording', 'Screen recordings of remote sessions, written by guacd.', [
    { k: 'recording_enabled', label: 'Record sessions', type: 'checkbox' },
    { k: 'recording_retention_days', label: 'Keep recordings for', type: 'number', min: 1, max: 3650, suffix: 'days' },
  ]],
  ['Logging and retention', 'What is logged and how long history is kept.', [
    { k: 'log_level', label: 'Default log level', type: 'select', options: ['DEBUG', 'INFO', 'WARN', 'ERROR'] },
    { k: 'client_logs_enabled', label: 'Collect device client logs', type: 'checkbox' },
    { k: 'audit_retention_days', label: 'Keep audit events for', type: 'number', min: 1, suffix: 'days' },
    { k: 'session_retention_days', label: 'Keep session history for', type: 'number', min: 1, suffix: 'days' },
    { k: 'connection_retention_days', label: 'Keep connection history for', type: 'number', min: 7, max: 3650, suffix: 'days' },
  ]],
  ['Host firewall', 'Rules RemoteHound adds to the host firewall by itself. They need the rh-firewall helper.', [
    { k: 'firewall_auto_allow_enrolment', label: 'Allow the address a device enrolls from', type: 'checkbox' },
    { k: 'firewall_auto_allow_days', label: 'Enrollment address stays allowed for', type: 'number', min: 1, max: 365, suffix: 'days' },
    { k: 'firewall_auto_allow_profile', label: 'Port profile for enrollment addresses', mono: true, placeholder: 'tunnel' },
  ]],
  ['Automatic bans', 'Temporarily block sources that keep failing, on every protected port (fail2ban-like). Always-allowed addresses are never banned.', [
    { k: 'firewall_auto_ban', label: 'Ban sources that keep failing', type: 'checkbox' },
    { k: 'firewall_ban_tunnel_failures', label: 'Failed tunnel logins before a ban', type: 'number', min: 3, max: 1000, suffix: 'in 10 minutes' },
    { k: 'firewall_ban_wrong_codes', label: 'Wrong enrollment codes before a ban', type: 'number', min: 3, max: 1000, suffix: 'in 10 minutes' },
    { k: 'firewall_ban_minutes', label: 'First ban lasts', type: 'number', min: 5, max: 1440, suffix: 'minutes' },
    { k: 'firewall_ban_repeat_minutes', label: 'Repeat offenders are banned for', type: 'number', min: 60, max: 10080, suffix: 'minutes' },
    { k: 'firewall_ban_allowlisted', label: 'Also ban allowlisted and knocked addresses', type: 'checkbox' },
    { k: 'firewall_ban_ignore_knocks', label: 'Ignore knock sprays', type: 'checkbox' },
  ]],
  ['Device tasks', 'Who may run tasks and how long their results are kept (the level itself is set on each device).', [
    { k: 'tasks_operators_run', label: 'Operators may run catalog tasks on their groups', type: 'checkbox' },
    { k: 'task_output_retention_days', label: 'Keep task runs and output for', type: 'number', min: 7, max: 3650, suffix: 'days' },
  ]],
  ['Client updates', 'Send signed versions of the RemoteHound client to Mac and Linux devices at task level catalog (ADR-0013). Devices at level custom get this server\'s own version without these settings.', [
    { k: 'client_updates_offer', label: 'Offer signed client updates', type: 'checkbox' },
    { k: 'client_updates_kinds', label: 'Which versions', type: 'select', options: [{ value: 'releases', label: 'Releases only' }, { value: 'urgent', label: 'Releases and urgent fixes' }, { value: 'all', label: 'Every signed version' }] },
    { k: 'client_updates_signer', label: 'Who signs them', type: 'select', options: [{ value: 'project', label: 'The RemoteHound project' }, { value: 'own', label: 'Me, with my own key' }] },
    { k: 'client_updates_auto', label: 'Update clients automatically', type: 'checkbox' },
    { k: 'client_updates_soak_hours', label: 'Canaries run a new version for', type: 'number', min: 1, max: 168, suffix: 'hours' },
    { k: 'client_updates_batch', label: 'Then update at a time', type: 'number', min: 1, max: 50, suffix: 'devices' },
  ], (cur, fields, onChange) => clientRolloutPanel({ current: cur, fields, writable, signal: ctx.signal, onChange })],
  ['Device health', 'The daily read-only inventory and when a device needs attention (ADR-0010).', [
    { k: 'health_collect', label: 'Collect device health daily', type: 'checkbox' },
    { k: 'health_offline_warn_days', label: 'Warn when offline for', type: 'number', min: 1, max: 365, suffix: 'days' },
    { k: 'health_offline_crit_days', label: 'Critical when offline for', type: 'number', min: 1, max: 3650, suffix: 'days' },
    { k: 'health_disk_warn_pct', label: 'Warn when free disk is under', type: 'number', min: 1, max: 50, suffix: '%' },
    { k: 'health_disk_crit_pct', label: 'Critical when free disk is under', type: 'number', min: 1, max: 50, suffix: '%' },
    { k: 'health_updates_warn', label: 'Warn when more updates are pending than', type: 'number', min: 1, max: 10000, suffix: 'updates' },
    { k: 'health_security_crit_days', label: 'Critical when security updates wait longer than', type: 'number', min: 1, max: 365, suffix: 'days' },
    { k: 'health_inventory_stale_days', label: 'Warn when health facts are older than', type: 'number', min: 1, max: 90, suffix: 'days' },
  ]],
  ['Security posture', 'A read-only check of each device\'s own malware protection (Defender, XProtect, ClamAV) and OS protections (ADR-0015). A device whose protection reports a threat is put at risk: new sessions to it are refused until an admin clears it. Open sessions are not ended and tasks still run. Changing these asks for your passkey when step-up is on.', [
    { k: 'posture_collect', label: 'Check device security posture', type: 'checkbox' },
    { k: 'posture_interval_hours', label: 'How often', type: 'select', int: true, options: POSTURE_INTERVALS.map(o => ({ value: String(o.value), label: o.label })) },
    { k: 'posture_ignore', label: 'Threat names that never put a device at risk', type: 'lines', mono: true, placeholder: 'PUA:Win32/Presenoker' },
  ]],
  ['Security scan', 'What a security scan may do when an admin starts or schedules one (ADR-0025). A scan looks for malware, signs of unauthorized access and weak settings. Scans never start by themselves: start one on a device\'s Health tab, or schedule the task on the Tasks screen. Changing these asks for your passkey when step-up is on.', [
    { k: 'security_scan_level', label: 'Default level', type: 'select', int: true, options: [{ value: '1', label: 'Level 1, Basic: installs nothing' }, { value: '2', label: 'Level 2, Standard: also scans for malware' }, { value: '3', label: 'Level 3, Deep: also a full scan and more tools' }] },
    { k: 'security_scan_tools', label: 'Tools a scan may use and install', type: 'scantools' },
  ]],
  ['Location and rate limits', 'Refuse or monitor connections from countries you choose, on the device tunnel and (optionally) the console, and set how many requests one address may make. Your allowlist entries, knock openings and the server\'s break-glass addresses are never blocked. Start with Monitor.', [
    { k: 'geo_mode', label: 'Country rule', type: 'select', options: [{ value: 'off', label: 'Off' }, { value: 'monitor', label: 'Monitor: list who would be blocked' }, { value: 'enforce', label: 'Enforce: block the listed countries' }] },
    { k: 'geo_web', label: 'Also apply it to the console, API and enrollment', type: 'checkbox' },
    { k: 'geo_knock_bypass', label: 'A correct knock from a blocked country still opens its address', type: 'checkbox' },
    { k: 'rate_limit_public_per_minute', label: 'Enrollment requests per address', type: 'number', min: 5, max: 1000, suffix: 'per minute' },
    { k: 'rate_limit_login_per_minute', label: 'Sign-in attempts per address', type: 'number', min: 5, max: 1000, suffix: 'per minute' },
    { k: 'rate_limit_mode', label: 'Host firewall limits (per address, before the tunnel)', type: 'select', options: [{ value: 'off', label: 'Off' }, { value: 'monitor', label: 'Monitor: count what they would drop' }, { value: 'enforce', label: 'Enforce: drop the excess' }] },
    { k: 'rate_limit_tunnel_new_per_minute', label: 'New tunnel connections per address', type: 'number', min: 10, max: 100000, suffix: 'per minute' },
    { k: 'rate_limit_tunnel_conns_per_source', label: 'Open tunnel connections per address', type: 'number', min: 1, max: 10000, suffix: 'at once' },
    { k: 'rate_limit_knock_per_second', label: 'Knock datagrams per address', type: 'number', min: 1, max: 10000, suffix: 'per second' },
  ], (cur, fields, onChange) => geoRulesPanel({ current: cur, fields, writable, signal: ctx.signal, onChange })],
  ['IP location', 'Add an approximate location (country or city, and the network operator) to addresses in knock and new-address emails. RemoteHound downloads DB-IP\'s free Lite databases once a month and looks addresses up on this server; no address is sent anywhere.', [
    { k: 'geo_enabled', label: 'Download DB-IP Lite and show locations (I accept its CC BY 4.0 license)', type: 'checkbox' },
    { k: 'geo_city', label: 'Include the city (a larger download: about 130 MB on disk instead of 20 MB)', type: 'checkbox' },
  ], cur => geoStatus(cur.geo)],
  ['Notifications: device online/offline', 'When a device with its alerts on counts as back or gone. Each device turns its alerts on in its Overview (or several at once from the Devices list).', [
    { k: 'alert_online_after_minutes', label: '"Came online" only after being offline for', type: 'number', min: 1, max: 1440, suffix: 'minutes' },
    { k: 'alert_offline_after_minutes', label: '"Went offline" only after staying offline for', type: 'number', min: 1, max: 1440, suffix: 'minutes' },
  ]],
]

export default function render(ctx) {
  const writable = can('settings.write')
  const p = page({ title: 'Settings', subtitle: 'Behavior you can change without restarting the server.', helpKey: 'settings' })
  const body = h('div', { class: 'settings' }, skeleton('detail', 4))
  append(p.body, body)
  let current = null
  let fields = {}
  let roles = null

  async function load() {
    replace(body, skeleton('detail', 4))
    try {
      const r = await api.get('/api/v1/settings', null, { signal: ctx.signal })
      current = r.data
      paint()
    } catch (err) {
      if (err?.name !== 'AbortError') replace(body, errorState(err, load))
    }
  }

  function rolesEditor(map) {
    const rows = h('div', { class: 'kvedit', role: 'list' })
    const helpId = uid('roles-help')
    const addRow = (claim = '', role = 'viewer') => {
      const cId = uid('claim'), rId = uid('role')
      const claimIn = h('input', { id: cId, class: 'input input--mono', value: claim, placeholder: 'e.g. rh-admins', disabled: !writable, 'aria-describedby': helpId, onInput: sync })
      const roleSel = h('select', { id: rId, class: 'input input--select', disabled: !writable, onChange: sync }, ['admin', 'operator', 'viewer'].map(v => h('option', { value: v }, v)))
      roleSel.value = role
      const row = h('div', { class: 'kvedit__row', role: 'listitem' },
        h('div', { class: 'field' }, h('label', { class: 'field__label', for: cId }, 'Claim value'), claimIn),
        h('div', { class: 'field' }, h('label', { class: 'field__label', for: rId }, 'Role'), roleSel),
        writable ? iconButton({ icon: 'action.delete', label: 'Remove this mapping', onClick: () => { row.remove(); sync() } }) : null)
      row._get = () => [claimIn.value.trim(), roleSel.value]
      rows.append(row)
    }
    for (const [k, v] of Object.entries(map || {})) addRow(k, v)
    const err = h('p', { class: 'field__error', 'aria-live': 'polite' })
    const el = h('fieldset', { class: 'field' },
      h('legend', { class: 'field__label' }, 'Role mapping'),
      h('p', { class: 'field__help', id: helpId }, fieldHelp('settings.roles_map')),
      rows, err,
      writable ? button({ label: 'Add mapping', icon: 'action.add', variant: 'ghost', size: 'sm', onClick: () => { addRow(); sync(); rows.lastElementChild.querySelector('input').focus() } }) : null)
    return {
      el,
      get: () => Object.fromEntries([...rows.children].map(r => r._get()).filter(([k]) => k)),
      duplicate: () => { const ks = [...rows.children].map(r => r._get()[0]).filter(Boolean); return ks.length !== new Set(ks).size },
      setError: (m) => { err.textContent = m || '' },
      input: rows,
    }
  }

  const bar = h('div', { class: 'savebar', hidden: true, role: 'region', 'aria-label': 'Unsaved changes' })
  function changes() {
    const patch = {}
    for (const [k, f] of Object.entries(fields)) {
      const v = f.get()
      const was = current[k] ?? (Array.isArray(v) ? [] : f.input.type === 'checkbox' ? false : f.input.type === 'number' ? null : '')
      const same = Array.isArray(v) ? JSON.stringify(v) === JSON.stringify(was) : v === was
      if (!same && !(v === '' && was === null)) patch[k] = v
    }
    const map = roles.get()
    const before = current.roles_map || {}
    const diff = {}
    for (const [k, v] of Object.entries(map)) if (before[k] !== v) diff[k] = v
    for (const k of Object.keys(before)) if (!(k in map)) diff[k] = null
    if (Object.keys(diff).length) patch.roles_map = diff
    return patch
  }
  function sync() {
    if (!current || !roles) return
    const n = Object.keys(changes()).length
    bar.hidden = n === 0
    bar.querySelector('.savebar__count').textContent = `${n} unsaved ${n === 1 ? 'change' : 'changes'}`
  }

  function paint() {
    fields = {}
    const msg = h('div', { class: 'form__msg' })
    const sections = SECTIONS(writable, ctx).map(([title, desc, specs, extra]) => h('section', { class: 'card settings__section', 'aria-labelledby': `s-${specs[0].k}` },
      h('div', { class: 'settings__intro' }, h('h2', { id: `s-${specs[0].k}`, class: 'card__title' }, title), h('p', { class: 'muted' }, desc)),
      h('div', { class: 'settings__fields' }, specs.map(s => {
        if (s.type === 'scantools') {
          const tf = scanToolsField({ value: current[s.k], disabled: !writable, signal: ctx.signal, onInput: sync })
          fields[s.k] = tf
          return tf.el
        }
        const f = field({
          id: `settings.${s.k}`, label: s.label, type: s.type === 'group' ? 'select' : s.type === 'lines' ? 'textarea' : s.type || 'text',
          value: s.type === 'lines' ? (current[s.k] || []).join('\n') : s.int ? String(current[s.k] ?? '') : current[s.k], min: s.min, max: s.max,
          mono: s.mono, placeholder: s.placeholder, suffix: s.suffix, disabled: !writable, onInput: sync,
          options: s.type === 'select' ? s.options.map(o => typeof o === 'string' ? { value: o, label: o } : o) : s.type === 'group' ? [{ value: '', label: 'No default group' }] : undefined,
        })
        if (s.type === 'group') {
          // Until the groups load (or if they fail to), the stored value counts as unchanged: a save of
          // another field must not clear it. A group deleted since stays selected, marked, until changed.
          let ready = false
          const raw = f.get
          f.get = () => (ready ? raw() : (current[s.k] ?? ''))
          groups().then(list => {
            for (const g of list) f.input.append(h('option', { value: g.id }, g.name))
            const cur = current[s.k] || ''
            if (cur && !list.some(g => g.id === cur)) f.input.append(h('option', { value: cur }, `Deleted group (${cur})`))
            f.set(cur)
            ready = true
          }).catch((err) => f.setError(optionsUnavailable('Groups', err)))
        }
        // Adapters so changes() compares like with like: an int select, and a list typed one per line.
        if (s.int) { const raw = f.get; f.get = () => Number(raw()) }
        if (s.type === 'lines') f.get = () => parseIgnore(f.input.value)
        fields[s.k] = f
        return f.el
      }), extra ? extra(current, fields, sync) : null)))
    const rf = field({ id: 'settings.roles_claim', label: 'Role claim', value: current.roles_claim || '', mono: true, placeholder: 'groups', disabled: !writable, onInput: sync })
    fields.roles_claim = rf
    roles = rolesEditor(current.roles_map)
    sections.push(h('section', { class: 'card settings__section', 'aria-labelledby': 's-roles' },
      h('div', { class: 'settings__intro' }, h('h2', { id: 's-roles', class: 'card__title' }, 'Sign-in roles'), h('p', { class: 'muted' }, 'Give people a role automatically from a claim your identity provider sends.')),
      h('div', { class: 'settings__fields' }, rf.el, roles.el)))
    // Saving keys changes the settings' etag; carry it over, unless someone else changed them too.
    sections.push(clientUpdatesCard({ writable, signal: ctx.signal, onEtag: (before, after) => { if (current.etag === before) current.etag = after } }))
    sections.push(stepUpSection())
    sections.push(notifySection())
    sections.push(channelsCard({ writable, signal: ctx.signal }))

    replace(bar,
      h('span', { class: 'savebar__count' }),
      h('div', { class: 'btn-row' },
        button({ label: 'Discard', variant: 'ghost', onClick: async () => { if (await confirmDialog({ title: 'Discard your changes?', confirmLabel: 'Discard', tone: 'danger' })) paint() } }),
        button({ label: 'Save changes', icon: 'action.save', variant: 'primary', onClick: save })))
    bar.hidden = true

    async function save() {
      replace(msg)
      if (roles.duplicate()) { roles.setError('Each claim value can map to one role only.'); return }
      roles.setError('')
      const patch = changes()
      if (!Object.keys(patch).length) return
      try {
        const r = await api.patch('/api/v1/settings', patch, current.etag)
        current = r.data
        toast('Settings saved', { tone: 'success' })
        paint()
      } catch (err) {
        if (err.status === 412) replace(msg, banner('warning', 'Settings were changed by someone else', 'Your changes were not saved. Reload to see the latest values, then make your change again.', button({ label: 'Reload', icon: 'action.refresh', variant: 'secondary', onClick: load })))
        else if (!applyFieldErrors(fields, err)) replace(msg, formError(err))
        msg.scrollIntoView({ block: 'nearest' })
      }
    }

    replace(body,
      !writable ? banner('info', 'Read only', 'Your role can view settings but not change them.') : null,
      current.updated_at ? h('p', { class: 'muted settings__updated' }, 'Last changed ', relTime(current.updated_at)) : null,
      msg, sections, bar)
  }

  /** Step-up confirmation (ADR-0009): the policy as radio cards, and who would be blocked. */
  function stepUpSection() {
    const su = current.step_up || {}
    const name = 'step_up_policy'
    const helpId = uid('stepup-help')
    const warn = h('div', { 'aria-live': 'polite' })
    const radios = POLICIES.map(o => {
      const id = uid('stepup')
      const input = h('input', { type: 'radio', id, name, value: o.value, checked: (current.step_up_policy || 'off') === o.value, disabled: !writable,
        onChange: () => { paintWarn(); sync() } })
      return { input, el: h('label', { class: 'stepup-policy__opt', for: id }, input,
        h('span', { class: 'stepup-policy__text' }, h('span', { class: 'stepup-policy__label' }, o.label), h('span', { class: 'stepup-policy__detail' }, o.detail))) }
    })
    const get = () => radios.find(r => r.input.checked)?.input.value || 'off'
    const err = h('p', { class: 'field__error', 'aria-live': 'polite' })
    fields.step_up_policy = { get, input: radios[0].input, setError: (m) => { err.textContent = m || '' }, el: null }
    function paintWarn() {
      const missing = su.admins_without_passkey || []
      const mine = (session.me?.stepup?.passkeys || 0) > 0
      replace(warn,
        su.recovery_until ? banner('warning', 'Step-up is switched off by RH_STEPUP_RECOVERY', `Until ${absoluteTime(su.recovery_until)}. Remove the variable from the server's environment once you are back in.`) : null,
        get() === 'required' && !mine ? banner('warning', 'Add your own passkey first', fieldHelp('settings.step_up_need_own')) : null,
        get() === 'required' && missing.length ? h('div', { class: 'banner banner--warning', role: 'status' }, icon('status.warning'),
          h('div', { class: 'banner__text' }, h('strong', null, `${missing.length} admin${missing.length === 1 ? ' has' : 's have'} no passkey`),
            h('p', null, fieldHelp('settings.step_up_missing')),
            h('ul', { class: 'stepup-admins' }, missing.map(a => h('li', null, a.display_name ? `${a.display_name} (${a.email})` : a.email))))) : null)
    }
    paintWarn()
    const actions = session.me?.stepup?.actions || []
    return h('section', { class: 'card settings__section', 'aria-labelledby': 's-stepup' },
      h('div', { class: 'settings__intro' }, h('h2', { id: 's-stepup', class: 'card__title' }, 'Step-up confirmation'),
        h('p', { class: 'muted' }, 'Ask for a passkey before dangerous actions, so a stolen session or a forged request cannot do them.')),
      h('div', { class: 'settings__fields' },
        h('fieldset', { class: 'stepup-policy', 'aria-describedby': helpId },
          h('legend', { class: 'field__label' }, 'Ask for a passkey'),
          h('p', { class: 'field__help', id: helpId }, fieldHelp('settings.step_up_policy')),
          radios.map(r => r.el), err),
        warn,
        actions.length ? h('details', { class: 'disclosure' }, h('summary', null, 'Which actions ask for a passkey?'),
          h('ul', null, actions.map(a => h('li', null, a.label)))) : null))
  }

  /** Email notifications (ADR-0008): status from the server, and a test send. */
  function notifySection() {
    const box = h('div', { class: 'settings__fields' }, skeleton('rows', 2))
    const sec = h('section', { class: 'card settings__section', 'aria-labelledby': 's-notify' },
      h('div', { class: 'settings__intro' }, h('h2', { id: 's-notify', class: 'card__title' }, 'Email notifications'),
        h('p', { class: 'muted' }, 'Admins get an email for new devices and firewall changes, and a security digest. Each admin chooses which on their Profile.')),
      box)
    const paintN = (st) => replace(box,
      st.configured
        ? kv([
          ['Recipients', `${st.recipients} admin${st.recipients === 1 ? '' : 's'} with an email address`],
          ['Sent / failed', `${st.sent} / ${st.failed}`],
          ['Last sent', relTime(st.last_sent_at && !st.last_sent_at.startsWith('0001') ? st.last_sent_at : '')],
          st.last_error ? ['Last error', h('span', { class: 'mono' }, st.last_error)] : null,
        ])
        : banner('info', 'Email is not set up', 'Set RH_SMTP_HOST, RH_SMTP_FROM and the SMTP login on the server, then restart RemoteHound. See the help.'),
      st.configured && writable ? h('div', { class: 'btn-row' }, button({ label: 'Send me a test email', icon: 'status.success', busyLabel: 'Sending…', onClick: async () => {
        try { const r = await api.post('/api/v1/notifications/test', {}); toast(`Test email sent to ${r.data.sent_to}`, { tone: 'success' }) } catch (err) { toastError(err) }
        loadN()
      } })) : null)
    async function loadN() {
      try { paintN((await api.get('/api/v1/notifications', null, { signal: ctx.signal })).data) } catch (err) { if (err?.name !== 'AbortError') replace(box, errorState(err, loadN)) }
    }
    loadN()
    return sec
  }

  load()
  return p.el
}
