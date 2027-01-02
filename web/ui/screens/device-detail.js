/**
 * Device detail (/devices/:id) — connect, edit, manage services, see sessions and client logs,
 * diagnose, and disable/delete.
 *
 * Data: GET /api/v1/devices/{id}; PATCH with If-Match (412 → conflict banner + reload);
 * PUT/DELETE /devices/{id}/services/{kind}; PUT /devices/{id}/services/rdp/certificate (admins: RDP
 * certificate checking and the pinned fingerprint; step-up via lib/api.js); POST connect | probe | reconnect | disable | enable;
 * DELETE /devices/{id}; GET /devices/{id}/logs; GET /sessions?device_id=;
 * Firewall tab: GET /firewall, GET /firewall/entries?device_id= (+ firewall-form.js writes).
 * Overview's Passkey sign-in card (ADR-0012): PUT /devices/{id}/passkey-login {who} (device-passkey.js);
 * Connect SSH uses the user's passkey when it applies (GET /me/passkeys, lib/passkey-login-data.js).
 * Overview's "Seen from" table is the device's seen_addrs (no extra request).
 * Overview's Alerts card: PATCH /devices/{id}/alerts {notify_online?, notify_offline?} (device-alerts.js).
 * Tasks tab (ADR-0007): the device's task fields, PUT /devices/{id}/tasks {cap} (lower or lift the
 * console limit; the level itself is set on the device), GET /tasks/runs?device_id=&page_size=5, Run dialog.
 * Health tab (ADR-0010): GET /devices/{id}/health — the rules with reason, fix and a Run task button;
 *   Mute / Unmute one finding (POST /devices/{id}/health/mutes, DELETE …/mutes/{rule}; device.update)
 * where a catalog task fixes it (prefilled Run dialog), the latest inventory facts and the history.
 * Security posture (ADR-0015), on the Health tab: GET /devices/{id}/posture; admins (device.posture)
 * POST /posture/clear {note} (passkey every time, via lib/api.js) and /posture/quarantine {note}.
 * Security scan (ADR-0025), on the Health tab, admins only (device.scan): device-scan.js.
 * A device at risk shows a banner, and Connect is refused; admins may "Connect anyway"
 * (posture_override: true, passkey every time).
 * Connections tab (ADR-0016): the timeline and list of connections (device-connections.js; ?range=).
 * Services tab, for admins with terminal access on (ADR-0020 §4): GET /me/terminal once, and the OpenSSH
 * command for each SSH/RDP/VNC service (device-terminal.js). Public links to its web pages (ADR-0020 §5):
 * GET /devices/{id}/public-links, Share and Revoke (device-public-links.js).
 * Tabs are mirrored in ?tab= so a link can open a specific tab.
 */
import { h, replace, append } from '../lib/dom.js'
import { icon } from '../lib/icons.js'
import { api, terminal } from '../lib/api.js'
import { can, groups, groupMap } from '../lib/session.js'
import { page, tabs, button, iconButton, kv, badge, presence, groupPill, osIcon, relTime, field, applyFieldErrors, formError, banner, drawer, confirmDialog, toast, toastError, grid, errorState, skeleton, emptyState, toggle, describeError, copyButton, unmount, linkButton, installScope, codeBlock, load, optionsUnavailable, exactTime } from '../lib/ui.js'
import { osLabel, osSupport, serviceLabel, DEFAULT_PORTS, absoluteTime, durationMs, bytes, duration, between } from '../lib/format.js'
import { fieldHelp } from '../lib/help.js'
import { openSession } from '../lib/connect.js'
import { openEntryForm, deleteEntry } from './firewall-form.js'
import { openKnockForm } from './knock-form.js'
import { stateTone } from '../lib/firewall-data.js'
import { seenRows, seenNote, CERT_MODES, normalizeFingerprint, certSummary } from '../lib/device-data.js'
import { openCredentialForm } from './credential-form.js'
import { alertsCard } from './device-alerts.js'
import { connectionsTab } from './device-connections.js'
import { countryName } from '../lib/geo-rules.js'
import { passkeyCard } from './device-passkey.js'
import { loadLoginMoves, loginMoveBanners } from './device-login-move.js'
import { reinstallCard } from './device-reinstall.js'
import { scanSection } from './device-scan.js'
import { extraServicesSection } from './device-extra-services.js'
import { terminalSection } from './device-terminal.js'
import { publicLinksController } from './device-public-links.js'
import { connectEntries, labelFor } from '../lib/extra-services-data.js'
import { connectPlan, connectBody, mayUsePasskey } from '../lib/passkey-login-data.js'
import { openRunDialog, openRunOutput } from './task-run.js'
import { runStatus, levelLabel, capLabel, capChoices, taskCapability, raiseCommand } from '../lib/tasks-data.js'
import { healthLevel, inventoryState, factRows, inventorySummary, fixRunOptions } from '../lib/health-data.js'
import { postureState, atRisk, findingText, reportRows, reportSummary } from '../lib/posture-data.js'

const KINDS = ['ssh', 'rdp', 'vnc']
/** Options the server allow-lists (ServiceUpsert.options), and which protocols they apply to. */
export const SERVICE_OPTIONS = {
  security: { kinds: ['rdp'], type: 'select', label: 'RDP security mode', choices: ['any', 'nla', 'nla-ext', 'tls', 'rdp', 'vmconnect'] },
  'color-depth': { kinds: ['rdp', 'vnc'], type: 'select', label: 'Color depth', choices: ['8', '16', '24', '32'] },
  'enable-sftp': { kinds: ['ssh', 'rdp', 'vnc'], type: 'checkbox', label: 'Enable file transfer (SFTP)' },
  'read-only': { kinds: ['ssh', 'rdp', 'vnc'], type: 'checkbox', label: 'View only (no keyboard or mouse input)' },
}

export default function render(ctx) {
  const id = ctx.params.id
  const path = `/api/v1/devices/${encodeURIComponent(id)}`
  const root = h('div', { class: 'page' }, skeleton('detail', 3))
  let device = null
  const publicLinks = publicLinksController(ctx) // ADR-0020 §5: keeps the device's link list across repaints
  let gmap = new Map()
  let loginMoves = { offers: [] } // saved logins on an older entry of this machine (ADR-0017)
  let activeTab = ctx.query?.tab || 'overview'
  let range = ctx.query?.range

  /** A mutation's response lacks what only the single-device GET carries (the
   * serial for admins, the install command): keep them from the loaded device. */
  function keepSingle(next) {
    if (!next) return next
    return { ...next, serial: next.serial ?? device.serial, install_command: next.install_command ?? device.install_command }
  }

  async function loadDevice() {
    unmount(root) // the open tab's timers (client-logs auto-refresh) stop before its DOM goes
    replace(root, skeleton('detail', 3))
    try {
      const [r, gm] = await Promise.all([api.get(path, null, { signal: ctx.signal }), groupMap(), loadMyCreds(), loadMyTerminal()])
      device = r.data
      gmap = gm
      const [, moves] = await Promise.all([loadMyPasskeys(), can('device.connect') ? loadLoginMoves(device, ctx.signal) : null])
      loginMoves = moves || { offers: [] }
      paint()
    } catch (err) {
      if (err?.name === 'AbortError') return
      const p = page({ title: 'Device', helpKey: 'device', back: { href: '/devices', label: 'Devices' } })
      append(p.body, err.status === 404 ? notRegistered() : errorState(err, loadDevice))
      replace(root, ...p.el.childNodes)
    }
  }

  /** 404: the ID is not (or no longer) a device — say what that means and how to register the machine. */
  function notRegistered() {
    const host = location.origin
    const st = emptyState('device.not_registered')
    st.querySelector('.state__body')?.after(
      h('div', { class: 'state__hint' },
        h('p', { class: 'muted' }, 'The command has a one-time code in it, so it is only shown when you create one. It looks like this:'),
        h('p', null, h('span', { class: 'muted' }, 'macOS / Linux: '), h('code', null, `curl -fsSL ${host}/e/CODE | sh`)),
        h('p', null, h('span', { class: 'muted' }, 'Windows PowerShell: '), h('code', null, `irm ${host}/e/CODE | iex`))))
    const all = linkButton({ href: '/devices', label: 'All devices', icon: 'domain.nav.devices', variant: 'ghost' })
    const actions = st.querySelector('.state__actions')
    if (actions) actions.append(all)
    else st.append(h('div', { class: 'state__actions' }, all))
    return st
  }

  /** A sign this device is not the machine its name says (wrong machine enrolled, or enrolled twice). */
  function identityBanner(w) {
    const actions = []
    const host = (device.hostname || '').replace(/\.local$/i, '')
    if (w.code === 'NAME_OS_MISMATCH' && host && can('device.update')) {
      actions.push(button({ label: `Rename to ${host}`, icon: 'action.edit', variant: 'secondary', size: 'sm', onClick: async () => {
        try {
          const r = await api.patch(path, { name: host }, device.etag)
          device = keepSingle(r.data)
          toast(`Renamed to ${host}`, { tone: 'success' })
          paint()
        } catch (err) {
          if (err.status === 412 || err.code === 'PRECONDITION_FAILED') { toast('Someone else changed this device; reloading', { tone: 'warning' }); loadDevice() } else toastError(err)
        }
      } }))
    }
    const twice = w.code === 'DUPLICATE_HOST' || w.code === 'DUPLICATE_SERIAL'
    if (twice && w.other_device_id) {
      actions.push(linkButton({ href: `/devices/${encodeURIComponent(w.other_device_id)}`, label: `Open ${w.other_device_name || 'the other entry'}`, icon: 'domain.nav.devices', size: 'sm' }))
    }
    const title = twice ? 'This machine may be enrolled twice' : 'This may not be the machine its name says'
    return banner('warning', title, w.message, actions.length ? h('div', { class: 'btn-row' }, actions) : null)
  }

  /* ── header + connect ── */

  /** The signed-in user's saved logins for this device: service kind → credential. */
  let myCreds = new Map()
  async function loadMyCreds() {
    if (!can('device.connect')) return
    try {
      const r = await api.get('/api/v1/me/credentials')
      myCreds = new Map((r.data || []).filter(c => c.device_id === id).map(c => [c.service, c]))
    } catch (err) {
      myCreds = new Map() // optional decoration: Connect still works with the device login
    }
  }

  /** The user's terminal access (ADR-0020 §4, admins): the commands on the Services tab; null when not loaded. */
  let myTerminal = null
  async function loadMyTerminal() {
    if (!can('terminal.use')) return
    try {
      myTerminal = (await terminal.get({ signal: ctx.signal })).data
    } catch (err) {
      myTerminal = null // optional: the Services tab then shows no terminal commands
    }
  }

  /** The user's passkeys, only where they can sign in to this device; null when not loaded. */
  let myPasskeys = null
  async function loadMyPasskeys() {
    myPasskeys = null
    if (!can('device.connect') || !mayUsePasskey(device, can)) return
    try {
      myPasskeys = (await api.get('/api/v1/me/passkeys', null, { signal: ctx.signal })).data || []
    } catch (err) {
      if (err?.name === 'AbortError') throw err
      myPasskeys = null // Connect then uses a password, and says so
    }
  }
  const planFor = (kind) => connectPlan({ kind, device, mine: myCreds.get(kind), passkeys: myPasskeys, isAllowed: can })

  /** kind: a service key — ssh, rdp, vnc, or an added service's ID (ADR-0020). */
  function connect(kind, btn, body = planFor(kind).body) {
    return openSession(() => api.post(`${path}/connect`, body), {
      what: `${labelFor(device, kind)} to ${device.name}`, button: btn, askFirst: body.login === 'passkey',
      // RDP with NLA and Mac Screen Sharing need a login up front: ask for it here, then offer Connect.
      onError: (err) => {
        if (err?.code !== 'CREDENTIALS_REQUIRED' || !can('device.connect')) return false
        openCredentialForm({
          deviceId: id, service: kind, serviceName: labelFor(device, kind),
          intro: { title: `${labelFor(device, kind)} needs a login first`, body: err.detail || 'Save the username and password for this machine, then connect.' },
          onSaved: async () => {
            await loadMyCreds(); paint()
            toast('Login saved', { tone: 'success', detail: `Connect to open ${labelFor(device, kind)} with it.`, action: { label: 'Connect', onClick: () => connect(kind) } })
          },
        })
        return true
      },
    })
  }
  /** Services that cannot start without a login (the server refuses them; see missingLogin in Go). */
  const needsLogin = (e) => !myCreds.get(e.key) && !e.has_credential &&
    ((e.kind === 'vnc' && e.local && device.os === 'macos') || (e.kind === 'rdp' && ['', 'any', 'nla', 'nla-ext'].includes(e.options?.security || '')))

  function connectBar() {
    // The primary SSH/RDP/VNC, then approved services added on the device (ADR-0020).
    const entries = connectEntries(device)
    if (!entries.length) return h('div', { class: 'connect connect--empty' }, h('p', { class: 'muted' }, 'No services configured. Add one in the Services tab to connect.'))
    const allowed = can('device.connect')
    return h('div', { class: 'connect', role: 'group', 'aria-label': 'Connect' }, entries.map(e => {
      const offlineWhy = device.status === 'disabled' ? 'The device is disabled'
        : !device.online ? 'The device is offline' : !e.forwarded ? `${e.label} is not being forwarded by the device` : ''
      const reason = !allowed ? 'Your role cannot open sessions' : offlineWhy || (atRisk(device) ? 'The device is at risk' : '')
      const mine = myCreds.get(e.key)
      const plan = planFor(e.key)
      const where = e.extra ? e.target : `port ${e.remote_port}`
      const b = h('button', { type: 'button', class: ['connect__btn', !reason && 'is-ready'], disabled: !!reason, title: reason || `Open ${e.label} in a new tab` },
        h('span', { class: 'connect__icon' }, icon(`domain.service.${e.kind}`, { size: 'lg' })),
        h('span', { class: 'connect__text' },
          h('span', { class: 'connect__label' }, `Connect ${e.label}`),
          h('span', { class: 'connect__sub' }, reason || (plan.login === 'passkey' ? `as ${plan.account}, with your passkey` : mine ? `your login${mine.username ? ` · ${mine.username}` : ''}` : needsLogin(e) ? (device.os === 'macos' && e.kind === 'vnc' && e.local ? 'asks for your macOS login first' : 'asks for a login first') : `${where}${e.username ? ` · ${e.username}` : ''}`))))
      b.addEventListener('click', () => connect(e.key, b))
      const own = allowed ? h('button', { type: 'button', class: 'connect__own', onClick: () => openCredentialForm({
        deviceId: id, service: e.key, serviceName: e.label, existing: mine ? { ...mine, device_name: device.name } : undefined,
        onSaved: async () => { await loadMyCreds(); paint() },
      }) }, icon('domain.object.credential', { size: 'sm' }), mine ? `Using my own login · change` : 'Use my own login') : null
      const other = plan.other && !reason ? h('button', { type: 'button', class: 'connect__own', onClick: (ev) => connect(e.key, ev.currentTarget, connectBody(plan.other)) },
        icon(plan.other === 'passkey' ? 'object.lock' : 'domain.service.ssh', { size: 'sm' }),
        plan.other === 'passkey' ? `Connect as ${plan.account} with my passkey` : 'Connect with a password instead') : null
      // ADR-0015: an admin may connect to a device at risk anyway, with a passkey every time.
      const anyway = allowed && !offlineWhy && atRisk(device) && can('device.posture')
        ? h('button', { type: 'button', class: 'connect__own', onClick: (ev) => connect(e.key, ev.currentTarget, plan.body.login ? { service: plan.body.service, login: plan.body.login, posture_override: true } : { service: plan.body.service, posture_override: true }) },
          icon('status.warning', { size: 'sm' }), 'Connect anyway (passkey)') : null
      return h('div', { class: 'connect__item' }, b, anyway, atRisk(device) ? null : other, own)
    }))
  }

  /* ── security posture (ADR-0015) ── */

  function riskBanner() {
    const since = device.posture?.since ? ['Since ', relTime(device.posture.since), '. '] : []
    const actions = [
      button({ label: 'See why', icon: 'status.info', variant: 'secondary', size: 'sm', onClick: () => { activeTab = 'health'; ctx.setQuery({ tab: 'health' }); paint() } }),
      can('device.posture') ? button({ label: 'Clear…', icon: 'status.success', variant: 'secondary', size: 'sm', onClick: () => openClear() }) : null,
    ].filter(Boolean)
    return h('div', { class: 'banner banner--danger', role: 'alert' }, icon('status.danger'),
      h('div', { class: 'banner__text' }, h('strong', null, 'At risk: new sessions are refused'),
        h('p', null, ...since, 'Its malware protection reported a threat, or an admin marked it. Open sessions were not ended. Tasks still run, so you can check and fix the machine; then an admin clears it.')),
      h('div', { class: 'btn-row' }, actions))
  }

  /** A drawer with one note field that POSTs {note} to posture/<what>. */
  function postureNoteDrawer({ title, intro, what, required, label, done }) {
    const note = field({ id: 'posture.note', label: 'Note', type: 'textarea', maxlength: 500, required, rows: 3 })
    const err = h('div')
    const submit = button({ label, variant: what === 'clear' ? 'primary' : 'danger' })
    const form = h('form', { class: 'form', novalidate: true }, h('p', null, intro), note.el, err)
    const d = drawer({ title, content: form, actions: { primary: submit } })
    const send = async (ev) => {
      ev?.preventDefault()
      replace(err)
      note.setError('')
      const text = note.get().trim()
      if (required && !text) { note.setError('Say why this is safe to clear.'); return }
      submit.disabled = true
      try {
        await api.post(`${path}/posture/${what}`, { note: text })
        d.close()
        toast(done, { tone: 'success' })
        loadDevice()
      } catch (e) {
        if (!applyFieldErrors({ note }, e)) replace(err, formError(e))
      } finally { submit.disabled = false }
    }
    form.addEventListener('submit', send)
    submit.addEventListener('click', send)
  }

  function openClear() {
    postureNoteDrawer({ title: `Clear ${device.name}`, what: 'clear', required: true, label: 'Clear (passkey)', done: 'Cleared: new sessions are allowed again',
      intro: 'New sessions are allowed again, and these findings are acknowledged: the same detection will not put the device at risk again, a new one will. You confirm with your passkey every time.' })
  }

  function openMark() {
    postureNoteDrawer({ title: `Mark ${device.name} at risk`, what: 'quarantine', required: false, label: 'Mark at risk', done: 'Marked at risk: new sessions are refused',
      intro: 'New sessions to this device are refused until an admin clears it. Open sessions are not ended, and tasks still run.' })
  }

  /** The Posture card on the Health tab: state, findings, latest report, history. */
  function postureCards(rep) {
    const st = postureState(rep.state)
    const admin = can('device.posture')
    const check = can('tasks.run') && device.task_effective && device.task_effective !== 'off'
      ? button({ label: 'Check now', icon: 'action.refresh', size: 'sm', variant: 'secondary',
        onClick: () => openRunDialog({ task: 'security.posture', deviceIds: [device.id], onSaved: () => toast('Checking security posture', { tone: 'success', detail: 'Reload this tab in a few minutes.' }) }) })
      : null
    const act = admin ? (rep.at_risk
      ? button({ label: 'Clear…', icon: 'status.success', size: 'sm', variant: 'primary', onClick: openClear })
      : button({ label: 'Mark at risk…', icon: 'status.warning', size: 'sm', variant: 'secondary', onClick: openMark })) : null
    const rows = [
      ['State', h('span', null, badge(st.label, st.tone, st.icon), rep.at_risk && rep.since ? [' since ', exactTime(rep.since)] : null), fieldHelp('device.posture_state')],
      ['Last check', exactTime(rep.checked_at), fieldHelp('device.posture_checked')],
    ]
    if (rep.cleared_at) rows.push(['Last cleared', exactTime(rep.cleared_at)])
    const findings = rep.findings || []
    const head = h('section', { class: 'card', 'aria-labelledby': 'posture-h' },
      h('div', { class: 'card__head' }, h('h2', { id: 'posture-h', class: 'card__title' }, 'Security posture'), h('div', { class: 'btn-row' }, check, act)),
      kv(rows),
      findings.length ? h('div', null, h('h3', { class: 'field__label' }, rep.at_risk ? 'Why it is at risk' : 'Findings'),
        h('ul', { class: 'health-issues', 'aria-label': 'Posture findings' }, findings.map(f => h('li', { class: 'health-issue health-issue--critical' }, findingText(f))))) : null)
    const facts = reportRows(rep.latest, device.os)
    const latest = h('section', { class: 'card', 'aria-labelledby': 'posture-facts-h' },
      h('h2', { id: 'posture-facts-h', class: 'card__title' }, 'Latest posture report'),
      facts.length ? kv(facts) : emptyState('device.posture'))
    const hist = rep.history || []
    const history = hist.length > 1 ? h('section', { class: 'card', 'aria-labelledby': 'posture-hist-h' },
      h('h2', { id: 'posture-hist-h', class: 'card__title' }, `Posture history (${hist.length} of the last 10)`),
      h('ol', { class: 'health-history', 'aria-label': 'Posture reports, newest first' }, hist.map(x => h('li', null,
        relTime(x.collected_at), h('span', { class: 'muted' }, ' · '), reportSummary(x))))) : null
    return h('div', { class: 'health__cards' }, head, rep.at_risk && can('session.read') ? openSessionsCard() : null, latest, history)
  }

  /** At risk (ADR-0015 decision 3): open sessions are not ended; list them here with End. */
  function openSessionsCard() {
    const box = h('div')
    const card = h('section', { class: 'card', 'aria-labelledby': 'posture-sess-h' },
      h('h2', { id: 'posture-sess-h', class: 'card__title' }, 'Open sessions'),
      h('p', { class: 'muted' }, 'A quarantine does not end sessions that were already open. End any you do not trust.'), box)
    const refresh = () => load(box, {
      load: () => api.get('/api/v1/sessions', { device_id: device.id, active: true, page_size: 50 }, { signal: ctx.signal }).then(r => r.data || []),
      isEmpty: (list) => !list.length, emptyKey: 'device.posture_sessions',
      render: (list) => h('ul', { class: 'health-issues', 'aria-label': 'Open sessions' }, list.map(s => h('li', { class: 'health-issue' },
        h('div', { class: 'health-issue__head' }, h('strong', null, `${s.service_name || serviceLabel(s.service)} · ${s.user_email || 'unattributed'}`), h('span', { class: 'muted' }, ' started ', relTime(s.started_at))),
        s.can_terminate ? button({ label: 'End', icon: 'domain.action.disable', variant: 'danger', size: 'sm', onClick: async () => {
          if (!await confirmDialog({ title: `End ${s.user_email || 'this'} session?`, body: `This ends the ${s.service_name || serviceLabel(s.service)} session on ${device.name} now, for everyone joined to it. It is recorded in the audit log.`, confirmLabel: 'End session', tone: 'danger' })) return
          try {
            await api.post(`/api/v1/sessions/${encodeURIComponent(s.id)}/terminate`)
            toast('Session ended', { tone: 'success' })
            refresh()
          } catch (err) { toastError(err) }
        } }) : null))),
    })
    refresh()
    return card
  }

  function paint() {
    unmount(root)
    ctx.setTitle(device.name) // every repaint, so a rename updates the browser tab too
    const group = gmap.get(device.group_id)
    const p = page({
      title: device.name,
      helpKey: 'device',
      back: { href: '/devices', label: 'Devices' },
      lead: h('span', { class: `device-tile device-tile--${device.online ? 'online' : 'offline'}`, 'aria-hidden': 'true' }, icon(`domain.os.${['linux', 'macos', 'windows'].includes(device.os) ? device.os : 'unknown'}`, { size: 'lg' })),
      subtitle: h('span', { class: 'device-sub' }, presence(device), device.hostname ? h('span', { class: 'mono' }, device.hostname) : null,
        h('span', null, osLabel(device.os), device.os_version ? ` ${device.os_version}` : ''), groupPill(group),
        device.online && device.connected_since ? h('span', { class: 'muted' }, 'connected ', relTime(device.connected_since)) : (!device.online ? h('span', { class: 'muted' }, 'last seen ', relTime(device.last_seen_at)) : null),
        device.connection_code ? h('span', null, 'Connection code ', h('strong', { class: 'mono' }, device.connection_code)) : null),
      actions: [iconButton({ icon: 'action.refresh', label: 'Refresh device', onClick: loadDevice })],
    })
    if (device.status === 'disabled') append(p.body, banner('warning', 'This device is disabled', 'Its tunnel is closed and new logins are refused. Enable it in the danger zone below the Overview tab.'))
    else if (device.status === 'pending') append(p.body, banner('info', 'Waiting for the first connection', 'The device has redeemed its code but has not opened its tunnel yet. Check its client logs if this takes more than a minute.'))
    else if (!device.online && device.transport === 'ssh-attended') append(p.body, banner('info', 'This one-time session has ended',
      'Nothing was installed on the machine, so it cannot reconnect by itself. For another session, create a new one-time code. You can delete this entry.',
      can('enrollment.create') ? linkButton({ href: `/enroll?name=${encodeURIComponent(device.name)}`, label: 'Add a new code', icon: 'domain.nav.enroll', size: 'sm' }) : null))
    else if (!device.online && device.transport === 'ssh-manual') append(p.body, banner('info', 'This device is not connected',
      'Its tunnel was typed by hand, so it reconnects only when someone at the machine runs the reconnect command it showed when it joined (or a new enrollment command).',
      can('enrollment.create') ? linkButton({ href: `/enroll?name=${encodeURIComponent(device.name)}`, label: 'Get a new command', icon: 'domain.nav.enroll', size: 'sm' }) : null))
    else if (!device.online) append(p.body, banner('info', 'This device is not connected',
      'If the machine is on, RemoteHound may have been removed from it or reinstalled. Register it again: create a code and run the command it shows on the machine. That adds a new entry: move your saved logins there (its page offers it), then delete this one.',
      can('enrollment.create') ? linkButton({ href: `/enroll?name=${encodeURIComponent(device.name)}`, label: 'Get the install command', icon: 'domain.nav.enroll', size: 'sm' }) : null))
    for (const w of device.identity_warnings || []) append(p.body, identityBanner(w))
    append(p.body, ...loginMoveBanners(device, loginMoves, loadDevice))
    if (atRisk(device)) append(p.body, riskBanner())
    append(p.body, connectBar())
    const t = tabs({
      label: 'Device sections',
      active: activeTab,
      onChange: (tid) => { activeTab = tid; ctx.setQuery(tid === 'overview' ? {} : tid === 'connections' && range ? { tab: tid, range } : { tab: tid }) },
      tabs: [
        { id: 'overview', label: 'Overview', icon: 'status.info', render: overviewTab },
        { id: 'health', label: 'Health', icon: 'status.success', render: healthTab },
        { id: 'connections', label: 'Connections', icon: 'domain.object.clock', render: (panel) => connectionsTab(panel, { device, range, signal: ctx.signal,
          onRange: (v) => { range = v; ctx.setQuery({ tab: 'connections', range: v }) } }) },
        { id: 'services', label: 'Services', icon: 'domain.object.tunnel', render: servicesTab },
        can('session.read') ? { id: 'sessions', label: 'Sessions', icon: 'domain.nav.sessions', render: sessionsTab } : null,
        { id: 'logs', label: 'Client logs', icon: 'domain.nav.logs', render: logsTab },
        can('firewall.read') ? { id: 'firewall', label: 'Firewall', icon: 'object.lock', render: firewallTab } : null,
        can('tasks.read') ? { id: 'tasks', label: 'Tasks', icon: 'domain.action.run', render: tasksTab } : null,
        { id: 'diagnostics', label: 'Diagnostics', icon: 'domain.action.probe', render: diagnosticsTab },
      ].filter(Boolean),
    })
    append(p.body, t.el)
    replace(root, ...p.el.childNodes)
    root.querySelector('.page__title')?.focus({ preventScroll: true })
  }

  /* ── overview tab ── */

  function overviewTab(panel) {
    const facts = h('section', { class: 'card', 'aria-labelledby': 'facts-h' },
      h('h2', { id: 'facts-h', class: 'card__title' }, 'Facts'),
      kv([
        ['Device ID', h('span', { class: 'mono copyable' }, device.id, copyButton(device.id, { compact: true, variant: 'ghost', label: 'Copy device ID' }))],
        ['Status', badge(device.status, device.status === 'active' ? 'success' : device.status === 'pending' ? 'warning' : 'neutral')],
        ['Hostname', device.hostname ? h('span', { class: 'mono' }, device.hostname) : null],
        ['Operating system', h('span', null, osIcon(device.os, { withText: true }), device.os_version ? ` ${device.os_version}` : '',
          osSupport(device) ? [' ', badge(osSupport(device).label, 'warning', 'status.warning')] : null), osSupport(device) ? fieldHelp('device.os_support') : undefined],
        device.product ? ['Product', device.product, fieldHelp('device.product')] : null,
        device.model ? ['Model', h('span', { class: 'mono' }, device.model)] : null,
        device.serial ? ['Serial number', h('span', { class: 'mono copyable' }, device.serial, copyButton(device.serial, { compact: true, variant: 'ghost', label: 'Copy serial number' })), fieldHelp('device.serial')] : null,
        device.console_user ? ['Signed in at the screen (last connect)', h('span', { class: 'mono' }, device.console_user), fieldHelp('device.console_user')] : null,
        ['Transport', device.transport, fieldHelp('device.transport')],
        ['Connection code', device.connection_code ? h('strong', { class: 'mono' }, device.connection_code) : null, fieldHelp('device.connection_code')],
        ['Key fingerprint', device.key_fingerprint ? h('span', { class: 'mono wrap' }, device.key_fingerprint) : null, fieldHelp('device.key_fingerprint')],
        ['Last IP', device.last_ip ? h('span', { class: 'mono' }, device.last_ip) : null],
        ['Last seen', device.online ? h('span', { class: 'live-text' }, 'Now') : exactTime(device.last_seen_at)],
        ['Connected since', device.connected_since ? exactTime(device.connected_since) : null],
        ['Install type', h('span', { class: 'cell-stack' }, installScope(device, { long: true }),
          device.install_scope === 'user' && can('enrollment.create')
            ? h('a', { href: `/enroll?name=${encodeURIComponent(device.name)}` }, 'Make it permanent') : null), fieldHelp('device.install_scope')],
        ['Client version', device.client_version ? h('span', { class: 'mono' }, device.client_version) : null],
        ['Enrolled', exactTime(device.created_at)],
        device.provisioning_label ? ['Enrolled with', `Enrolled with provisioning code “${device.provisioning_label}”`, fieldHelp('device.provisioning')] : null,
        ['Updated', exactTime(device.updated_at)],
      ]))
    // Country rules (ADR-0014): it got in from a blocked country (an exemption, or monitor mode).
    if (device.geo_country) {
      append(panel, banner('warning', 'Connected from a blocked country',
        `This device last connected from ${countryName(device.geo_country)}, which is on the blocked list. It got in through an allowlist entry, a knock or Monitor mode. Travel is common; check it if the place is unexpected.`))
    }
    append(panel, h('div', { class: 'split' }, facts, editCard()), alertsCard(device),
      passkeyCard(device, { passkeys: myPasskeys, onSaved: async (d) => { device = d; await loadMyPasskeys(); paint() } }), installCard(), reinstallCard(device), seenCard(), dangerZone())
  }

  /** Where the device enrolled and connected from (newest first); a new one raises an alert. */
  function seenCard() {
    const g = grid({
      label: `Addresses ${device.name} was seen from`,
      helpScreen: 'device',
      emptyKey: 'device.seen_addrs',
      initialSort: { id: 'last_seen', dir: 'desc' },
      load: async () => ({ data: seenRows(device) }),
      columns: [
        { id: 'addr', label: 'Address', primary: true, render: (s) => h('span', { class: 'mono' }, s.addr) },
        { id: 'first_seen', label: 'First seen', render: (s) => relTime(s.first_seen) },
        { id: 'last_seen', label: 'Last seen', render: (s) => relTime(s.last_seen) },
        { id: 'connects', label: 'Connections', align: 'end', value: (s) => s.connects },
        { id: 'seen_note', label: 'Note', value: (s) => seenNote(s, device) },
      ],
    })
    return h('section', { class: 'card', 'aria-labelledby': 'seen-h' },
      h('h2', { id: 'seen-h', class: 'card__title' }, 'Seen from'),
      h('p', { class: 'muted' }, fieldHelp('device.seen_addrs')),
      g.el)
  }

  // A typed (ssh-manual) Mac or Linux device can be made permanent over SSH: no HTTPS needed,
  // so it also works on Macs too old for the install script (OS X 10.9 / 10.10).
  function installCard() {
    if (!device.install_command) return null
    return h('section', { class: 'card', 'aria-labelledby': 'install-h' },
      h('h2', { id: 'install-h', class: 'card__title' }, 'Keep it connected after a restart'),
      h('p', { class: 'muted' }, fieldHelp('device.install_command')),
      codeBlock(device.install_command, { label: 'Copy install command' }))
  }

  function editCard() {
    const editable = can('device.update')
    const f = {
      name: field({ id: 'device.name', label: 'Name', value: device.name, required: true, maxlength: 64, disabled: !editable }),
      group_id: field({ id: 'device.group_id', label: 'Group', type: 'select', options: [{ value: '', label: 'No group' }], value: device.group_id || '', disabled: !editable }),
      tags: field({ id: 'device.tags', label: 'Tags', value: (device.tags || []).join(', '), placeholder: 'kiosk, floor-2', disabled: !editable }),
      notes: field({ id: 'device.notes', label: 'Notes', type: 'textarea', value: device.notes || '', maxlength: 2000, rows: 4, disabled: !editable }),
    }
    groups().then(list => {
      for (const g of list) f.group_id.input.append(h('option', { value: g.id }, g.name))
      f.group_id.set(device.group_id || '')
    }).catch((err) => f.group_id.setError(optionsUnavailable('Groups', err, 'the current group is kept')))
    const msg = h('div', { class: 'form__msg' })
    const form = h('form', { class: 'form card', 'aria-labelledby': 'edit-h', novalidate: true },
      h('h2', { id: 'edit-h', class: 'card__title' }, 'Details'),
      msg, f.name.el, f.group_id.el, f.tags.el, f.notes.el,
      editable ? h('div', { class: 'form__actions' }, button({ label: 'Save changes', icon: 'action.save', variant: 'primary', type: 'submit' })) : h('p', { class: 'muted' }, 'Your role can view this device but not edit it.'))
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault()
      replace(msg)
      const name = f.name.get().trim()
      if (!name) { f.name.setError('Enter a name (up to 64 characters).'); f.name.input.focus(); return }
      const tags = f.tags.get().split(',').map(s => s.trim()).filter(Boolean)
      if (tags.length > 20 || tags.some(t => t.length > 32)) { f.tags.setError('Up to 20 tags, each up to 32 characters.'); return }
      const patch = {}
      if (name !== device.name) patch.name = name
      if ((f.group_id.get() || '') !== (device.group_id || '')) patch.group_id = f.group_id.get()
      if (f.notes.get() !== (device.notes || '')) patch.notes = f.notes.get()
      if (tags.join(',') !== (device.tags || []).join(',')) patch.tags = tags
      if (!Object.keys(patch).length) { toast('Nothing to save', { tone: 'info', timeout: 2000 }); return }
      const submit = form.querySelector('button[type=submit]')
      submit.disabled = true
      try {
        const r = await api.patch(path, patch, device.etag)
        device = keepSingle(r.data)
        toast('Device saved', { tone: 'success' })
        paint()
      } catch (err) {
        if (err.status === 412 || err.code === 'PRECONDITION_FAILED') {
          replace(msg, banner('warning', 'Someone else changed this device', 'Your edits were not saved. Reload to see the latest version, then make your change again.',
            button({ label: 'Reload', icon: 'action.refresh', variant: 'secondary', onClick: loadDevice })))
        } else if (!applyFieldErrors(f, err)) replace(msg, formError(err))
      } finally { submit.disabled = false }
    })
    return form
  }

  function dangerZone() {
    const items = []
    if (can('device.update')) {
      const disabled = device.status === 'disabled'
      items.push(h('div', { class: 'danger__item' },
        h('div', null, h('h3', { class: 'danger__title' }, disabled ? 'Enable this device' : 'Disable this device'),
          h('p', { class: 'muted' }, fieldHelp(disabled ? 'device.enable' : 'device.disable'))),
        button({
          label: disabled ? 'Enable' : 'Disable', icon: 'domain.action.disable', variant: disabled ? 'secondary' : 'danger',
          onClick: async () => {
            if (!disabled && !(await confirmDialog({ title: `Disable ${device.name}?`, body: 'The tunnel closes now, active sessions end, and the device cannot reconnect until you enable it again.', confirmLabel: 'Disable', tone: 'danger' }))) return
            try {
              const r = await api.post(`${path}/${disabled ? 'enable' : 'disable'}`)
              device = keepSingle(r.data) || { ...device, status: disabled ? 'active' : 'disabled' }
              toast(disabled ? 'Device enabled' : 'Device disabled', { tone: 'success' })
              paint()
            } catch (err) { toastError(err) }
          },
        })))
    }
    if (can('device.delete')) {
      items.push(h('div', { class: 'danger__item' },
        h('div', null, h('h3', { class: 'danger__title' }, 'Delete this device'), h('p', { class: 'muted' }, fieldHelp('device.delete'))),
        button({
          label: 'Delete', icon: 'action.delete', variant: 'danger',
          onClick: async () => {
            const ok = await confirmDialog({ title: `Delete ${device.name}?`, body: 'Its key is revoked, its tunnel closes and its history stays in the audit log. Logins saved for it are deleted too, everyone’s; to keep them after enrolling the machine again, move them on the new entry’s page first. The person at the device must enroll again to come back.', confirmLabel: 'Delete device', tone: 'danger', typed: device.name })
            if (!ok) return
            try {
              await api.del(path)
              toast(`${device.name} deleted`, { tone: 'success' })
              ctx.navigate('/devices')
            } catch (err) { toastError(err) }
          },
        })))
    }
    return items.length ? h('section', { class: 'danger', 'aria-labelledby': 'dz-h' }, h('h2', { id: 'dz-h', class: 'card__title' }, 'Danger zone'), items) : null
  }

  /* ── services tab ── */

  function servicesTab(panel) {
    const svcs = device.services || []
    const missing = KINDS.filter(k => !svcs.some(s => s.kind === k))
    const editable = can('device.update')
    publicLinks.paint(device)
    append(panel, 
      h('div', { class: 'section-head' },
        h('p', { class: 'muted' }, 'Services are the remote-access ports on the device that the tunnel forwards. Credentials are sealed on the server and never shown again.'),
        editable && missing.length ? h('div', { class: 'btn-row' }, missing.map(k => button({ label: `Add ${serviceLabel(k)}`, icon: 'action.add', variant: 'secondary', onClick: () => serviceForm(k, null) }))) : null),
      svcs.length ? h('ul', { class: 'svc-list', role: 'list' }, svcs.map(s => h('li', { class: 'svc card' },
        h('div', { class: 'svc__head' },
          h('span', { class: `svc__icon ${s.forwarded ? 'is-live' : ''}`, 'aria-hidden': 'true' }, icon(`domain.service.${s.kind}`, { size: 'lg' })),
          h('div', null, h('h3', { class: 'svc__title' }, serviceLabel(s.kind)),
            s.forwarded ? badge('Forwarded', 'success', 'domain.presence.online') : badge('Not forwarded', 'neutral', 'domain.presence.offline')),
          editable ? h('div', { class: 'svc__actions' },
            iconButton({ icon: 'action.edit', label: `Edit ${serviceLabel(s.kind)}`, onClick: () => serviceForm(s.kind, s) }),
            iconButton({ icon: 'action.delete', label: `Delete ${serviceLabel(s.kind)}`, onClick: () => removeService(s) })) : null),
        kv([
          ['Port on device', h('span', { class: 'mono' }, String(s.remote_port)), fieldHelp('device.remote_port')],
          ['Tunnel port', s.internal_port ? h('span', { class: 'mono' }, String(s.internal_port)) : 'Assigned on first connect', fieldHelp('device.internal_port')],
          ['Username', s.username ? h('span', { class: 'mono' }, s.username) : null],
          ['Password', s.has_credential ? badge('Stored', 'info', 'object.lock') : h('span', { class: 'muted' }, 'Asked at connect')],
          ['Options', Object.keys(s.options || {}).length ? h('span', { class: 'chips' }, Object.entries(s.options).map(([k, v]) => h('span', { class: 'chip' }, `${k}: ${v}`))) : null],
          ...(s.kind === 'rdp' && s.certificate ? certRows(s) : []),
        ]))))
        : emptyState('device.services', { action: editable ? button({ label: 'Add SSH', icon: 'action.add', variant: 'primary', onClick: () => serviceForm('ssh', null) }) : null }),
      extraServicesSection(device, { options: SERVICE_OPTIONS, publicLinks, onChanged: (d) => { device = keepSingle(d) || device; activeTab = 'services'; paint() } }),
      publicLinks.section(),
      terminalSection(device, myTerminal, { accountFor: (key) => myCreds.get(key)?.username || '' }))
  }

  /** RDP certificate rows: how it is checked, the pin, and (admins) the button to change them. */
  function certRows(s) {
    const c = s.certificate
    const sum = certSummary(c)
    return [
      ['Certificate', h('span', null, badge(sum.label, sum.tone, sum.tone === 'success' ? 'object.lock' : null), ' ', h('span', { class: 'muted' }, sum.detail),
        can('device.certificates') ? h('span', null, ' ', button({ label: 'Change…', icon: 'action.edit', variant: 'secondary', size: 'sm', onClick: () => certForm(s) })) : null),
        fieldHelp('device.rdp_certificate')],
      ['Pinned fingerprint', c.fingerprint ? h('span', { class: 'mono' }, c.fingerprint) : h('span', { class: 'muted' }, 'None pinned'), fieldHelp('device.rdp_cert_fingerprint')],
    ]
  }

  function certForm(s) {
    const c = s.certificate
    const f = {
      mode: field({ id: 'device.rdp_cert_mode', label: 'Certificate checking', type: 'select', value: c.mode, options: CERT_MODES.map(m => m.value === 'inherit' ? { ...m, label: `${m.label} (${c.server})` } : m) }),
      fingerprint: field({ id: 'device.rdp_cert_fingerprint', label: 'Pinned SHA-256 fingerprint', value: c.fingerprint || '', maxlength: 120, mono: true, autocomplete: 'off', placeholder: 'AB:CD:… or AB-CD-… (32 pairs) or 64 hex digits' }),
    }
    const msg = h('div', { class: 'form__msg' })
    const form = h('form', { class: 'form', novalidate: true, id: 'cert-form' }, msg, f.mode.el, f.fingerprint.el,
      h('p', { class: 'muted' }, 'Read it on the Windows machine itself (see Help), never from the connection you want to protect. Saving asks for your passkey.'))
    const save = button({ label: 'Save', icon: 'action.save', variant: 'primary', type: 'submit' })
    save.setAttribute('form', 'cert-form')
    const clear = c.fingerprint ? button({ label: 'Clear pin', icon: 'action.delete', variant: 'ghost', onClick: () => { f.fingerprint.set(''); form.requestSubmit() } }) : null
    const d = drawer({ title: `RDP certificate of ${device.name}`, content: form,
      actions: { secondary: [clear], primary: save } })
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault()
      replace(msg)
      const raw = f.fingerprint.get().trim()
      const fp = raw ? normalizeFingerprint(raw) : ''
      if (fp === null) { f.fingerprint.setError('Paste the SHA-256 fingerprint: 64 hex digits, or 32 pairs separated by : or -.'); f.fingerprint.input.focus(); return }
      f.fingerprint.setError('')
      const mode = f.mode.get()
      const effective = mode === 'inherit' ? c.server : mode
      if (effective === 'verify' && !fp) {
        const ok = await confirmDialog({ title: 'Verify without a pinned fingerprint?', body: 'Only a CA-valid certificate will be accepted. Windows RDP certificates are self-signed, so connections to this machine will most likely fail until you pin its fingerprint.', confirmLabel: 'Save anyway', tone: 'danger' })
        if (!ok) return
      }
      save.disabled = true
      save.setAttribute('aria-busy', 'true')
      try {
        const r = await api.put(`${path}/services/rdp/certificate`, { mode, fingerprint: fp })
        device = keepSingle(r.data)
        d.close()
        toast(fp ? 'Certificate pinned' : 'Certificate checking saved', { tone: 'success', detail: 'Applies to the next connection.' })
        activeTab = 'services'
        paint()
      } catch (err) {
        if (!applyFieldErrors(f, err)) replace(msg, formError(err))
      } finally { save.disabled = false; save.removeAttribute('aria-busy') }
    })
  }

  function serviceForm(kind, svc) {
    const isNew = !svc
    const kindField = field({ id: 'device.service_kind', label: 'Protocol', type: 'select', value: kind, options: KINDS.filter(k => !isNew ? k === kind : !(device.services || []).some(s => s.kind === k)).map(k => ({ value: k, label: serviceLabel(k) })), disabled: !isNew })
    const f = {
      remote_port: field({ id: 'device.remote_port', label: 'Port on the device', type: 'number', min: 1, max: 65535, value: svc?.remote_port ?? DEFAULT_PORTS[kind], required: true, mono: true }),
      username: field({ id: 'device.username', label: 'Username', value: svc?.username || '', maxlength: 128, autocomplete: 'off' }),
      password: field({ id: 'device.password', label: 'Password', type: 'password', maxlength: 512, placeholder: svc?.has_credential ? 'Stored — leave empty to keep' : 'Optional' }),
    }
    const clearPw = svc?.has_credential ? field({ id: 'device.clear_password', label: 'Delete the stored password', type: 'checkbox', value: false }) : null
    const optWrap = h('fieldset', { class: 'fieldset' }, h('legend', { class: 'field__label' }, 'Options'))
    const optFields = {}
    const paintOptions = () => {
      const k = kindField.get()
      replace(optWrap, h('legend', { class: 'field__label' }, 'Options'))
      for (const [name, spec] of Object.entries(SERVICE_OPTIONS)) {
        if (!spec.kinds.includes(k)) { delete optFields[name]; continue }
        const cur = svc?.options?.[name]
        optFields[name] = spec.type === 'checkbox'
          ? field({ id: `device.option_${name.replace(/-/g, '_')}`, label: spec.label, type: 'checkbox', value: cur === 'true' })
          : field({ id: `device.option_${name.replace(/-/g, '_')}`, label: spec.label, type: 'select', value: cur || '', options: [{ value: '', label: 'Default' }, ...spec.choices.map(c => ({ value: c, label: c }))] })
        optWrap.append(optFields[name].el)
      }
    }
    paintOptions()
    kindField.input.addEventListener('change', () => { f.remote_port.set(DEFAULT_PORTS[kindField.get()]); paintOptions() })
    const msg = h('div', { class: 'form__msg' })
    const form = h('form', { class: 'form', novalidate: true, id: 'svc-form' }, msg, kindField.el, f.remote_port.el, f.username.el, f.password.el, clearPw?.el || null, optWrap)
    const save = button({ label: isNew ? 'Add service' : 'Save service', icon: 'action.save', variant: 'primary', type: 'submit' })
    save.setAttribute('form', 'svc-form')
    const d = drawer({ title: isNew ? 'Add a service' : `Edit ${serviceLabel(kind)}`, content: form,
      actions: { primary: save } })
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault()
      replace(msg)
      const port = f.remote_port.get()
      if (!Number.isInteger(port) || port < 1 || port > 65535) { f.remote_port.setError('Enter a port between 1 and 65535.'); f.remote_port.input.focus(); return }
      f.remote_port.setError('')
      const body = { remote_port: port, username: f.username.get().trim() }
      const pw = f.password.get()
      if (clearPw?.get()) body.password = ''
      else if (pw) body.password = pw
      const options = {}
      for (const [name, fl] of Object.entries(optFields)) {
        const v = fl.get()
        if (SERVICE_OPTIONS[name].type === 'checkbox') { if (v) options[name] = 'true' } else if (v) options[name] = v
      }
      body.options = options
      save.disabled = true
      try {
        const r = await api.put(`${path}/services/${kindField.get()}`, body)
        device = keepSingle(r.data)
        f.password.set('')
        d.close()
        toast(isNew ? `${serviceLabel(kindField.get())} added` : `${serviceLabel(kindField.get())} saved`, { tone: 'success', detail: isNew ? 'The device picks up new services on its next reconnect.' : '' })
        activeTab = 'services'
        paint()
      } catch (err) {
        if (!applyFieldErrors(f, err)) replace(msg, formError(err))
      } finally { save.disabled = false }
    })
  }

  async function removeService(s) {
    const ok = await confirmDialog({ title: `Delete ${serviceLabel(s.kind)} on ${device.name}?`, body: 'Sessions using it end and the stored credential is deleted. You can add it again later.', confirmLabel: 'Delete service', tone: 'danger' })
    if (!ok) return
    try {
      const r = await api.del(`${path}/services/${s.kind}`)
      device = keepSingle(r.data) || { ...device, services: device.services.filter(x => x.kind !== s.kind) }
      toast(`${serviceLabel(s.kind)} deleted`, { tone: 'success' })
      activeTab = 'services'
      paint()
    } catch (err) { toastError(err) }
  }

  /* ── sessions tab ── */

  function sessionsTab(panel) {
    const g = grid({
      label: `Sessions on ${device.name}`,
      helpScreen: 'sessions',
      emptyKey: 'device.sessions',
      exportName: `sessions-${device.name}`,
      initialSort: { id: 'started_at', dir: 'desc' },
      load: ({ pageToken, signal }) => api.get('/api/v1/sessions', { device_id: device.id, page_size: 50, page_token: pageToken }, { signal }),
      columns: [
        { id: 'service', label: 'Service', value: (s) => serviceLabel(s.service), render: (s) => h('span', { class: 'os' }, icon(`domain.service.${KINDS.includes(s.service) ? s.service : 'ssh'}`, { size: 'sm' }), serviceLabel(s.service)) },
        { id: 'user_email', label: 'User' },
        { id: 'started_at', label: 'Started', render: (s) => relTime(s.started_at) },
        { id: 'duration', label: 'Duration', value: (s) => between(s.started_at, s.ended_at), render: (s) => (s.active ? badge('Live', 'success') : duration(between(s.started_at, s.ended_at))) },
        { id: 'bytes', label: 'Traffic', align: 'end', value: (s) => (s.bytes_in || 0) + (s.bytes_out || 0), render: (s) => `${bytes(s.bytes_in)} in · ${bytes(s.bytes_out)} out` },
      ],
    })
    append(panel, g.el)
  }

  /* ── firewall tab (ADR-0006): this device's allowlist entries ── */

  function firewallTab(panel) {
    const writable = can('firewall.write')
    let profiles = []
    const intro = h('div')
    const g = grid({
      label: `Firewall entries for ${device.name}`,
      helpScreen: 'firewall',
      emptyKey: 'device.firewall',
      initialSort: { id: 'label', dir: 'asc' },
      onRowClick: writable ? (e) => openEntryForm({ entry: e, profiles, onSaved: () => g.reload() }) : null,
      load: ({ signal }) => api.get('/api/v1/firewall/entries', { device_id: device.id }, { signal }),
      columns: [
        { id: 'label', label: 'Name', primary: true },
        { id: 'cidr', label: 'Address', render: (e) => h('span', { class: 'mono' }, e.cidr) },
        { id: 'profiles', label: 'Ports', value: (e) => e.profiles.join(', ') },
        { id: 'state', label: 'State', render: (e) => badge(e.state, stateTone(e.state)) },
        { id: 'expires_at', label: 'Expires', render: (e) => e.expires_at ? relTime(e.expires_at) : 'Never' },
        writable ? { id: 'actions', label: 'Actions', sortable: false, exportable: false, help: false, render: (e) => h('span', { class: 'btn-row btn-row--tight' },
          iconButton({ icon: 'action.edit', label: `Edit ${e.label}`, size: 'sm', onClick: () => openEntryForm({ entry: e, profiles, onSaved: () => g.reload() }) }),
          iconButton({ icon: 'action.delete', label: `Remove ${e.label}`, size: 'sm', onClick: () => deleteEntry(e, () => g.reload()) })) } : null,
      ].filter(Boolean),
    })
    append(panel, intro, g.el)
    api.get('/api/v1/firewall', null, { signal: ctx.signal }).then(r => {
      const st = r.data
      profiles = (st.profiles || []).map(x => x.name)
      if (!st.configured) { replace(intro, banner('info', 'The host firewall is not set up', 'Entries here take effect once an admin enables the rh-firewall helper.')); return }
      const add = (cidr) => openEntryForm({ profiles, deviceId: device.id, deviceName: device.name, prefillCidr: cidr, prefillLabel: device.name, onSaved: () => g.reload() })
      replace(intro, h('div', { class: 'btn-row' },
        device.last_ip ? h('span', null, 'Last connected from ', h('span', { class: 'mono' }, device.last_ip)) : null,
        writable && device.last_ip ? button({ label: `Allow ${device.last_ip}`, icon: 'action.add', variant: 'primary', size: 'sm', onClick: () => add(device.last_ip) }) : null,
        writable ? button({ label: 'Allow another address', icon: 'action.add', size: 'sm', onClick: () => add('') }) : null,
        writable && st.knocking ? button({ label: 'Add knock command', icon: 'object.lock', size: 'sm', onClick: () => openKnockForm({ profiles, deviceId: device.id, deviceName: device.name, onSaved: () => g.reload() }) }) : null))
    }).catch(err => { if (err?.name !== 'AbortError') replace(intro, formError(err)) })
  }

  /* ── health tab (ADR-0010): rules, fixes, inventory facts, history ── */

  function healthTab(panel) {
    const posture = h('div', { class: 'posture' })
    const region = h('div', { class: 'health' })
    const scan = can('device.scan') ? h('div', { class: 'scan' }) : null
    append(panel, posture, scan, region)
    if (scan) scanSection(scan, device, ctx.signal)
    load(posture, {
      load: () => api.get(`${path}/posture`, null, { signal: ctx.signal }).then(r => r.data),
      render: (rep) => postureCards(rep),
    })
    const reload = () => load(region, {
      load: () => api.get(`${path}/health`, null, { signal: ctx.signal }).then(r => r.data),
      render: paintHealth,
    })
    reload()

    function issueRow(is) {
      const lv = healthLevel(is.level)
      const fx = is.fix_task
      let action = null
      if (fx && can('tasks.run')) {
        action = fx.available
          ? button({ label: 'Run task…', icon: 'domain.action.run', size: 'sm', variant: 'secondary',
            onClick: () => openRunDialog({ ...fixRunOptions(fx, device.id), onSaved: () => toast('Task started; the health updates after the next inventory', { tone: 'success' }) }) })
          : h('p', { class: 'muted health-issue__why' }, `A task can fix this, but not on this device now: ${fx.why}`)
      }
      const mute = can('device.update') && !/^(posture|scan)_/.test(String(is.rule))
        ? button({ label: 'Mute', icon: 'domain.action.mute', size: 'sm', variant: 'ghost',
          onClick: async () => {
            if (!(await confirmDialog({ title: `Mute “${is.title}” on ${device.name}?`, body: 'It stops counting toward this device’s health and the health mails for 90 days. It shows again after that, or sooner if it gets worse, and anyone who can edit the device can unmute it.', confirmLabel: 'Mute' }))) return
            try {
              await api.post(`${path}/health/mutes`, { rule: is.rule })
              toast('Finding muted', { tone: 'success' })
              reload()
            } catch (err) { toastError(err) }
          } })
        : null
      return h('li', { class: `health-issue health-issue--${is.level}` },
        h('div', { class: 'health-issue__head' }, badge(lv.label, lv.tone, lv.icon), h('strong', { class: 'health-issue__title' }, is.title)),
        h('p', { class: 'health-issue__reason' }, is.reason),
        h('p', { class: 'health-issue__fix' }, h('span', { class: 'muted' }, 'Fix: '), is.fix),
        action || mute ? h('div', { class: 'btn-row' }, action, mute) : null)
    }

    function mutedRow(m) {
      const lv = healthLevel(m.level)
      const unmute = can('device.update')
        ? button({ label: 'Unmute', icon: 'domain.action.unmute', size: 'sm', variant: 'secondary',
          onClick: async () => {
            try {
              await api.del(`${path}/health/mutes/${encodeURIComponent(m.rule)}`)
              toast('Finding shows again', { tone: 'success' })
              reload()
            } catch (err) { toastError(err) }
          } })
        : null
      return h('li', { class: 'health-issue' },
        h('div', { class: 'health-issue__head' }, badge(lv.label, lv.tone, lv.icon), h('strong', { class: 'health-issue__title' }, m.title)),
        h('p', { class: 'muted' }, `Muted by ${m.muted_by || 'someone'} `, relTime(m.muted_at), ', until ', exactTime(m.muted_until), '. It shows again then, or sooner if it gets worse.'),
        unmute)
    }

    function paintHealth(rep) {
      const lv = healthLevel(rep.status)
      const inv = inventoryState(rep.inventory)
      const collect = can('tasks.run') && rep.inventory !== 'tasks_off'
        ? button({ label: 'Collect now', icon: 'action.refresh', size: 'sm', variant: 'secondary',
          onClick: () => openRunDialog({ task: 'system.inventory', deviceIds: [device.id], onSaved: () => toast('Collecting health facts', { tone: 'success', detail: 'Reload this tab in a minute.' }) }) })
        : null
      const head = h('section', { class: 'card', 'aria-labelledby': 'health-h' },
        h('div', { class: 'card__head' },
          h('h2', { id: 'health-h', class: 'card__title' }, 'Health'),
          h('div', { class: 'btn-row' }, collect, iconButton({ icon: 'action.refresh', label: 'Reload health', onClick: reload }))),
        kv([
          ['Status', badge(lv.label, lv.tone, lv.icon), fieldHelp('device.health_status')],
          ['Inventory', h('span', null, badge(inv.label, inv.tone), rep.collected_at ? [' ', exactTime(rep.collected_at)] : null), fieldHelp('device.health_inventory')],
          ['Daily collection', rep.collect_enabled ? 'On' : 'Off', fieldHelp('device.health_collect')],
        ]),
        rep.inventory === 'tasks_off' ? h('div', null,
          banner('info', 'No inventory (tasks off)', rep.inventory_why || 'This device cannot run tasks.'),
          ['macos', 'linux'].includes(device.os) && device.transport === 'ssh-r' && device.install_scope === 'system' && (device.task_level || 'off') === 'off'
            ? h('div', { class: 'task-raise' }, h('p', { class: 'field__label' }, 'To collect health facts, turn on catalog tasks on the machine, as root:'),
              codeBlock(raiseCommand(device.os, 'catalog'), { label: 'Copy the command' }))
            : null) : null)
      const issues = rep.issues || []
      const list = h('section', { class: 'card', 'aria-labelledby': 'health-issues-h' },
        h('h2', { id: 'health-issues-h', class: 'card__title' }, issues.length ? `Checks that need attention (${issues.length})` : 'Checks'),
        issues.length ? h('ul', { class: 'health-issues', 'aria-label': 'Health issues' }, issues.map(issueRow)) : emptyState('device.health'))
      const muted = rep.muted || []
      const mutedCard = muted.length ? h('section', { class: 'card', 'aria-labelledby': 'health-muted-h' },
        h('h2', { id: 'health-muted-h', class: 'card__title' }, `Muted (${muted.length})`, fieldHelp('device.health_muted')),
        h('ul', { class: 'health-issues', 'aria-label': 'Muted health findings' }, muted.map(mutedRow))) : null
      const rows = factRows(rep.latest, device.os)
      const facts = h('section', { class: 'card', 'aria-labelledby': 'health-facts-h' },
        h('h2', { id: 'health-facts-h', class: 'card__title' }, 'Latest inventory'),
        rows.length ? kv(rows) : emptyState('device.health_facts'))
      const hist = rep.history || []
      const history = h('section', { class: 'card', 'aria-labelledby': 'health-hist-h' },
        h('h2', { id: 'health-hist-h', class: 'card__title' }, `History (${hist.length} of the last 10)`),
        hist.length ? h('ol', { class: 'health-history', 'aria-label': 'Inventory history, newest first' }, hist.map(x => h('li', null,
          relTime(x.collected_at), h('span', { class: 'muted' }, ' · '), inventorySummary(x) || 'No facts reported'))) : emptyState('device.health_history'))
      return h('div', { class: 'health__cards' }, head, list, mutedCard, facts, history)
    }
  }

  /* ── tasks tab (ADR-0007): task level, console limit, last runs, Run task… ── */

  function tasksTab(panel) {
    const cap = taskCapability(device)
    const level = device.task_level || 'off'
    const raise = (lv) => h('div', { class: 'task-raise' },
      h('p', { class: 'field__label' }, device.os === 'macos' ? `On the Mac, in Terminal (level ${lv}):` : `On the machine, as root (level ${lv}):`),
      codeBlock(raiseCommand(device.os, lv), { label: `Copy the command for level ${lv}` }))
    const levelCard = h('section', { class: 'card', 'aria-labelledby': 'tasks-level-h' },
      h('div', { class: 'card__head' },
        h('h2', { id: 'tasks-level-h', class: 'card__title' }, 'Task level'),
        cap.ok ? button({ label: 'Run task…', icon: 'domain.action.run', variant: 'primary', size: 'sm', permission: 'tasks.run', onClick: () => openRunDialog({ deviceIds: [device.id], onSaved: () => runs.reload() }) }) : null),
      kv([
        ['Set on the device', badge(levelLabel(level), level === 'off' ? 'neutral' : level === 'custom' ? 'warning' : 'info'), fieldHelp('device.task_level')],
        ['Console limit', capLabel(device.task_cap || ''), fieldHelp('device.task_cap')],
        ['What RemoteHound sends', badge(levelLabel(device.task_effective || 'off'), (device.task_effective || 'off') === 'off' ? 'neutral' : 'success'), fieldHelp('device.task_effective')],
        ['Client protocol', device.agent_protocol ? `agent v${device.agent_protocol}` : 'Not reported', fieldHelp('device.agent_protocol')],
      ]),
      cap.ok ? null : banner(cap.raisable ? 'info' : 'warning', 'This device cannot run tasks now', cap.reason),
      cap.raisable && ['macos', 'linux'].includes(device.os) ? h('div', null,
        h('p', { class: 'muted' }, fieldHelp('device.task_raise')),
        level === 'off' ? raise('catalog') : null,
        level !== 'custom' ? raise('custom') : null) : null,
      can('device.update') && capChoices(device, can('tasks.manage_scripts')).length && (level !== 'off' || device.task_cap)
        ? h('div', { class: 'btn-row' }, capChoices(device, can('tasks.manage_scripts')).map(c => button({ label: c.label, size: 'sm', variant: c.cap === 'off' ? 'secondary' : 'ghost',
          icon: c.cap === 'off' ? 'domain.action.pause' : c.cap === '' ? 'domain.action.start' : 'action.settings', onClick: () => setCap(c.cap) })))
        : null)
    const runs = grid({
      label: `Last task runs on ${device.name}`,
      helpScreen: 'tasks',
      emptyKey: 'device.tasks',
      searchable: false,
      initialSort: { id: 'created_at', dir: 'desc' },
      onRowClick: (r) => openRunOutput(r.id, { onChanged: () => runs.refresh() }),
      load: ({ signal }) => api.get('/api/v1/tasks/runs', { device_id: device.id, page_size: 5 }, { signal }),
      columns: [
        { id: 'task', label: 'Task', className: 'mono', primary: true },
        { id: 'status', label: 'Status', value: (r) => runStatus(r.status).label, render: (r) => badge(runStatus(r.status).label, runStatus(r.status).tone) },
        { id: 'created_at', label: 'Created', render: (r) => relTime(r.created_at) },
        { id: 'exit_code', label: 'Exit', align: 'end', className: 'mono' },
        { id: 'actions', label: 'Actions', sortable: false, exportable: false, help: false, render: (r) => button({ label: 'Output', size: 'sm', variant: 'ghost', icon: 'object.document', onClick: () => openRunOutput(r.id, { onChanged: () => runs.refresh() }) }) },
      ],
    })
    append(panel, levelCard, h('section', { class: 'card', 'aria-labelledby': 'tasks-runs-h' },
      h('div', { class: 'card__head' }, h('h2', { id: 'tasks-runs-h', class: 'card__title' }, 'Last runs'),
        linkButton({ href: `/tasks?tab=history&device_id=${encodeURIComponent(device.id)}`, label: 'All runs', size: 'sm', variant: 'ghost' })),
      runs.el))
  }

  async function setCap(c) {
    if (c === 'off') {
      const ok = await confirmDialog({ title: `Pause tasks on ${device.name}?`, body: 'RemoteHound sends this device no more tasks until the limit is lifted. Runs already on the device finish.', confirmLabel: 'Pause tasks' })
      if (!ok) return
    }
    try {
      const r = await api.put(`${path}/tasks`, { cap: c })
      device = keepSingle(r.data)
      toast(c === 'off' ? 'Tasks paused for this device' : c === 'catalog' ? 'Custom scripts no longer sent to this device' : 'Console limit lifted', { tone: 'success' })
      paint()
    } catch (err) { toastError(err) }
  }

  /* ── client logs tab ── */

  function logsTab(panel) {
    const out = h('div', { class: 'logview' })
    let timer = null
    let lines = []
    let seq = 0
    const load = async (quiet) => {
      const n = ++seq // a manual Refresh and an auto-refresh tick can overlap: only the newest paints
      if (!quiet) replace(out, skeleton('text', 6))
      try {
        const r = await api.get(`${path}/logs`)
        if (n !== seq) return
        lines = r.data || []
        replace(out, lines.length
          ? h('pre', { class: 'logview__pre', tabindex: '0', 'aria-label': 'Client log lines' }, lines.map(l => h('span', { class: 'logline' },
            h('span', { class: 'logline__ts', title: absoluteTime(l.received_at) }, (l.received_at || '').slice(11, 19)), ' ', l.line, '\n')))
          : emptyState('device.logs'))
        const pre = out.querySelector('pre')
        if (pre) pre.scrollTop = pre.scrollHeight
      } catch (err) {
        if (!quiet && n === seq) replace(out, errorState(err, () => load(false)))
      }
    }
    const auto = toggle({ label: 'Auto-refresh every 5 s', onChange: (on) => { clearInterval(timer); if (on) timer = setInterval(() => load(true), 5000) } })
    append(panel, 
      h('div', { class: 'section-head' },
        h('p', { class: 'muted' }, fieldHelp('device.client_logs')),
        h('div', { class: 'btn-row' }, auto.el,
          button({ label: 'Refresh', icon: 'action.refresh', variant: 'secondary', size: 'sm', onClick: () => load(false) }),
          copyButton(() => lines.map(l => `${l.received_at} ${l.line}`).join('\n'), { label: 'Copy all' }))),
      out)
    load(false)
    return () => clearInterval(timer)
  }

  /* ── diagnostics tab ── */

  function diagnosticsTab(panel) {
    const results = h('div', { class: 'probe', 'aria-live': 'polite' }, emptyState('device.probe', { action: null }))
    // The results land below the action cards, often under the fold: bring them into view and say
    // what happened, or the click looks like it did nothing.
    const showResults = (rows) => {
      results.scrollIntoView({ block: 'nearest', behavior: 'smooth' })
      const okN = rows.filter(x => x.ok).length
      toast(`Probe finished: ${okN} reachable, ${rows.length - okN} failed`, { tone: okN === rows.length ? 'success' : 'warning', timeout: 4000 })
    }
    const runProbe = async () => {
      replace(results, skeleton('rows', 3))
      try {
        const r = await api.post(`${path}/probe`)
        const rows = r.data || []
        requestAnimationFrame(() => showResults(rows))
        replace(results, grid({
          label: 'Probe results', helpScreen: 'device', emptyKey: 'device.probe', searchable: false, rows,
          rowKey: (x) => x.service,
          columns: [
            { id: 'service', label: 'Service', value: (x) => serviceLabel(x.service) },
            { id: 'ok', label: 'Result', value: (x) => (x.ok ? 'ok' : 'failed'), render: (x) => (x.ok ? badge('Reachable', 'success', 'status.success') : badge('Failed', 'danger', 'domain.status.fail')) },
            { id: 'banner', label: 'Banner', className: 'mono', render: (x) => x.banner || null },
            { id: 'latency_ms', label: 'Latency', align: 'end', render: (x) => (x.latency_ms != null ? durationMs(x.latency_ms) : null) },
            { id: 'hint', label: 'What to do', sortable: false, render: (x) => (x.ok ? null : h('span', { class: 'cell-stack' }, x.error ? h('span', { class: 'mono cell-sub' }, x.error) : null, x.hint || '')) },
          ],
        }).el)
      } catch (err) { replace(results, errorState(err, runProbe)) }
    }
    const debugSwitch = can('device.update') ? toggle({
      label: 'Debug logging for this device', checked: !!device.debug, describedBy: 'dbg-help',
      onChange: async (on, input) => {
        try {
          const r = await api.patch(path, { debug: on }, device.etag)
          device = keepSingle(r.data)
          toast(on ? 'Debug logging on' : 'Debug logging off', { tone: 'success' })
        } catch (err) {
          input.checked = !on
          if (err.status === 412) { toast('The device changed meanwhile — reloading', { tone: 'warning' }); loadDevice() } else toastError(err)
        }
      },
    }) : null
    append(panel, 
      h('div', { class: 'diag-actions' },
        h('section', { class: 'card' }, h('h2', { class: 'card__title' }, 'Probe services'), h('p', { class: 'muted' }, fieldHelp('device.probe')),
          button({ label: 'Run probe', icon: 'domain.action.probe', variant: 'primary', permission: 'device.read', onClick: runProbe, busyLabel: 'Probing…', disabled: !device.online })),
        h('section', { class: 'card' }, h('h2', { class: 'card__title' }, 'Reconnect tunnel'), h('p', { class: 'muted' }, fieldHelp('device.reconnect')),
          button({ label: 'Ask device to reconnect', icon: 'domain.action.reconnect', variant: 'secondary', permission: 'device.update', disabled: !device.online,
            onClick: async () => {
              try { await api.post(`${path}/reconnect`); toast('Reconnect requested', { tone: 'success', detail: 'The device drops and re-opens its tunnel within a few seconds.' }) } catch (err) { toastError(err) }
            } })),
        debugSwitch ? h('section', { class: 'card' }, h('h2', { class: 'card__title' }, 'Debug logging'), h('p', { class: 'muted', id: 'dbg-help' }, fieldHelp('device.debug')), debugSwitch.el) : null),
      !device.online ? banner('info', 'The device is offline', describeError({ code: 'DEVICE_OFFLINE' }).fix) : null,
      results)
  }

  loadDevice()
  return root
}
