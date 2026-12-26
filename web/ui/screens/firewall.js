/**
 * Firewall (/firewall) — the host firewall allowlist (ADR-0006). Top: what the rh-firewall helper
 * reports (monitor or enforce, each protected-port profile, addresses it blocked or would block).
 * Below: every allowlist entry you can see; admins add, edit and remove them.
 *
 * Data: GET /api/v1/firewall (status), POST /api/v1/firewall/sync (push now, admin),
 *       GET /api/v1/firewall/entries + the entry form's POST/PATCH/DELETE (firewall-form.js),
 *       GET /api/v1/firewall/knocks and /openings + knock-form.js (create, delete, close),
 *       GET /api/v1/firewall/bans + DELETE /api/v1/firewall/bans/{id} (admins: automatic bans, unban).
 * Operators see entries of devices and groups in their own groups, without the admin-only status
 * details (helper address, break-glass list, blocked sources). Viewers have no access.
 */
import { h, replace, append } from '../lib/dom.js'
import { api } from '../lib/api.js'
import { can } from '../lib/session.js'
import { page, grid, button, iconButton, badge, relTime, skeleton, errorState, emptyState, banner, kv, toast, toastError, confirmDialog, linkButton } from '../lib/ui.js'
import { number } from '../lib/format.js'
import { openEntryForm, deleteEntry } from './firewall-form.js'
import { openKnockForm, deleteKnock, closeOpening } from './knock-form.js'
import { ownerLabel, stateTone, sourceAddress, statusHeadline, countsNote, openLabel, knockBadge, banReasonLabel, offenseLabel } from '../lib/firewall-data.js'

export default function render(ctx) {
  const writable = can('firewall.write')
  const statusBox = h('section', { class: 'card', 'aria-labelledby': 'fw-status-h' })
  let profiles = []
  const p = page({
    title: 'Firewall',
    subtitle: 'Which addresses may reach protected ports on the host, such as the device tunnel port.',
    helpKey: 'firewall',
    actions: [
      button({ label: 'Allow an address', icon: 'action.add', variant: 'primary', permission: 'firewall.write', onClick: () => add() }),
      button({ label: 'Apply now', icon: 'action.refresh', permission: 'firewall.write', busyLabel: 'Applying…', onClick: sync }),
    ],
  })

  function add(prefillCidr) {
    if (!profiles.length) { toast('The firewall helper has not reported its port profiles yet', { tone: 'warning' }); return }
    openEntryForm({ profiles, prefillCidr, onSaved: refresh })
  }

  async function sync() {
    try { const r = await api.post('/api/v1/firewall/sync', {}); paintStatus(r.data); layout(r.data); toast('Allowlist applied', { tone: 'success' }) } catch (err) { toastError(err) }
  }

  function paintStatus(st) {
    profiles = (st.profiles || []).map(x => x.name)
    const head = statusHeadline(st)
    const rows = st.configured && st.reachable ? [
      ['Mode', badge(st.mode === 'enforce' ? 'Enforce' : 'Monitor', st.mode === 'enforce' ? 'success' : 'info')],
      st.address ? ['Helper', h('span', { class: 'mono' }, st.address)] : null,
      ['Last applied', st.last_push ? relTime(st.last_push.at) : 'Not yet'],
      countsNote(st) ? ['Counts', countsNote(st)] : null,
      st.always_allow ? ['Always allowed', st.always_allow.length ? h('span', { class: 'mono' }, st.always_allow.join(', ')) : 'None'] : null,
    ] : []
    const profileCards = (st.profiles || []).map(pr => h('div', { class: 'fw-profile' },
      h('h3', { class: 'card__title' }, pr.name, h('span', { class: 'fw-profile__ports' }, (pr.ports || []).join(', '))),
      kv([
        ['Allowlisted', number(pr.entries)],
        ['Knocked (temporary)', number(pr.temporary)],
        ['Banned now', number(pr.banned || 0)],
        [st.mode === 'enforce' ? 'Packets blocked' : 'Packets that would be blocked', number(pr.blocked_packets)],
      ]),
      pr.blocked_sources?.length ? h('div', null,
        h('p', { class: 'field__label' }, st.mode === 'enforce' ? 'Blocked in the last day' : 'Would be blocked (last day)'),
        h('ul', { class: 'fw-sources' }, pr.blocked_sources.slice(0, 50).map(s => h('li', { class: 'fw-sources__row' },
          h('span', { class: 'mono' }, sourceAddress(s)),
          writable ? button({ label: 'Allow…', size: 'sm', variant: 'ghost', icon: 'action.add', onClick: () => add(sourceAddress(s)) }) : null)))) : null))
    replace(statusBox,
      h('h2', { id: 'fw-status-h', class: 'card__title' }, 'Status'),
      banner(head.tone, head.title, head.body),
      rows.length ? kv(rows) : null,
      profileCards.length ? h('div', { class: 'fw-profiles' }, profileCards) : null)
  }

  async function loadStatus() {
    replace(statusBox, skeleton('detail', 2))
    try {
      const r = await api.get('/api/v1/firewall', null, { signal: ctx.signal })
      paintStatus(r.data)
      return r.data
    } catch (err) {
      if (err?.name === 'AbortError') return null
      // Retry also builds the sections below when the first load failed (they need the status).
      replace(statusBox, errorState(err, () => (laidOut ? loadStatus() : start())))
      return null
    }
  }

  const g = grid({
    label: 'Allowlist',
    helpScreen: 'firewall',
    emptyKey: 'firewall',
    exportName: 'firewall-allowlist',
    initialSort: { id: 'label', dir: 'asc' },
    onRowClick: writable ? (e) => openEntryForm({ entry: e, profiles, onSaved: refresh }) : null,
    load: ({ signal }) => api.get('/api/v1/firewall/entries', null, { signal }),
    columns: [
      { id: 'label', label: 'Name', primary: true },
      { id: 'cidr', label: 'Address', render: (e) => h('span', { class: 'mono' }, e.cidr) },
      { id: 'profiles', label: 'Ports', value: (e) => e.profiles.join(', ') },
      { id: 'owner', label: 'Belongs to', value: ownerLabel, render: (e) => e.device_id ? h('a', { class: 'link', href: `/devices/${encodeURIComponent(e.device_id)}` }, ownerLabel(e)) : ownerLabel(e) },
      { id: 'state', label: 'State', render: (e) => badge(e.state, stateTone(e.state)) },
      { id: 'expires_at', label: 'Expires', render: (e) => e.expires_at ? relTime(e.expires_at) : 'Never' },
      writable ? { id: 'actions', label: 'Actions', sortable: false, exportable: false, help: false, render: (e) => h('span', { class: 'btn-row btn-row--tight' },
        iconButton({ icon: 'action.edit', label: `Edit ${e.label}`, size: 'sm', onClick: () => openEntryForm({ entry: e, profiles, onSaved: refresh }) }),
        iconButton({ icon: 'action.delete', label: `Remove ${e.label}`, size: 'sm', onClick: () => deleteEntry(e, refresh) })) } : null,
    ].filter(Boolean),
  })

  // ── knocking: credentials (one-liners) and the addresses they opened ──
  const kg = grid({
    label: 'Knock commands',
    helpScreen: 'firewall',
    emptyKey: 'firewall.knocks',
    initialSort: { id: 'label', dir: 'asc' },
    load: ({ signal }) => api.get('/api/v1/firewall/knocks', null, { signal }),
    columns: [
      { id: 'label', label: 'Name', primary: true, render: (k) => {
        const b = knockBadge(k)
        return b ? h('span', { class: 'btn-row btn-row--tight' }, k.label, h('span', { title: b.title }, badge(b.text, b.tone))) : k.label
      } },
      { id: 'owner', label: 'Belongs to', value: ownerLabel, render: (k) => k.device_id ? h('a', { class: 'link', href: `/devices/${encodeURIComponent(k.device_id)}` }, ownerLabel(k)) : ownerLabel(k) },
      { id: 'profiles', label: 'Ports', value: (k) => k.profiles.join(', ') },
      { id: 'open_seconds', label: 'Opens for', value: (k) => openLabel(k.open_seconds) },
      { id: 'last_used_at', label: 'Last knock', render: (k) => k.last_used_at ? h('span', null, relTime(k.last_used_at), ' ', h('span', { class: 'mono muted' }, k.last_addr || '')) : 'Never' },
      { id: 'openings', label: 'Open now', align: 'end', value: (k) => k.openings },
      writable ? { id: 'actions', label: 'Actions', sortable: false, exportable: false, help: false, render: (k) =>
        iconButton({ icon: 'action.delete', label: `Delete ${k.label}`, size: 'sm', onClick: () => deleteKnock(k, refresh) }) } : null,
    ].filter(Boolean),
  })
  const og = grid({
    label: 'Open by knock',
    helpScreen: 'firewall',
    emptyKey: 'firewall.openings',
    initialSort: { id: 'expires_at', dir: 'asc' },
    load: ({ signal }) => api.get('/api/v1/firewall/openings', null, { signal }),
    columns: [
      { id: 'addr', label: 'Address', primary: true, render: (o) => h('span', { class: 'mono' }, o.addr) },
      { id: 'label', label: 'Knock command' },
      { id: 'profiles', label: 'Ports', value: (o) => o.profiles.join(', ') },
      { id: 'opened_at', label: 'Opened', render: (o) => relTime(o.opened_at) },
      { id: 'expires_at', label: 'Closes', render: (o) => relTime(o.expires_at) },
      writable ? { id: 'actions', label: 'Actions', sortable: false, exportable: false, help: false, render: (o) =>
        iconButton({ icon: 'action.delete', label: `Close ${o.addr}`, size: 'sm', onClick: () => closeOpening(o, refresh) }) } : null,
    ].filter(Boolean),
  })

  // ── automatic bans (admins): sources that kept failing, dropped on every protected port ──
  const bg = writable ? grid({
    label: 'Banned now',
    helpScreen: 'firewall',
    emptyKey: 'firewall.bans',
    initialSort: { id: 'ban_expires_at', dir: 'asc' },
    load: ({ signal }) => api.get('/api/v1/firewall/bans', null, { signal }),
    columns: [
      { id: 'ban_addr', label: 'Address', primary: true, value: (b) => b.addr, render: (b) => h('span', { class: 'mono' }, b.addr) },
      { id: 'ban_reason', label: 'Why', value: (b) => banReasonLabel(b.reason), render: (b) => h('span', { class: 'cell-stack' }, banReasonLabel(b.reason), h('span', { class: 'muted' }, b.counts)) },
      { id: 'ban_offences', label: 'Offenses', value: (b) => offenseLabel(b.offences) },
      { id: 'ban_created_at', label: 'Banned', render: (b) => relTime(b.created_at) },
      { id: 'ban_expires_at', label: 'Lifts', render: (b) => relTime(b.expires_at) },
      { id: 'actions', label: 'Actions', sortable: false, exportable: false, help: false, render: (b) =>
        iconButton({ icon: 'action.delete', label: `Unban ${b.addr}`, size: 'sm', onClick: () => unban(b) }) },
    ],
  }) : null

  async function unban(b) {
    const ok = await confirmDialog({ title: `Unban ${b.addr}?`, body: 'It can reach the protected ports again at once (if the allowlist lets it), and its earlier offenses are forgotten.', confirmLabel: 'Unban', tone: 'danger' })
    if (!ok) return
    try { await api.del(`/api/v1/firewall/bans/${encodeURIComponent(b.id)}`); toast(`${b.addr} unbanned`, { tone: 'success' }); refresh() } catch (err) { toastError(err) }
  }

  function refresh() { loadStatus().then(layout); g.reload(); kg.reload(); og.reload(); bg?.reload() }

  const listBox = h('section', { 'aria-label': 'Allowlist' })
  const knockBox = h('section', { class: 'card', 'aria-labelledby': 'fw-knock-h' })
  const banBox = h('section', { class: 'card', 'aria-labelledby': 'fw-ban-h', hidden: !writable })
  append(p.body, statusBox, listBox, knockBox, banBox)
  let laidOut = false
  // The sections below depend on the status (knocking, bans, configured): built once it loaded,
  // never from a failed load (which would claim knocking and bans are off).
  const layout = (st) => {
    if (!st || laidOut) return
    laidOut = true
    if (!st.configured) { replace(listBox, emptyState('firewall.off')); knockBox.hidden = true; banBox.hidden = true; return }
    if (bg) {
      replace(banBox,
        h('div', { class: 'card__head' },
          h('h2', { id: 'fw-ban-h', class: 'card__title' }, 'Banned now'),
          linkButton({ href: '/settings', label: 'Ban settings', icon: 'action.edit', size: 'sm', variant: 'ghost' })),
        st?.auto_ban
          ? h('p', { class: 'muted' }, 'Sources that kept failing (tunnel logins, enrollment codes, knock sprays with failed logins) are dropped on every protected port for a while. Always-allowed addresses are never banned.')
          : banner('info', 'Automatic bans are off', 'An admin turns them on in Settings → Automatic bans.'),
        bg.el)
    }
    append(listBox, g.el)
    replace(knockBox,
      h('div', { class: 'card__head' },
        h('h2', { id: 'fw-knock-h', class: 'card__title' }, 'Knocking'),
        st?.knocking && writable ? button({ label: 'New knock command', icon: 'action.add', size: 'sm', onClick: () => openKnockForm({ profiles, onSaved: refresh }) }) : null),
      st?.knocking
        ? h('p', { class: 'muted' }, `A device whose address changes runs its knock command to open its new address for a while. Knocks arrive on ${st.knock_ports}.`)
        : banner('info', 'Knocking is off', 'An admin enables it on the firewall helper (RH_FIREWALL_KNOCK_PORTS). See the help.'),
      kg.el, h('h3', { class: 'card__title' }, 'Open by knock now'), og.el)
  }
  const start = () => loadStatus().then(layout)
  start()
  return p.el
}
