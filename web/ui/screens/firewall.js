/**
 * Firewall (/firewall) — the host firewall allowlist (ADR-0006). Top: what the rh-firewall helper
 * reports (monitor or enforce, each protected-port profile, addresses it blocked or would block).
 * Below: every allowlist entry you can see; admins add, edit and remove them.
 *
 * Data: GET /api/v1/firewall (status), POST /api/v1/firewall/sync (push now, admin),
 *       GET /api/v1/firewall/entries + the entry form's POST/PATCH/DELETE (firewall-form.js).
 * Operators see entries of devices and groups in their own groups, without the admin-only status
 * details (helper address, break-glass list, blocked sources). Viewers have no access.
 */
import { h, replace, append } from '../lib/dom.js'
import { api } from '../lib/api.js'
import { can } from '../lib/session.js'
import { page, grid, button, iconButton, badge, relTime, skeleton, errorState, emptyState, banner, kv, toast, toastError } from '../lib/ui.js'
import { number } from '../lib/format.js'
import { openEntryForm, deleteEntry } from './firewall-form.js'
import { ownerLabel, stateTone, sourceAddress, statusHeadline } from '../lib/firewall-data.js'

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
    try { const r = await api.post('/api/v1/firewall/sync', {}); paintStatus(r.data); toast('Allowlist applied', { tone: 'success' }) } catch (err) { toastError(err) }
  }

  function paintStatus(st) {
    profiles = (st.profiles || []).map(x => x.name)
    const head = statusHeadline(st)
    const rows = st.configured && st.reachable ? [
      ['Mode', badge(st.mode === 'enforce' ? 'Enforce' : 'Monitor', st.mode === 'enforce' ? 'success' : 'info')],
      st.address ? ['Helper', h('span', { class: 'mono' }, st.address)] : null,
      ['Last applied', st.last_push ? relTime(st.last_push.at) : 'Not yet'],
      st.always_allow ? ['Always allowed', st.always_allow.length ? h('span', { class: 'mono' }, st.always_allow.join(', ')) : 'None'] : null,
    ] : []
    const profileCards = (st.profiles || []).map(pr => h('div', { class: 'fw-profile' },
      h('h3', { class: 'card__title' }, pr.name, h('span', { class: 'fw-profile__ports' }, (pr.ports || []).join(', '))),
      kv([
        ['Allowlisted', number(pr.entries)],
        ['Knocked (temporary)', number(pr.temporary)],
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
      replace(statusBox, errorState(err, loadStatus))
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

  function refresh() { loadStatus(); g.reload() }

  const listBox = h('section', { 'aria-label': 'Allowlist' })
  append(p.body, statusBox, listBox)
  loadStatus().then(st => {
    if (st && !st.configured) replace(listBox, emptyState('firewall.off'))
    else append(listBox, g.el)
  })
  return p.el
}
