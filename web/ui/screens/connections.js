/**
 * Connections (/connections) — when every device was connected, on one time axis, so one machine
 * dropping looks different from all of them dropping at once (ADR-0016).
 * Data: GET /api/v1/connections/timeline?range=&q=&group_id= (cursor paged, devices by name; the
 * filters are mirrored into the URL). A row opens the device's Connections tab.
 */
import { h, append } from '../lib/dom.js'
import { icon } from '../lib/icons.js'
import { api } from '../lib/api.js'
import { can, groups } from '../lib/session.js'
import { page, grid, filterSelect, filterUnavailable, presence, segmented } from '../lib/ui.js'
import { duration } from '../lib/format.js'
import { RANGES, rangeLabel, rangeOf, uptimeText } from '../lib/connections-data.js'
import { timeline, timelineLegend, timelineReadout } from '../lib/timeline.js'

export default function render(ctx) {
  const q0 = ctx.query || {}
  const query = { range: rangeOf(q0.range), q: q0.q || '', group_id: q0.group_id || '' }
  // The grid sees only real filters, so an empty list says "no devices", not "no matches".
  const filters = () => ({ q: query.q, group_id: query.group_id })
  const p = page({ title: 'Connections', subtitle: 'When each device was connected to RemoteHound, and when it was not.', helpKey: 'connections' })

  const readout = timelineReadout('Point at or tap a bar to see its times.')
  const apply = () => { ctx.setQuery(query); g.reload(filters()) }
  let timer = null
  const qInput = h('input', { type: 'search', class: 'input input--search', placeholder: 'Search name or hostname', 'aria-label': 'Search devices', value: query.q, maxlength: 100,
    onInput: () => { clearTimeout(timer); timer = setTimeout(() => { query.q = qInput.value.trim(); apply() }, 300) } })
  const groupFilter = filterSelect({ label: 'Group', value: query.group_id, options: [], onChange: (v) => { query.group_id = v; apply() } })
  const toolbar = h('div', { class: 'filters' },
    segmented({ label: 'Time range', options: RANGES, value: query.range, onChange: (v) => { query.range = v; apply() } }),
    h('div', { class: 'grid__search' }, icon('action.search', { size: 'sm' }), qInput),
    can('group.read') ? groupFilter : null)
  groups().then(list => {
    const sel = groupFilter.querySelector('select')
    for (const gr of list) sel.append(h('option', { value: gr.id }, gr.name))
    sel.value = query.group_id
  }).catch((err) => filterUnavailable(groupFilter, 'Groups', err))

  const g = grid({
    label: 'Connection timelines',
    helpScreen: 'connections',
    emptyKey: 'devices',
    exportName: 'connections',
    searchable: false,
    toolbar,
    query: filters(),
    onClearFilters: () => { query.q = query.group_id = qInput.value = ''; groupFilter.querySelector('select').value = ''; apply() },
    rowKey: (d) => d.device_id,
    rowHref: (d) => `/devices/${encodeURIComponent(d.device_id)}?tab=connections&range=${query.range}`,
    load: ({ pageToken, query: qq, signal }) => api.get('/api/v1/connections/timeline', { ...qq, range: query.range, page_size: 50, page_token: pageToken }, { signal }),
    columns: [
      { id: 'name', label: 'Device', primary: true },
      { id: 'online', label: 'Now', value: (d) => (d.online ? 'online' : 'offline'), render: (d) => presence(d) },
      { id: 'timeline', label: 'Timeline', className: 'tl-cell', sortable: false, exportable: false,
        render: (d) => timeline(d, { label: `${d.name}, last ${rangeLabel(query.range)}`, axis: true, onPoint: (text) => readout.point(text && `${d.name}: ${text}`) }) },
      { id: 'uptime', label: 'Uptime', align: 'end', value: (d) => d.summary.uptime_percent, render: (d) => uptimeText(d.summary) },
      { id: 'drops', label: 'Drops', align: 'end', value: (d) => d.summary.drops },
      { id: 'longest', label: 'Longest gap', align: 'end', value: (d) => d.summary.longest_offline_seconds, render: (d) => (d.summary.longest_offline_seconds ? duration(d.summary.longest_offline_seconds) : null) },
    ],
  })
  ctx.onCleanup(() => clearTimeout(timer))
  const t = setInterval(() => { if (!document.hidden) g.refresh() }, 60000)
  ctx.onCleanup(() => clearInterval(t))

  append(p.body, h('div', { class: 'tl-head' }, timelineLegend(), readout.el), g.el)
  return p.el
}
