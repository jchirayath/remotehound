/**
 * The device page's Connections tab (ADR-0016): the device's timeline over a chosen range with its
 * uptime figures, and the list of recorded connections. Not a route; device-detail.js renders it.
 * Data: GET /api/v1/devices/{id}/timeline?range=; GET /api/v1/devices/{id}/connections (paged).
 */
import { h, append } from '../lib/dom.js'
import { api } from '../lib/api.js'
import { badge, grid, load, relTime, segmented, statCard } from '../lib/ui.js'
import { absoluteTime, between, duration, number } from '../lib/format.js'
import { RANGES, rangeLabel, rangeOf, reasonLabel, uptimeText } from '../lib/connections-data.js'
import { timeline, timelineLegend, timelineReadout } from '../lib/timeline.js'

/**
 * @param {HTMLElement} panel
 * @param {{device:object, range?:string, signal:AbortSignal, onRange:(range:string)=>void}} o
 */
export function connectionsTab(panel, o) {
  const path = `/api/v1/devices/${encodeURIComponent(o.device.id)}`
  let range = rangeOf(o.range)
  const box = h('div', { class: 'tl-box' })
  const draw = () => load(box, {
    load: () => {
      const asked = range
      // A slow answer for a range the user has left must not replace the newer one.
      return api.get(`${path}/timeline`, { range: asked }, { signal: o.signal }).then(r => {
        if (asked !== range) throw new DOMException('superseded', 'AbortError')
        return r.data
      })
    },
    render: view,
  })

  function view(tl) {
    const s = tl.summary
    const readout = timelineReadout('Point at or tap a bar to see its times.')
    return h('div', { class: 'tl-box' },
      h('div', { class: 'stats' },
        statCard({ label: 'Uptime', value: uptimeText(s), sub: `of the recorded time in the last ${rangeLabel(range)}`, helpScreen: 'connections', helpKey: 'uptime' }),
        statCard({ label: 'Drops', value: number(s.drops), helpScreen: 'connections', helpKey: 'drops' }),
        statCard({ label: 'Longest gap', value: s.longest_offline_seconds ? duration(s.longest_offline_seconds) : '—', helpScreen: 'connections', helpKey: 'longest' }),
        statCard({ label: 'Not connected', value: duration(s.offline_seconds), sub: s.unknown_seconds ? `${duration(s.unknown_seconds)} not recorded` : null, helpScreen: 'connections', helpKey: 'offline' })),
      timeline(tl, { label: `${o.device.name}, last ${rangeLabel(range)}`, axis: true, onPoint: readout.point }),
      h('div', { class: 'tl-head' }, timelineLegend(), readout.el))
  }

  const list = grid({
    label: `Connections of ${o.device.name}`,
    helpScreen: 'connections',
    emptyKey: 'device.connections',
    exportName: `connections-${o.device.name}`,
    load: ({ pageToken, signal }) => api.get(`${path}/connections`, { page_size: 50, page_token: pageToken }, { signal }),
    columns: [
      { id: 'started_at', label: 'Connected', primary: true, render: (c) => absoluteTime(c.started_at) },
      { id: 'ended_at', label: 'Closed', render: (c) => (c.ended_at ? relTime(c.ended_at) : badge('Connected now', 'success', 'status.success')) },
      { id: 'duration', label: 'Duration', align: 'end', value: (c) => between(c.started_at, c.ended_at), render: (c) => duration(between(c.started_at, c.ended_at)) },
      { id: 'reason', label: 'Why it closed', value: (c) => reasonLabel(c) },
      { id: 'client_address', label: 'Address', className: 'mono' },
      { id: 'client_version', label: 'Client', className: 'mono' },
    ],
  })

  append(panel,
    h('section', { class: 'card', 'aria-labelledby': 'conn-h' },
      h('div', { class: 'card__head tl-head' }, h('h2', { id: 'conn-h', class: 'card__title' }, 'Connection history'),
        segmented({ label: 'Time range', options: RANGES, value: range, onChange: (v) => { range = v; o.onRange(v); draw() } })),
      box),
    h('section', { class: 'card', 'aria-labelledby': 'conn-list-h' },
      h('h2', { id: 'conn-list-h', class: 'card__title' }, 'Every connection'), list.el))
  draw()
}
