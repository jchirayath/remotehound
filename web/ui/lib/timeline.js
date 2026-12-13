/**
 * The timeline chart: one track per device, connected time as full-height bars (connection history,
 * ADR-0016). The only place it is drawn; the device page and the Connections screen both use it.
 *
 * Geometry is SVG attributes, not inline styles (the CSP forbids those), and every colour is a class
 * (app.css, tokens only). Text goes in as text nodes. Figures and words come from connections-data.js.
 * Everything the bars show is also on the page as text: the summary, and the device's connection list.
 */
import { h } from './dom.js'
import { LINK_STATES, bars, segmentText, ticks, timelineText } from './connections-data.js'

const NS = 'http://www.w3.org/2000/svg'
function svg(tag, attrs) {
  const el = document.createElementNS(NS, tag)
  for (const [k, v] of Object.entries(attrs)) el.setAttribute(k, String(v))
  return el
}

/**
 * @param {object} tl a timeline from the API
 * @param {{label:string, axis?:boolean, onPoint?:(text:string|null)=>void}} o
 *   label: what it shows, for screen readers. onPoint gets the words for the bar under the pointer
 *   (hover or tap), null when the pointer leaves.
 */
export function timeline(tl, o) {
  const plot = svg('svg', { class: 'tl__plot', role: 'img', 'aria-label': `${o.label}. ${timelineText(tl)}` })
  for (const b of bars(tl)) {
    const x = `${b.x.toFixed(3)}%`
    const width = `${b.width.toFixed(3)}%`
    // The cell spans the full height: it is the pointer target, and it clears the bar under a widened drop.
    const cell = svg('rect', { class: `tl__cell tl__cell--${b.state}`, x, width, y: '0', height: '100%' })
    const show = () => o.onPoint?.(segmentText(b.seg))
    cell.addEventListener('pointerenter', show)
    cell.addEventListener('pointerdown', show)
    plot.append(cell)
    if (b.height && b.state !== 'online') {
      plot.append(svg('rect', { class: `tl__bar tl__bar--${b.state}`, x, width, y: `${100 - b.height}%`, height: `${b.height}%` }))
    }
  }
  const el = h('div', { class: 'tl' }, h('div', { class: 'tl__track' }, plot),
    o.axis ? h('div', { class: 'tl__axis', 'aria-hidden': 'true' }, ticks(tl).map(t => h('span', null, t))) : null)
  plot.addEventListener('pointerleave', (ev) => { if (ev.pointerType !== 'touch') o.onPoint?.(null) })
  return el
}

/** What each bar means; the swatch has the bar's height as well as its colour. */
export function timelineLegend() {
  return h('ul', { class: 'tl-legend', role: 'list', 'aria-label': 'Legend' }, Object.entries(LINK_STATES).map(([state, s]) =>
    h('li', null, h('span', { class: `tl-legend__key tl-legend__key--${state}`, 'aria-hidden': 'true' }), s.label)))
}

/** The line that shows what is under the pointer. Returns {el, point}; pass point as onPoint. */
export function timelineReadout(idle) {
  const el = h('p', { class: 'tl-readout muted' }, idle)
  return { el, point: (text) => { el.textContent = text || idle } }
}
