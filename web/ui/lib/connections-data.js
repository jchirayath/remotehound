/**
 * Connection history (ADR-0016): words, figures and bar positions for device timelines. Pure: no
 * DOM, no network. The server works out the states (internal/connections); this module only
 * presents them. lib/timeline.js draws the result.
 */
import { absoluteTime, between, duration, number, plural, toDate } from './format.js'

/** Time ranges the server accepts (?range=). */
export const RANGES = Object.freeze([
  { value: '24h', label: '24 hours' },
  { value: '7d', label: '7 days' },
  { value: '30d', label: '30 days' },
  { value: '90d', label: '90 days' },
])
export const rangeOf = (v) => (RANGES.some(r => r.value === v) ? v : RANGES[0].value)
export const rangeLabel = (v) => RANGES.find(r => r.value === rangeOf(v)).label

/**
 * States, in legend order. `height` (percent of the track) differs per state, so colour is never the
 * only signal.
 */
export const LINK_STATES = Object.freeze({
  online: { label: 'Connected', height: 100 },
  unstable: { label: 'Unstable', height: 55 },
  offline: { label: 'Not connected', height: 22 },
  unknown: { label: 'Not recorded', height: 0 },
})

const REASONS = Object.freeze({
  disconnected: 'Connection closed',
  keepalive_lost: 'Stopped answering',
  replaced: 'Replaced by a new connection',
  reconnect: 'Asked to reconnect',
  revoked: 'Device disabled',
  server_stopped: 'RemoteHound restarted',
})
export const reasonLabel = (c) => (c?.ended_at ? REASONS[c.reason] || REASONS.disconnected : 'Still connected')

/** "99.98%", or "—" when nothing is known. Never rounds up to 100: the server rounds down. */
export const uptimeText = (s) => (s?.uptime_percent === null || s?.uptime_percent === undefined ? '—' : `${number(s.uptime_percent)}%`)

/** One segment in words: "Not connected · 3 h 12 min · 10 Dec 2026, 14:02:11 to 10 Dec 2026, 17:14:30". */
export function segmentText(seg) {
  const drops = seg.state === 'unstable' && seg.drops ? `, ${plural(seg.drops, 'drop')}` : ''
  return `${(LINK_STATES[seg.state] || LINK_STATES.unknown).label}${drops} · ${duration(between(seg.start, seg.end))} · ${absoluteTime(seg.start)} to ${absoluteTime(seg.end)}`
}

/** The whole timeline in one sentence, for screen readers. */
export function timelineText(tl) {
  const s = tl?.summary || {}
  if (s.uptime_percent === null || s.uptime_percent === undefined) return 'Nothing recorded in this time range.'
  return `Connected ${uptimeText(s)} of the recorded time, ${plural(s.drops || 0, 'drop')}, longest time not connected ${duration(s.longest_offline_seconds || 0)}.`
}

/** Smallest bar, in percent of the width: a drop of a few seconds must still be visible. */
export const MIN_BAR = 0.4

/**
 * Bars as percentages of the width: [{x, width, height, state, seg}]. Connected time comes first, so a
 * widened short drop is drawn over it. Unknown time has no bar: the empty track shows through.
 */
export function bars(tl) {
  const from = toDate(tl?.from)?.getTime()
  const total = (toDate(tl?.to)?.getTime() || 0) - (from || 0)
  if (from === undefined || !(total > 0)) return []
  const out = (tl.segments || []).map(seg => {
    const a = Math.max(0, (toDate(seg.start).getTime() - from) / total * 100)
    const b = Math.min(100, (toDate(seg.end).getTime() - from) / total * 100)
    const state = LINK_STATES[seg.state] ? seg.state : 'unknown'
    const width = state === 'online' ? b - a : Math.max(b - a, MIN_BAR)
    return { x: Math.min(a, 100 - width), width, height: LINK_STATES[state].height, state, seg }
  })
  return [...out.filter(b => b.state === 'online'), ...out.filter(b => b.state !== 'online')]
}

/** `n` evenly spaced axis labels from start to end; times for a day, dates for longer. */
export function ticks(tl, n = 5, locale = undefined) {
  const a = toDate(tl?.from)?.getTime()
  const b = toDate(tl?.to)?.getTime()
  if (!a || !b || b <= a) return []
  const opts = b - a <= 48 * 3600e3 ? { hour: '2-digit', minute: '2-digit' } : { month: 'short', day: 'numeric' }
  const fmt = new Intl.DateTimeFormat(locale, opts)
  return Array.from({ length: n }, (_, i) => (i === n - 1 ? 'Now' : fmt.format(new Date(a + (b - a) * i / (n - 1)))))
}
