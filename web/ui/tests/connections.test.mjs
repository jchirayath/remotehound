// Connection history (ADR-0016): words, figures and bar geometry, and that the ranges, states and
// reasons the UI knows are the ones the API contract names.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { LINK_STATES, MIN_BAR, RANGES, bars, rangeOf, reasonLabel, segmentText, ticks, timelineText, uptimeText } from '../lib/connections-data.js'

const api = readFileSync(join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..', 'api', 'openapi.yaml'), 'utf8')
const at = (h) => new Date(Date.UTC(2026, 11, 1) + h * 3600e3).toISOString()
const TL = {
  from: at(0), to: at(24),
  summary: { uptime_percent: 91.66, drops: 2, longest_offline_seconds: 7200 },
  segments: [
    { state: 'unknown', start: at(0), end: at(6) },
    { state: 'online', start: at(6), end: at(12) },
    { state: 'offline', start: at(12), end: at(12.001) },
    { state: 'online', start: at(12.001), end: at(20) },
    { state: 'unstable', start: at(20), end: at(22), drops: 7 },
    { state: 'offline', start: at(22), end: at(24) },
  ],
}

test('@feature:connections bars keep their place and a short drop stays visible', () => {
  const b = bars(TL)
  assert.equal(b.length, 6)
  const firstOther = b.findIndex(x => x.state !== 'online')
  assert.ok(b.slice(firstOther).every(x => x.state !== 'online'), 'connected time is drawn first')
  const drop = b.find(x => x.seg === TL.segments[2])
  assert.equal(drop.width, MIN_BAR)
  assert.equal(drop.x, 50)
  for (const x of b) assert.ok(x.x >= 0 && x.x + x.width <= 100.0001, JSON.stringify(x))
})

test('@feature:connections a drop at the very end is not drawn past the edge, and bad input draws nothing', () => {
  const b = bars({ from: at(0), to: at(24), segments: [{ state: 'offline', start: at(23.999), end: at(24) }] })
  assert.ok(b[0].x + b[0].width <= 100.0001)
  assert.deepEqual(bars(null), [])
  assert.deepEqual(bars({ from: at(1), to: at(1), segments: TL.segments }), [])
  assert.equal(bars({ from: at(0), to: at(24), segments: [{ state: '"><x', start: at(0), end: at(24) }] })[0].state, 'unknown', 'never a class name from the wire')
})

test('@feature:connections every state has words and its own height, so colour is not the only signal', () => {
  const heights = Object.values(LINK_STATES).map(s => s.height)
  assert.equal(new Set(heights).size, heights.length)
  assert.match(segmentText(TL.segments[4]), /^Unstable, 7 drops · 2 h · /)
  assert.match(segmentText(TL.segments[5]), /^Not connected · 2 h · .+ to .+/)
  assert.equal(timelineText(TL), 'Connected 91.66% of the recorded time, 2 drops, longest time not connected 2 h.')
  assert.equal(timelineText({ summary: { uptime_percent: null } }), 'Nothing recorded in this time range.')
})

test('@feature:connections uptime: unknown is a dash, zero is zero', () => {
  assert.equal(uptimeText({ uptime_percent: null }), '—')
  assert.equal(uptimeText({ uptime_percent: 0 }), '0%')
  assert.equal(uptimeText({ uptime_percent: 100 }), '100%')
})

test('@feature:connections reasons and ranges', () => {
  assert.equal(reasonLabel({ ended_at: null }), 'Still connected')
  assert.equal(reasonLabel({ ended_at: at(1), reason: 'keepalive_lost' }), 'Stopped answering')
  assert.equal(reasonLabel({ ended_at: at(1), reason: 'something_new' }), 'Connection closed')
  assert.equal(rangeOf('30d'), '30d')
  assert.equal(rangeOf('1y'), '24h')
  assert.equal(ticks(TL).length, 5)
  assert.equal(ticks(TL).at(-1), 'Now')
  assert.deepEqual(ticks({}), [])
})

test('@feature:connections the contract names the same ranges, states and reasons', () => {
  const list = (re) => api.match(re)[1].split(',').map(s => s.trim().replace(/"/g, ''))
  assert.deepEqual(list(/name: range, in: query, schema: \{ type: string, enum: \[([^\]]+)\]/), RANGES.map(r => r.value))
  assert.deepEqual(list(/ConnectionState: \{ type: string, enum: \[([^\]]+)\]/).sort(), Object.keys(LINK_STATES).sort())
  for (const r of list(/ConnectionReason: \{ type: string, enum: \[([^\]]+)\]/)) {
    if (r !== 'disconnected') assert.notEqual(reasonLabel({ ended_at: at(1), reason: r }), 'Connection closed', r)
  }
})
