/**
 * Automatic client updates (ADR-0023). Pure: no DOM, no network. The phases and device states are
 * the server's (model.Rollout*); a UI test checks both.
 */
export const PHASES = {
  canary: { label: 'Canaries', tone: 'info' },
  soak: { label: 'Soaking', tone: 'info' },
  batches: { label: 'Batches', tone: 'info' },
  done: { label: 'Done', tone: 'success' },
  ended: { label: 'Ended', tone: 'neutral' },
}

export const DEVICE_STATES = {
  updating: { label: 'Updating', tone: 'info' },
  done: { label: 'Updated', tone: 'success' },
  waiting: { label: 'Waiting', tone: 'neutral' },
  failed: { label: 'Failed', tone: 'danger' },
  skipped: { label: 'Skipped', tone: 'neutral' },
}

const ORDER = ['failed', 'updating', 'waiting', 'done', 'skipped']

export function deviceState(s) { return DEVICE_STATES[s] || { label: String(s || 'Unknown'), tone: 'neutral' } }

/**
 * Where a rollout stands, in one line: { label, tone, detail, until }. `until` is the soak's end
 * (an ISO time the screen formats); detail says what holds it, or why it paused or ended.
 */
export function phaseLine(ro) {
  if (!ro) return null
  if (ro.phase === 'ended') {
    return { label: 'Ended', tone: 'neutral', detail: ro.end_reason ? `${cap(ro.end_reason)}.` : '' }
  }
  if (ro.paused) {
    return { label: 'Paused', tone: 'warning', detail: ro.paused_by === 'system' ? `Paused by itself: ${ro.paused_reason}.` : `${cap(ro.paused_reason || 'paused')}.` }
  }
  const wait = ro.waiting_for ? `Waiting for ${ro.waiting_for}.` : ''
  switch (ro.phase) {
    case 'canary': return { label: 'Canaries', tone: 'info', detail: wait || 'The canary devices are getting it first.' }
    case 'soak': return { label: 'Soaking', tone: 'info', until: ro.soak_until, detail: wait }
    case 'batches': return { label: `Batch ${ro.batch} of ${Math.max(ro.batches || 0, ro.batch || 0)}`, tone: 'info', detail: wait }
    case 'done': return { label: 'Done', tone: 'success', detail: 'Every device that takes it has it.' }
  }
  return { label: String(ro.phase || 'Unknown'), tone: 'neutral', detail: wait }
}

/** "2 updated, 1 updating, 3 waiting, 1 skipped, 0 failed": every count, in this order. */
export function countsLine(c) {
  const n = (k) => Number(c?.[k] || 0)
  return `${n('done')} updated, ${n('updating')} updating, ${n('waiting')} waiting, ${n('skipped')} skipped, ${n('failed')} failed`
}

/** Pause while it can still start updates; Resume while paused. */
export function actionsFor(ro) {
  if (!ro || ro.phase === 'ended') return []
  if (ro.paused) return ['resume']
  return ro.phase === 'done' ? [] : ['pause']
}

/** The rollouts worth a card: every one that has not ended, else the newest. */
export function visibleRollouts(list) {
  const all = list || []
  const live = all.filter(r => r.phase !== 'ended')
  return live.length ? live : all.slice(0, 1)
}

/** Canary IDs as the server stores them: sorted, no duplicates, no blanks. */
export function normalizeCanaries(ids) {
  return [...new Set((ids || []).map(s => String(s).trim()).filter(Boolean))].sort()
}

/** Devices in the order to look at them: problems first, then by name. */
export function sortRolloutDevices(devices) {
  const rank = (d) => { const i = ORDER.indexOf(d.state); return i < 0 ? ORDER.length : i }
  return [...(devices || [])].sort((a, b) => rank(a) - rank(b) || String(a.name).localeCompare(String(b.name)))
}

function cap(s) { s = String(s || ''); return s.charAt(0).toUpperCase() + s.slice(1) }
