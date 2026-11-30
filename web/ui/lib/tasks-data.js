/**
 * Pure helpers for device tasks (ADR-0007): the Tasks screen, the Run dialog and the device page's
 * Tasks tab. No DOM and no network, so node:test can import them.
 *
 * The device's own runner is the authority on parameters (docs/specs/CLIENT_PROTOCOL.md §12.6); the
 * server checks again. These checks only give quick feedback in the form, using the catalog schema
 * the server sends (GET /api/v1/tasks/catalog).
 */

/** Run status → label, badge tone and what may be done with it. */
export const RUN_STATUS = Object.freeze({
  pending: { label: 'Waiting', tone: 'info', terminal: false, cancellable: true, retryable: false },
  sent: { label: 'Sent to device', tone: 'info', terminal: false, cancellable: true, retryable: false },
  running: { label: 'Running', tone: 'brand', terminal: false, cancellable: false, retryable: false },
  done: { label: 'Done', tone: 'success', terminal: true, cancellable: false, retryable: false },
  failed: { label: 'Failed', tone: 'danger', terminal: true, cancellable: false, retryable: true },
  timed_out: { label: 'Timed out', tone: 'danger', terminal: true, cancellable: false, retryable: true },
  refused: { label: 'Refused by device', tone: 'warning', terminal: true, cancellable: false, retryable: true },
  interrupted: { label: 'Interrupted', tone: 'warning', terminal: true, cancellable: false, retryable: true },
  expired: { label: 'Expired', tone: 'warning', terminal: true, cancellable: false, retryable: true },
  skipped: { label: 'Skipped', tone: 'neutral', terminal: true, cancellable: false, retryable: true },
  missed: { label: 'Missed', tone: 'warning', terminal: true, cancellable: false, retryable: true },
  cancelled: { label: 'Cancelled', tone: 'neutral', terminal: true, cancellable: false, retryable: true },
  not_eligible: { label: 'Not eligible', tone: 'neutral', terminal: true, cancellable: false, retryable: false },
})

/** @param {string} status */
export function runStatus(status) {
  return RUN_STATUS[status] || { label: String(status || 'Unknown'), tone: 'neutral', terminal: false, cancellable: false, retryable: false }
}

/** Statuses for the History filter, in display order. */
export const STATUS_FILTER = Object.keys(RUN_STATUS)

/** Task level labels (device-reported level, console cap, effective level). */
export function levelLabel(level) {
  return { off: 'Off', catalog: 'Catalog tasks', custom: 'Catalog and custom scripts', '': 'No limit' }[level ?? ''] || String(level)
}

/** The console cap: '' = no limit, 'catalog', 'off'. */
export function capLabel(cap) {
  return { '': 'No console limit', catalog: 'Catalog only (no custom scripts)', off: 'Paused from the console' }[cap ?? ''] || String(cap)
}

const LEVEL_RANK = { off: 0, catalog: 1, custom: 2 }

/** Whether a level allows a task that needs `need` (catalog | custom). */
export function levelAllows(level, need) {
  return (LEVEL_RANK[level] ?? 0) >= (LEVEL_RANK[need] ?? 1) && (LEVEL_RANK[level] ?? 0) > 0
}

/** Folder of a system-wide install per OS (CLIENT_PROTOCOL §3). */
export function installDir(os) {
  return os === 'macos' ? '/Library/Application Support/RemoteHound' : '/etc/remotehound'
}

/**
 * The command someone at the device runs as root to raise its level. The console can never do this.
 * @param {string} os macos | linux
 * @param {'catalog'|'custom'} [level]
 */
export function raiseCommand(os, level = 'catalog') {
  const lv = level === 'custom' ? 'custom' : 'catalog'
  if (os === 'macos') return `sudo sh "${installDir('macos')}/remotehound-tasks" enable ${lv}`
  return `sudo sh ${installDir('linux')}/remotehound-tasks enable ${lv}`
}

/**
 * Why a device can or cannot take tasks, in plain words (device page). Mirrors the server's
 * eligibility rules; the server's preview is the authority.
 * @returns {{ok:boolean, reason:string, raisable:boolean}}
 *   raisable: someone at the device can turn tasks on (or up) with raiseCommand.
 */
export function taskCapability(d) {
  if (!d) return { ok: false, reason: '', raisable: false }
  // Windows (protocol 12.9): the runner runs as SYSTEM from an Administrator install; level catalog at most.
  const win = d.os === 'windows'
  const admin = win ? 'from an Administrator PowerShell' : 'with sudo'
  if (d.transport === 'ssh-attended') return { ok: false, reason: 'A one-time session has no task runner: nothing was installed on the machine.', raisable: false }
  if (d.transport === 'ssh-manual') return { ok: false, reason: 'A typed connection has no task runner. Make it permanent with the install command (as an administrator) first.', raisable: false }
  if (d.install_scope === 'user') {
    return { ok: false, reason: `This is a per-user install. Tasks need a system-wide install (the enrol command run ${admin}), because the task runner runs as ${win ? 'SYSTEM' : 'root'}.`, raisable: false }
  }
  if (d.install_scope !== 'system') return { ok: false, reason: `The device did not report a system-wide install. Run the enrol command again ${admin} to run tasks.`, raisable: false }
  if (!d.agent_protocol || d.agent_protocol < 2) {
    return { ok: false, reason: `The client on this device is too old for tasks (or has not connected yet). Update the client: run the enrol command again ${admin}.`, raisable: false }
  }
  if ((d.task_level || 'off') === 'off') return { ok: false, reason: `Tasks are off on the device. Someone at the device turns them on as ${win ? 'Administrator' : 'root'}.`, raisable: true }
  if (d.task_effective === 'off') return { ok: false, reason: 'Tasks are paused from the console for this device.', raisable: false }
  return { ok: true, reason: '', raisable: !win && d.task_level !== 'custom' }
}

/**
 * Device views: the console caps that lower (or lift) the level, for the device page buttons.
 * Anyone with device.update may make the limit stricter; only an admin (tasks.run) may lift or
 * loosen it — the server enforces the same rule.
 */
export function capChoices(d, isAdmin = true) {
  const rank = c => (c === 'off' ? 0 : c === 'catalog' ? 1 : 2)
  const cur = rank(d.task_cap || '')
  const out = []
  if (d.task_cap !== 'off') out.push({ cap: 'off', label: 'Pause tasks on this device' })
  if (d.task_level === 'custom' && d.task_cap !== 'catalog' && (isAdmin || rank('catalog') < cur)) out.push({ cap: 'catalog', label: 'Allow catalog tasks only' })
  if (d.task_cap && isAdmin) out.push({ cap: '', label: 'Lift the console limit' })
  return out
}

/** Default parameter values from a catalog task's schema. */
export function defaultParams(task) {
  const out = {}
  for (const p of task?.params || []) {
    if (p.type === 'secret') continue
    if (p.default !== undefined && p.default !== null && p.default !== '') out[p.name] = String(p.default)
    else if (p.type === 'bool') out[p.name] = 'false'
  }
  return out
}

/**
 * Check form values against a catalog task's schema.
 * @param {{params?:Array<{name:string,label?:string,type:string,enum?:string[],min?:number,max?:number,pattern?:string,required?:boolean}>}} task
 * @param {Record<string, any>} values raw form values by parameter name
 * @param {string} [secret] the secret parameter's value (user.add password)
 * @returns {{params:Record<string,string>, errors:Record<string,string>, secret:string}}
 *   params: only non-secret values, all strings (the wire format); errors keyed by parameter name.
 */
export function validateParams(task, values = {}, secret = '') {
  const params = {}
  const errors = {}
  let sec = ''
  for (const p of task?.params || []) {
    const raw = p.type === 'secret' ? secret : values[p.name]
    const v = raw === undefined || raw === null ? '' : String(raw).trim()
    const label = p.label || p.name
    if (p.type === 'secret') {
      if (!v) { if (p.required) errors[p.name] = `Enter the ${label.toLowerCase()}.`; continue }
      if (v.length < 8 || v.length > 128) { errors[p.name] = 'Use 8 to 128 characters.'; continue }
      sec = String(raw)
      continue
    }
    if (v === '') {
      if (p.required) errors[p.name] = `${label} is required.`
      continue
    }
    switch (p.type) {
      case 'enum':
        if (!(p.enum || []).includes(v)) errors[p.name] = `Choose one of: ${(p.enum || []).join(', ')}.`
        break
      case 'bool':
        if (v !== 'true' && v !== 'false') errors[p.name] = 'Choose yes or no.'
        break
      case 'int': {
        if (!/^-?\d+$/.test(v)) { errors[p.name] = 'Enter a whole number.'; break }
        const n = Number(v)
        if ((p.min !== undefined && p.min !== null && n < p.min) || (p.max !== undefined && p.max !== null && n > p.max)) {
          errors[p.name] = `Enter a number from ${p.min} to ${p.max}.`
        }
        break
      }
      case 'string':
        if (p.pattern && !new RegExp(p.pattern).test(v)) errors[p.name] = `${label} has characters that are not allowed.`
        break
    }
    if (!errors[p.name]) params[p.name] = v
  }
  // power.set: at least one of its optional numbers (the runner refuses an empty change).
  const optionalInts = (task?.params || []).filter(p => p.type === 'int' && !p.required).map(p => p.name)
  if (task?.name === 'power.set' && optionalInts.length && !optionalInts.some(n => n in params) && !Object.keys(errors).length) {
    errors[optionalInts[0]] = 'Set at least one of the sleep times.'
  }
  return { params, errors, secret: sec }
}

/**
 * The POST /api/v1/tasks/schedules body (TaskScheduleInput). The secret never goes into params.
 * @param {{task:string, params?:object, secret?:string, scriptId?:string, scriptVersion?:number, name?:string,
 *          target:{device_ids?:string[], set_id?:string, group_id?:string, tag?:string},
 *          when?:{kind:'once'|'daily'|'weekly', at?:string|null, time_of_day?:string, weekday?:number|string, timezone?:string, window_minutes?:number|null},
 *          concurrency?:number|null, stopFailurePct?:number|null}} o
 */
export function buildScheduleBody(o) {
  const body = { task: o.task, target: cleanTarget(o.target) }
  if (o.name && o.name.trim()) body.name = o.name.trim()
  const params = { ...(o.params || {}) }
  for (const k of Object.keys(params)) if (params[k] === '' || params[k] === undefined || params[k] === null) delete params[k]
  if (Object.keys(params).length) body.params = Object.fromEntries(Object.entries(params).map(([k, v]) => [k, String(v)]))
  if (o.secret) body.secret = o.secret
  if (o.task === 'script') {
    if (o.scriptId) body.script_id = o.scriptId
    if (o.scriptVersion) body.script_version = Number(o.scriptVersion)
  }
  const w = o.when || { kind: 'once' }
  const when = { kind: w.kind || 'once' }
  if (when.kind === 'once') {
    if (w.at) when.at = w.at
  } else {
    if (w.time_of_day) when.time_of_day = w.time_of_day
    if (when.kind === 'weekly') when.weekday = Number(w.weekday ?? 0)
  }
  if (w.timezone && when.kind !== 'once') when.timezone = w.timezone
  if (w.window_minutes) when.window_minutes = Number(w.window_minutes)
  body.when = when
  if (o.concurrency) body.concurrency = Number(o.concurrency)
  if (o.stopFailurePct) body.stop_failure_pct = Number(o.stopFailurePct)
  return body
}

/** Exactly one target kind, the first one given (device IDs, set, group, tag). */
export function cleanTarget(t = {}) {
  if (t.device_ids?.length) return { device_ids: [...new Set(t.device_ids)] }
  if (t.set_id) return { set_id: t.set_id }
  if (t.group_id) return { group_id: t.group_id }
  if (t.tag) return { tag: String(t.tag).trim() }
  return {}
}

/** Whether a target names anything. */
export const hasTarget = (t) => Object.keys(cleanTarget(t)).length > 0

/** Device IDs preselected by ?device=<id> or ?devices=a,b (device page, device list). */
export function targetsFromQuery(q = {}) {
  const ids = []
  for (const v of [q.device, ...(String(q.devices || '').split(','))]) {
    const s = String(v || '').trim()
    if (/^dev_[a-z0-9]{6,40}$/.test(s) && !ids.includes(s)) ids.push(s)
  }
  return ids
}

const WEEKDAYS = ['Sunday', 'Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday']
export const weekdayName = (n) => WEEKDAYS[Number(n)] || ''
export const WEEKDAY_OPTIONS = WEEKDAYS.map((label, i) => ({ value: String(i), label }))

/** One line for a schedule's timing. */
export function whenSummary(w = {}) {
  const tz = w.timezone && w.timezone !== 'UTC' ? ` (${w.timezone})` : ' UTC'
  if (w.kind === 'daily') return `Daily at ${w.time_of_day || '00:00'}${tz}`
  if (w.kind === 'weekly') return `Weekly on ${weekdayName(w.weekday ?? 0)} at ${w.time_of_day || '00:00'}${tz}`
  return w.at ? 'Once, at a set time' : 'Once, now'
}

/** One line for a target. */
export function targetSummary(t = {}, label) {
  if (label) return label
  if (t.device_ids?.length) return t.device_ids.length === 1 ? '1 device' : `${t.device_ids.length} devices`
  if (t.set_id) return 'Saved set'
  if (t.group_id) return 'Group'
  if (t.tag) return `Tag ${t.tag}`
  return '—'
}

/** Run duration in ms (fetched or created → finished), or null while unfinished. */
export function runDurationMs(run) {
  if (!run?.finished_at) return null
  const start = Date.parse(run.fetched_at || run.sent_at || run.created_at || '')
  const end = Date.parse(run.finished_at)
  if (Number.isNaN(start) || Number.isNaN(end) || end < start) return null
  return end - start
}

/** Schedule counts → "3 done · 1 failed" (statuses with a count, in RUN_STATUS order). */
export function countsSummary(counts = {}) {
  const parts = []
  for (const s of Object.keys(RUN_STATUS)) if (counts[s]) parts.push(`${counts[s]} ${runStatus(s).label.toLowerCase()}`)
  return parts.join(' · ') || 'No runs yet'
}

/** Catalog tasks for one tab (catalog | targeted | scripts). */
export function tasksForTab(catalog = [], tab) {
  return catalog.filter(t => (t.tab || 'catalog') === tab)
}

/** UTF-8 size of a string in bytes (script bodies are limited to 64 KiB). */
export function byteLength(s) {
  return new TextEncoder().encode(String(s ?? '')).length
}
export const SCRIPT_MAX_BYTES = 65536
