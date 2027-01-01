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
  cancelled: { label: 'Canceled', tone: 'neutral', terminal: true, cancellable: false, retryable: true },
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
    return { ok: false, reason: `This is a per-user install. Tasks need a system-wide install (the enroll command run ${admin}), because the task runner runs as ${win ? 'SYSTEM' : 'root'}.`, raisable: false }
  }
  if (d.install_scope !== 'system') return { ok: false, reason: `The device did not report a system-wide install. Run the enroll command again ${admin} to run tasks.`, raisable: false }
  if (!d.agent_protocol || d.agent_protocol < 2) {
    return { ok: false, reason: `The client on this device is too old for tasks (or has not connected yet). Update the client: run the enroll command again ${admin}.`, raisable: false }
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

/** One entry of a set parameter (CLIENT_PROTOCOL §12.8): lower-case letters, digits and -, at most 31. */
const SET_ITEM = /^[a-z0-9][a-z0-9-]{0,30}$/
const SET_MAX_ITEMS = 64

/**
 * A set parameter's value as the wire string: an array of chosen values (checkbox group) is put in
 * the order of the parameter's choices; a string is kept as given.
 * @param {{choices?:Array<{value:string}>}} p
 * @param {string[]|string} v
 */
export function setValue(p, v) {
  if (!Array.isArray(v)) return v === undefined || v === null ? '' : String(v).trim()
  const order = (p?.choices || []).map(c => c.value)
  const rank = (x) => (order.includes(x) ? order.indexOf(x) : order.length)
  return [...v].sort((a, b) => rank(a) - rank(b)).join(',')
}

/** A set's wire string → its entries ('' → []). */
export const setItems = (v) => (String(v ?? '').trim() === '' ? [] : String(v).split(','))

/**
 * The server's set rules (CLIENT_PROTOCOL §12.8), for quick feedback: every entry well-formed and one of
 * the parameter's choices, no duplicates, at most max_items (64). Returns the message, or '' when valid.
 * @param {{label?:string,name:string,choices?:Array<{value:string}>,max_items?:number}} p
 * @param {string} v a non-empty wire string
 */
export function checkSet(p, v) {
  const items = setItems(v)
  const label = p.label || p.name
  if (items.some(x => !SET_ITEM.test(x))) return `${label}: use IDs of lower-case letters, digits and -, separated by commas.`
  if (items.length > (p.max_items || SET_MAX_ITEMS)) return `${label}: choose at most ${p.max_items || SET_MAX_ITEMS}.`
  const dup = items.find((x, i) => items.indexOf(x) !== i)
  if (dup) return `${label}: ${dup} is listed twice.`
  const known = new Set((p.choices || []).map(c => c.value))
  const unknown = items.filter(x => !known.has(x))
  if (unknown.length) return `${label}: not on the list: ${unknown.join(', ')}.`
  return ''
}

/**
 * For a software bundle choice: the labels of the packages it installs, using the task's `packages`
 * parameter for names (an unknown ID is shown as itself).
 * @param {{params?:Array<{name:string,choices?:Array<{value:string,label:string}>}>}} task
 * @param {{packages?:string[]}} bundle
 */
export function bundlePackageLabels(task, bundle) {
  const names = new Map(((task?.params || []).find(p => p.name === 'packages')?.choices || []).map(c => [c.value, c.label]))
  return (bundle?.packages || []).map(id => names.get(id) || id)
}

/**
 * Check form values against a catalog task's schema.
 * @param {{params?:Array<{name:string,label?:string,type:string,enum?:string[],min?:number,max?:number,pattern?:string,required?:boolean,choices?:Array<{value:string}>,max_items?:number}>, at_least_one?:string[]}} task
 * @param {Record<string, any>} values raw form values by parameter name (a set: an array of chosen values, or the wire string)
 * @param {string} [secret] the secret parameter's value (user.add password)
 * @returns {{params:Record<string,string>, errors:Record<string,string>, secret:string}}
 *   params: only non-secret values, all strings (the wire format); errors keyed by parameter name.
 */
export function validateParams(task, values = {}, secret = '') {
  const params = {}
  const errors = {}
  let sec = ''
  for (const p of task?.params || []) {
    const raw = p.type === 'secret' ? secret : p.type === 'set' ? setValue(p, values[p.name]) : values[p.name]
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
      case 'set': {
        const m = checkSet(p, v)
        if (m) errors[p.name] = m
        break
      }
    }
    if (!errors[p.name]) params[p.name] = v
  }
  // at_least_one (power.set's timers, software.install's bundles and packages): the runner refuses an
  // empty change, and so does the server.
  const one = task?.at_least_one || []
  if (one.length && !one.some(n => n in params) && !Object.keys(errors).length) {
    const labels = one.map(n => String((task.params || []).find(p => p.name === n)?.label || n).split(' (')[0])
    errors[one[0]] = `Set at least one of: ${labels.join(', ')}.`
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
  if (w.kind === 'every') return Number(w.every_hours) === 1 ? 'Every hour' : `Every ${w.every_hours} hours` // server schedules (ADR-0015)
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

/**
 * Live status of an open run, from the server's presence fields (GET /tasks/runs): running for how
 * long, its device offline, or past its time limit with no result (probably hung). Null once finished.
 * @param {object} run
 * @param {number} [now] ms since the epoch
 * @returns {null | {state:'running'|'waiting'|'offline'|'hung', elapsedMs:number|null, limitMs:number|null, since:string|null, text:string}}
 */
export function runLive(run, now = Date.now()) {
  if (!run || runStatus(run.status).terminal || !RUN_STATUS[run.status]) return null
  const limitMs = run.timeout_seconds > 0 ? run.timeout_seconds * 1000 : null
  const start = Date.parse(run.fetched_at || '')
  const elapsedMs = run.status === 'running' && !Number.isNaN(start) && now >= start ? now - start : null
  const limit = limitMs ? hm(limitMs) : ''
  if (run.over_time_limit) {
    return { state: 'hung', elapsedMs, limitMs, since: null, text: `No result after its ${limit || 'time'} limit: probably hung, or its result is not delivered yet` }
  }
  if (run.device_online === false) {
    const since = run.device_offline_since || null
    return { state: 'offline', elapsedMs, limitMs, since, text: run.status === 'running' ? 'Device offline: waiting for it to come back to send the result' : 'Device offline: the task starts when it connects' }
  }
  if (run.status !== 'running') return { state: 'waiting', elapsedMs: null, limitMs, since: null, text: 'Waiting for the device to start it' }
  const took = elapsedMs === null ? 'Running' : `Running for ${hm(elapsedMs)}`
  return { state: 'running', elapsedMs, limitMs, since: null, text: limit ? `${took} (limit ${limit})` : took }
}

/** 43 min · 3 h · 1 h 5 min (minutes, floor; under a minute "under 1 min"). */
function hm(ms) {
  const m = Math.floor(ms / 60000)
  if (m < 1) return 'under 1 min'
  const h = Math.floor(m / 60), r = m % 60
  if (!h) return `${m} min`
  return r ? `${h} h ${r} min` : `${h} h`
}

/** Schedule counts → "3 done · 1 failed" (statuses with a count, in RUN_STATUS order). */
export function countsSummary(counts = {}) {
  const parts = []
  for (const s of Object.keys(RUN_STATUS)) if (counts[s]) parts.push(`${counts[s]} ${runStatus(s).label.toLowerCase()}`)
  return parts.join(' · ') || 'No runs yet'
}

/** Catalog tasks for one tab (software | platform | targeted | scripts; CLIENT_PROTOCOL §12.10). */
export function tasksForTab(catalog = [], tab) {
  return catalog.filter(t => (t.tab || 'platform') === tab)
}

/** The Tasks screen's tabs, in order (?tab=). */
export const TASK_TABS = Object.freeze(['software', 'platform', 'targeted', 'scripts', 'scheduled', 'history'])

/**
 * The tab ?tab= opens: Software by default, and for links from before the split (?tab=catalog);
 * Scripts only with tasks.manage_scripts.
 * @param {string} [tab]
 * @param {boolean} [canScripts]
 */
export function tabFromQuery(tab, canScripts = false) {
  if (!TASK_TABS.includes(tab)) return 'software'
  if (tab === 'scripts' && !canScripts) return 'software'
  return tab
}

/** "macOS", "macOS and Linux", "macOS, Linux and Windows" (or another joining word). */
export function listJoin(items = [], word = 'and') {
  if (items.length < 2) return items.join('')
  return `${items.slice(0, -1).join(', ')} ${word} ${items[items.length - 1]}`
}

/** UTF-8 size of a string in bytes (script bodies are limited to 64 KiB). */
export function byteLength(s) {
  return new TextEncoder().encode(String(s ?? '')).length
}
export const SCRIPT_MAX_BYTES = 65536

/**
 * The level a catalog task needs. The server lists client.update as custom, but it also reaches devices
 * at level catalog, with a signed version (ADR-0013); its description says when.
 */
export function taskLevel(task) {
  if (task.name === 'client.update') return { label: 'Level catalog or custom', tone: 'info', note: null }
  if (task.level === 'custom') return { label: 'Needs level custom', tone: 'warning', note: 'Needs devices at level custom.' }
  return { label: 'Level catalog', tone: 'info', note: null }
}
