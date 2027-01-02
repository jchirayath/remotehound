// Device tasks (ADR-0007): pure helpers (parameter checks mirroring the catalog schema, the schedule
// request body and its secret, status mapping, raise commands, eligibility wording), route + help
// wiring, and that the screens only reach the API through lib/api.js and never render output as HTML.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { ROUTES } from '../lib/routes.js'
import {
  taskLevel,
  RUN_STATUS, runStatus, validateParams, buildScheduleBody, cleanTarget, hasTarget, targetsFromQuery, raiseCommand,
  taskCapability, capChoices, levelAllows, runDurationMs, whenSummary, countsSummary, defaultParams, tasksForTab, byteLength,
  checkSet, setValue, setItems, bundlePackageLabels, tabFromQuery, TASK_TABS, listJoin, runLive,
} from '../lib/tasks-data.js'

const here = dirname(fileURLToPath(import.meta.url))
const root = join(here, '..', '..', '..')
const registry = JSON.parse(readFileSync(join(here, '..', 'help', 'registry.json'), 'utf8'))

// The catalog as the server describes it (api/openapi.yaml CatalogTask; CLIENT_PROTOCOL §12.6).
const POWER = { name: 'power.set', tab: 'targeted', level: 'catalog', at_least_one: ['sleep_minutes', 'display_sleep_minutes', 'disk_sleep_minutes'], params: [
  { name: 'on', type: 'enum', enum: ['ac', 'battery', 'both'], required: true, default: 'ac' },
  { name: 'sleep_minutes', type: 'int', min: 0, max: 180 },
  { name: 'display_sleep_minutes', type: 'int', min: 0, max: 180 },
  { name: 'disk_sleep_minutes', type: 'int', min: 0, max: 180 },
] }
const USER = { name: 'user.add', tab: 'targeted', level: 'catalog', recurring: false, params: [
  { name: 'username', label: 'User name', type: 'string', pattern: '^[a-z_][a-z0-9_-]{0,30}$', required: true },
  { name: 'full_name', type: 'string', pattern: "^[A-Za-z0-9 .,'-]{0,64}$" },
  { name: 'admin', type: 'bool', default: 'false' },
  { name: 'password', label: 'Password', type: 'secret', required: true },
] }
const PATCH = { name: 'os.patch', tab: 'platform', params: [{ name: 'restart', type: 'enum', enum: ['never', 'if-required'], default: 'never' }, { name: 'allow_battery', type: 'bool' }] }
// software.install (CLIENT_PROTOCOL §12.8), trimmed: the real lists come from the server's catalog.
const SET_PATTERN = '^[a-z0-9][a-z0-9-]{0,30}(,[a-z0-9][a-z0-9-]{0,30}){0,63}$'
const PKGS = [['chrome', 'Google Chrome'], ['git', 'Git'], ['vscode', 'Visual Studio Code'], ['nmap', 'Nmap'], ['tcpdump', 'tcpdump'], ['net-tools', 'net-tools']]
const SOFTWARE = { name: 'software.install', tab: 'software', level: 'catalog', os: ['macos', 'linux', 'windows'], at_least_one: ['bundles', 'packages'], params: [
  { name: 'bundles', label: 'Bundles', type: 'set', pattern: SET_PATTERN, max_items: 64, choices: [
    { value: 'admin-tools', label: 'Admin tools', packages: ['chrome', 'vscode', 'git'] },
    { value: 'network-tools', label: 'Network tools', packages: ['nmap', 'tcpdump', 'net-tools'] }] },
  { name: 'packages', label: 'Packages', type: 'set', pattern: SET_PATTERN, max_items: 64, choices: PKGS.map(([value, label]) => ({ value, label })) },
] }

test('@feature:tasks route is gated by tasks.read and has help, columns, fields, empty states and a doc', () => {
  const r = ROUTES.find(x => x.path === '/tasks')
  assert.ok(r)
  assert.equal(r.perm, 'tasks.read')
  assert.equal(r.screen, 'tasks')
  assert.equal(r.section, 'Operate')
  const s = registry.screens.tasks
  assert.ok(s.purpose && s.how_to.length && s.roles && s.doc === '/docs/tasks' && s.troubleshooting.length >= 5)
  for (const c of ['task', 'target', 'when', 'state', 'next_run_at', 'counts', 'device', 'status', 'exit_code', 'sha256']) assert.ok(s.columns[c], `column ${c}`)
  for (const f of ['task', 'devices', 'set_id', 'group_id', 'tag', 'at', 'time_of_day', 'weekday', 'timezone', 'window_minutes', 'concurrency', 'stop_failure_pct', 'script_body',
    'param_restart', 'param_sleep_minutes', 'param_username', 'param_password', 'param_delay_minutes', 'param_bundles', 'param_packages']) assert.ok(registry.fields[`tasks.${f}`], `field tasks.${f}`)
  for (const f of ['task_level', 'task_cap', 'task_effective', 'agent_protocol', 'task_raise']) assert.ok(registry.fields[`device.${f}`], `field device.${f}`)
  for (const f of ['tasks_operators_run', 'task_output_retention_days']) assert.ok(registry.fields[`settings.${f}`], `setting ${f}`)
  for (const e of ['tasks.software', 'tasks.platform', 'tasks.targeted', 'tasks.scripts', 'tasks.scheduled', 'tasks.history', 'device.tasks']) assert.ok(registry.empty[e]?.title, `empty ${e}`)
  for (const code of ['TASK_NOT_FOUND', 'TASK_RUN_STATE']) assert.ok(registry.errors[code]?.fix, `error ${code}`)
  const doc = readFileSync(join(root, 'docs', 'user', 'tasks.md'), 'utf8')
  for (const w of ['not eligible', 'Refused', 'Expired', 'Missed', 'Interrupted', 'Timed out', 'Skipped', 'enable catalog', '--tasks=catalog', 'tasks** category',
    '**Software**', '**Platform updates**', 'software.install', 'Bundles', 'Homebrew', 'Chocolatey', 'skipped, not failed', 'not available on',
    'Analyze error logs', 'logs.errors', 'on the device', 'for admins only']) assert.ok(doc.toLowerCase().includes(w.toLowerCase()), `doc mentions ${w}`)
})

test('@feature:tasks tabs: Software first, old ?tab=catalog links land there, Scripts only for script managers', () => {
  assert.deepEqual([...TASK_TABS], ['software', 'platform', 'targeted', 'scripts', 'scheduled', 'history'])
  assert.equal(tabFromQuery(undefined), 'software')
  assert.equal(tabFromQuery('catalog'), 'software', 'links from before the split')
  assert.equal(tabFromQuery('platform'), 'platform')
  assert.equal(tabFromQuery('scripts', false), 'software')
  assert.equal(tabFromQuery('scripts', true), 'scripts')
  assert.equal(tabFromQuery('history'), 'history')
  const cat = [SOFTWARE, PATCH, POWER, USER, { name: 'software.update', tab: 'software' }, { name: 'script', tab: 'scripts' }]
  assert.deepEqual(tasksForTab(cat, 'software').map(t => t.name), ['software.install', 'software.update'])
  assert.deepEqual(tasksForTab(cat, 'platform').map(t => t.name), ['os.patch'])
  assert.deepEqual(tasksForTab(cat, 'targeted').map(t => t.name), ['power.set', 'user.add'])
  const src = readFileSync(join(here, '..', 'screens', 'tasks.js'), 'utf8')
  assert.match(src, /label: 'Software'/)
  assert.match(src, /label: 'Platform updates'/)
  assert.ok(!/label: 'Catalog'/.test(src), 'no Catalog tab any more')
})

test('@feature:tasks set parameters mirror the server rules (CLIENT_PROTOCOL §12.8)', () => {
  const [bundles, packages] = SOFTWARE.params
  // Checkbox values become the wire string, in the order of the choices.
  assert.equal(setValue(packages, ['nmap', 'git']), 'git,nmap')
  assert.equal(setValue(packages, []), '')
  assert.equal(setValue(packages, ' git,nmap '), 'git,nmap', 'a string is kept as given')
  assert.deepEqual(setItems(''), [])
  assert.deepEqual(setItems('a,b'), ['a', 'b'])
  assert.deepEqual(validateParams(SOFTWARE, { bundles: ['network-tools', 'admin-tools'], packages: ['git'] }),
    { params: { bundles: 'admin-tools,network-tools', packages: 'git' }, errors: {}, secret: '' })
  assert.deepEqual(validateParams(SOFTWARE, { packages: 'vscode' }).params, { packages: 'vscode' })
  // Both empty → at least one, on the first parameter (the server answers REQUIRED on /params/bundles).
  assert.match(validateParams(SOFTWARE, { bundles: [], packages: [] }).errors.bundles, /at least one of: Bundles, Packages/)
  assert.match(validateParams(SOFTWARE, {}).errors.bundles, /at least one/)
  // Unknown, duplicate, malformed and too many entries.
  assert.match(checkSet(packages, 'git,emacs'), /not on the list: emacs/)
  assert.match(checkSet(packages, 'git,git'), /git is listed twice/)
  assert.match(checkSet(bundles, 'git'), /not on the list/, 'a package is not a bundle')
  for (const bad of ['Git', 'git, nmap', 'git,', ',git', '-git', 'git;id', 'a'.repeat(32)]) assert.ok(checkSet(packages, bad), `refuses ${bad}`)
  assert.match(checkSet(packages, Array(65).fill("git").join(",")), /at most 64/)
  assert.equal(checkSet(packages, 'git,nmap,net-tools'), '')
  assert.ok(validateParams(SOFTWARE, { packages: 'git,git' }).errors.packages)
  assert.ok(!('bundles' in validateParams(SOFTWARE, { packages: 'git,git' }).errors), 'no at-least-one message on top of a real error')
  // The client check agrees with the protocol's whole-value pattern for well-formed input.
  const re = new RegExp(SET_PATTERN)
  for (const v of ['git', 'git,nmap', 'git,', 'a b', Array(64).fill("git").join(","), Array(65).fill("git").join(",")]) {
    assert.equal(re.test(v), !/use IDs|at most/.test(checkSet(packages, v)), `pattern agrees on ${v.slice(0, 20)}`)
  }
  // Bundles show which packages they include, by name.
  assert.deepEqual(bundlePackageLabels(SOFTWARE, bundles.choices[0]), ['Google Chrome', 'Visual Studio Code', 'Git'])
  assert.deepEqual(bundlePackageLabels(SOFTWARE, { packages: ['mystery'] }), ['mystery'])
  assert.equal(listJoin(['macOS', 'Linux', 'Windows']), 'macOS, Linux and Windows')
  assert.equal(listJoin(['a', 'b'], 'or'), 'a or b')
  assert.equal(listJoin(['macOS']), 'macOS')
  assert.deepEqual(defaultParams(SOFTWARE), {}, 'nothing is chosen by default')
  // The Run dialog renders a set as a labeled checkbox group (checkList: fieldset + legend, ≥ 44 px .check rows).
  const run = readFileSync(join(here, '..', 'screens', 'task-run.js'), 'utf8')
  assert.match(run, /case 'set': return setField\(/)
  assert.match(run, /checkList\(\{ id, label, options/)
  const ui = readFileSync(join(here, '..', 'lib', 'ui.js'), 'utf8')
  assert.match(ui, /h\('fieldset', \{ class: 'field'[^]*?h\('legend'/, 'checkList is a fieldset with a legend')
  const css = readFileSync(join(here, '..', 'app.css'), 'utf8')
  assert.match(css, /\.check \{[^}]*min-height: var\(--touch\)/, 'checkbox rows are touch-sized')
  for (const rule of css.match(/\.task-set[^{]*\{[^}]*\}/g) || []) assert.ok(!/#[0-9a-f]{3,6}\b|\d+px/i.test(rule), `tokens only: ${rule}`)
})

test('@feature:tasks status mapping: what can be canceled or retried', () => {
  assert.equal(runStatus('done').tone, 'success')
  assert.ok(runStatus('pending').cancellable && runStatus('sent').cancellable)
  assert.ok(!runStatus('running').cancellable, 'a fetched run cannot be canceled')
  for (const s of ['failed', 'timed_out', 'interrupted', 'expired', 'missed', 'cancelled']) assert.ok(runStatus(s).retryable, s)
  assert.ok(!runStatus('done').retryable && !runStatus('not_eligible').retryable)
  assert.equal(runStatus('weird').label, 'weird')
  assert.deepEqual(Object.keys(RUN_STATUS).sort(), ['cancelled', 'done', 'expired', 'failed', 'interrupted', 'missed', 'not_eligible', 'pending', 'refused', 'running', 'sent', 'skipped', 'timed_out'])
})

test('@feature:tasks live status of an open run: running for how long, device offline, probably hung', () => {
  const now = Date.parse('2027-01-01T21:00:00Z')
  const base = { status: 'running', fetched_at: '2027-01-01T20:17:00Z', timeout_seconds: 10800, device_online: true, over_time_limit: false }
  assert.deepEqual(runLive(base, now), { state: 'running', elapsedMs: 43 * 60000, limitMs: 10800000, since: null, text: 'Running for 43 min (limit 3 h)' })
  const off = runLive({ ...base, device_online: false, device_offline_since: '2027-01-01T20:31:00Z' }, now)
  assert.equal(off.state, 'offline')
  assert.equal(off.since, '2027-01-01T20:31:00Z')
  assert.match(off.text, /^Device offline: waiting for it to come back/)
  const hung = runLive({ ...base, over_time_limit: true }, now)
  assert.equal(hung.state, 'hung')
  assert.equal(hung.text, 'No result after its 3 h limit: probably hung, or its result is not delivered yet')
  assert.ok(runStatus('running').label === 'Running', 'the status itself is unchanged')
  assert.equal(runLive({ status: 'sent', device_online: true, timeout_seconds: 1800 }, now).state, 'waiting')
  assert.match(runLive({ status: 'pending', device_online: false, timeout_seconds: 1800 }, now).text, /Device offline/)
  assert.equal(runLive({ status: 'done', finished_at: '2027-01-01T20:30:00Z' }, now), null, 'finished runs have no live status')
  assert.equal(runLive({ status: 'running', fetched_at: 'x' }, now).elapsedMs, null, 'an unreadable time is not guessed')
})

test('@feature:tasks parameters are checked against the catalog schema, as strings', () => {
  assert.deepEqual(validateParams(POWER, { on: 'ac', sleep_minutes: 10 }).params, { on: 'ac', sleep_minutes: '10' })
  assert.match(validateParams(POWER, { on: 'ac', sleep_minutes: '181' }).errors.sleep_minutes, /0 to 180/)
  assert.match(validateParams(POWER, { on: 'ac', sleep_minutes: '1.5' }).errors.sleep_minutes, /whole number/)
  assert.ok(validateParams(POWER, { on: 'mains', sleep_minutes: '5' }).errors.on)
  assert.match(validateParams(POWER, { on: 'ac' }).errors.sleep_minutes, /at least one/, 'power.set needs one sleep time')
  assert.ok(validateParams(PATCH, { restart: 'always' }).errors.restart)
  assert.deepEqual(validateParams(PATCH, { restart: 'if-required', allow_battery: 'true' }).errors, {})
  assert.ok(validateParams(PATCH, { allow_battery: 'yes' }).errors.allow_battery)
})

test('@feature:tasks a secret never lands in params, and bad input is refused before sending', () => {
  const ok = validateParams(USER, { username: 'ada', full_name: 'Ada Lovelace', admin: 'true' }, 'correct horse battery')
  assert.deepEqual(ok.errors, {})
  assert.equal(ok.secret, 'correct horse battery')
  assert.ok(!('password' in ok.params))
  assert.ok(validateParams(USER, { username: 'Ada;rm' }, 'longenough').errors.username, 'regex refuses shell characters')
  assert.ok(validateParams(USER, { username: 'ada' }, 'short').errors.password)
  assert.ok(validateParams(USER, { username: 'ada' }, '').errors.password, 'password required')
  assert.ok(validateParams(USER, { username: 'ada', full_name: 'Ada `id`' }, 'longenough').errors.full_name)
  const body = buildScheduleBody({ task: 'user.add', params: ok.params, secret: ok.secret, target: { device_ids: ['dev_aaaaaaa1', 'dev_aaaaaaa1'] } })
  assert.equal(body.secret, 'correct horse battery')
  assert.ok(!body.params.password)
  assert.deepEqual(body.target, { device_ids: ['dev_aaaaaaa1'] })
  assert.deepEqual(body.when, { kind: 'once' })
})

test('@feature:tasks the schedule body: one target kind, recurring timing, rollout limits', () => {
  const b = buildScheduleBody({ task: 'os.patch', params: { restart: 'never', allow_battery: '' }, name: '  Monthly patching ', target: { group_id: 'grp_x', tag: 'kiosk' },
    when: { kind: 'weekly', time_of_day: '02:30', weekday: '6', timezone: 'Europe/London', window_minutes: 180 }, concurrency: '5', stopFailurePct: 20 })
  assert.deepEqual(b, { task: 'os.patch', target: { group_id: 'grp_x' }, name: 'Monthly patching', params: { restart: 'never' },
    when: { kind: 'weekly', time_of_day: '02:30', weekday: 6, timezone: 'Europe/London', window_minutes: 180 }, concurrency: 5, stop_failure_pct: 20 })
  const once = buildScheduleBody({ task: 'system.restart', target: { tag: ' lab ' }, when: { kind: 'once', at: '2026-12-01T09:00:00.000Z', timezone: 'UTC' } })
  assert.deepEqual(once.when, { kind: 'once', at: '2026-12-01T09:00:00.000Z' })
  assert.deepEqual(once.target, { tag: 'lab' })
  const sc = buildScheduleBody({ task: 'script', scriptId: 'scr_1', scriptVersion: '2', target: { set_id: 'set_1' } })
  assert.equal(sc.script_id, 'scr_1')
  assert.equal(sc.script_version, 2)
  assert.ok(!('script_id' in buildScheduleBody({ task: 'os.patch', scriptId: 'scr_1', target: { set_id: 's' } })))
  assert.ok(!hasTarget({}) && !hasTarget({ device_ids: [] }) && hasTarget({ tag: 'x' }))
  assert.deepEqual(cleanTarget({ device_ids: [], set_id: 's1' }), { set_id: 's1' })
})

test('@feature:tasks preselected devices come only from valid IDs in the query', () => {
  assert.deepEqual(targetsFromQuery({ device: 'dev_abcdef12' }), ['dev_abcdef12'])
  assert.deepEqual(targetsFromQuery({ devices: 'dev_abcdef12,dev_bbbbbb22,dev_abcdef12,javascript:alert(1),' }), ['dev_abcdef12', 'dev_bbbbbb22'])
  assert.deepEqual(targetsFromQuery({}), [])
})

test('@feature:tasks raising the level is a command at the device, per OS', () => {
  assert.equal(raiseCommand('macos'), 'sudo sh "/Library/Application Support/RemoteHound/remotehound-tasks" enable catalog')
  assert.equal(raiseCommand('linux', 'custom'), 'sudo sh /etc/remotehound/remotehound-tasks enable custom')
  assert.equal(raiseCommand('linux', 'anything; rm -rf /'), 'sudo sh /etc/remotehound/remotehound-tasks enable catalog', 'only known levels')
})

test('@feature:tasks the device page explains why a device cannot run tasks', () => {
  const base = { os: 'linux', transport: 'ssh-r', install_scope: 'system', agent_protocol: 2, task_level: 'catalog', task_effective: 'catalog', task_cap: '' }
  assert.deepEqual(taskCapability(base), { ok: true, reason: '', raisable: true })
  // Windows system installs run tasks (protocol 12.9); catalog is the highest level there.
  assert.deepEqual(taskCapability({ ...base, os: 'windows' }), { ok: true, reason: '', raisable: false })
  assert.match(taskCapability({ ...base, os: 'windows', install_scope: 'user' }).reason, /per-user.*Administrator PowerShell.*SYSTEM/)
  assert.match(taskCapability({ ...base, os: 'windows', agent_protocol: 1 }).reason, /too old/)
  const winOff = taskCapability({ ...base, os: 'windows', task_level: 'off', task_effective: 'off' })
  assert.ok(!winOff.ok && winOff.raisable && /as Administrator/.test(winOff.reason))
  assert.match(taskCapability({ ...base, transport: 'ssh-manual' }).reason, /typed/)
  assert.match(taskCapability({ ...base, transport: 'ssh-attended' }).reason, /one-time/)
  assert.match(taskCapability({ ...base, install_scope: 'user' }).reason, /per-user/)
  assert.match(taskCapability({ ...base, agent_protocol: 1 }).reason, /too old/)
  const off = taskCapability({ ...base, task_level: 'off', task_effective: 'off' })
  assert.ok(!off.ok && off.raisable)
  assert.match(taskCapability({ ...base, task_cap: 'off', task_effective: 'off' }).reason, /paused from the console/)
  assert.ok(!taskCapability({ ...base, task_level: 'custom', task_effective: 'custom' }).raisable)
})

test('@feature:tasks the console can only lower the level', () => {
  const caps = (d) => capChoices(d).map(c => c.cap)
  assert.deepEqual(caps({ task_level: 'custom', task_cap: '' }), ['off', 'catalog'])
  assert.deepEqual(caps({ task_level: 'catalog', task_cap: '' }), ['off'])
  assert.deepEqual(caps({ task_level: 'catalog', task_cap: 'off' }), [''])
  assert.ok(!capChoices({ task_level: 'off', task_cap: '' }).some(c => c.cap === 'custom' || c.cap === 'catalog'), 'never offers a raise')
  // An operator may only make the limit stricter: never lift or loosen it.
  const opCaps = (d) => capChoices(d, false).map(c => c.cap)
  assert.deepEqual(opCaps({ task_level: 'catalog', task_cap: 'off' }), [])
  assert.deepEqual(opCaps({ task_level: 'custom', task_cap: 'off' }), [])
  assert.deepEqual(opCaps({ task_level: 'custom', task_cap: '' }), ['off', 'catalog'])
  assert.match(taskCapability({ os: 'linux', transport: 'ssh-r', install_scope: '', agent_protocol: 2, task_level: 'catalog', task_effective: 'off' }).reason, /system-wide/)
  assert.ok(levelAllows('custom', 'catalog') && levelAllows('catalog', 'catalog'))
  assert.ok(!levelAllows('catalog', 'custom') && !levelAllows('off', 'catalog') && !levelAllows(undefined, 'catalog'))
})

test('@feature:tasks small formatters', () => {
  assert.equal(runDurationMs({ fetched_at: '2026-11-29T10:00:00Z', finished_at: '2026-11-29T10:01:30Z' }), 90000)
  assert.equal(runDurationMs({ created_at: '2026-11-29T10:00:00Z' }), null)
  assert.equal(whenSummary({ kind: 'weekly', weekday: 1, time_of_day: '03:00', timezone: 'Europe/Paris' }), 'Weekly on Monday at 03:00 (Europe/Paris)')
  assert.equal(whenSummary({ kind: 'daily', time_of_day: '01:00' }), 'Daily at 01:00 UTC')
  assert.equal(whenSummary({ kind: 'every', every_hours: 6 }), 'Every 6 hours')
  assert.equal(whenSummary({ kind: 'every', every_hours: 1 }), 'Every hour')
  assert.equal(whenSummary({ kind: 'once' }), 'Once, now')
  assert.equal(countsSummary({ done: 3, failed: 1 }), '3 done · 1 failed')
  assert.equal(countsSummary({}), 'No runs yet')
  assert.deepEqual(defaultParams(USER), { admin: 'false' })
  assert.deepEqual(defaultParams(POWER), { on: 'ac' })
  assert.deepEqual(tasksForTab([POWER, USER, PATCH], 'targeted').map(t => t.name), ['power.set', 'user.add'])
  assert.equal(byteLength('é'), 2)
})

test('@feature:tasks screens use lib/api.js only and show output as text', () => {
  for (const f of ['tasks.js', 'task-run.js']) {
    const src = readFileSync(join(here, '..', 'screens', f), 'utf8')
    assert.ok(!/\bfetch\(|innerHTML|insertAdjacentHTML/.test(src), f)
  }
  const run = readFileSync(join(here, '..', 'screens', 'task-run.js'), 'utf8')
  assert.match(run, /h\('pre', \{ class: 'task-output'[^)]*\}, r\.output\)/, 'output goes in as a text child of <pre>')
  assert.match(run, /body\.secret = o\.secret|buildScheduleBody/, 'the secret goes through buildScheduleBody')
})

test('@feature:tasks only tasks that need level custom say so; client.update also reaches level catalog', () => {
  assert.deepEqual(taskLevel({ name: 'script', level: 'custom' }), { label: 'Needs level custom', tone: 'warning', note: 'Needs devices at level custom.' })
  assert.deepEqual(taskLevel({ name: 'client.update', level: 'custom' }), { label: 'Level catalog or custom', tone: 'info', note: null })
  assert.deepEqual(taskLevel({ name: 'os.patch', level: 'catalog' }), { label: 'Level catalog', tone: 'info', note: null })
})
