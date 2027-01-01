/**
 * Tasks (/tasks) — scheduled and one-off device tasks (ADR-0007): software installs and updates, OS
 * patches, restarts, client updates, adding a user, power settings and (admins) custom scripts, on
 * devices whose owners turned tasks on.
 *
 * Tabs (mirrored in ?tab=; CLIENT_PROTOCOL §12.10): Software (software.install, software.update) |
 * Platform updates (os.patch, system.restart, client.update) | Targeted (per-machine settings and
 * facts) | Scripts (tasks.manage_scripts) | Scheduled | History. Software is the default, and
 * ?tab=catalog (links from before the split) lands there. ?device=<id> or ?devices=a,b opens the Run
 * dialog with those devices chosen (device page, device list multi-select).
 *
 * Data: GET /api/v1/tasks/catalog, GET /api/v1/tasks/scripts (+ /{id}, POST, POST /{id}/versions, DELETE),
 *       GET /api/v1/tasks/schedules (+ POST /{id}/pause|resume, DELETE /{id}), GET /api/v1/tasks/runs
 *       (filters device_id, status, schedule_id; cursor paged) and the run viewer / Run dialog in task-run.js.
 * The server enforces every rule (tasks.read / tasks.run / tasks.manage_scripts, other groups → 404);
 * the device enforces its own task level, which the console can never raise.
 */
import { h, append, replace } from '../lib/dom.js'
import { api } from '../lib/api.js'
import { can } from '../lib/session.js'
import { page, tabs, grid, button, iconButton, badge, relTime, load, filterSelect, filterUnavailable, confirmDialog, toast, toastError, drawer, skeleton, formError, deviceLink, banner } from '../lib/ui.js'
import { durationMs, osLabel } from '../lib/format.js'
import { loadCatalog, openRunDialog, openScriptForm, openRunOutput, runActions } from './task-run.js'
import { runStatus, runLive, STATUS_FILTER, tasksForTab, tabFromQuery, whenSummary, targetSummary, countsSummary, runDurationMs, targetsFromQuery, taskLevel } from '../lib/tasks-data.js'

/** The catalog card tabs: intro line and list name. */
const CARD_TABS = {
  software: { intro: 'Install software from the packages the platform deploys, as bundles plus individual packages, or update what is installed. Each device uses its own package manager: Homebrew on Macs, apt or dnf on Linux, Chocolatey on Windows (WhatsApp from the Microsoft Store, for the person signed in).', list: 'Software tasks' },
  platform: { intro: 'Keep the operating system and the RemoteHound client current, and restart machines. Each task is code in the RemoteHound client on the device: RemoteHound sends only the task name and its settings.', list: 'Platform update tasks' },
  targeted: { intro: 'Changes to individual machines, such as their power settings or a new user, and health facts. Pick the devices in the Run dialog.', list: 'Targeted tasks' },
}

export default function render(ctx) {
  const q0 = ctx.query || {}
  const preselected = targetsFromQuery(q0)
  const active = tabFromQuery(q0.tab, can('tasks.manage_scripts'))
  const history = { device_id: q0.device_id || '', status: q0.status || '', schedule_id: q0.schedule_id || '' }

  const p = page({
    title: 'Tasks',
    subtitle: 'Maintenance and one-off changes on devices that allow them: software, OS patches, restarts, users, power settings.',
    helpKey: 'tasks',
    actions: [button({ label: 'Run a task…', icon: 'domain.action.run', variant: 'primary', permission: 'tasks.run', onClick: () => run() })],
  })

  let t = null
  function run(o = {}) {
    openRunDialog({ ...o, onSaved: () => { if (t) t.select(o.goTo || 'scheduled') } })
  }

  /* ── Software, Platform updates and Targeted: cards from the catalog ── */
  function cardsTab(which) {
    return (panel) => {
      const box = h('div')
      append(panel, h('p', { class: 'muted' }, CARD_TABS[which].intro), box)
      load(box, {
        skeleton: 'cards',
        emptyKey: `tasks.${which}`,
        load: async () => tasksForTab(await loadCatalog(), which),
        isEmpty: (list) => !list.length,
        render: (list) => h('ul', { class: 'task-cards', 'aria-label': CARD_TABS[which].list }, list.map(task => h('li', { class: 'task-card' },
          h('h2', { class: 'card__title' }, task.title || task.name),
          h('p', { class: 'mono muted' }, task.name),
          task.description ? h('p', null, task.description) : null,
          h('div', { class: 'chips' },
            badge(taskLevel(task).label, taskLevel(task).tone),
            task.idempotent ? badge('Safe to repeat', 'neutral') : null,
            task.restarts ? badge('May restart', 'warning') : null,
            ...(task.os || []).map(os => badge(osLabel(os), 'neutral'))),
          h('div', { class: 'task-card__actions' }, button({ label: `Run ${task.title || task.name}…`, icon: 'domain.action.run', permission: 'tasks.run', onClick: () => run({ task: task.name }) }))))),
      })
    }
  }

  /* ── Scripts (admins) ── */
  function scriptsTab(panel) {
    append(panel, h('div', { class: 'btn-row task-toolbar' },
      h('p', { class: 'muted' }, 'Admin-written sh scripts. They run only on devices whose owners chose level custom, and only if their SHA-256 matches.'),
      button({ label: 'Add script', icon: 'action.add', variant: 'primary', onClick: () => openScriptForm({ onSaved: () => sg.reload() }) })))
    const sg = grid({
      label: 'Scripts',
      helpScreen: 'tasks',
      emptyKey: 'tasks.scripts',
      initialSort: { id: 'name', dir: 'asc' },
      onRowClick: (s) => showScript(s, () => sg.reload()),
      load: ({ signal }) => api.get('/api/v1/tasks/scripts', null, { signal }),
      columns: [
        { id: 'name', label: 'Name', primary: true },
        { id: 'latest_version', label: 'Version', align: 'end' },
        { id: 'sha256', label: 'SHA-256', value: (s) => latest(s)?.sha256 || '', render: (s) => h('span', { class: 'mono wrap' }, (latest(s)?.sha256 || '').slice(0, 16) + '…') },
        { id: 'idempotent', label: 'Safe to repeat', value: (s) => (latest(s)?.idempotent ? 'yes' : 'no') },
        { id: 'created_at', label: 'Created', render: (s) => relTime(s.created_at) },
        { id: 'actions', label: 'Actions', sortable: false, exportable: false, help: false, render: (s) => h('span', { class: 'btn-row btn-row--tight' },
          iconButton({ icon: 'domain.action.run', label: `Run ${s.name}`, size: 'sm', permission: 'tasks.run', onClick: () => run({ task: 'script', scriptId: s.id }) }),
          iconButton({ icon: 'action.edit', label: `Add a version of ${s.name}`, size: 'sm', onClick: () => openScriptForm({ script: s, onSaved: () => sg.reload() }) }),
          iconButton({ icon: 'action.delete', label: `Delete ${s.name}`, size: 'sm', onClick: () => deleteScript(s, () => sg.reload()) })) },
      ],
    })
    append(panel, sg.el)
  }

  /* ── Scheduled ── */
  function scheduledTab(panel) {
    const q = { state: '' }
    const sch = grid({
      label: 'Scheduled tasks',
      helpScreen: 'tasks',
      emptyKey: 'tasks.scheduled',
      initialSort: { id: 'next_run_at', dir: 'asc' },
      query: q,
      toolbar: filterSelect({ label: 'State', value: '', options: [{ value: 'active', label: 'Active' }, { value: 'paused', label: 'Paused' }, { value: 'finished', label: 'Finished' }], onChange: (v) => { q.state = v; sch.reload(q) } }),
      onClearFilters: () => { q.state = ''; sch.reload(q) },
      onRowClick: (s) => { history.schedule_id = s.id; history.device_id = ''; history.status = ''; t.select('history') },
      load: ({ query, signal }) => api.get('/api/v1/tasks/schedules', query.state ? { state: query.state } : null, { signal }),
      columns: [
        { id: 'name', label: 'Name', primary: true, value: (s) => s.name || s.task },
        { id: 'task', label: 'Task', className: 'mono' },
        { id: 'target', label: 'Target', value: (s) => targetSummary(s.target, s.target_label) },
        { id: 'when', label: 'When', value: (s) => whenSummary(s.when) },
        { id: 'state', label: 'State', render: (s) => h('span', { class: 'cell-stack' }, badge(s.state, s.state === 'active' ? 'success' : s.state === 'paused' ? 'warning' : 'neutral'), s.paused_reason ? h('span', { class: 'cell-sub' }, s.paused_reason) : null) },
        { id: 'next_run_at', label: 'Next run', render: (s) => (s.next_run_at ? relTime(s.next_run_at) : h('span', { class: 'muted' }, '—')) },
        { id: 'counts', label: 'Runs', sortable: false, value: (s) => countsSummary(s.counts) },
        { id: 'actions', label: 'Actions', sortable: false, exportable: false, help: false, render: (s) => scheduleActions(s, () => sch.reload(q)) },
      ],
    })
    append(panel, sch.el)
  }

  function scheduleActions(s, done) {
    if (!can('tasks.run') || s.state === 'finished') return null
    // Server schedules (health collection, ADR-0010; posture checks, ADR-0015) are kept by Settings and changed only there.
    if (s.system) return can('settings.write') ? h('a', { class: 'link', href: '/settings' }, 'Change in Settings') : null
    const label = s.name || s.task
    return h('span', { class: 'btn-row btn-row--tight' },
      s.state === 'paused'
        ? iconButton({ icon: 'domain.action.start', label: `Resume ${label}`, size: 'sm', onClick: () => act(`/api/v1/tasks/schedules/${encodeURIComponent(s.id)}/resume`, 'Resumed', done) })
        : iconButton({ icon: 'domain.action.pause', label: `Pause ${label}`, size: 'sm', onClick: () => act(`/api/v1/tasks/schedules/${encodeURIComponent(s.id)}/pause`, 'Paused', done) }),
      iconButton({ icon: 'domain.action.stop', label: `Stop ${label}`, size: 'sm', onClick: () => stopSchedule(s, done) }))
  }

  async function act(path, msg, done) {
    try { await api.post(path, {}); toast(msg, { tone: 'success' }); done() } catch (err) { toastError(err) }
  }

  async function stopSchedule(s, done) {
    const ok = await confirmDialog({ title: `Stop ${s.name || s.task}?`, body: 'No further runs are created and waiting runs are canceled. Runs already on a device finish.', confirmLabel: 'Stop', tone: 'danger' })
    if (!ok) return
    try { await api.del(`/api/v1/tasks/schedules/${encodeURIComponent(s.id)}`); toast('Schedule stopped', { tone: 'success' }); done() } catch (err) { toastError(err) }
  }

  /* ── History ── */
  function historyTab(panel) {
    const devFilter = filterSelect({ label: 'Device', value: history.device_id, options: [], onChange: (v) => { history.device_id = v; apply() } })
    const toolbar = h('div', { class: 'filters' },
      filterSelect({ label: 'Status', value: history.status, options: STATUS_FILTER.map(s => ({ value: s, label: runStatus(s).label })), onChange: (v) => { history.status = v; apply() } }),
      devFilter,
      history.schedule_id ? button({ label: 'All schedules', icon: 'domain.action.clear', size: 'sm', variant: 'ghost', onClick: () => { history.schedule_id = ''; apply() } }) : null)
    api.get('/api/v1/devices', { page_size: 200 }).then(r => {
      const sel = devFilter.querySelector('select')
      for (const dv of r.data || []) sel.append(h('option', { value: dv.id }, dv.name))
      // A device from ?device_id= beyond the first 200 still shows as the filter in force.
      if (history.device_id && !(r.data || []).some(dv => dv.id === history.device_id)) sel.append(h('option', { value: history.device_id }, history.device_id))
      sel.value = history.device_id
    }).catch((err) => filterUnavailable(devFilter, 'Devices', err))
    const apply = () => { ctx.setQuery({ tab: 'history', ...Object.fromEntries(Object.entries(history).filter(([, v]) => v)) }); hg.reload(history) }
    const hg = grid({
      label: 'Task runs',
      helpScreen: 'tasks',
      emptyKey: 'tasks.history',
      exportName: 'task-runs',
      searchable: false,
      toolbar,
      query: history,
      initialSort: { id: 'created_at', dir: 'desc' },
      onClearFilters: () => { history.device_id = ''; history.status = ''; history.schedule_id = ''; apply() },
      onRowClick: (r) => openRunOutput(r.id, { onChanged: () => hg.refresh() }),
      load: ({ pageToken, query, signal }) => api.get('/api/v1/tasks/runs', { ...query, page_size: 50, page_token: pageToken }, { signal }),
      columns: [
        { id: 'device', label: 'Device', value: (r) => r.device_name || r.device_id, render: (r) => deviceLink({ device_id: r.device_id, device_name: r.device_name }) },
        { id: 'task', label: 'Task', className: 'mono', primary: true },
        { id: 'status', label: 'Status', value: (r) => runStatus(r.status).label, render: (r) => {
          const live = runLive(r)
          return h('span', { class: 'cell-stack' },
            live?.state === 'hung' ? badge('Probably hung', 'warning') : badge(runStatus(r.status).label, runStatus(r.status).tone),
            live ? h('span', { class: 'cell-sub' }, live.text, live.since ? [' · since ', relTime(live.since)] : null) : null,
            r.reason ? h('span', { class: 'cell-sub' }, r.reason) : null)
        } },
        { id: 'created_at', label: 'Created', render: (r) => relTime(r.created_at) },
        { id: 'finished_at', label: 'Finished', render: (r) => (r.finished_at ? relTime(r.finished_at) : null) },
        { id: 'took', label: 'Took', value: (r) => runDurationMs(r), render: (r) => (runDurationMs(r) !== null ? durationMs(runDurationMs(r)) : null) },
        { id: 'exit_code', label: 'Exit', align: 'end', className: 'mono' },
        { id: 'actions', label: 'Actions', sortable: false, exportable: false, help: false, render: (r) => h('span', { class: 'btn-row btn-row--tight' },
          button({ label: 'Output', size: 'sm', variant: 'ghost', icon: 'object.document', onClick: () => openRunOutput(r.id, { onChanged: () => hg.refresh() }) }),
          runActions(r, () => hg.refresh())) },
      ],
    })
    append(panel, hg.el)
    const timer = setInterval(() => { if (!document.hidden) hg.refresh() }, 15000)
    return () => clearInterval(timer)
  }

  // tabs() selects the first tab at once; that is the URL already shown, so it is not rewritten
  // (rewriting it dropped ?devices= from the device list's link).
  let shown = false
  t = tabs({
    label: 'Task sections',
    active,
    onChange: (id) => shown && ctx.setQuery(id === 'software' ? {} : { tab: id, ...(id === 'history' ? Object.fromEntries(Object.entries(history).filter(([, v]) => v)) : {}) }),
    tabs: [
      { id: 'software', label: 'Software', icon: 'domain.action.bundle', render: cardsTab('software') },
      { id: 'platform', label: 'Platform updates', icon: 'action.refresh', render: cardsTab('platform') },
      { id: 'targeted', label: 'Targeted', icon: 'domain.action.tune', render: cardsTab('targeted') },
      can('tasks.manage_scripts') ? { id: 'scripts', label: 'Scripts', icon: 'object.document', render: scriptsTab } : null,
      { id: 'scheduled', label: 'Scheduled', icon: 'object.calendar', render: scheduledTab },
      { id: 'history', label: 'History', icon: 'domain.object.clock', render: historyTab },
    ].filter(Boolean),
  })
  shown = true
  if (preselected.length && can('tasks.run')) {
    append(p.body, banner('info', `${preselected.length === 1 ? '1 device' : `${preselected.length} devices`} chosen`, 'Pick a task in the Run dialog; the preview shows which of them can take it.',
      button({ label: 'Run a task on them', icon: 'domain.action.run', size: 'sm', onClick: () => run({ deviceIds: preselected }) })))
    queueMicrotask(() => run({ deviceIds: preselected }))
  }
  append(p.body, t.el)
  return p.el
}

function latest(s) {
  return (s.versions || []).find(v => v.version === s.latest_version) || (s.versions || []).slice(-1)[0]
}

/** A script's versions with their SHA-256 and body (GET /api/v1/tasks/scripts/{id}). */
function showScript(s, onChanged) {
  const body = h('div', { class: 'form' }, skeleton('detail', 3))
  const d = drawer({ title: s.name, size: 'lg', content: body,
    actions: { cancel: 'Close',
      primary: button({ label: 'Add version', icon: 'action.add', onClick: () => { d.close(); openScriptForm({ script: s, onSaved: onChanged }) } }) } })
  api.get(`/api/v1/tasks/scripts/${encodeURIComponent(s.id)}`).then(r => {
    const sc = r.data
    replace(body,
      sc.description ? h('p', null, sc.description) : null,
      [...(sc.versions || [])].reverse().map(v => h('section', { class: 'card', 'aria-label': `Version ${v.version}` },
        h('h3', { class: 'card__title' }, `Version ${v.version}`, ' ', v.idempotent ? badge('Safe to repeat', 'neutral') : null),
        h('p', { class: 'muted' }, 'SHA-256 ', h('span', { class: 'mono wrap' }, v.sha256), ` · ${v.size} bytes · `, relTime(v.created_at), v.created_by ? ` by ${v.created_by}` : ''),
        v.body ? h('pre', { class: 'task-output', tabindex: '0', 'aria-label': `Version ${v.version} script` }, v.body) : null)))
  }).catch(err => replace(body, formError(err)))
}

async function deleteScript(s, done) {
  const ok = await confirmDialog({ title: `Delete ${s.name}?`, body: 'Every version is removed. A script that an active schedule uses cannot be deleted; stop the schedule first.', confirmLabel: 'Delete script', tone: 'danger' })
  if (!ok) return
  try { await api.del(`/api/v1/tasks/scripts/${encodeURIComponent(s.id)}`); toast('Script deleted', { tone: 'success' }); done() } catch (err) { toastError(err) }
}
