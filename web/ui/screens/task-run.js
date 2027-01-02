/**
 * The Run dialog for device tasks (ADR-0007) — shared by the Tasks screen, the device page's Tasks tab
 * and the device list's multi-select. Not a route.
 *
 * Data: GET /api/v1/tasks/catalog, GET /api/v1/devices (pickers), GET /api/v1/tasks/sets,
 *       GET /api/v1/tasks/scripts (custom scripts, tasks.manage_scripts), POST /api/v1/tasks/preview
 *       (live: eligible / not eligible with reasons), POST /api/v1/tasks/schedules (create),
 *       POST /api/v1/tasks/sets (save the chosen devices as a set).
 * Parameters are built from the catalog schema the server sends; lib/tasks-data.js checks them the
 * same way the device's runner will (the runner is the authority). A secret (user.add password) is
 * sent as the top-level `secret`, never in params, and never shown again.
 * security.scan (ADR-0025) has its own settings, built from GET /api/v1/security-scan/catalog (scan-options.js).
 */
import { h, replace } from '../lib/dom.js'
import { api } from '../lib/api.js'
import { can, groups } from '../lib/session.js'
import { drawer, field, checkList, button, segmented, toast, toastError, applyFieldErrors, formError, banner, badge, skeleton, describeError, kv, deviceLink, confirmDialog, optionsUnavailable, exactTime } from '../lib/ui.js'
import { osLabel, durationMs } from '../lib/format.js'
import { localToISO } from '../lib/firewall-data.js'
import { REFERENCE_SCRIPTS, referenceScript } from '../lib/reference-scripts.js'
import { validateParams, buildScheduleBody, defaultParams, hasTarget, cleanTarget, WEEKDAY_OPTIONS, byteLength, runStatus, runDurationMs, runLive, setItems, bundlePackageLabels, listJoin, taskLevel } from '../lib/tasks-data.js'
import { SCAN_TASK, targetOSes } from '../lib/scan-data.js'
import { loadScanCatalog, scanOptions } from './scan-options.js'

let catalogCache = null
/** The catalog, cached for the page's life (it changes only with a server release). */
export async function loadCatalog() {
  if (!catalogCache) catalogCache = api.get('/api/v1/tasks/catalog').then(r => r.data || []).catch((e) => { catalogCache = null; throw e })
  return catalogCache
}

async function loadDevices() {
  const out = []
  let token = ''
  for (let i = 0; i < 10; i++) {
    const r = await api.get('/api/v1/devices', { page_size: 200, page_token: token || undefined })
    out.push(...(r.data || []))
    token = r.meta?.next_page_token || ''
    if (!token) break
  }
  return out.sort((a, b) => String(a.name).localeCompare(String(b.name)))
}

/**
 * Open the Run dialog.
 * @param {{task?:string, params?:Record<string,string>, deviceIds?:string[], scriptId?:string, onSaved?:(schedule:any)=>void}} [o]
 */
export function openRunDialog(o = {}) {
  const msg = h('div', { class: 'form__msg' })
  const form = h('form', { class: 'form', novalidate: true, id: 'task-run-form' }, msg, skeleton('detail', 3))
  const submit = button({ label: 'Run task', icon: 'domain.action.run', variant: 'primary', type: 'submit' })
  submit.setAttribute('form', 'task-run-form')
  const d = drawer({ title: 'Run a task', size: 'lg', content: form,
    actions: { primary: submit } })

  // A picker list that fails leaves the dialog usable (empty list) but says so, with the request ID.
  const failed = []
  const orEmpty = (label) => (err) => { failed.push([label, err]); return [] }
  Promise.all([
    loadCatalog(),
    loadDevices().catch(orEmpty('Devices')),
    api.get('/api/v1/tasks/sets').then(r => r.data || []).catch(orEmpty('Saved sets')),
    groups().catch(orEmpty('Groups')),
    can('tasks.manage_scripts') ? api.get('/api/v1/tasks/scripts').then(r => r.data || []).catch(orEmpty('Scripts')) : Promise.resolve([]),
    can('device.scan') ? loadScanCatalog().catch((err) => { failed.push(['Scan levels and tools', err]); return null }) : null,
  ]).then(([catalog, devices, sets, grps, scripts, scanCatalog]) => build(catalog, devices, sets, grps, scripts, scanCatalog))
    .catch(err => { replace(form, formError(err)); submit.disabled = true })

  function loadWarning() {
    if (!failed.length) return null
    const el = banner('warning', 'Some lists could not be loaded', null)
    el.querySelector('.banner__text').append(h('ul', null, failed.map(([label, err]) => h('li', null, optionsUnavailable(label, err)))))
    return el
  }

  function build(catalog, devices, sets, grps, scripts, scanCatalog) {
    const choices = catalog.filter(t => t.name !== 'script' || can('tasks.manage_scripts'))
    if (!choices.length) { replace(form, banner('info', 'No tasks available', 'The server sent an empty catalog.')); submit.disabled = true; return }
    const first = choices.find(t => t.name === o.task) || choices[0]
    const f = {
      task: field({ id: 'tasks.task', label: 'Task', type: 'select', value: first.name, options: choices.map(t => ({ value: t.name, label: t.title || t.name })), onInput: () => onTask() }),
      script_id: field({ id: 'tasks.script_id', label: 'Script', type: 'select', value: o.scriptId || scripts[0]?.id || '',
        options: scripts.length ? scripts.map(s => ({ value: s.id, label: `${s.name} (version ${s.latest_version})` })) : [{ value: '', label: 'No scripts yet' }], onInput: () => schedulePreview() }),
      name: field({ id: 'tasks.name', label: 'Name (optional)', maxlength: 80, placeholder: 'e.g. Monthly patching' }),
    }
    const taskAbout = h('p', { class: 'muted' })
    const paramsBox = h('div', { class: 'form task-params' })
    let paramFields = {}
    let scan = null // scanOptions() while the task is security.scan

    // ── targets ──
    let targetKind = 'devices'
    const devOpts = devices.map(dv => ({ value: dv.id, label: h('span', null, dv.name, ' ', h('span', { class: 'muted' }, osLabel(dv.os))) }))
    const tf = {
      device_ids: checkList({ id: 'tasks.devices', label: 'Devices', options: devOpts, value: o.deviceIds || [], emptyText: 'No devices you can see.' }),
      set_id: field({ id: 'tasks.set_id', label: 'Saved set', type: 'select', options: [{ value: '', label: sets.length ? 'Choose a set' : 'No saved sets yet' }, ...sets.map(s => ({ value: s.id, label: s.name }))], onInput: () => schedulePreview() }),
      group_id: field({ id: 'tasks.group_id', label: 'Group', type: 'select', options: [{ value: '', label: 'Choose a group' }, ...grps.map(g => ({ value: g.id, label: g.name }))], onInput: () => schedulePreview() }),
      tag: field({ id: 'tasks.tag', label: 'Tag', maxlength: 32, placeholder: 'e.g. kiosk', onInput: () => schedulePreview() }),
    }
    tf.device_ids.el.addEventListener('change', () => schedulePreview())
    const setName = field({ id: 'tasks.set_name', label: 'Save these devices as a set', maxlength: 80, placeholder: 'Set name' })
    const saveSet = can('tasks.run') ? h('div', { class: 'task-saveset' }, setName.el, button({ label: 'Save set', icon: 'action.save', size: 'sm', onClick: async () => {
      const name = setName.get().trim()
      const ids = tf.device_ids.get()
      if (!name) { setName.setError('Give the set a name.'); return }
      if (!ids.length) { setName.setError('Choose at least one device first.'); return }
      try {
        const r = await api.post('/api/v1/tasks/sets', { name, device_ids: ids })
        setName.setError(''); setName.set('')
        toast(`Saved set ${name}`, { tone: 'success' })
        if (r?.data?.id) tf.set_id.input.append(h('option', { value: r.data.id }, name))
      } catch (err) { if (!applyFieldErrors({ name: setName, device_ids: setName }, err)) toastError(err) }
    } })) : null
    const targetBox = h('div', { class: 'task-target' })
    const paintTarget = () => {
      const parts = { devices: [tf.device_ids.el, saveSet], set: [tf.set_id.el], group: [tf.group_id.el], tag: [tf.tag.el] }
      replace(targetBox, parts[targetKind])
      schedulePreview()
    }
    const targetSwitch = segmented({ label: 'Target', value: targetKind, onChange: (v) => { targetKind = v; paintTarget() },
      options: [{ value: 'devices', label: 'Devices' }, { value: 'set', label: 'Saved set' }, { value: 'group', label: 'Group' }, { value: 'tag', label: 'Tag' }] })

    // ── preview ──
    const preview = h('section', { class: 'task-preview', 'aria-live': 'polite', 'aria-label': 'Who gets this task' })
    let pvTimer = null
    let pvSeq = 0
    function currentTarget() {
      return cleanTarget({
        device_ids: targetKind === 'devices' ? tf.device_ids.get() : [],
        set_id: targetKind === 'set' ? tf.set_id.get() : '',
        group_id: targetKind === 'group' ? tf.group_id.get() : '',
        tag: targetKind === 'tag' ? tf.tag.get() : '',
      })
    }
    function schedulePreview() {
      scan?.setTargets(targetOSes(currentTarget(), devices, sets))
      clearTimeout(pvTimer)
      pvTimer = setTimeout(runPreview, 350)
    }
    async function runPreview() {
      const target = currentTarget()
      const seq = ++pvSeq // before the empty-target return, so an older preview in flight is dropped
      if (!hasTarget(target)) { replace(preview, h('p', { class: 'muted' }, 'Choose a target to see which devices would get this task.')); return }
      replace(preview, skeleton('rows', 2))
      const body = { task: f.task.get(), target }
      if (body.task === 'script' && f.script_id.get()) body.script_id = f.script_id.get()
      try {
        const r = await api.post('/api/v1/tasks/preview', body)
        if (seq !== pvSeq) return
        const el = r.data?.eligible || []
        const ne = r.data?.not_eligible || []
        replace(preview,
          h('h3', { class: 'card__title' }, `Eligible (${el.length})`),
          el.length ? h('ul', { class: 'task-preview__list', 'aria-label': 'Eligible devices' }, el.map(x => h('li', null, x.name || x.device_id, ' ', x.online ? badge('Online', 'success') : badge('Offline: runs when it reconnects in the window', 'neutral'))))
            : h('p', { class: 'muted' }, 'No device can take this task right now.'),
          ne.length ? h('h3', { class: 'card__title' }, `Not eligible (${ne.length})`) : null,
          ne.length ? h('ul', { class: 'task-preview__list', 'aria-label': 'Devices that are not eligible' }, ne.map(x => h('li', null, h('strong', null, x.name || x.device_id), ': ', x.reason))) : null)
      } catch (err) {
        if (seq !== pvSeq) return
        const de = describeError(err)
        replace(preview, banner('warning', 'Could not check the target', [de.detail, de.fix].filter(Boolean).join(' ') + (de.requestId ? ` (request ID ${de.requestId})` : '')))
      }
    }

    // ── when ──
    let whenKind = 'once-now'
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'
    const wf = {
      at: field({ id: 'tasks.at', label: 'Run at', type: 'datetime-local' }),
      time_of_day: field({ id: 'tasks.time_of_day', label: 'Time of day', type: 'time', value: '02:00' }),
      weekday: field({ id: 'tasks.weekday', label: 'Day of the week', type: 'select', value: '0', options: WEEKDAY_OPTIONS }),
      timezone: field({ id: 'tasks.timezone', label: 'Time zone', value: tz, maxlength: 64, mono: true }),
      window_minutes: field({ id: 'tasks.window_minutes', label: 'Window', type: 'number', min: 15, max: 10080, suffix: 'minutes', placeholder: 'default' }),
    }
    const whenBox = h('div', { class: 'form' })
    const whenSwitchBox = h('div')
    const paintWhen = () => {
      const parts = { 'once-now': [], 'once-at': [wf.at.el], daily: [wf.time_of_day.el, wf.timezone.el], weekly: [wf.weekday.el, wf.time_of_day.el, wf.timezone.el] }
      replace(whenBox, parts[whenKind], wf.window_minutes.el)
    }
    function paintWhenSwitch(recurring) {
      if (!recurring && (whenKind === 'daily' || whenKind === 'weekly')) whenKind = 'once-now'
      const options = [{ value: 'once-now', label: 'Now' }, { value: 'once-at', label: 'At a time' }]
      if (recurring) options.push({ value: 'daily', label: 'Daily' }, { value: 'weekly', label: 'Weekly' })
      replace(whenSwitchBox, segmented({ label: 'When', value: whenKind, options, onChange: (v) => { whenKind = v; paintWhen() } }))
      paintWhen()
    }

    // ── rollout ──
    const rf = {
      concurrency: field({ id: 'tasks.concurrency', label: 'Devices at a time', type: 'number', min: 0, max: 1000, placeholder: 'No limit' }),
      stop_failure_pct: field({ id: 'tasks.stop_failure_pct', label: 'Pause if more than this many fail', type: 'number', min: 0, max: 100, suffix: '%', placeholder: 'Never' }),
    }

    // A set parameter (software.install bundles / packages): a checkbox group in a fieldset. A bundle
    // shows the packages it installs, so nobody has to guess what "Network tools" brings.
    function setField(t, p, id, label, v) {
      const isBundles = (p.choices || []).some(c => c.packages?.length)
      const options = (p.choices || []).map(c => ({
        value: c.value,
        label: isBundles
          ? h('span', { class: 'cell-stack' }, h('span', null, c.label), h('span', { class: 'cell-sub' }, `Includes ${listJoin(bundlePackageLabels(t, c))}.`))
          : c.label,
      }))
      const cl = checkList({ id, label, options, value: Array.isArray(v) ? v : setItems(v) })
      cl.el.classList.add('task-set', isBundles ? 'task-set--bundles' : 'task-set--items')
      return cl
    }

    function paramField(p, vals, t) {
      const id = `tasks.param_${p.name.replace(/[^\w]/g, '_')}`
      const label = p.label || p.name
      const v = vals[p.name]
      switch (p.type) {
        case 'set': return setField(t, p, id, label, v)
        case 'enum': return field({ id, label, type: 'select', required: p.required, value: v ?? p.enum?.[0], options: (p.enum || []).map(x => ({ value: x, label: x })) })
        case 'bool': return field({ id, label, type: 'checkbox', value: v === 'true' })
        case 'int': return field({ id, label, type: 'number', required: p.required, min: p.min, max: p.max, value: v ?? '', placeholder: p.required ? '' : 'Leave as it is' })
        case 'secret': return field({ id, label, type: 'password', required: p.required, maxlength: 128, autocomplete: 'new-password' })
        default: return field({ id, label, required: p.required, maxlength: 128, value: v ?? '' })
      }
    }

    function selectedTask() { return choices.find(t => t.name === f.task.get()) || first }
    function onTask() {
      const t = selectedTask()
      // Prefilled values (e.g. a Health fix: power.set sleep 0 on AC) apply to the task they came with.
      const vals = { ...defaultParams(t), ...(t.name === o.task ? (o.params || {}) : {}) }
      paramFields = {}
      scan = null
      const els = []
      if (t.name === SCAN_TASK && scanCatalog) {
        const given = t.name === o.task ? (o.params || {}) : {}
        scan = scanOptions({ catalog: scanCatalog, level: given.level, tools: given.tools })
        els.push(scan.el)
      }
      for (const p of t.params || []) {
        if (scan && scan[p.name]) { paramFields[p.name] = { f: scan[p.name], p }; continue }
        const pf = paramField(p, vals, t)
        paramFields[p.name] = { f: pf, p }
        els.push(pf.el)
      }
      const meta = [t.description, taskLevel(t).note,
        t.restarts ? 'It may restart the machine.' : null, t.os?.length ? `Runs on ${listJoin(t.os.map(osLabel))}.` : null,
        t.at_least_one?.length > 1 ? `Set at least one: ${listJoin(t.at_least_one.map(n => String((t.params || []).find(p => p.name === n)?.label || n).split(' (')[0].toLowerCase()), 'or')}.` : null].filter(Boolean).join(' ')
      taskAbout.textContent = meta
      replace(paramsBox, t.name === 'script' ? f.script_id.el : null, els.length ? els : (t.name === 'script' ? null : h('p', { class: 'muted' }, 'This task has no settings.')))
      paintWhenSwitch(t.recurring !== false)
      schedulePreview()
    }

    replace(form, loadWarning(), msg,
      f.task.el, taskAbout,
      h('fieldset', { class: 'task-fieldset' }, h('legend', { class: 'field__label' }, 'Settings'), paramsBox),
      h('fieldset', { class: 'task-fieldset' }, h('legend', { class: 'field__label' }, 'Target'), targetSwitch, targetBox, preview),
      h('fieldset', { class: 'task-fieldset' }, h('legend', { class: 'field__label' }, 'When'), whenSwitchBox, whenBox),
      h('fieldset', { class: 'task-fieldset' }, h('legend', { class: 'field__label' }, 'Rollout'), rf.concurrency.el, rf.stop_failure_pct.el),
      f.name.el)
    onTask()
    paintTarget()
    d.el.addEventListener('close', () => clearTimeout(pvTimer))

    form.addEventListener('submit', async (ev) => {
      ev.preventDefault()
      replace(msg)
      const t = selectedTask()
      const raw = {}
      let secret = ''
      for (const [name, { f: pf, p }] of Object.entries(paramFields)) {
        pf.setError('')
        if (p.type === 'secret') secret = pf.input.value
        else if (p.type === 'bool') raw[name] = pf.get() ? 'true' : 'false'
        else if (p.type === 'set') raw[name] = pf.get() // the chosen values; validateParams orders and joins them
        else raw[name] = pf.get() === null ? '' : String(pf.get())
      }
      const v = validateParams(t, raw, secret)
      const noTools = scan?.problem()
      if (noTools) v.errors.tools = noTools
      const fieldMap = { task: f.task, script_id: f.script_id, name: f.name, target: tf.device_ids, ...wf, ...rf, when: wf.time_of_day }
      for (const [name, { f: pf }] of Object.entries(paramFields)) { fieldMap[`params.${name}`] = pf; if (paramFields[name].p.type === 'secret') fieldMap.secret = pf }
      for (const [name, m] of Object.entries(v.errors)) paramFields[name]?.f.setError(m)
      if (Object.keys(v.errors).length) {
        // A checkbox group's input is its fieldset: focus its first box instead.
        const first = paramFields[Object.keys(v.errors)[0]]?.f.input
        ;(first?.matches?.('fieldset') ? first.querySelector('input') : first)?.focus()
        return
      }
      const target = currentTarget()
      if (!hasTarget(target)) { tf.device_ids.setError('Choose who gets this task.'); return }
      if (t.name === 'script' && !f.script_id.get()) { f.script_id.setError('Choose a script (add one on the Scripts tab).'); return }
      const when = { kind: whenKind.startsWith('once') ? 'once' : whenKind }
      if (whenKind === 'once-at') {
        when.at = localToISO(wf.at.get())
        if (!when.at) { wf.at.setError('Choose a date and time.'); wf.at.input.focus(); return }
      }
      if (when.kind !== 'once') {
        when.time_of_day = wf.time_of_day.get()
        when.weekday = wf.weekday.get()
        when.timezone = wf.timezone.get().trim() || 'UTC'
        if (!/^[0-2]\d:[0-5]\d$/.test(when.time_of_day || '')) { wf.time_of_day.setError('Choose a time.'); return }
      }
      if (wf.window_minutes.get()) when.window_minutes = wf.window_minutes.get()
      const body = buildScheduleBody({ task: t.name, params: v.params, secret: v.secret, scriptId: f.script_id.get(), name: f.name.get(),
        target, when, concurrency: rf.concurrency.get(), stopFailurePct: rf.stop_failure_pct.get() })
      submit.disabled = true
      try {
        const r = await api.post('/api/v1/tasks/schedules', body)
        d.close()
        toast(when.kind === 'once' && !when.at ? `${t.title || t.name}: started` : `${t.title || t.name}: scheduled`, { tone: 'success',
          detail: 'Follow it on the Tasks screen (Scheduled and History).' })
        o.onSaved?.(r?.data)
      } catch (err) {
        if (!applyFieldErrors(fieldMap, err)) replace(msg, formError(err))
      } finally { submit.disabled = false }
    })
  }
  return d
}

/**
 * The add-script / add-version drawer (Scripts tab).
 * @param {{script?:any, onSaved?:()=>void}} o
 */
export function openScriptForm(o = {}) {
  const s = o.script
  const isNew = !s
  const f = {
    name: isNew ? field({ id: 'tasks.script_name', label: 'Name', required: true, maxlength: 80 }) : null,
    description: isNew ? field({ id: 'tasks.script_description', label: 'Description', type: 'textarea', rows: 2, maxlength: 500 }) : null,
    body: field({ id: 'tasks.script_body', label: 'Script (sh)', type: 'textarea', rows: 14, mono: true, required: true,
      placeholder: '#!/bin/sh\n# remotehound: idempotent\nset -eu\n…' }),
  }
  const size = h('p', { class: 'muted', 'aria-live': 'polite' })
  const upd = () => { const n = byteLength(f.body.input.value); size.textContent = `${n} of 65536 bytes` }
  f.body.input.addEventListener('input', upd)
  upd()
  // A reference script only fills the form; the admin reads it and saves it as their own script.
  const reference = isNew ? field({ id: 'tasks.script_reference', label: 'Start from a reference script', type: 'select', value: '',
    options: [{ value: '', label: 'None (write your own)' }, ...REFERENCE_SCRIPTS.map(r => ({ value: r.id, label: `${r.name}${r.changes ? '' : ' (read-only)'}` }))],
    onInput: () => {
      const r = referenceScript(reference.get())
      if (!r) return
      f.name.input.value = r.name
      f.description.input.value = r.description
      f.body.input.value = r.body
      upd()
    } }) : null
  const msg = h('div', { class: 'form__msg' })
  const form = h('form', { class: 'form', novalidate: true, id: 'task-script-form' }, msg,
    banner('warning', 'Runs as root', 'A script runs as root on every device at level custom that you send it to. Its SHA-256 is checked on the device before it runs.'),
    reference?.el, f.name?.el, f.description?.el, f.body.el, size)
  const save = button({ label: isNew ? 'Add script' : 'Add version', icon: 'action.save', variant: 'primary', type: 'submit' })
  save.setAttribute('form', 'task-script-form')
  const d = drawer({ title: isNew ? 'Add a script' : `Add a version of ${s.name}`, size: 'lg', content: form,
    actions: { primary: save } })
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault()
    replace(msg)
    const body = f.body.input.value
    if (!body.trim()) { f.body.setError('Paste or write the script.'); return }
    if (byteLength(body) > 65536) { f.body.setError('At most 64 KiB.'); return }
    save.disabled = true
    try {
      let r
      if (isNew) {
        const name = f.name.get().trim()
        if (!name) { f.name.setError('Give the script a name.'); return }
        r = await api.post('/api/v1/tasks/scripts', { name, description: f.description.get().trim(), body })
      } else {
        r = await api.post(`/api/v1/tasks/scripts/${encodeURIComponent(s.id)}/versions`, { body })
      }
      d.close()
      const v = (r?.data?.versions || []).slice(-1)[0]
      toast(isNew ? 'Script saved' : `Version ${r?.data?.latest_version ?? ''} saved`, { tone: 'success', detail: v?.sha256 ? `SHA-256 ${v.sha256}` : undefined })
      o.onSaved?.()
    } catch (err) {
      const fm = { body: f.body }
      if (f.name) { fm.name = f.name; fm.description = f.description }
      if (!applyFieldErrors(fm, err)) replace(msg, formError(err))
    } finally { save.disabled = false }
  })
  return d
}

/**
 * The output viewer for one run (History, device page). Output is shown as text in a <pre>, never as HTML.
 * @param {string} runId
 * @param {{onChanged?:()=>void}} [o]
 */
export function openRunOutput(runId, o = {}) {
  const body = h('div', { class: 'form' }, skeleton('detail', 3))
  // While the run is open the panel re-reads it every 10 s (quietly, keeping what it shows if a
  // read fails) and tells the list when it finishes; closing the panel stops that.
  let timer = 0, busy = false, wasOpen = false, closed = false
  const d = drawer({ title: 'Task run', size: 'lg', content: body, onClose: () => { closed = true; clearTimeout(timer) } })
  const later = () => { if (!closed) timer = setTimeout(function tick() { if (document.hidden) timer = setTimeout(tick, 10000); else paint(true) }, 10000) }
  async function paint(quiet = false) {
    if (busy) return
    busy = true
    clearTimeout(timer)
    if (!quiet) replace(body, skeleton('detail', 3))
    try {
      const r = (await api.get(`/api/v1/tasks/runs/${encodeURIComponent(runId)}`)).data
      if (closed) return
      const st = runStatus(r.status)
      // Never repaint under someone's keyboard focus (it would be lost): try again later.
      if (quiet && !st.terminal && body.contains(document.activeElement)) { later(); return }
      const live = runLive(r)
      if (wasOpen && st.terminal) o.onChanged?.()
      wasOpen = !st.terminal
      d.setTitle(`${r.task} on ${r.device_name || r.device_id}`)
      const params = Object.entries(r.params || {}).map(([k, v]) => `${k}=${v === '' ? 'none' : v}`).join(' ') // '' e.g. a scan with no tool left
      const took = runDurationMs(r)
      replace(body,
        kv([
          ['Status', live?.state === 'hung' ? badge('Probably hung', 'warning') : badge(st.label, st.tone)],
          live ? ['Progress', h('span', { class: 'cell-stack', role: 'status' }, live.text, live.since ? h('span', { class: 'cell-sub' }, 'Offline since ', exactTime(live.since)) : null)] : null,
          r.reason ? ['Reason', r.reason] : null,
          ['Device', deviceLink({ device_id: r.device_id, device_name: r.device_name })],
          r.schedule_name ? ['Schedule', r.schedule_name] : null,
          params ? ['Settings', h('span', { class: 'mono wrap' }, params)] : null,
          ['Exit code', r.exit_code === null || r.exit_code === undefined ? null : h('span', { class: 'mono' }, String(r.exit_code))],
          ['Created', exactTime(r.created_at)],
          ['Finished', r.finished_at ? exactTime(r.finished_at) : null],
          ['Took', took !== null ? durationMs(took) : null],
          ['Deadline', r.deadline ? exactTime(r.deadline) : null],
        ]),
        h('h3', { class: 'card__title' }, 'Output'),
        r.output
          ? h('pre', { class: 'task-output', tabindex: '0', 'aria-label': 'Task output' }, r.output)
          : h('p', { class: 'muted' }, st.terminal ? 'This run produced no output.' : 'No output yet: the device sends it when the run finishes.'),
        r.output_truncated ? h('p', { class: 'muted' }, 'Only the last 256 KiB of the output were kept.') : null,
        runActions(r, () => { paint(); o.onChanged?.() }))
      if (!st.terminal) later()
    } catch (err) {
      if (!quiet) replace(body, formError(err))
      else later()
    } finally { busy = false }
  }
  paint()
  return d
}

/** Cancel / Retry buttons for a run, where its status allows and the user may. */
export function runActions(r, onDone) {
  const st = runStatus(r.status)
  const btns = [
    st.cancellable ? button({ label: 'Cancel run', icon: 'action.cancel', size: 'sm', permission: 'tasks.run', onClick: () => cancelRun(r, onDone) }) : null,
    st.retryable ? button({ label: 'Retry', icon: 'action.refresh', size: 'sm', permission: 'tasks.run', onClick: () => retryRun(r, onDone) }) : null,
  ].filter(Boolean)
  return btns.length ? h('div', { class: 'btn-row' }, btns) : null
}

export async function cancelRun(r, onDone) {
  const ok = await confirmDialog({ title: `Cancel ${r.task} on ${r.device_name || r.device_id}?`, body: 'The device has not fetched it yet, so nothing runs.', confirmLabel: 'Cancel run', cancelLabel: 'Keep it', tone: 'danger' })
  if (!ok) return
  try { await api.post(`/api/v1/tasks/runs/${encodeURIComponent(r.id)}/cancel`, {}); toast('Run canceled', { tone: 'success' }); onDone?.() } catch (err) { toastError(err) }
}

export async function retryRun(r, onDone) {
  try { await api.post(`/api/v1/tasks/runs/${encodeURIComponent(r.id)}/retry`, {}); toast('Run queued again', { tone: 'success', detail: 'It is sent when the device is online.' }); onDone?.() } catch (err) { toastError(err) }
}
