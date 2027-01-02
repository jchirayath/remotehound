/**
 * The choices of a security scan (ADR-0025). Not a route.
 *  - scanOptions: level and tools in the Run dialog (task-run.js), now or on a schedule.
 *  - scanToolsField: the approved tools on the Settings screen (settings.js).
 * Data: GET /api/v1/security-scan/catalog (device.scan: admins), loaded by the caller or here.
 */
import { h, replace, uid } from '../lib/dom.js'
import { api } from '../lib/api.js'
import { fieldHelp } from '../lib/help.js'
import { osLabel } from '../lib/format.js'
import { banner, checkList, optionsUnavailable } from '../lib/ui.js'
import { timeLimit, toolFacts, toolsFor, toolsChoice, withoutTools } from '../lib/scan-data.js'

export const loadScanCatalog = (signal) => api.get('/api/v1/security-scan/catalog', null, { signal }).then(r => r.data)

const toolLabel = (t) => h('span', { class: 'cell-stack' }, h('span', null, t.title), h('span', { class: 'cell-sub' }, t.description), h('span', { class: 'cell-sub' }, toolFacts(t, osLabel)))

/**
 * Level cards and the tool list for the Run dialog.
 * @param {{catalog:object, level?:string|number, tools?:string}} o tools: a wire string to start from (a subset)
 * @returns {{el:HTMLElement, level:object, tools:object, setTargets:(oses:string[]|null)=>void, problem:()=>string}}
 *   level and tools work like ui.js fields (get, setError, input); tools.get() is [] when every allowed tool is meant.
 */
export function scanOptions({ catalog, level, tools }) {
  const name = uid('scan-level')
  const helpId = uid('scan-help')
  const levelErr = h('p', { class: 'field__error', 'aria-live': 'polite' })
  const start = String(level || catalog.default_level || 1)
  let oses = null
  const picked = String(tools || '').split(',').filter(Boolean)
  const unticked = new Set(picked.length ? (catalog.tools || []).map(t => t.id).filter(id => !picked.includes(id)) : [])

  const radios = (catalog.levels || []).map(l => {
    const id = uid('scan-lv')
    const value = String(l.level)
    const input = h('input', { type: 'radio', id, name, value, checked: value === start, 'aria-labelledby': `${id}-name`, 'aria-describedby': `${id}-about`, onChange: () => paintTools() })
    const line = (label, text) => h('span', { class: 'stepup-policy__detail' }, h('strong', null, `${label}: `), text)
    return { input, el: h('label', { class: 'stepup-policy__opt', for: id }, input,
      h('span', { class: 'stepup-policy__text' },
        h('span', { class: 'stepup-policy__label', id: `${id}-name` }, `Level ${l.level}: ${l.title}`, l.level === catalog.default_level ? ' (default)' : ''),
        h('span', { class: 'stepup-policy__text', id: `${id}-about` }, line(l.level > 1 ? `Level ${l.level - 1}, and also` : 'Checks', l.adds),
        line('Installs on the device', l.installs || 'Nothing.'),
        line('Time', `${timeLimit(l.timeout_seconds)} per device.`)))) }
  })
  const getLevel = () => radios.find(r => r.input.checked)?.input.value || '1'
  const levelField = { input: radios[0]?.input, get: getLevel, setError: (m) => { levelErr.textContent = m || '' } }

  const toolsBox = h('div', { class: 'task-params', 'aria-live': 'polite' })
  let list = null
  const toolsField = {
    get input() { return list?.input || radios[0]?.input },
    get: () => toolsChoice(catalog, getLevel(), oses, [...unticked]).tools || [],
    setError: (m) => { if (list) list.setError(m); else levelField.setError(m) },
  }

  function paintTools() {
    const lv = getLevel()
    list = null
    if (Number(lv) < 2) { replace(toolsBox, h('p', { class: 'muted' }, 'Level 1 uses only what the operating system already has.')); return }
    const { allowed, blocked } = toolsFor(catalog, lv, oses)
    if (allowed.length) {
      const ids = allowed.map(t => t.id)
      const cl = checkList({ id: 'tasks.scan_tools', label: 'Tools this scan may use', options: allowed.map(t => ({ value: t.id, label: toolLabel(t) })), value: ids.filter(id => !unticked.has(id)) })
      cl.el.classList.add('task-set', 'task-set--bundles')
      cl.el.addEventListener('change', () => {
        const on = cl.get()
        for (const id of ids) if (on.includes(id)) unticked.delete(id); else unticked.add(id)
        cl.setError('')
      })
      list = cl
    }
    const windows = !oses || oses.includes('windows')
    replace(toolsBox,
      list ? list.el : null,
      !allowed.length && !blocked.length ? h('p', { class: 'muted' }, 'No extra tool is needed for these devices at this level.') : null,
      blocked.length ? banner('warning', 'Some tools are not allowed in Settings', `The scan still runs, but it reports these parts as not checked: ${withoutTools(blocked)}. Settings, Security scan sets which tools are allowed.`) : null,
      windows ? banner('info', 'Microsoft Defender may act on what it finds', fieldHelp('tasks.scan_defender')) : null)
  }
  paintTools()

  return {
    el: h('div', { class: 'task-params' },
      h('fieldset', { class: 'stepup-policy', 'aria-describedby': helpId },
        h('legend', { class: 'field__label' }, 'Level'),
        h('p', { class: 'field__help', id: helpId }, fieldHelp('tasks.scan_level')),
        radios.map(r => r.el), levelErr),
      toolsBox),
    level: levelField,
    tools: toolsField,
    setTargets(next) {
      if (JSON.stringify(next) === JSON.stringify(oses)) return
      oses = next
      paintTools()
    },
    problem: () => toolsChoice(catalog, getLevel(), oses, [...unticked]).error || '',
  }
}

/**
 * Settings: one checkbox per approved tool. Until the list loads (or if it fails to), the stored value
 * counts as unchanged, so saving another setting never clears it.
 * @param {{value:string[], disabled?:boolean, signal?:AbortSignal, onInput:()=>void}} o
 */
export function scanToolsField({ value, disabled, signal, onInput }) {
  const stored = [...(value || [])].sort()
  const cl = checkList({ id: 'settings.security_scan_tools', label: 'Tools a scan may use and install', options: [], value: stored, disabled, emptyText: 'Loading the approved tools…' })
  cl.el.classList.add('task-set', 'task-set--bundles')
  let ready = false
  const raw = cl.get
  cl.get = () => (ready ? [...raw()].sort() : stored)
  cl.el.addEventListener('change', onInput)
  loadScanCatalog(signal).then(c => {
    cl.setOptions((c.tools || []).map(t => ({ value: t.id, label: toolLabel(t) })))
    ready = true
  }).catch((err) => {
    if (err?.name === 'AbortError') return
    cl.el.querySelector('.checklist-input').replaceChildren()
    cl.setError(optionsUnavailable('Approved tools', err))
  })
  return cl
}
