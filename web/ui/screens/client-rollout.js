/**
 * Settings → Client updates (ADR-0023): the canary picker (Settings.client_updates_canaries, an
 * array of device IDs compared by value) and the status of each automatic rollout, with Pause and
 * Resume. The switch, soak time and batch size are ordinary Settings fields; the canaries are saved
 * through the Settings save bar like every field. Not a route.
 *
 * Data: GET /api/v1/client-updates/rollouts (settings.read); POST /rollouts/{id}/pause and /resume
 * (settings.write; may ask for a passkey, which lib/api.js prompts for and retries).
 */
import { h, replace, uid } from '../lib/dom.js'
import { api } from '../lib/api.js'
import { fieldHelp } from '../lib/help.js'
import { badge, button, iconButton, skeleton, errorState, emptyState, toast, toastError, confirmDialog, exactTime } from '../lib/ui.js'
import { phaseLine, countsLine, actionsFor, visibleRollouts, normalizeCanaries, deviceState, sortRolloutDevices } from '../lib/client-rollout-data.js'

const OS_NAMES = { macos: 'macOS', linux: 'Linux', windows: 'Windows' }
const osName = (o) => OS_NAMES[o] || o

/**
 * @param {{current:any, fields:Record<string,any>, writable:boolean, signal:AbortSignal, onChange:()=>void}} o
 * @returns {Node}
 */
export function clientRolloutPanel(o) {
  let status = null
  let chosen = normalizeCanaries(o.current.client_updates_canaries)

  // Canary picker: the chosen devices as removable chips, and a select to add one.
  const helpId = uid('cu-canaries-help')
  const selId = uid('cu-canary-add')
  const chips = h('ul', { class: 'geo-countries', 'aria-label': 'Canary devices' })
  const addSel = h('select', { id: selId, class: 'input input--select', disabled: true, 'aria-describedby': helpId,
    onChange: () => { if (addSel.value) { chosen = normalizeCanaries([...chosen, addSel.value]); paintCanaries(); o.onChange() } addSel.value = '' } },
  h('option', { value: '' }, 'Loading devices…'))
  const err = h('p', { class: 'field__error', 'aria-live': 'polite' })
  o.fields.client_updates_canaries = { get: () => chosen, input: addSel, setError: (m) => { err.textContent = m || '' }, el: null }

  const nameOf = (id) => {
    const d = status?.devices.find(x => x.id === id) || status?.canaries.find(x => x.id === id)
    return d && !d.missing ? `${d.name} (${osName(d.os)}, client v${d.client_version || '?'})` : `Deleted device (${id})`
  }
  function paintCanaries() {
    replace(chips, chosen.length
      ? chosen.map(id => h('li', { class: 'geo-countries__item' },
        h('span', { class: 'chip' }, status ? nameOf(id) : id),
        o.writable ? iconButton({ icon: 'action.delete', label: `Take ${status ? nameOf(id) : id} off the canaries`, onClick: () => { chosen = chosen.filter(x => x !== id); paintCanaries(); o.onChange() } }) : null))
      : h('li', { class: 'muted' }, 'No canary devices yet. Choose at least one before you turn automatic updates on.'))
    if (!status) return
    replace(addSel, h('option', { value: '' }, 'Add a canary device…'),
      status.devices.filter(d => !chosen.includes(d.id)).map(d => h('option', { value: d.id }, `${d.name} (${osName(d.os)}, client v${d.client_version || '?'})`)))
    addSel.disabled = !o.writable
  }

  const statusBox = h('div', { class: 'settings__fields', 'aria-live': 'polite' }, skeleton('rows', 2))

  async function load() {
    try {
      status = (await api.get('/api/v1/client-updates/rollouts', null, { signal: o.signal })).data
      paintCanaries()
      paintStatus()
    } catch (e) {
      if (e?.name === 'AbortError') return
      replace(statusBox, errorState(e, load))
      replace(addSel, h('option', { value: '' }, 'Devices could not be loaded'))
    }
  }

  async function act(ro, what) {
    if (what === 'resume' && !await confirmDialog({ title: `Resume the rollout of client v${ro.version}?`, confirmLabel: 'Resume rollout',
      body: 'Devices whose update failed are tried again first. Find out why they failed before you resume, or it may pause again.' })) return
    try {
      status = (await api.post(`/api/v1/client-updates/rollouts/${encodeURIComponent(ro.id)}/${what}`, {})).data
      toast(what === 'pause' ? 'Rollout paused' : 'Rollout resumed', { tone: 'success' })
      paintStatus()
    } catch (e) { toastError(e); load() }
  }

  function rolloutCard(ro) {
    const line = phaseLine(ro)
    const devices = sortRolloutDevices(status.devices.filter(d => d.rollout_id === ro.id))
    return h('div', { class: 'card settings__section' },
      h('div', { class: 'settings__intro' },
        h('h3', { class: 'card__title' }, `Client v${ro.version}`, ro.os?.length ? ` for ${ro.os.map(osName).join(' and ')}` : ''),
        h('p', null, badge(line.label, line.tone, ro.paused ? 'domain.action.pause' : null))),
      line.until ? h('p', null, 'Soaking until ', exactTime(line.until), '. The rest get it after that, if every canary is still connected on it.') : null,
      line.detail ? h('p', { class: ro.paused ? '' : 'muted' }, line.detail) : null,
      h('p', null, `Devices: ${countsLine(ro.counts)}.`),
      o.writable && actionsFor(ro).length ? h('div', { class: 'btn-row' }, actionsFor(ro).map(a => a === 'pause'
        ? button({ label: 'Pause rollout', icon: 'domain.action.pause', variant: 'secondary', busyLabel: 'Pausing…', onClick: () => act(ro, 'pause') })
        : button({ label: 'Resume rollout', icon: 'domain.action.start', variant: 'primary', busyLabel: 'Resuming…', onClick: () => act(ro, 'resume') }))) : null,
      devices.length ? h('details', { class: 'disclosure' }, h('summary', null, 'Show the devices'),
        h('ul', { class: 'fw-sources fw-sources--tall' }, devices.map(d => {
          const st = deviceState(d.state)
          return h('li', { class: 'fw-sources__row' },
            h('span', { class: 'cell-stack' },
              h('a', { href: `/devices/${encodeURIComponent(d.id)}` }, d.name),
              h('span', { class: 'muted' }, `Client v${d.client_version || '?'}${d.canary ? ' · canary' : d.batch ? ` · batch ${d.batch}` : ''}`),
              d.reason ? h('span', { class: 'muted' }, d.reason) : null),
            badge(st.label, st.tone))
        }))) : null)
  }

  function paintStatus() {
    const shown = visibleRollouts(status.rollouts)
    const skipped = sortRolloutDevices(status.devices.filter(d => d.state === 'skipped' && !d.rollout_id))
    replace(statusBox,
      !status.auto ? h('p', { class: 'muted' }, 'Automatic updates are off: nothing is sent by itself. A rollout below stays where it is until they are on again.') : null,
      shown.length ? shown.map(rolloutCard) : emptyState('settings.client_rollouts'),
      skipped.length ? h('details', { class: 'disclosure' }, h('summary', null, `Skipped devices (${skipped.length})`),
        h('ul', { class: 'fw-sources fw-sources--tall' }, skipped.map(d => h('li', { class: 'fw-sources__row' },
          h('span', { class: 'cell-stack' }, h('a', { href: `/devices/${encodeURIComponent(d.id)}` }, d.name),
            h('span', { class: 'muted' }, d.reason)), badge('Skipped', 'neutral'))))) : null)
  }

  paintCanaries()
  load()
  return h('div', { class: 'client-rollout' },
    h('div', { class: 'field' },
      h('label', { class: 'field__label', for: selId }, 'Canary devices'),
      h('p', { class: 'field__help', id: helpId }, fieldHelp('settings.client_updates_canaries')),
      chips, addSel, err),
    h('h3', { class: 'card__title' }, 'Automatic rollouts'),
    statusBox)
}
