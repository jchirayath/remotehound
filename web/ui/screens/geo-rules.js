/**
 * Settings → Location and rate limits (ADR-0014): the rule's state, the country picker
 * (Settings.geo_countries) and the blocked / would-block list. The plain fields (mode, console,
 * knock bypass, rate limits) are ordinary settings fields; this panel adds what they cannot show.
 *
 * Data: GET /api/v1/geo/status (state, your address, every code a list may hold) and
 * GET /api/v1/geo/blocked (grid). Saving goes through the Settings save bar like every field.
 */
import { h, replace, uid } from '../lib/dom.js'
import { api } from '../lib/api.js'
import { fieldHelp } from '../lib/help.js'
import { banner, button, iconButton, grid, relTime, skeleton, errorState, deviceLink, linkButton } from '../lib/ui.js'
import { countryName, countryOptions, normalise, ruleState, selfWarning, hitRow, firewallSummary, normaliseProfiles } from '../lib/geo-rules.js'
import { CREDIT } from '../lib/geo-data.js'
import { icon } from '../lib/icons.js'

/**
 * @param {{current:any, fields:Record<string,any>, writable:boolean, signal:AbortSignal, onChange:()=>void}} o
 * @returns {Node}
 */
export function geoRulesPanel(o) {
  let status = null
  let chosen = normalise(o.current.geo_countries)
  const stateBox = h('div', { 'aria-live': 'polite' }, skeleton('rows', 1))
  const warnBox = h('div', { 'aria-live': 'polite' })
  const fwBox = h('div', { 'aria-live': 'polite' })

  // Host firewall profiles the country sets and kernel limits apply to
  // (Settings.geo_profiles; empty = the profile holding only the tunnel port).
  let profiles = normaliseProfiles(o.current.geo_profiles)
  const profHelpId = uid('geo-profiles-help')
  const profBox = h('div', { class: 'geo-profiles' })
  const profErr = h('p', { class: 'field__error', 'aria-live': 'polite' })
  o.fields.geo_profiles = { get: () => profiles, input: profBox, setError: (m) => { profErr.textContent = m || '' }, el: null }
  function paintProfiles(available) {
    if (!available?.length) { replace(profBox, h('p', { class: 'muted' }, 'The host firewall has not reported its profiles yet.')); return }
    replace(profBox, available.map(name => {
      const id = uid('geo-prof')
      return h('label', { class: 'check', for: id },
        h('input', { type: 'checkbox', id, class: 'check__input', checked: profiles.includes(name), disabled: !o.writable, 'aria-describedby': profHelpId,
          onChange: (e) => { profiles = normaliseProfiles(e.target.checked ? [...profiles, name] : profiles.filter(p => p !== name)); o.onChange() } }),
        h('span', { class: 'check__box', 'aria-hidden': 'true' }, icon('state.check', { size: 'sm' })),
        h('span', null, name))
    }))
  }

  // Country picker: the chosen ones as removable chips, and a select to add one.
  const helpId = uid('geo-countries-help')
  const chips = h('ul', { class: 'geo-countries', 'aria-label': 'Blocked countries' })
  const addSel = h('select', { id: uid('geo-add'), class: 'input input--select', disabled: true, 'aria-describedby': helpId,
    onChange: () => { if (addSel.value) { chosen = normalise([...chosen, addSel.value]); paintChips(); changed() } addSel.value = '' } },
  h('option', { value: '' }, 'Loading countries…'))
  const err = h('p', { class: 'field__error', 'aria-live': 'polite' })
  o.fields.geo_countries = { get: () => chosen, input: addSel, setError: (m) => { err.textContent = m || '' }, el: null }

  function paintChips() {
    replace(chips, chosen.length
      ? chosen.map(c => h('li', { class: 'geo-countries__item' },
        h('span', { class: 'chip' }, `${countryName(c)} (${c})`),
        o.writable ? iconButton({ icon: 'action.delete', label: `Take ${countryName(c)} off the list`, onClick: () => { chosen = chosen.filter(x => x !== c); paintChips(); changed() } }) : null))
      : h('li', { class: 'muted' }, 'No countries. Nothing is blocked.'))
  }
  function paintAdd() {
    if (!status) return
    replace(addSel, h('option', { value: '' }, 'Add a country…'),
      countryOptions(status.known).filter(c => !chosen.includes(c.code)).map(c => h('option', { value: c.code }, `${c.name} (${c.code})`)))
    addSel.disabled = !o.writable
  }
  function changed() {
    paintAdd()
    paintWarn()
    o.onChange()
  }
  function paintWarn() {
    const form = { mode: o.fields.geo_mode?.get(), web: o.fields.geo_web?.get(), bypass: o.fields.geo_knock_bypass?.get(), countries: chosen }
    const w = selfWarning(status, form)
    replace(warnBox, w ? banner(w.tone, w.tone === 'danger' ? 'This would block you' : 'Your address is on the list', w.text,
      linkButton({ href: '/firewall', label: 'Open the firewall', icon: 'domain.action.open', variant: 'secondary', size: 'sm' })) : null)
  }
  for (const k of ['geo_mode', 'geo_web', 'geo_knock_bypass']) o.fields[k]?.input.addEventListener('change', paintWarn)

  async function loadStatus() {
    replace(stateBox, skeleton('rows', 1))
    try {
      status = (await api.get('/api/v1/geo/status', null, { signal: o.signal })).data
      const s = ruleState(status)
      replace(stateBox, s.tone === 'neutral' ? h('p', { class: 'muted' }, `${s.title}. ${s.text}`) : banner(s.tone, s.title, s.text),
        h('p', { class: 'field__help' }, `Your address: ${status.you.addr}${status.you.country ? ` (${countryName(status.you.country)})` : ''}. `,
          `Countries come from the IP location data (${CREDIT.label}, credited under IP location below), looked up on this server.`))
      paintAdd()
      paintWarn()
      const fw = firewallSummary(status.firewall)
      replace(fwBox, fw ? [
        fw.tone === 'neutral' ? h('p', {}, h('strong', {}, `${fw.title}. `), fw.text) : banner(fw.tone, fw.title, fw.text),
        fw.counts ? h('p', { class: 'field__help' }, fw.counts) : null,
        status.firewall.supported ? h('fieldset', { class: 'field', 'aria-describedby': profHelpId },
          h('legend', { class: 'field__label' }, 'Host firewall profiles'),
          h('p', { class: 'field__help', id: profHelpId }, fieldHelp('settings.geo_profiles')),
          profBox, profErr) : null,
      ] : null)
      if (status.firewall?.supported) paintProfiles(status.firewall.available)
    } catch (e) {
      if (e?.name !== 'AbortError') replace(stateBox, errorState(e, loadStatus))
    }
  }

  const hits = grid({
    label: 'Addresses blocked or that would be blocked',
    helpScreen: 'settings',
    emptyKey: 'settings.geo_blocked',
    initialSort: { id: 'last', dir: 'desc' },
    rowKey: (r) => `${r.surface}|${r.source}|${r.addr}`,
    searchable: false,
    load: async ({ signal }) => ({ data: (await api.get('/api/v1/geo/blocked', null, { signal })).data.map(x => hitRow(x)) }),
    columns: [
      { id: 'addr', label: 'Address', primary: true, render: (r) => h('span', { class: 'mono' }, r.addr) },
      { id: 'country', label: 'Country' },
      { id: 'surface', label: 'Where' },
      { id: 'state', label: 'Result' },
      { id: 'source', label: 'Seen by' },
      { id: 'count', label: 'Times', align: 'end', render: (r) => r.count == null ? '—' : String(r.count) },
      { id: 'device', label: 'Device', value: (r) => r.device?.name || '', render: (r) => r.device ? deviceLink({ device_id: r.device.id, device_name: r.device.name }) : '' },
      { id: 'last', label: 'Last seen', render: (r) => relTime(r.last) },
    ],
  })

  paintChips()
  loadStatus()
  return h('div', { class: 'geo-rules' },
    stateBox,
    h('fieldset', { class: 'field', 'aria-describedby': helpId },
      h('legend', { class: 'field__label' }, 'Countries to block'),
      h('p', { class: 'field__help', id: helpId }, fieldHelp('settings.geo_countries')),
      chips,
      o.writable ? h('div', { class: 'field' }, h('label', { class: 'field__label', for: addSel.id }, 'Add a country'), addSel) : null,
      err),
    warnBox,
    fwBox,
    h('h3', { class: 'card__title' }, 'Blocked and would-be-blocked addresses'),
    hits.el,
    h('div', { class: 'btn-row' }, button({ label: 'Refresh', icon: 'action.refresh', variant: 'ghost', size: 'sm', onClick: () => { hits.reload(); loadStatus() } })))
}
