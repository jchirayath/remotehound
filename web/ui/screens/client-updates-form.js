/**
 * Signed client updates (ADR-0013) — the Settings card with the keys, the signed versions and where
 * each device stands. Not a route. The three settings (offer, kinds, signer) are ordinary fields of
 * the Settings form.
 *
 * Data: GET /api/v1/client-updates; PUT /keys (public_keys[], If-Match: the settings' etag);
 *       POST /versions (the signed file); DELETE /versions/{id}. Private keys never come here: a file
 *       or a paste that holds one is refused in the browser.
 */
import { h, replace } from '../lib/dom.js'
import { api } from '../lib/api.js'
import { fieldHelp } from '../lib/help.js'
import { drawer, field, button, iconButton, toast, toastError, formError, confirmDialog, skeleton, errorState, emptyState, relTime, badge, banner } from '../lib/ui.js'
import { KIND_LABELS, updateState, stateSummary, sortDevices, readSigned, publicKeyProblem } from '../lib/client-updates-data.js'

const sentence = (s) => `${s.charAt(0).toUpperCase()}${s.slice(1)}.`
const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`

/** @param {{writable:boolean, signal:AbortSignal, onEtag:(before:string, after:string) => void}} o */
export function clientUpdatesCard({ writable, signal, onEtag }) {
  const box = h('div', { class: 'settings__fields' }, skeleton('rows', 3))
  const sec = h('section', { class: 'card settings__section', 'aria-labelledby': 's-client-updates' },
    h('div', { class: 'settings__intro' }, h('h2', { id: 's-client-updates', class: 'card__title' }, 'Client updates: keys and versions'),
      h('p', { class: 'muted' }, 'Devices at task level catalog accept a new client version only if it is signed with a key they got when they enrolled.')),
    box)

  async function load() {
    try { paint((await api.get('/api/v1/client-updates', null, { signal })).data) } catch (err) {
      if (err?.name !== 'AbortError') replace(box, errorState(err, load))
    }
  }

  function paint(v) {
    const msg = h('div', { class: 'form__msg', 'aria-live': 'polite' })
    const own = v.signer === 'own'
    const keyRow = (k, i) => h('li', { class: 'fw-sources__row' },
      h('span', { class: 'cell-stack' },
        h('span', { class: 'mono break-all' }, k.fingerprint),
        h('span', { class: 'muted' }, 'Key ID ', h('span', { class: 'mono' }, k.id), k.added_by ? ` · added by ${k.added_by} ` : '', k.added_at ? relTime(k.added_at) : null)),
      i >= 0 && writable ? iconButton({ icon: 'action.delete', label: `Remove key ${k.id}`, size: 'sm', onClick: () => removeKey(v, k) }) : null)

    const picker = h('input', { type: 'file', accept: '.json,application/json', hidden: true, 'aria-label': 'Signed client version', onChange: () => upload(picker, msg) })

    const versions = v.versions.length
      ? h('ul', { class: 'fw-sources fw-sources--tall' }, v.versions.map(c => h('li', { class: 'fw-sources__row' },
        h('span', { class: 'cell-stack' },
          h('strong', null, `Client v${c.version}`, c.windows ? ` · Windows client ${c.windows.version}` : ''),
          h('span', { class: 'muted' }, `${KIND_LABELS[c.kind] || c.kind} · ${c.source === 'project' ? 'from the project, built into this server' : `uploaded by ${c.uploaded_by}`} · signed with key `, h('span', { class: 'mono' }, c.key_id)),
          c.reason ? h('span', { class: 'muted' }, `Not sent: ${c.reason}.`) : null),
        badge(c.offered ? 'Offered' : 'Not offered', c.offered ? 'success' : 'neutral'),
        writable && c.source === 'upload' ? iconButton({ icon: 'action.delete', label: `Delete client v${c.version}`, size: 'sm', onClick: () => removeVersion(c) }) : null)))
      : emptyState('settings.client_versions')

    replace(box,
      v.project_error ? banner('danger', 'The signed files in this server cannot be used', v.project_error) : null,
      msg,
      h('h3', { class: 'card__title' }, own ? 'Your public keys (in use)' : 'Your public keys (not in use)'),
      h('p', { class: 'field__help' }, fieldHelp('settings.client_update_keys')),
      v.own_keys.length ? h('ul', { class: 'fw-sources fw-sources--tall' }, v.own_keys.map(keyRow)) : h('p', { class: 'muted' }, 'None.'),
      own && v.own_keys.length === 1 ? banner('warning', 'Add a spare key', fieldHelp('settings.client_update_spare')) : null,
      writable ? h('div', { class: 'btn-row' }, button({ label: 'Add public key', icon: 'action.add', disabled: v.own_keys.length >= v.max_keys, onClick: () => openKeyForm(v) })) : null,
      h('h3', { class: 'card__title' }, own ? "The project's public keys (not in use)" : "The project's public keys (in use)"),
      v.project_keys.length ? h('ul', { class: 'fw-sources fw-sources--tall' }, v.project_keys.map(k => keyRow(k, -1)))
        : h('p', { class: 'muted' }, 'This server was built without them, so there are no signed versions from the project.'),
      h('details', { class: 'disclosure' }, h('summary', null, 'Where can I keep the private key?'),
        h('ul', null,
          h('li', null, h('strong', null, 'Hardware token: '), 'it cannot be copied. The safest choice.'),
          h('li', null, h('strong', null, 'File with a passphrase: '), 'anyone who gets the file and the passphrase can sign. Keep it off every server.'),
          h('li', null, h('strong', null, 'Azure Key Vault: '), 'anyone who gets into that account can sign. Do not use an account this server can also reach.'),
          h('li', null, h('strong', null, 'CI secret: '), 'anyone who can change the pipeline can sign.')),
        h('p', null, 'Someone with the key and control of this server gets root on every device that trusts the key. RemoteHound never asks for a private key.')),
      h('h3', { class: 'card__title' }, 'Signed versions'),
      versions,
      writable ? h('div', { class: 'btn-row' }, picker, button({ label: 'Upload signed version', icon: 'action.import', disabled: !v.own_keys.length, onClick: () => picker.click() })) : null,
      writable && !v.own_keys.length ? h('p', { class: 'muted' }, 'To upload a version, add the public key it is signed with first.') : null,
      h('h3', { class: 'card__title' }, 'Devices'),
      devices(v))
  }

  function devices(v) {
    const total = Object.values(v.counts || {}).reduce((a, n) => a + n, 0)
    if (!total) return h('p', { class: 'muted' }, 'No device has a system-wide install yet.')
    return h('div', null,
      h('p', null, `${plural(total, 'device', 'devices')}: ${stateSummary(v.counts)}.`),
      h('details', { class: 'disclosure' }, h('summary', null, 'Show the devices'),
        v.devices.length < total ? h('p', { class: 'muted' }, `The first ${v.devices.length} are shown.`) : null,
        h('ul', { class: 'fw-sources fw-sources--tall' }, sortDevices(v.devices).map(d => {
          const st = updateState(d.state)
          return h('li', { class: 'fw-sources__row' },
            h('span', { class: 'cell-stack' },
              h('a', { href: `/devices/${encodeURIComponent(d.id)}` }, d.name),
              h('span', { class: 'muted' }, `${d.os === 'windows' ? 'Windows client ' : 'Client v'}${d.client_version || '?'} · tasks ${d.task_level}${d.offer_version ? ` · ${d.os === 'windows' ? 'Windows client ' : 'v'}${d.offer_version} can be sent` : ''}`),
              d.reason && d.state !== 'current' && (v.offer || d.state !== 'not_offered') ? h('span', { class: 'muted' }, sentence(d.reason)) : null),
            badge(st.label, st.tone))
        }))))
  }

  async function saveKeys(v, lines) {
    const r = await api.put('/api/v1/client-updates/keys', { public_keys: lines }, { etag: v.etag })
    onEtag(v.etag, r.data.etag)
    paint(r.data)
  }

  async function removeKey(v, k) {
    if (!await confirmDialog({ title: `Remove key ${k.id}?`, confirmLabel: 'Remove key', tone: 'danger',
      body: 'New devices no longer get it, and versions signed with it are no longer sent. Devices that are already enrolled keep trusting it until they get an update that drops it.' })) return
    try { await saveKeys(v, v.own_keys.filter(o => o.id !== k.id).map(o => o.public_key)); toast('Key removed', { tone: 'success' }) } catch (err) { toastError(err); if (err.status === 412) load() }
  }

  async function removeVersion(c) {
    if (!await confirmDialog({ title: `Delete client v${c.version}?`, body: 'It is no longer sent to devices. Devices that have it keep it.', confirmLabel: 'Delete version', tone: 'danger' })) return
    try { await api.del(`/api/v1/client-updates/versions/${encodeURIComponent(c.id)}`); toast(`Client v${c.version} deleted`, { tone: 'success' }) } catch (err) { toastError(err) }
    load()
  }

  async function upload(picker, msg) {
    const file = picker.files?.[0]
    picker.value = ''
    if (!file) return
    replace(msg)
    const { body, error } = readSigned(await file.text())
    if (error) { replace(msg, banner('danger', 'Not uploaded', error)); return }
    try {
      const r = await api.post('/api/v1/client-updates/versions', body)
      paint(r.data)
      toast('Signed version added', { tone: 'success', detail: 'Send it with the task Update the RemoteHound client.' })
    } catch (err) {
      const why = Object.values(err.fieldErrors || {}).join(' ')
      replace(msg, why ? banner('danger', 'Not uploaded', why) : formError(err))
      msg.scrollIntoView({ block: 'nearest' })
    }
  }

  function openKeyForm(v) {
    const f = field({ id: 'settings.client_update_key', label: 'Public key', type: 'textarea', rows: 6, required: true, mono: true, maxlength: 2048, placeholder: 'ssh-rsa AAAA…' })
    const msg = h('div', { class: 'form__msg' })
    const form = h('form', { class: 'form', novalidate: true, id: 'cu-key-form' }, msg,
      h('p', { class: 'muted' }, 'Only devices that enroll from now on get this key. Devices that are already enrolled follow when they get an update that names it, signed with a key they trust.'), f.el)
    const save = button({ label: 'Add key', icon: 'action.save', variant: 'primary', type: 'submit' })
    save.setAttribute('form', 'cu-key-form')
    const d = drawer({ title: 'Add a public key', content: form, actions: { primary: save } })
    f.input.focus()
    form.addEventListener('submit', async (ev) => {
      ev.preventDefault()
      replace(msg)
      const line = String(f.get()).trim()
      const bad = publicKeyProblem(line)
      f.setError(bad)
      if (bad) { f.input.focus(); return }
      save.disabled = true
      try {
        await saveKeys(v, [...v.own_keys.map(o => o.public_key), line])
        d.close()
        toast('Key added', { tone: 'success', detail: 'Compare its fingerprint with the one you noted when you made it.' })
      } catch (err) {
        const why = Object.values(err.fieldErrors || {}).join(' ')
        if (why) f.setError(why); else replace(msg, formError(err))
      } finally { save.disabled = false }
    })
  }

  load()
  return sec
}
