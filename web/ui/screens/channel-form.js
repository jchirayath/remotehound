/**
 * Push and chat notification channels (ADR-0008) — the Settings card and its "Add channel" drawer.
 * Not a route.
 *
 * Data: GET /api/v1/notifications/channels; POST (kind, format, label, url, token?, categories[]);
 *       DELETE /{id}; POST /{id}/test. The URL and token are write-only: the server seals them and
 *       never returns them (the list shows the host only).
 */
import { h, replace } from '../lib/dom.js'
import { api } from '../lib/api.js'
import { drawer, field, checkList, button, iconButton, toast, toastError, applyFieldErrors, formError, confirmDialog, skeleton, errorState, emptyState, relTime, badge } from '../lib/ui.js'
import { NOTIFY_CATEGORIES, NOTIFY_LABELS } from '../lib/notify-data.js'
import { CHANNEL_KINDS, channelKindLabel, channelBody } from '../lib/channel-data.js'

/** The Settings card: list, add, test, remove. */
export function channelsCard({ writable, signal }) {
  const list = h('div', null, skeleton('rows', 2))
  const sec = h('section', { class: 'card settings__section', 'aria-labelledby': 's-channels' },
    h('div', { class: 'settings__intro' }, h('h2', { id: 's-channels', class: 'card__title' }, 'Push and chat notifications'),
      h('p', { class: 'muted' }, 'Send the same notifications as the e-mails (same events, same limits) to ntfy or to a Slack, Teams or Discord channel.')),
    h('div', { class: 'settings__fields' }, list,
      writable ? h('div', { class: 'btn-row' }, button({ label: 'Add channel', icon: 'action.add', onClick: () => openChannelForm({ onSaved: load }) })) : null))

  async function load() {
    try {
      const rows = (await api.get('/api/v1/notifications/channels', null, { signal })).data || []
      if (!rows.length) { replace(list, emptyState('settings.channels')); return }
      replace(list, h('ul', { class: 'fw-sources' }, rows.map(c => h('li', { class: 'fw-sources__row' },
        h('span', { class: 'cell-stack' },
          h('strong', null, c.label),
          h('span', { class: 'muted' }, `${channelKindLabel(c)} · `, h('span', { class: 'mono' }, c.url_host),
            c.categories.length ? ` · ${c.categories.join(', ')}` : ' · all notifications'),
          c.last_error ? h('span', { class: 'field__error' }, c.last_error) : null),
        c.last_test_at ? badge(c.last_test_ok ? 'Test delivered' : 'Test failed', c.last_test_ok ? 'success' : 'danger') : null,
        writable ? h('span', { class: 'btn-row btn-row--tight' },
          button({ label: 'Test', size: 'sm', variant: 'ghost', busyLabel: 'Sending…', onClick: () => test(c) }),
          iconButton({ icon: 'action.delete', label: `Remove ${c.label}`, size: 'sm', onClick: () => remove(c) })) : null))))
    } catch (err) {
      if (err?.name !== 'AbortError') replace(list, errorState(err, load))
    }
  }

  async function test(c) {
    try { await api.post(`/api/v1/notifications/channels/${encodeURIComponent(c.id)}/test`, {}); toast(`Test message sent to ${c.label}`, { tone: 'success' }) } catch (err) { toastError(err) }
    load()
  }

  async function remove(c) {
    if (!await confirmDialog({ title: `Remove ${c.label}?`, body: 'It stops receiving notifications at once. Its URL is deleted from the server.', confirmLabel: 'Remove channel', tone: 'danger' })) return
    try { await api.del(`/api/v1/notifications/channels/${encodeURIComponent(c.id)}`); toast(`${c.label} removed`, { tone: 'success' }); load() } catch (err) { toastError(err) }
  }

  load()
  return sec
}

/** The add drawer. */
export function openChannelForm({ onSaved }) {
  const f = {
    kind: field({ id: 'settings.channel_kind', label: 'Channel', type: 'select', value: 'ntfy', options: CHANNEL_KINDS.map(k => ({ value: k.value, label: k.label })) }),
    label: field({ id: 'settings.channel_label', label: 'Name', required: true, maxlength: 80, placeholder: 'Ops on Slack' }),
    url: field({ id: 'settings.channel_url', label: 'URL', type: 'password', required: true, mono: true, maxlength: 2048, placeholder: 'https://…' }),
    token: field({ id: 'settings.channel_token', label: 'Access token (ntfy, optional)', type: 'password', mono: true, maxlength: 256 }),
    categories: checkList({ id: 'settings.channel_categories', label: 'Send', options: NOTIFY_CATEGORIES.map(c => ({ value: c, label: NOTIFY_LABELS[c] })), value: NOTIFY_CATEGORIES }),
  }
  const syncToken = () => { f.token.el.hidden = f.kind.get() !== 'ntfy' }
  f.kind.input.addEventListener('change', syncToken)
  syncToken()
  const msg = h('div', { class: 'form__msg' })
  const form = h('form', { class: 'form', novalidate: true, id: 'ch-form' }, msg,
    h('p', { class: 'muted' }, 'The URL (and token) are stored encrypted and never shown again. Only public https services can be reached.'),
    f.kind.el, f.label.el, f.url.el, f.token.el, f.categories.el)
  const save = button({ label: 'Add channel', icon: 'action.save', variant: 'primary', type: 'submit' })
  save.setAttribute('form', 'ch-form')
  const d = drawer({ title: 'Add a notification channel', content: form,
    footer: h('div', { class: 'btn-row' }, button({ label: 'Cancel', variant: 'ghost', onClick: () => d.close() }), save) })
  f.label.input.focus()
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault()
    replace(msg)
    const body = channelBody({ kind: f.kind.get(), label: f.label.get(), url: f.url.get(), token: f.token.get(), categories: f.categories.get() })
    if (!body.label) { f.label.setError('Give the channel a name.'); f.label.input.focus(); return }
    if (!body.url.startsWith('https://')) { f.url.setError('Paste the https:// URL from the service.'); f.url.input.focus(); return }
    save.disabled = true
    try {
      await api.post('/api/v1/notifications/channels', body)
      d.close()
      toast(`${body.label} added`, { tone: 'success', detail: 'Use Test to check that messages arrive.' })
      onSaved?.()
    } catch (err) {
      if (!applyFieldErrors(f, err)) replace(msg, formError(err))
    } finally { save.disabled = false }
  })
}
