/**
 * Notification channel kinds (ADR-0008). Pure: no DOM, no network. The values map to the server's
 * kind + format (model.Channel*, model.Format*); a UI test checks them.
 */
export const CHANNEL_KINDS = [
  { value: 'ntfy', label: 'ntfy push', kind: 'ntfy', format: '' },
  { value: 'slack', label: 'Slack incoming webhook', kind: 'webhook', format: 'slack' },
  { value: 'teams', label: 'Microsoft Teams incoming webhook', kind: 'webhook', format: 'teams' },
  { value: 'discord', label: 'Discord webhook', kind: 'webhook', format: 'discord' },
]

/** Display name for a stored channel ({kind, format}). */
export function channelKindLabel(c) {
  const k = CHANNEL_KINDS.find(x => x.kind === c?.kind && x.format === (c?.format || ''))
  return k ? k.label : `${c?.kind || '?'}${c?.format ? ` (${c.format})` : ''}`
}

/** The POST body for the form's values (choice → kind + format; token only for ntfy). */
export function channelBody({ kind, label, url, token, categories }) {
  const k = CHANNEL_KINDS.find(x => x.value === kind) || CHANNEL_KINDS[0]
  const body = { kind: k.kind, label: String(label || '').trim(), url: String(url || '').trim(), categories: categories || [] }
  if (k.format) body.format = k.format
  if (k.kind === 'ntfy' && token) body.token = String(token).trim()
  return body
}
