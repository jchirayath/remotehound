// Push/chat notification channels (ADR-0008): kinds match the server, the form body never sends a
// token for webhooks, help exists, and the card only talks to the API through lib/api.js.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { CHANNEL_KINDS, channelKindLabel, channelBody } from '../lib/channel-data.js'

const here = dirname(fileURLToPath(import.meta.url))
const root = join(here, '..', '..', '..')
const registry = JSON.parse(readFileSync(join(here, '..', 'help', 'registry.json'), 'utf8'))

test('@feature:notifications channel kinds and formats match the server', () => {
  const go = readFileSync(join(root, 'internal', 'model', 'model.go'), 'utf8')
  for (const k of CHANNEL_KINDS) {
    assert.ok(go.includes(`= "${k.kind}"`), `server lacks kind ${k.kind}`)
    if (k.format) assert.ok(go.includes(`= "${k.format}"`), `server lacks format ${k.format}`)
  }
  assert.equal(channelKindLabel({ kind: 'webhook', format: 'teams' }), 'Microsoft Teams incoming webhook')
  assert.equal(channelKindLabel({ kind: 'ntfy' }), 'ntfy push')
  assert.equal(channelKindLabel({ kind: 'carrier-pigeon' }), 'carrier-pigeon')
})

test('@feature:notifications the form body maps choices and drops webhook tokens', () => {
  assert.deepEqual(channelBody({ kind: 'slack', label: ' Ops ', url: ' https://hooks.slack.com/x ', token: 'ignored', categories: ['devices'] }),
    { kind: 'webhook', format: 'slack', label: 'Ops', url: 'https://hooks.slack.com/x', categories: ['devices'] })
  assert.deepEqual(channelBody({ kind: 'ntfy', label: 'Ada', url: 'https://ntfy.sh/t', token: ' tk ', categories: [] }),
    { kind: 'ntfy', label: 'Ada', url: 'https://ntfy.sh/t', token: 'tk', categories: [] })
  assert.equal(channelBody({ kind: 'ntfy', label: 'Ada', url: 'https://ntfy.sh/t', token: '' }).token, undefined)
})

test('@feature:notifications channel help exists and the card never fetches directly or shows secrets', () => {
  for (const f of ['channel_kind', 'channel_label', 'channel_url', 'channel_token', 'channel_categories']) assert.ok(registry.fields[`settings.${f}`], f)
  assert.ok(registry.empty['settings.channels']?.title)
  const src = readFileSync(join(here, '..', 'screens', 'channel-form.js'), 'utf8')
  assert.ok(!/\bfetch\(|innerHTML|style=/.test(src))
  assert.match(src, /label: 'URL', type: 'password'/)
  assert.ok(!/c\.url\b/.test(src), 'the list never renders a channel URL')
  assert.match(readFileSync(join(root, 'docs', 'user', 'settings.md'), 'utf8'), /Push and chat notifications/)
})
