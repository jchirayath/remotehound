// @feature:settings Theme controller (lib/theme.js) on a fake document: modes, unknown values,
// the theme-color meta, the rh:theme event and what is cached and sent to the server.
import test from 'node:test'
import assert from 'node:assert/strict'

const attrs = new Map()
const meta = { content: '', setAttribute (k, v) { if (k === 'content') this.content = v } }
const events = []
let dark = false
const mqListeners = []
const stored = new Map()
const puts = []

globalThis.document = {
  documentElement: {
    getAttribute: (k) => attrs.get(k) ?? null,
    setAttribute: (k, v) => attrs.set(k, v),
    removeAttribute: (k) => attrs.delete(k),
  },
  querySelector: (sel) => (sel === 'meta[name="theme-color"]' ? meta : null),
  dispatchEvent: (ev) => events.push(ev),
}
globalThis.CustomEvent = class { constructor (type, init) { this.type = type; this.detail = init?.detail } }
globalThis.getComputedStyle = () => ({ getPropertyValue: () => (attrs.get('data-theme') === 'dark' || (!attrs.has('data-theme') && dark) ? ' #111 ' : ' #fff ') })
globalThis.matchMedia = () => ({ get matches () { return dark }, addEventListener: (_, fn) => mqListeners.push(fn) })
globalThis.localStorage = { setItem: (k, v) => stored.set(k, v), getItem: (k) => stored.get(k) ?? null }
globalThis.fetch = async (url, init) => {
  puts.push({ url: String(url), method: init?.method, body: init?.body })
  return new Response('{"data":{}}', { status: 200, headers: { 'content-type': 'application/json' } })
}

const { applyTheme, effectiveTheme, currentTheme, initTheme, setTheme } = await import('../lib/theme.js')

test('a mode sets data-theme, system removes it and follows the OS', () => {
  applyTheme('dark')
  assert.equal(attrs.get('data-theme'), 'dark')
  assert.equal(effectiveTheme(), 'dark')
  assert.equal(meta.content, '#111', 'theme-color follows the chrome token, trimmed')

  dark = true
  applyTheme('system')
  assert.equal(attrs.has('data-theme'), false)
  assert.equal(effectiveTheme(), 'dark', 'system follows prefers-color-scheme')
  dark = false
  assert.equal(effectiveTheme(), 'light')

  const last = events.at(-1)
  assert.equal(last.type, 'rh:theme')
  assert.deepEqual(last.detail, { mode: 'system', effective: 'dark' })
})

test('an unknown mode falls back to system', () => {
  applyTheme('purple')
  assert.equal(currentTheme(), 'system')
  assert.equal(attrs.has('data-theme'), false)
})

test('initTheme takes the server value, else what the page already shows, and caches it', () => {
  initTheme('light')
  assert.equal(currentTheme(), 'light')
  assert.equal(stored.get('rh.theme'), 'light')

  attrs.set('data-theme', 'dark')
  initTheme('bogus')
  assert.equal(currentTheme(), 'dark', 'an unknown server value keeps the page theme')

  applyTheme('system')
  dark = true
  for (const fn of mqListeners) fn()
  assert.deepEqual(events.at(-1).detail, { mode: 'system', effective: 'dark' }, 'an OS change repaints in system mode')
  dark = false
})

test('setTheme applies, caches and stores the cleaned mode for the user', async () => {
  puts.length = 0
  await setTheme('dark')
  assert.equal(attrs.get('data-theme'), 'dark')
  assert.equal(stored.get('rh.theme'), 'dark')
  assert.equal(puts.length, 1)
  assert.equal(puts[0].method, 'PUT')
  assert.match(puts[0].url, /\/api\/v1\/me\/preferences$/)
  assert.deepEqual(JSON.parse(puts[0].body), { theme: 'dark' })

  await setTheme('nonsense')
  assert.deepEqual(JSON.parse(puts[1].body), { theme: 'system' }, 'never sends an unknown mode')
})
