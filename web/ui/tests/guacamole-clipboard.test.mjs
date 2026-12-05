// Unit tests for RemoteHound's Guacamole extension (deploy/guacamole/clipboard/clipboard.js),
// run against stand-ins for Angular, Guacamole's clipboard service and the browser.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import vm from 'node:vm'

const source = readFileSync(new URL('../../../deploy/guacamole/clipboard/clipboard.js', import.meta.url), 'utf8')
const settle = () => new Promise(r => setTimeout(r, 0))

// permission: the clipboard-read state the browser reports; 'none' = no Permissions API, 'unknown' = the query rejects.
async function load({ clipboard = 'copied', readText = true, refuse = () => false, permission = 'granted' } = {}) {
  const listeners = { window: {}, document: {}, scope: {} }
  const sent = []
  let runFn = null
  const index = { requires: [] }
  const ClipboardData = function ClipboardData(o) { Object.assign(this, o) }
  const services = {
    ClipboardData,
    clipboardService: { setClipboard: (d) => { sent.push(d); listeners.scope.guacClipboard?.({}, d); return Promise.resolve() } },
    $rootScope: { $on: (name, fn) => { listeners.scope[name] = fn } },
  }
  const angular = {
    noop: () => {},
    module: (name, deps) => name === 'index' ? index : { run: (arr) => { assert.equal(deps.length, 0); runFn = arr } },
  }
  const env = {
    clip: clipboard, reads: 0, visibilityState: 'visible', active: null,
  }
  const status = { state: permission, onchange: null }
  const permissions = { query: ({ name }) => name === 'clipboard-read' && permission !== 'unknown' ? Promise.resolve(status) : Promise.reject(new TypeError('unknown permission')) }
  const on = (where) => (type, fn) => { listeners[where][type] = fn }
  const ctx = {
    angular,
    window: { addEventListener: on('window') },
    document: { addEventListener: on('document'), get visibilityState() { return env.visibilityState }, get activeElement() { return env.active } },
    navigator: {
      clipboard: readText ? { readText: () => { env.reads++; return refuse() ? Promise.reject(new Error('NotAllowedError')) : Promise.resolve(env.clip) } } : {},
      ...(permission === 'none' ? {} : { permissions }),
    },
  }
  vm.runInNewContext(source, ctx)
  assert.deepEqual(index.requires, ['remotehoundClipboard'])
  const fn = runFn[runFn.length - 1]
  fn({ get: (n) => services[n] })
  await settle()
  const key = async (k, target = { tagName: 'CANVAS' }) => { listeners.window.keydown({ key: k, target }); await settle() }
  const setPermission = (state) => { status.state = state; status.onchange?.() }
  return { env, sent, key, listeners, setPermission }
}

test('@feature:sessions Cmd sends text copied on this computer to the session before the V', async () => {
  const t = await load()
  await t.key('Meta')
  assert.equal(t.sent.length, 1)
  assert.equal(t.sent[0].type, 'text/plain')
  assert.equal(t.sent[0].data, 'copied')
})

test('@feature:sessions Ctrl does the same, for Windows and Linux', async () => {
  const t = await load()
  await t.key('Control')
  assert.equal(t.sent.length, 1)
})

test('@feature:sessions the same text is not sent again (the remote clipboard is not overwritten)', async () => {
  const t = await load()
  await t.key('Meta')
  await t.key('Control')
  assert.equal(t.sent.length, 1)
  t.env.clip = 'newer'
  await t.key('Meta')
  assert.equal(t.sent.length, 2)
  assert.equal(t.sent[1].data, 'newer')
})

test('@feature:sessions text copied in the session counts as already sent', async () => {
  const t = await load({ clipboard: 'from the session' })
  t.listeners.scope.guacClipboard({}, { type: 'text/plain', data: 'from the session' })
  await t.key('Meta')
  assert.equal(t.sent.length, 0)
})

test('@feature:sessions other keys, an empty clipboard and no clipboard access send nothing', async () => {
  const t = await load()
  await t.key('v')
  await t.key('Shift')
  assert.equal(t.env.reads, 0)
  const empty = await load({ clipboard: '' })
  await empty.key('Meta')
  assert.equal(empty.sent.length, 0)
  const none = await load({ readText: false })
  await none.key('Meta')
  assert.equal(none.sent.length, 0)
})

test('@feature:sessions a refused read sends nothing and the next key tries again', async () => {
  let refusing = true
  const t = await load({ refuse: () => refusing })
  await t.key('Meta')
  assert.equal(t.sent.length, 0)
  refusing = false
  await t.key('Meta')
  assert.equal(t.sent.length, 1)
})

test('@feature:sessions the tab becoming visible reads the clipboard too', async () => {
  const t = await load()
  t.env.visibilityState = 'hidden'
  t.listeners.document.visibilitychange()
  await settle()
  assert.equal(t.sent.length, 0)
  t.env.visibilityState = 'visible'
  t.listeners.document.visibilitychange()
  await settle()
  assert.equal(t.sent.length, 1)
})

test('@feature:sessions nothing is read unless the browser reports the permission as granted', async () => {
  for (const permission of ['prompt', 'denied', 'none', 'unknown']) {
    const t = await load({ permission })
    await t.key('Meta')
    t.listeners.document.visibilitychange()
    await settle()
    assert.equal(t.env.reads, 0, permission)
  }
})

test('@feature:sessions a permission granted or withdrawn later takes effect at once', async () => {
  const t = await load({ permission: 'prompt' })
  t.setPermission('granted')
  await t.key('Meta')
  assert.equal(t.sent.length, 1)
  t.setPermission('denied')
  t.env.clip = 'after'
  await t.key('Meta')
  assert.equal(t.sent.length, 1)
})

test('@feature:sessions typing in a text field (the menu Clipboard box) reads nothing', async () => {
  const t = await load()
  await t.key('Control', { tagName: 'TEXTAREA', offsetWidth: 300, offsetHeight: 120 })
  await t.key('Meta', { tagName: 'INPUT', offsetWidth: 200, offsetHeight: 0 })
  await t.key('Meta', { tagName: 'DIV', isContentEditable: true, offsetWidth: 0, offsetHeight: 40 })
  t.env.active = { tagName: 'TEXTAREA', offsetWidth: 300, offsetHeight: 120 }
  t.listeners.document.visibilitychange()
  await settle()
  assert.equal(t.env.reads, 0)
})

test('@feature:sessions keys typed into the session (Guacamole\'s invisible 0×0 textarea) still read the clipboard', async () => {
  const t = await load()
  await t.key('Meta', { tagName: 'TEXTAREA', offsetWidth: 0, offsetHeight: 0 })
  assert.equal(t.sent.length, 1)
})
