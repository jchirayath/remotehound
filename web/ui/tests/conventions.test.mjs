// @feature:help Console-wide conventions: the shared time formatter, drawer/dialog footer order
// (Cancel left, main action right), typed confirmation for deleting devices, users and groups, and
// the wording rules ("Add <thing>", Delete vs Remove, "email"). Run: node --test web/ui/tests/
// The overlay checks run lib/overlay.js on a small stand-in DOM (no browser, no npm packages).
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const ui = join(here, '..')
const root = join(ui, '..', '..')
const read = (...p) => readFileSync(join(...p), 'utf8')
const screens = readdirSync(join(ui, 'screens')).filter(f => f.endsWith('.js'))

// ── a stand-in DOM: just what dom.js, icons.js, focus.js and overlay.js touch ──
class FakeNode {}
class FakeText extends FakeNode {
  constructor(t) { super(); this.data = String(t); this.parentElement = null }
  get textContent() { return this.data }
}
class FakeElement extends FakeNode {
  constructor(tag) {
    super()
    this.tagName = tag.toUpperCase()
    this.childNodes = []
    this.parentElement = null
    this.attrs = new Map()
    this.listeners = {}
    this.disabled = false
    this.value = ''
    const self = this
    this.dataset = new Proxy({}, {
      set(o, k, v) { o[k] = String(v); self.attrs.set(`data-${String(k).replace(/[A-Z]/g, c => '-' + c.toLowerCase())}`, String(v)); return true },
    })
    this.classList = {
      add: (c) => { const s = new Set(this.className.split(' ').filter(Boolean)); s.add(c); this.className = [...s].join(' ') },
      remove: (c) => { this.className = this.className.split(' ').filter(x => x && x !== c).join(' ') },
      contains: (c) => this.className.split(' ').includes(c),
    }
  }
  get className() { return this.attrs.get('class') || '' }
  set className(v) { this.attrs.set('class', String(v)) }
  get children() { return this.childNodes.filter(n => n instanceof FakeElement) }
  get textContent() { return this.childNodes.map(n => n.textContent).join('') }
  set textContent(v) { this.replaceChildren(String(v)) }
  get isConnected() { let n = this; while (n.parentElement) n = n.parentElement; return n === globalThis.document?.body }
  setAttribute(k, v) { this.attrs.set(k, String(v)) }
  getAttribute(k) { return this.attrs.has(k) ? this.attrs.get(k) : null }
  hasAttribute(k) { return this.attrs.has(k) }
  removeAttribute(k) { this.attrs.delete(k) }
  append(...nodes) {
    for (let n of nodes) {
      if (!(n instanceof FakeNode)) n = new FakeText(n)
      n.parentElement?.childNodes.splice(n.parentElement.childNodes.indexOf(n), 1)
      n.parentElement = this
      this.childNodes.push(n)
    }
  }
  replaceChildren(...nodes) { for (const c of this.childNodes) c.parentElement = null; this.childNodes = []; this.append(...nodes) }
  remove() { if (this.parentElement) { this.parentElement.childNodes.splice(this.parentElement.childNodes.indexOf(this), 1); this.parentElement = null } }
  contains(n) { for (; n; n = n.parentElement) if (n === this) return true; return false }
  addEventListener(type, fn) { (this.listeners[type] ||= []).push(fn) }
  dispatch(type, ev = {}) { const e = { type, target: this, preventDefault() {}, stopPropagation() {}, ...ev }; for (const fn of this.listeners[type] || []) fn(e) }
  click() { if (!this.disabled) this.dispatch('click') }
  focus() { globalThis.document.activeElement = this }
  matches(sel) { return sel.split(',').some(s => matchOne(this, s.trim())) }
  closest(sel) { for (let n = this; n; n = n.parentElement) if (n.matches(sel)) return n; return null }
  querySelectorAll(sel) { const out = []; const walk = (e) => { for (const c of e.children) { if (c.matches(sel)) out.push(c); walk(c) } }; walk(this); return out }
  querySelector(sel) { return this.querySelectorAll(sel)[0] || null }
  showModal() { this.setAttribute('open', '') }
  close(v) { if (v !== undefined) this.returnValue = v; this.removeAttribute('open'); this.dispatch('close') }
}
// tag, .class and [attr] / [attr="v"] parts; :not(...) is ignored (good enough for these checks)
function matchOne(el, sel) {
  const s = sel.replace(/:not\([^)]*\)/g, '')
  const tag = s.match(/^[a-z]+/i)?.[0]
  if (tag && el.tagName !== tag.toUpperCase()) return false
  for (const [, c] of s.matchAll(/\.([\w-]+)/g)) if (!el.className.split(' ').includes(c)) return false
  for (const [, k, v] of s.matchAll(/\[([\w-]+)(?:="([^"]*)")?\]/g)) {
    const have = k === 'value' ? el.value : el.getAttribute(k)
    if (have === null || have === undefined || (v !== undefined && String(have) !== v)) return false
  }
  return true
}
globalThis.Node = FakeNode
globalThis.document = {
  body: new FakeElement('body'),
  activeElement: null,
  createElement: (t) => new FakeElement(t),
  createElementNS: (_, t) => new FakeElement(t),
  createTextNode: (t) => new FakeText(t),
  querySelector: (s) => globalThis.document.body.querySelector(s),
  querySelectorAll: (s) => globalThis.document.body.querySelectorAll(s),
}
globalThis.matchMedia = () => ({ matches: true }) // reduced motion: drawers close at once

const { drawer, confirmDialog, actionOrder, footerActions } = await import('../lib/overlay.js')
const { timeLabels, relativeTime, absoluteTime, dateTimeTitle } = await import('../lib/format.js')
const { h } = await import('../lib/dom.js')

const NOW = Date.parse('2026-11-20T12:00:00Z')
const btn = (label) => h('button', { type: 'button', class: 'btn' }, label)
const labels = (row) => row.children.map(b => b.textContent.trim())

test('@feature:help timeLabels is the one formatter for relative, exact and spoken times', () => {
  const iso = '2026-11-20T11:57:00Z'
  const l = timeLabels(iso, NOW, 'en')
  assert.equal(l.relative, relativeTime(iso, NOW, 'en'))
  assert.match(l.relative, /3 min/)
  assert.equal(l.exact, absoluteTime(iso, 'en'))
  assert.equal(l.full, dateTimeTitle(iso, 'en'))
  assert.match(l.full, /2026/)
  assert.ok(l.spoken.startsWith(l.relative) && l.spoken.includes(l.full), 'screen readers hear the relative and the exact time')
  for (const none of [null, undefined, '', '0001-01-01T00:00:00Z', 'not a time']) assert.equal(timeLabels(none, NOW, 'en'), null, String(none))
})

test('@feature:help relTime (tables) and exactTime (detail pages, audit log) both use timeLabels', () => {
  const src = read(ui, 'lib', 'ui.js')
  const rel = src.slice(src.indexOf('export function relTime'), src.indexOf('export function exactTime'))
  const exact = src.slice(src.indexOf('export function exactTime'), src.indexOf('export function statCard'))
  assert.match(rel, /timeLabels\(iso\)/)
  assert.match(rel, /title: l\.full/, 'the exact time on hover')
  assert.match(rel, /sr-only' \}, l\.spoken/, 'and for screen readers')
  assert.match(exact, /timeLabels\(iso\)/)
  assert.match(exact, /l\.exact/)
  // the audit log shows exact times; no screen formats a time with Intl or toLocale* itself
  assert.match(read(ui, 'screens', 'audit.js'), /label: 'Time', render: \(e\) => exactTime\(e\.timestamp\)/)
  for (const f of screens) assert.doesNotMatch(read(ui, 'screens', f), /new Intl\.DateTimeFormat|toLocale(Date|Time)?String/, f)
})

test('@feature:help actionOrder puts Cancel first, secondary actions next, the main action last', () => {
  assert.deepEqual(actionOrder({ primary: 'save', secondary: ['clear'], cancel: 'cancel' }), ['cancel', 'clear', 'save'])
  assert.deepEqual(actionOrder({ primary: 'save', secondary: [null, false], cancel: null }), ['save'])
  assert.deepEqual(actionOrder({ primary: 'go', cancel: 'cancel', secondary: 'more' }), ['cancel', 'more', 'go'])
})

test('@feature:help a drawer footer: Cancel on the left, the main action on the right; Cancel closes', () => {
  let closed = 0
  const d = drawer({ title: 'Add a group', content: h('div'), actions: { primary: btn('Add group'), secondary: [btn('Clear pin')] }, onClose: () => closed++ })
  assert.deepEqual(labels(d.footer), ['Cancel', 'Clear pin', 'Add group'])
  assert.equal(d.footer.children[0].getAttribute('data-action'), 'cancel')
  d.footer.children[0].click()
  assert.equal(closed, 1)
  assert.equal(d.el.isConnected, false)

  const done = drawer({ title: 'Knock command', content: h('div'), actions: { cancel: false, primary: btn('Done') } })
  assert.deepEqual(labels(done.footer), ['Done'])
  done.close()
  const close = drawer({ title: 'Share', content: h('div'), actions: { cancel: 'Close', primary: btn('Share session') } })
  assert.deepEqual(labels(close.footer), ['Close', 'Share session'])
  close.close()
  assert.equal(drawer({ title: 'Help', content: h('div') }).footer, null, 'no actions, no footer')
  assert.deepEqual(labels(footerActions(() => {}, { primary: btn('Save') })), ['Cancel', 'Save'])
})

test('@feature:help a confirm dialog: Cancel on the left, the confirm button on the right', async () => {
  const p = confirmDialog({ title: 'Delete it?', confirmLabel: 'Delete thing', tone: 'danger' })
  const dlg = document.body.querySelector('dialog.confirm')
  assert.deepEqual(labels(dlg.querySelector('div.confirm__actions')), ['Cancel', 'Delete thing'])
  dlg.close('cancel')
  assert.equal(await p, false)
})

test('@feature:devices @feature:users @feature:groups typed confirm: the button stays off until the exact name is typed', async () => {
  const p = confirmDialog({ title: 'Delete Lab?', confirmLabel: 'Delete group', tone: 'danger', typed: 'Lab' })
  const dlg = document.body.querySelector('dialog.confirm')
  const input = dlg.querySelector('input[data-typed]')
  const ok = dlg.querySelector('button[value="ok"]')
  assert.ok(input, 'a typed-confirm field')
  assert.match(dlg.querySelector('label').textContent, /Type Lab to confirm/)
  assert.equal(document.activeElement, input, 'focus starts in the field')
  assert.equal(ok.disabled, true)
  for (const [typed, off] of [['lab', true], ['La', true], ['Lab', false], [' Lab ', false], ['Lab2', true]]) {
    input.value = typed
    input.dispatch('input')
    assert.equal(ok.disabled, off, JSON.stringify(typed))
  }
  input.value = 'Lab'
  input.dispatch('input')
  dlg.close('ok')
  assert.equal(await p, true)
})

test('@feature:devices @feature:users @feature:groups deleting a device, a user or a group asks for its name', () => {
  assert.match(read(ui, 'screens', 'device-detail.js'), /confirmLabel: 'Delete device', tone: 'danger', typed: device\.name/)
  assert.match(read(ui, 'screens', 'users.js'), /confirmLabel: 'Delete user', tone: 'danger', typed: user\.email/)
  assert.match(read(ui, 'screens', 'groups.js'), /confirmLabel: 'Delete group', tone: 'danger', typed: group\.name/)
  assert.match(read(root, 'docs', 'user', 'users.md'), /type their email to confirm/)
  assert.match(read(root, 'docs', 'user', 'groups.md'), /type the group's name to confirm/)
})

test('@feature:help screens build footers with actions (never by hand) and name create buttons "Add …"', () => {
  for (const f of screens) {
    const src = read(ui, 'screens', f)
    assert.doesNotMatch(src, /\bfooter:/, `${f}: drawers take actions: { primary, secondary, cancel }`)
    assert.doesNotMatch(src, /(button|drawer)\(\{ (label|title): (isNew \? )?['`](New|Create) /, `${f}: create buttons and their drawers read "Add …"`)
  }
})

test('@feature:help "email", not "e-mail", in the UI, its help and the user docs', () => {
  const files = [
    ...screens.map(f => join(ui, 'screens', f)),
    ...readdirSync(join(ui, 'lib')).filter(f => f.endsWith('.js')).map(f => join(ui, 'lib', f)),
    join(ui, 'help', 'registry.json'),
    ...readdirSync(join(root, 'docs', 'user')).map(f => join(root, 'docs', 'user', f)),
  ]
  for (const f of files) assert.doesNotMatch(readFileSync(f, 'utf8'), /\be-mail/i, f)
})
