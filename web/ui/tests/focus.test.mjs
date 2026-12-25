// @feature:sessions Focus kept across a live grid's repaint (lib/focus.js), on a minimal fake DOM.
import test from 'node:test'
import assert from 'node:assert/strict'
import { focusSpot, refocus } from '../lib/focus.js'

class El {
  constructor (tag, attrs = {}, ...kids) {
    this.tag = tag
    this.dataset = {}
    for (const [k, v] of Object.entries(attrs)) {
      if (k.startsWith('data-')) this.dataset[k.slice(5)] = v
      else this[k] = v
    }
    this.children = []
    this.parent = null
    for (const c of kids) { c.parent = this; this.children.push(c) }
    this.focused = 0
  }

  matches (sel) {
    return sel.split(',').some(s => {
      s = s.trim()
      const attr = s.match(/^\[data-([a-z]+)\]$/)
      return attr ? this.dataset[attr[1]] !== undefined : this.tag === s
    })
  }

  closest (sel) {
    for (let e = this; e; e = e.parent) if (e.matches(sel)) return e
    return null
  }

  * walk () { for (const c of this.children) { yield c; yield * c.walk() } }

  querySelectorAll (sel) {
    const all = [...this.walk()]
    // the helper's FOCUSABLE list: the fake marks focusable elements itself
    return sel.includes('button') ? all.filter(e => e.focusable) : all.filter(e => e.matches(sel))
  }

  focus () { this.focused++ }
}

const btn = (name) => new El('button', { focusable: true, name })
function table (keys) {
  return new El('div', { 'data-grid': 'g1' },
    ...keys.map(k => new El('tr', { 'data-key': k },
      new El('td', {}, new El('span')),
      new El('td', {}, btn(`${k}-open`), btn(`${k}-share`)))))
}

test('the same control in the rebuilt row gets focus back', () => {
  const before = table(['a', 'b'])
  const share = before.children[1].children[1].children[1]
  const spot = focusSpot(share)
  assert.deepEqual(spot, { grid: 'g1', key: 'b', col: 1, idx: 1 })

  const after = table(['c', 'b', 'a']) // reordered, one new row
  assert.equal(refocus(spot, after), true)
  assert.equal(after.children[1].children[1].children[1].focused, 1)
  assert.equal(after.children[2].children[1].children[1].focused, 0)
})

test('a row that is gone reports false and focuses nothing', () => {
  const spot = focusSpot(table(['a']).children[0].children[1].children[0])
  const after = table(['z'])
  assert.equal(refocus(spot, after), false)
  assert.equal([...after.walk()].some(e => e.focused), false)
})

test('a row of another grid with the same key is not used', () => {
  const spot = focusSpot(table(['a']).children[0].children[1].children[0])
  const other = table(['a'])
  other.dataset.grid = 'g2'
  assert.equal(refocus(spot, other), false)
})

test('focus outside any keyed row has no spot', () => {
  assert.equal(focusSpot(new El('div', {}, btn('x')).children[0]), null)
  assert.equal(focusSpot(null), null)
  assert.equal(refocus(null), false)
})
