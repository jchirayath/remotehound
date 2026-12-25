// @feature:sessions Focus kept across a live grid's repaint (lib/focus.js), on a minimal fake DOM.
import test from 'node:test'
import assert from 'node:assert/strict'
import { focusSpot, refocus, placeIn, restoreIn } from '../lib/focus.js'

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

test('a whole-panel repaint gives focus back to the same control, else the same position', () => {
  const panel = (...labels) => {
    const root = new El('div', {}, ...labels.map(l => new El('a', { focusable: true, textContent: l })))
    root.contains = (e) => [...root.walk()].includes(e)
    return root
  }
  const before = panel('Devices', 'Sessions', 'Hide checklist')
  const place = placeIn(before, before.children[2])
  assert.equal(place.idx, 2)

  const after = panel('Sessions', 'Hide checklist', 'Devices') // reordered
  assert.equal(restoreIn(after, place), true)
  assert.equal(after.children[1].focused, 1, 'matched by label, not position')

  const changed = panel('Devices', 'Sessions', 'Show checklist')
  assert.equal(restoreIn(changed, place), true)
  assert.equal(changed.children[2].focused, 1, 'label gone: same position')

  assert.equal(placeIn(before, new El('a')), null, 'focus outside the panel is left alone')
  assert.equal(restoreIn(panel(), place), false)
})
