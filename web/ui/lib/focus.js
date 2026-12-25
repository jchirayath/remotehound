/**
 * Focus that survives a repaint. Live grids rebuild their rows every few seconds; a keyboard or
 * screen-reader user's place is kept as "row key + cell + nth control", so the same control can be
 * found again in the freshly built rows (and a dialog opened from a row can return focus there).
 */

const FOCUSABLE = 'a[href],button:not([disabled]),input:not([disabled]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"])'

/** Where el sits inside a keyed row ([data-key], inside a [data-grid]), or null. */
export function focusSpot(el) {
  const row = el?.closest?.('[data-key]')
  if (!row) return null
  const cell = el.closest('td,th')
  const col = cell ? [...row.children].indexOf(cell) : -1
  const idx = cell ? [...cell.querySelectorAll(FOCUSABLE)].indexOf(el) : -1
  return { grid: row.closest('[data-grid]')?.dataset.grid || '', key: row.dataset.key, col, idx: Math.max(0, idx) }
}

/** Focuses the control at spot under root; false when that row or cell is gone. */
export function refocus(spot, root = globalThis.document) {
  if (!spot || !root) return false
  const row = [...root.querySelectorAll('[data-key]')].find(r =>
    r.dataset.key === spot.key && (r.closest('[data-grid]')?.dataset.grid || '') === spot.grid)
  const cell = row && spot.col >= 0 ? row.children[spot.col] : null
  if (!cell) return false
  const items = cell.querySelectorAll(FOCUSABLE)
  const target = items[spot.idx] || items[0]
  if (!target) return false
  target.focus({ preventScroll: true })
  return true
}

/** Where el sits among root's controls, for a repaint of a whole panel (no keyed rows):
 *  its kind, link and label, and its position as a fallback. Null when focus is elsewhere. */
export function placeIn(root, el) {
  if (!root || !el || !root.contains?.(el)) return null
  const items = [...root.querySelectorAll(FOCUSABLE)]
  const idx = items.indexOf(el)
  return idx < 0 ? null : { idx, sig: signature(el) }
}

/** Focuses the control at place in root's new content: the same kind, link and label first, else
 *  the one at the same position. False when root has no control left there. */
export function restoreIn(root, place) {
  if (!place || !root) return false
  const items = [...root.querySelectorAll(FOCUSABLE)]
  const target = items.find(e => signature(e) === place.sig) || items[place.idx]
  if (!target) return false
  target.focus({ preventScroll: true })
  return true
}

function signature(el) {
  return `${el.tagName || ''}|${el.getAttribute?.('href') || ''}|${(el.textContent || '').trim()}`
}

/** Returns focus to the element a dialog was opened from; when a repaint replaced it, to the same
 *  control in its new row, else to the page title (never left on <body>). */
export function returnFocus(opener, spot) {
  if (opener?.isConnected && opener.focus) { opener.focus(); return }
  if (refocus(spot)) return
  document.querySelector('#main .page__title')?.focus({ preventScroll: true })
}
