// Pure text for a picker whose options failed to load (no DOM), unit-tested in tests/options.test.mjs.
// lib/ui.js re-exports it and adds filterUnavailable() for grid filters.
import { emptyHelp } from './help.js'

/**
 * The one hint for a picker whose list failed to load (groups, devices, saved sets): what failed,
 * what happens instead, and the request ID. Wording from registry.empty['options.unavailable'].
 * @param {string} label what the list holds, capitalized ("Groups")
 * @param {any} err ApiError
 * @param {string} [note] what happens instead ("the current group is kept")
 * @returns {string}
 */
export function optionsUnavailable(label, err, note = '') {
  const e = emptyHelp('options.unavailable') || {}
  const title = String(e.title || '{label} could not be loaded').replace('{label}', label)
  const id = err?.requestId || ''
  return [`${title}${note ? `; ${note}` : ''}.`, e.body || '', id ? `Request ID ${id}.` : ''].filter(Boolean).join(' ')
}
