/**
 * Device online/offline alerts: the two switches, the bulk-change body, applying it to a selection
 * and summarising the outcome. Pure: no DOM; the network call is passed in (screens pass api.patch).
 * Server side: PATCH /api/v1/devices/{id}/alerts {notify_online?, notify_offline?} (device.update).
 */

export const ALERT_SWITCHES = [
  { key: 'notify_online', label: 'Notify when it comes online' },
  { key: 'notify_offline', label: 'Notify when it goes offline' },
]

/** Bulk choices per switch: '' leaves each device as it is. */
export const BULK_CHOICES = [
  { value: '', label: 'Leave as it is' },
  { value: 'on', label: 'On' },
  { value: 'off', label: 'Off' },
]

export const alertsPath = (id) => `/api/v1/devices/${encodeURIComponent(id)}/alerts`

/** {notify_online:'on'|'off'|'', notify_offline:…} → the PATCH body, or null when nothing would change. */
export function bulkBody(choice) {
  const body = {}
  for (const { key } of ALERT_SWITCHES) {
    if (choice?.[key] === 'on') body[key] = true
    else if (choice?.[key] === 'off') body[key] = false
  }
  return Object.keys(body).length ? body : null
}

/** A short description of a device's switches, for lists and toasts. */
export function alertsSummary(d) {
  const on = !!d?.notify_online, off = !!d?.notify_offline
  if (on && off) return 'Online and offline'
  if (on) return 'Coming online'
  if (off) return 'Going offline'
  return 'Off'
}

/**
 * Apply body to every id, a few at a time (each device is its own audited change).
 * @param {string[]} ids
 * @param {object} body
 * @param {(path:string, body:object) => Promise<any>} patch
 * @returns {Promise<{id:string, ok:boolean, error?:any}[]>} in the order of ids
 */
export async function applyBulk(ids, body, patch, concurrency = 4) {
  const out = new Array(ids.length)
  let next = 0
  async function worker() {
    while (next < ids.length) {
      const i = next++
      try {
        await patch(alertsPath(ids[i]), body)
        out[i] = { id: ids[i], ok: true }
      } catch (error) {
        out[i] = { id: ids[i], ok: false, error }
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(concurrency, ids.length) }, worker))
  return out
}

/** Counts and a plain-English line for the outcome of applyBulk. */
export function bulkOutcome(results) {
  const done = results.filter(r => r.ok).length
  const failed = results.filter(r => !r.ok)
  const hidden = failed.filter(r => r.error?.status === 404).length
  const plural = (n) => `${n} device${n === 1 ? '' : 's'}`
  let text = done ? `Alerts updated on ${plural(done)}.` : 'No device was updated.'
  if (hidden) text += ` ${plural(hidden)} could not be changed: you cannot edit ${hidden === 1 ? 'it' : 'them'} (or ${hidden === 1 ? 'it was' : 'they were'} deleted).`
  if (failed.length - hidden) text += ` ${plural(failed.length - hidden)} failed; try again.`
  return { done, failed: failed.length, hidden, text, firstError: failed.find(r => r.error?.status !== 404)?.error || null }
}
