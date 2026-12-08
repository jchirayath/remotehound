// Pure helpers for the Overview screen (no DOM), unit-tested in tests/overview.test.mjs.

/**
 * Which getting-started steps are done.
 * @param {object} o   the /api/v1/overview answer
 * @param {object} me  the /api/v1/me answer (session)
 * @returns {Record<string, boolean>}
 */
export function checklistDone(o, me) {
  return {
    integration: o?.guacamole === 'ok',
    group: (o?.groups_total || 0) > 0,
    enroll: (o?.devices_total || 0) > 0 || (o?.enrollments_open || 0) > 0,
    connect: (o?.sessions_24h || 0) > 0,
    passkey: (me?.step_up?.passkeys || 0) > 0,
    email: !!me?.notifications?.configured,
    team: (o?.users_total || 0) > 1,
  }
}

/**
 * The steps this person sees: admin-only steps (`admin: true` in the registry)
 * only for admins, and the team step only when the server counted users.
 * @param {{id:string, admin?:boolean}[]} steps
 * @param {object} o
 * @param {object} me
 */
export function checklistSteps(steps, o, me) {
  const admin = me?.role === 'admin'
  return (steps || []).filter(s => (!s.admin || admin) && (s.id !== 'team' || typeof o?.users_total === 'number'))
}

/**
 * Show the checklist until every visible step is done, or the person hid it.
 * @param {{id:string}[]} steps  visible steps
 * @param {Record<string, boolean>} done
 * @param {boolean} hidden
 */
export function showChecklist(steps, done, hidden) {
  if (hidden || !steps.length) return false
  return steps.some(s => !done[s.id])
}
