/**
 * Pure helpers for "Move saved logins" (ADR-0017). No DOM and no network, so node:test can import them.
 */
import { serviceLabel } from './format.js'

const STAYS = {
  NO_SERVICE: 'the new entry does not have this service',
  HAS_LOGIN: 'the new entry already has a login',
  CERTIFICATE: 'the old entry checks the RDP certificate and the new one does not',
  NLA: 'the old entry requires NLA; set the RDP security mode to nla on the new one first',
}

/** The server marked this device as a machine that may have two entries. */
export function enrolledTwice(device) {
  return (device?.identity_warnings || []).some(w => w.code === 'DUPLICATE_HOST' || w.code === 'DUPLICATE_SERIAL')
}

/** Older entries worth showing: at least one login can move. Newest first, as the server sends them; at most 3. */
export function moveOffers(sources) {
  return (sources || []).filter(s => (s.logins || []).some(l => !l.stays)).slice(0, 3)
}

/** One line for a saved login: "SSH · ada (your own)". */
export function loginText(l) {
  const who = l.scope === 'shared' ? 'shared by everyone' : 'your own'
  const why = l.stays ? `: ${STAYS[l.stays] || 'cannot move'}` : ''
  return `${serviceLabel(l.service)} · ${l.username || 'no username'} (${who})${why}`
}

/** What to know when someone else (or nobody on record) enrolled the new entry; "" when you did. */
export function enrolledNote(src) {
  if (src?.new_enrolled_by_you) return ''
  return `${src?.new_enrolled_by ? `${src.new_enrolled_by} enrolled the new entry, not you.` : 'You did not enroll the new entry, as far as RemoteHound knows.'} Ask whoever did before you continue: another machine can claim the same name.`
}

/** The toast after a move. */
export function movedSummary(r) {
  const n = r?.moved?.length || 0
  return `Moved ${n} ${n === 1 ? 'login' : 'logins'} from ${r?.from_device_name || 'the older entry'}`
}
