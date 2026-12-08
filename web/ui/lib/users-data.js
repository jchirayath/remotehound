// Pure helpers for the Users screen (no DOM), unit-tested in tests/users.test.mjs.
/**
 * "2 notification channels, 1 provisioning code" for what a user created, or '' when nothing.
 * @param {{notify_channels:number, provisioning_codes:number, knock_commands:number}|null|undefined} owns
 */
export function ownedSummary(owns) {
  if (!owns) return ''
  const part = (n, one, many) => n ? `${n} ${n === 1 ? one : many}` : ''
  return [part(owns.notify_channels, 'notification channel', 'notification channels'),
    part(owns.provisioning_codes, 'provisioning code', 'provisioning codes'),
    part(owns.knock_commands, 'knock command', 'knock commands')].filter(Boolean).join(', ')
}

/**
 * The note for things recorded under an e-mail another user also has: they are
 * neither counted nor deleted with this user, so the admin reviews them by hand.
 * @param {{shared_email?:number}|null|undefined} owns
 */
export function sharedEmailNote(owns) {
  const n = owns?.shared_email || 0
  if (!n) return ''
  return `${n} more ${n === 1 ? 'was' : 'were'} made under an e-mail another user also has, so ${n === 1 ? 'it is' : 'they are'} kept. Review them on Notifications and Firewall.`
}
