/**
 * Country rules (ADR-0014): what Settings → Location and rate limits says
 * about GET /api/v1/geo/status and the form. Pure, so it is tested without a DOM.
 */

/** "China" for "CN" in the browser's language; the code itself when unknown. */
export function countryName(code, locale) {
  try {
    const n = new Intl.DisplayNames(locale ? [locale] : undefined, { type: 'region' }).of(code)
    return n && n !== code ? n : code
  } catch { return code }
}

/** Every code a list may hold, as { code, name }, sorted by name. */
export function countryOptions(known, locale) {
  return (known || []).map(code => ({ code, name: countryName(code, locale) }))
    .sort((a, b) => a.name.localeCompare(b.name, locale))
}

/** A list in canonical form: upper-case, sorted, without duplicates. */
export function normalise(list) {
  return [...new Set((list || []).map(c => String(c).trim().toUpperCase()).filter(Boolean))].sort()
}

/**
 * The rule's state line: { tone: neutral|info|success|warning, title, text }.
 * `st` is GET /geo/status.
 */
export function ruleState(st) {
  if (!st) return { tone: 'neutral', title: 'Country rules', text: '' }
  switch (st.state) {
    case 'disabled':
      return { tone: 'warning', title: 'Switched off on the server', text: 'RH_GEO_DISABLE is set on the host, so no country is blocked whatever these settings say. Remove it and restart once you are back in.' }
    case 'no_data':
      return { tone: 'warning', title: 'Not active: no location data', text: 'Nothing is blocked until the country database is downloaded (see IP location below). Enforce cannot be turned on before then.' }
    case 'active':
      return st.mode === 'enforce'
        ? { tone: 'success', title: 'Enforcing', text: `New connections from ${countList(st.countries)} are refused. Open tunnels and sessions are left alone.` }
        : { tone: 'info', title: 'Monitoring', text: `Nothing is blocked. Addresses in ${countList(st.countries)} are listed below as they would be.` }
  }
  return { tone: 'neutral', title: 'Off', text: 'No country is blocked.' }
}

function countList(cs) {
  const n = (cs || []).length
  return n === 1 ? '1 country' : `${n} countries`
}

/**
 * The self-lockout warning for the form as it is now (before saving), or
 * null. `you` is status.you (looked up with the saved list); the form may
 * list your country without having saved it yet.
 */
export function selfWarning(st, form) {
  const you = st?.you
  if (!you?.country || !form) return null
  // A knock opening lasts only while knock bypass stays on.
  const lasting = you.exempt && (you.lasting && !(you.exempt === 'opened by a knock' && form.bypass === false))
  if (lasting) return null
  const listed = normalise(form.countries).includes(you.country)
  if (!listed || form.mode === 'off' || !form.web) return null
  const fix = 'Add an allowlist entry without an expiry for yourself on the Firewall screen, or keep knock bypass on and use a knock credential'
  if (form.mode === 'enforce') {
    return you.exempt
      ? { tone: 'danger', text: `Your address (${you.addr}) is in ${you.country}, which is on the list, and is let in only until your current exemption (${you.exempt}) ends: saving would lock you out later, so it is refused. ${fix}.` }
      : { tone: 'danger', text: `Your address (${you.addr}) is in ${you.country}, which is on the list: saving would block you, so it is refused. ${fix}, or take ${you.country} off the list.` }
  }
  return { tone: 'warning', text: `Your address (${you.addr}) is in ${you.country}. Monitor only lists it; before switching to Enforce: ${fix.charAt(0).toLowerCase() + fix.slice(1)}.` }
}

const SURFACES = { web: 'Console', tunnel: 'Tunnel', knock: 'Knock' }

/** A would-block row for the table. Rows from the host firewall have no count. */
export function hitRow(hit, locale) {
  const fw = hit.source === 'firewall'
  return {
    addr: hit.addr,
    country: countryName(hit.country, locale),
    surface: SURFACES[hit.surface] || hit.surface,
    source: fw ? `Host firewall${hit.profile ? ` (${hit.profile})` : ''}` : 'RemoteHound',
    count: fw ? null : hit.count,
    state: hit.blocked ? 'Blocked' : 'Would block',
    device: hit.device_id ? { id: hit.device_id, name: hit.device_name || hit.device_id } : null,
    last: hit.last_seen,
  }
}

function plural(n, one, many) { return `${n} ${n === 1 ? one : many}` }

/**
 * What the host firewall (rh-firewall) holds of the country rule and the kernel limits:
 * { tone: neutral|info|danger|warning, title, text, counts } or null without a helper.
 * `fw` is status.firewall.
 */
export function firewallSummary(fw) {
  if (!fw) return null
  if (!fw.supported) {
    return { tone: 'warning', title: 'Host firewall: update needed', text: 'This server\'s rh-firewall is older and takes no country sets or kernel limits. RemoteHound\'s own checks still apply. Update the rh-firewall image to add them.', counts: '' }
  }
  const where = fw.profiles?.length ? `profile ${fw.profiles.join(', ')}` : 'no profile (none holds only the tunnel port; choose one below)'
  const sets = fw.v4 || fw.v6 ? `${plural(fw.v4, 'IPv4 range', 'IPv4 ranges')} and ${plural(fw.v6, 'IPv6 range', 'IPv6 ranges')} loaded` : 'no country ranges loaded'
  const counts = `Since the table was last rebuilt: ${plural(fw.geo_packets || 0, 'packet', 'packets')} from listed countries, ` +
    `${fw.rate_new_packets || 0} over the new-connection limit, ${fw.rate_conns_packets || 0} over the open-connection limit, ` +
    `${fw.knock_geo_packets || 0} knocks from listed countries, ${fw.knock_limited_packets || 0} knocks over the limit.`
  if (fw.push_error || fw.geo_error) {
    return { tone: 'danger', title: 'Host firewall: not up to date', text: [fw.geo_error, fw.push_error].filter(Boolean).join(' '), counts }
  }
  if (!fw.in_sync) {
    return { tone: 'info', title: 'Host firewall: updating', text: `Applies to ${where}; ${sets}. The latest change reaches it within a minute.`, counts }
  }
  return { tone: 'neutral', title: 'Host firewall', text: `Applies to ${where}; ${sets}.`, counts }
}

/** Profiles chosen for the kernel rules, in canonical form (sorted, unique). */
export function normaliseProfiles(list) {
  return [...new Set((list || []).map(p => String(p).trim()).filter(Boolean))].sort()
}
