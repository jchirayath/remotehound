/**
 * IP location (internal/geo): what Settings say about the downloaded DB-IP
 * databases. Pure, so it is tested without a DOM.
 */

export const CREDIT = { label: 'IP location by DB-IP', href: 'https://db-ip.com' }
export const LICENCE = { label: 'CC BY 4.0', href: 'https://creativecommons.org/licenses/by/4.0/' }

const EDITIONS = { 'country-lite': 'countries', 'city-lite': 'cities', 'asn-lite': 'network operators' }

/** "December 2026" from an ISO time (UTC: DB-IP builds on the 1st). */
export function monthOf(iso) {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return ''
  return d.toLocaleDateString('en-GB', { month: 'long', year: 'numeric', timeZone: 'UTC' })
}

/**
 * The status line for Settings: { tone: neutral|info|success|warning, text }.
 * `geo` is GET /settings → geo; null when the server does not report it.
 */
export function geoStatus(geo) {
  if (!geo || geo.state === 'off' || !geo.enabled) return { tone: 'neutral', text: 'Off. Addresses in e-mails have no location.' }
  const files = (geo.files || []).filter(f => EDITIONS[f.edition])
  const what = files.map(f => EDITIONS[f.edition]).join(' and ')
  const month = files.length ? monthOf(files.map(f => f.built_at).sort()[0]) : ''
  const err = geo.error ? ` The last download failed: ${geo.error}` : ''
  switch (geo.state) {
    case 'waiting':
      return geo.error
        ? { tone: 'warning', text: `Not downloaded yet.${err}` }
        : { tone: 'info', text: 'Downloading the databases. Locations appear in e-mails once they are in.' }
    case 'stale':
      return { tone: 'warning', text: `Using data from ${month} (${what}); newer files could not be downloaded.${err}` }
    case 'ready':
      return { tone: geo.error ? 'warning' : 'success', text: `Using data from ${month} (${what}).${err}` }
  }
  return { tone: 'neutral', text: '' }
}
