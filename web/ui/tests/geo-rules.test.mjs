// @feature:settings
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { countryName, countryOptions, normalise, ruleState, selfWarning, hitRow, firewallSummary, normaliseProfiles } from '../lib/geo-rules.js'

const here = dirname(fileURLToPath(import.meta.url))

test('@feature:settings country names come from the browser, codes stay as a fallback', () => {
  assert.equal(countryName('CN', 'en'), 'China')
  assert.equal(countryName('RU', 'en'), 'Russia')
  assert.equal(countryName('not a code', 'en'), 'not a code')
  const opts = countryOptions(['RU', 'CN', 'AT'], 'en')
  assert.deepEqual(opts.map(o => o.code), ['AT', 'CN', 'RU'])
  assert.deepEqual(countryOptions(undefined), [])
})

test('@feature:settings lists are canonical: upper-case, sorted, no duplicates', () => {
  assert.deepEqual(normalise(['ru', 'CN', 'cn', ' ', 'AT']), ['AT', 'CN', 'RU'])
  assert.deepEqual(normalise(null), [])
})

test('@feature:settings the rule state says what is and is not happening', () => {
  assert.equal(ruleState(null).tone, 'neutral')
  assert.equal(ruleState({ state: 'off' }).title, 'Off')
  assert.equal(ruleState({ state: 'disabled' }).tone, 'warning')
  assert.match(ruleState({ state: 'disabled' }).text, /RH_GEO_DISABLE/)
  assert.match(ruleState({ state: 'no_data' }).title, /no location data/)
  const enf = ruleState({ state: 'active', mode: 'enforce', countries: ['CN'] })
  assert.equal(enf.tone, 'success')
  assert.match(enf.text, /1 country are refused|1 country/)
  assert.match(enf.text, /Open tunnels and sessions are left alone/)
  const mon = ruleState({ state: 'active', mode: 'monitor', countries: ['CN', 'RU'] })
  assert.equal(mon.tone, 'info')
  assert.match(mon.text, /Nothing is blocked.*2 countries/)
})

test('@feature:settings self-lockout warning follows the form before it is saved', () => {
  const st = { you: { addr: '81.2.69.1', country: 'CN', exempt: '' } }
  assert.equal(selfWarning(st, { mode: 'enforce', web: true, countries: [] }), null)
  assert.equal(selfWarning(st, { mode: 'enforce', web: true, countries: ['cn'] }).tone, 'danger')
  assert.match(selfWarning(st, { mode: 'enforce', web: true, countries: ['CN'] }).text, /81\.2\.69\.1.*refused/)
  assert.equal(selfWarning(st, { mode: 'monitor', web: true, countries: ['CN'] }).tone, 'warning')
  assert.equal(selfWarning(st, { mode: 'off', web: true, countries: ['CN'] }), null)
  assert.equal(selfWarning(st, { mode: 'enforce', web: false, countries: ['CN'] }), null, 'the console is not covered')
  assert.equal(selfWarning({ you: { ...st.you, exempt: 'on the allowlist', lasting: true } }, { mode: 'enforce', web: true, countries: ['CN'] }), null)
  const temp = selfWarning({ you: { ...st.you, exempt: 'on the allowlist', lasting: false } }, { mode: 'enforce', web: true, countries: ['CN'] })
  assert.equal(temp.tone, 'danger', 'an exemption that expires is a lockout later')
  assert.match(temp.text, /current exemption/)
  const knocked = { you: { ...st.you, exempt: 'opened by a knock', lasting: true } }
  assert.equal(selfWarning(knocked, { mode: 'enforce', web: true, bypass: true, countries: ['CN'] }), null)
  assert.equal(selfWarning(knocked, { mode: 'enforce', web: true, bypass: false, countries: ['CN'] }).tone, 'danger', 'bypass off: the knock opening does not last')
  assert.equal(selfWarning({ you: { addr: '10.0.0.1' } }, { mode: 'enforce', web: true, countries: ['CN'] }), null, 'unknown country')
  assert.equal(selfWarning(null, { mode: 'enforce' }), null)
})

test('@feature:settings blocked-list rows', () => {
  const r = hitRow({ surface: 'tunnel', addr: '81.2.69.1', country: 'CN', count: 3, blocked: false, device_id: 'dev_1', device_name: 'Mac', last_seen: '2026-12-07T00:00:00Z' }, 'en')
  assert.deepEqual([r.surface, r.state, r.country, r.device.name], ['Tunnel', 'Would block', 'China', 'Mac'])
  assert.equal(hitRow({ surface: 'web', blocked: true, country: 'RU' }, 'en').state, 'Blocked')
  assert.equal(hitRow({ surface: 'web', country: 'RU' }).device, null)
})

test('@feature:settings the section lists the fields, ships empty and defaults to Monitor-first copy', () => {
  const src = readFileSync(join(here, '..', 'screens', 'settings.js'), 'utf8')
  for (const k of ['geo_mode', 'geo_web', 'geo_knock_bypass', 'rate_limit_public_per_minute', 'rate_limit_login_per_minute',
    'rate_limit_mode', 'rate_limit_tunnel_new_per_minute', 'rate_limit_tunnel_conns_per_source', 'rate_limit_knock_per_second']) {
    assert.match(src, new RegExp(`k: '${k}'`), k)
  }
  assert.match(src, /Start with Monitor/)
  assert.match(src, /Array\.isArray\(v\)/, 'array fields are compared by value')
  const panel = readFileSync(join(here, '..', 'screens', 'geo-rules.js'), 'utf8')
  assert.match(panel, /fields\.geo_countries = /)
  assert.match(panel, /fields\.geo_profiles = /)
  assert.match(panel, /emptyKey: 'settings\.geo_blocked'/)
  assert.match(panel, /errorState\(/)
  assert.doesNotMatch(panel, /fetch\(/, 'only lib/api.js calls fetch')
})

test('@feature:settings host firewall rows have no count and say where they came from', () => {
  const fw = hitRow({ surface: 'tunnel', addr: '81.2.69.77', country: 'CN', source: 'firewall', profile: 'tunnel', blocked: true }, 'en')
  assert.equal(fw.source, 'Host firewall (tunnel)')
  assert.equal(fw.count, null)
  assert.equal(hitRow({ surface: 'web', source: 'app', count: 2 }).source, 'RemoteHound')
})

test('@feature:settings host firewall summary', () => {
  assert.equal(firewallSummary(undefined), null, 'no helper: nothing shown')
  const old = firewallSummary({ supported: false })
  assert.equal(old.tone, 'warning')
  assert.match(old.text, /older/)
  const ok = firewallSummary({ supported: true, in_sync: true, profiles: ['tunnel'], v4: 5258, v6: 1, geo_packets: 1, rate_new_packets: 2 })
  assert.equal(ok.tone, 'neutral')
  assert.match(ok.text, /profile tunnel; 5258 IPv4 ranges and 1 IPv6 range loaded/)
  assert.match(ok.counts, /1 packet from listed countries, 2 over the new-connection limit/)
  assert.equal(firewallSummary({ supported: true, in_sync: false, profiles: [] }).tone, 'info')
  assert.match(firewallSummary({ supported: true, in_sync: true, profiles: [] }).text, /no profile/)
  const bad = firewallSummary({ supported: true, in_sync: false, profiles: ['tunnel'], geo_error: 'too many ranges', push_error: 'policy: nft failed' })
  assert.equal(bad.tone, 'danger')
  assert.equal(bad.text, 'too many ranges policy: nft failed')
  assert.deepEqual(normaliseProfiles([' tunnel', 'admin-ssh', 'tunnel', '']), ['admin-ssh', 'tunnel'])
})
