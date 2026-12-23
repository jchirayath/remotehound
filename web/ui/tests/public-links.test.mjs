// Public links (ADR-0020 §5): reasons in plain words, live and ended states, when Share is offered and
// why not, hours validation, and the named calls in lib/api.js.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  reasonLabel, END_REASONS, publicCommand, hoursLabel, validateHours, isLive, linkState, liveFor, sortLinks, shareState, consentBadge,
  MIN_HOURS, MAX_HOURS, DEFAULT_HOURS, PER_SERVICE, PER_SERVER, MIN_PUBLIC_CLIENT,
} from '../lib/public-links-data.js'
import { publicLinks, setCsrfToken } from '../lib/api.js'

const now = Date.parse('2026-12-22T12:00:00Z')
const page = { id: 'svc_web', name: 'Router', kind: 'https', identity: 10005, state: 'approved', public: true, web_url: 'https://k7q2.rh-services.net' }
const link = (o = {}) => ({ id: 'pub_1', device_id: 'dev_1', service_id: 'svc_web', service_name: 'Router', host: 'abcdefgh2345.rh-services.net',
  created_by: 'usr_1', created_by_name: 'Ada', created_at: '2026-12-22T10:00:00Z', expires_at: '2026-12-23T10:00:00Z', live: true, ...o })

test('@feature:devices limits match the server', () => {
  assert.deepEqual([MIN_HOURS, MAX_HOURS, DEFAULT_HOURS, PER_SERVICE, PER_SERVER, MIN_PUBLIC_CLIENT], [1, 168, 24, 5, 50, 15])
})

test('@feature:devices every end reason the server sends reads in plain words', () => {
  for (const code of ['revoked', 'expired', 'consent_withdrawn', 'public_links_off', 'device_at_risk', 'device_disabled', 'device_deleted',
    'service_gone', 'not_approved', 'creator_gone', 'creator_no_access', 'web_off']) {
    assert.ok(END_REASONS[code], code)
    assert.doesNotMatch(reasonLabel(code), /_/, code)
  }
  assert.equal(reasonLabel('revoked'), 'Revoked')
  assert.equal(reasonLabel('something_new'), 'Ended')
  assert.equal(reasonLabel(''), '')
})

test('@feature:devices hours: whole numbers 1 to 168, empty means 24', () => {
  assert.deepEqual(validateHours(''), { ok: true, hours: 24 })
  assert.deepEqual(validateHours(null), { ok: true, hours: 24 })
  assert.deepEqual(validateHours('1'), { ok: true, hours: 1 })
  assert.deepEqual(validateHours(' 168 '), { ok: true, hours: 168 })
  assert.deepEqual(validateHours(72), { ok: true, hours: 72 })
  for (const bad of ['0', '169', '-3', '2.5', 'abc', '1e2']) assert.equal(validateHours(bad).ok, false, bad)
  assert.match(validateHours('500').error, /1 to 168 hours/)
  assert.equal(hoursLabel(1), '1 hour')
  assert.equal(hoursLabel(24), '24 hours')
  assert.equal(hoursLabel(72), '3 days')
  assert.equal(hoursLabel(168), '7 days')
})

test('@feature:devices live links read as live until they expire; ended ones say why', () => {
  assert.equal(isLive(link(), now), true)
  assert.equal(isLive(link({ expires_at: '2026-12-22T11:00:00Z' }), now), false, 'past its expiry before the next reload')
  assert.equal(isLive(link({ live: false }), now), false)
  assert.equal(isLive(null, now), false)
  const live = linkState(link(), now, 'en-US')
  assert.equal(live.label, 'Live')
  assert.equal(live.tone, 'success')
  assert.match(live.detail, /^Ends in 22 hr/)
  const revoked = linkState(link({ live: false, ended_at: '2026-12-22T11:00:00Z', end_reason: 'revoked' }), now, 'en-US')
  assert.equal(revoked.label, 'Ended')
  assert.equal(revoked.detail, 'Revoked, 1 hr. ago')
  const expired = linkState(link({ live: false, end_reason: 'expired', expires_at: '2026-12-22T09:00:00Z' }), now, 'en-US')
  assert.equal(expired.label, 'Expired')
  assert.match(expired.detail, /^Expired, 3 hr/)
  assert.equal(linkState(link({ expires_at: '2026-12-22T11:00:00Z' }), now, 'en-US').label, 'Expired')
})

test('@feature:devices live links first, then newest; counted per service', () => {
  const a = link({ id: 'a', created_at: '2026-12-20T00:00:00Z', live: false, end_reason: 'revoked' })
  const b = link({ id: 'b', created_at: '2026-12-21T00:00:00Z' })
  const c = link({ id: 'c', created_at: '2026-12-22T00:00:00Z', live: false, end_reason: 'expired' })
  const d = link({ id: 'd', created_at: '2026-12-22T01:00:00Z', service_id: 'svc_other' })
  assert.deepEqual(sortLinks([a, b, c, d], now).map(l => l.id), ['d', 'b', 'c', 'a'])
  assert.equal(liveFor([a, b, c, d], 'svc_web', now), 1)
  assert.equal(liveFor(null, 'svc_web', now), 0)
})

test('@feature:devices the device command allows or withdraws sharing for one identity', () => {
  assert.equal(publicCommand('linux', 10005), 'sudo sh /etc/remotehound/remotehound-services public 10005 on')
  assert.equal(publicCommand('macos', 10005, false), 'sudo sh "/Library/Application Support/RemoteHound/remotehound-services" public 10005 off')
})

test('@feature:devices Share is offered only when all three agree, and says why not', () => {
  const ok = { os: 'linux', canUpdate: true, linksOn: true, links: [], now }
  assert.deepEqual(shareState(page, ok), { show: true, ok: true, reason: '', title: '', detail: '', command: '' })
  assert.equal(shareState(page, { ...ok, linksOn: null }).ok, true, 'not known (not an admin): the server decides')
  assert.equal(shareState({ ...page, kind: 'rdp' }, ok).show, false, 'not a web page: nothing shown')
  assert.equal(shareState(null, ok).show, false)
  assert.equal(shareState({ ...page, web_url: '' }, ok).reason, 'web_off')
  assert.equal(shareState(page, { ...ok, linksOn: false }).reason, 'setting_off')
  const notAllowed = shareState({ ...page, public: false }, ok)
  assert.equal(notAllowed.reason, 'device_not_allowed')
  assert.equal(notAllowed.command, 'sudo sh /etc/remotehound/remotehound-services public 10005 on')
  const winNotAllowed = shareState({ ...page, public: false }, { ...ok, os: 'windows' })
  assert.equal(winNotAllowed.command, 'powershell -ExecutionPolicy Bypass -File "C:\\ProgramData\\RemoteHound\\remotehound-services.ps1" public 10005 on')
  assert.match(winNotAllowed.detail, /^An Administrator on the device .*client version 8 or later/)
  assert.equal(shareState({ ...page, state: 'waiting' }, ok).reason, 'not_approved')
  assert.equal(shareState(page, { ...ok, canUpdate: false }).reason, 'no_permission')
  const full = Array.from({ length: 5 }, (_, i) => link({ id: `p${i}` }))
  assert.equal(shareState(page, { ...ok, links: full }).reason, 'limit')
  assert.equal(shareState(page, { ...ok, links: full.map(l => ({ ...l, live: false })) }).ok, true, 'ended links do not count')
})

test('@feature:devices the consent badge says whether the device allows sharing', () => {
  assert.equal(consentBadge(page).label, 'Sharing allowed by the device')
  assert.equal(consentBadge({ ...page, public: false }).tone, 'neutral')
})

test('@feature:devices api.js public link calls use the right methods, paths and bodies', async () => {
  const calls = []
  globalThis.fetch = async (url, init) => {
    calls.push({ url, method: init.method, body: init.body ? JSON.parse(init.body) : undefined })
    return new Response(JSON.stringify({ data: [] }), { status: 200, headers: { 'Content-Type': 'application/json' } })
  }
  setCsrfToken('csrf-1')
  await publicLinks.list('dev_1')
  await publicLinks.create('dev_1', 'svc_web', 24)
  await publicLinks.revoke('dev_1', 'pub_1/x')
  assert.deepEqual(calls, [
    { url: '/api/v1/devices/dev_1/public-links', method: 'GET', body: undefined },
    { url: '/api/v1/devices/dev_1/extra-services/svc_web/public-links', method: 'POST', body: { hours: 24 } },
    { url: '/api/v1/devices/dev_1/public-links/pub_1%2Fx', method: 'DELETE', body: undefined },
  ])
})
