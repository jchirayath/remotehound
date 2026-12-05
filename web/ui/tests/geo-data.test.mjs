// @feature:settings
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { geoStatus, monthOf, CREDIT } from '../lib/geo-data.js'

const here = dirname(fileURLToPath(import.meta.url))

test('@feature:settings IP location status: off, waiting, ready, stale, failing', () => {
  assert.equal(geoStatus(null).tone, 'neutral')
  assert.match(geoStatus({ enabled: false, state: 'off' }).text, /^Off/)
  assert.equal(geoStatus({ enabled: true, state: 'waiting', files: [] }).tone, 'info')
  const failing = geoStatus({ enabled: true, state: 'waiting', files: [], error: 'HTTP 503' })
  assert.equal(failing.tone, 'warning')
  assert.match(failing.text, /HTTP 503/)
  const files = [{ edition: 'country-lite', built_at: '2026-12-01T00:00:00Z' }, { edition: 'asn-lite', built_at: '2026-12-01T00:00:00Z' }]
  const ready = geoStatus({ enabled: true, state: 'ready', files })
  assert.equal(ready.tone, 'success')
  assert.equal(ready.text, 'Using data from December 2026 (countries and network operators).')
  assert.equal(geoStatus({ enabled: true, state: 'stale', files }).tone, 'warning')
  assert.equal(geoStatus({ enabled: true, state: 'ready', files, error: 'x' }).tone, 'warning')
})

test('@feature:settings monthOf reads UTC (a file built on the 1st is that month everywhere)', () => {
  assert.equal(monthOf('2027-01-01T00:00:00Z'), 'January 2027')
  assert.equal(monthOf('nonsense'), '')
})

test('@feature:settings the IP location section credits DB-IP and states the licence', () => {
  const src = readFileSync(join(here, '..', 'screens', 'settings.js'), 'utf8')
  assert.match(src, /k: 'geo_enabled'.*CC BY 4\.0/)
  assert.match(src, /k: 'geo_city'/)
  assert.match(src, /CREDIT\.href/)
  assert.equal(CREDIT.href, 'https://db-ip.com')
})
