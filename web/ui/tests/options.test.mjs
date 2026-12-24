import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { setRegistry } from '../lib/help.js'
import { optionsUnavailable } from '../lib/options-data.js'

const ui = join(dirname(fileURLToPath(import.meta.url)), '..')
setRegistry(JSON.parse(readFileSync(join(ui, 'help', 'registry.json'), 'utf8')))

test('@feature:groups optionsUnavailable names the list, what happens instead and the request ID', () => {
  const err = { status: 500, code: 'INTERNAL', requestId: 'req_abc123' }
  assert.equal(optionsUnavailable('Groups', err, 'the default group will be used'),
    'Groups could not be loaded; the default group will be used. Reload the page to try again. Request ID req_abc123.')
  assert.equal(optionsUnavailable('Devices', err), 'Devices could not be loaded. Reload the page to try again. Request ID req_abc123.')
})

test('@feature:groups optionsUnavailable leaves the request ID out when there is none (network error)', () => {
  assert.equal(optionsUnavailable('Saved sets', { status: 0, code: 'NETWORK' }), 'Saved sets could not be loaded. Reload the page to try again.')
  assert.equal(optionsUnavailable('Scripts', undefined), 'Scripts could not be loaded. Reload the page to try again.')
})
