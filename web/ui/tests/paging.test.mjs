// @feature:devices Grid paging (lib/paging.js): a "Load more" whose page_token the server no longer
// knows (400 BAD_PAGE_TOKEN) loads the first page again instead of failing.
import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'
import { loadPage, BAD_PAGE_TOKEN } from '../lib/paging.js'

const here = dirname(fileURLToPath(import.meta.url))
const pageErr = (code) => Object.assign(new Error(code), { code, status: 400 })

test('@feature:devices a later page pages on with the server token', async () => {
  const calls = []
  const r = await loadPage(async (q) => { calls.push(q.pageToken); return { data: [{ id: 'b' }], meta: { next_page_token: 'b' } } }, { pageToken: 'a', query: {} })
  assert.deepEqual(calls, ['a'])
  assert.deepEqual(r, { data: [{ id: 'b' }], next: 'b', restarted: false })
})

test('@feature:devices BAD_PAGE_TOKEN on "Load more" reloads from page 1 and says the rows replace the list', async () => {
  const calls = []
  const load = async (q) => {
    calls.push(q.pageToken)
    if (q.pageToken) throw pageErr(BAD_PAGE_TOKEN)
    return { data: [{ id: 'a' }, { id: 'b' }], meta: { next_page_token: '' } }
  }
  const r = await loadPage(load, { pageToken: 'gone', query: { q: 'x' } })
  assert.deepEqual(calls, ['gone', ''])
  assert.equal(r.restarted, true)
  assert.deepEqual(r.data.map(d => d.id), ['a', 'b'])
  assert.equal(r.next, '')
})

test('@feature:devices other errors, and BAD_PAGE_TOKEN on the first page, are not retried', async () => {
  let n = 0
  await assert.rejects(loadPage(async () => { n++; throw pageErr('INTERNAL') }, { pageToken: 'a', query: {} }), (e) => e.code === 'INTERNAL')
  await assert.rejects(loadPage(async () => { n++; throw pageErr(BAD_PAGE_TOKEN) }, { pageToken: '', query: {} }), (e) => e.code === BAD_PAGE_TOKEN)
  assert.equal(n, 2, 'one call each, no retry loop')
})

test('@feature:devices the shared grid loads its pages through loadPage', () => {
  const src = readFileSync(join(here, '..', 'lib', 'ui.js'), 'utf8')
  assert.match(src, /await loadPage\(o\.load,/)
  assert.match(src, /fieldHelp\('grid\.restarted'\)/)
})
