// The app chrome's server-version line (sidebar foot on wide screens, More sheet on a phone).
// Run: node --test web/ui/tests/
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { versionLabel } from '../lib/format.js'

const ui = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (...p) => readFileSync(join(ui, ...p), 'utf8')

test('@feature:help versionLabel names the running version, or nothing when unknown', () => {
  assert.equal(versionLabel('0.4.1'), 'RemoteHound 0.4.1')
  assert.equal(versionLabel(' 0.4.1-pre+c9973d6 '), 'RemoteHound 0.4.1-pre+c9973d6')
  for (const v of [undefined, null, '', '   ']) assert.equal(versionLabel(v), '', `${JSON.stringify(v)} shows no line`)
  assert.ok(versionLabel('x'.repeat(500)).length <= 'RemoteHound '.length + 64, 'an odd value cannot stretch the sidebar')
})

test('@feature:help the version line is in the sidebar foot and the More sheet, from /me', () => {
  const app = read('app.js')
  assert.match(app, /versionLabel\(session\.me\?\.version\)/, 'reads the version from GET /api/v1/me')
  assert.match(app, /fieldHelp\('app\.version'\)/, 'carries its help text')
  const sidebarFoot = app.slice(app.indexOf("class: 'sidebar__foot'"), app.indexOf('const topbar'))
  assert.match(sidebarFoot, /appVersion\(\)/, 'rendered in the sidebar foot')
  const more = app.slice(app.indexOf('function openMore'), app.indexOf('function markActive'))
  assert.match(more, /appVersion\(\)/, 'rendered in the More sheet')
  assert.doesNotMatch(app, /\.commit\b|go_version/, 'the chrome never shows the commit or Go version')
})

test('@feature:help the version line is muted, small, selectable and uses tokens only', () => {
  const css = read('app.css')
  const rule = css.match(/^\.appversion\s*\{([^}]*)\}/m)
  assert.ok(rule, 'a rule for .appversion')
  assert.match(rule[1], /color:\s*var\(--color-text-muted\)/)
  assert.match(rule[1], /font-size:\s*var\(--font-size-xs\)/)
  assert.match(rule[1], /user-select:\s*text/)
  assert.doesNotMatch(rule[1], /#[0-9a-f]{3,8}\b|\d+px/i, 'no raw colours or pixel sizes')
  assert.match(css, /\.sidebar-collapsed \.appversion/, 'hidden visually in the collapsed sidebar')
})
