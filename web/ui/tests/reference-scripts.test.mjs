// @kind:unit
// @feature:tasks
// Reference scripts (lib/reference-scripts.js): each is valid POSIX sh, fits the server's limits
// (name 80, description 500, body 64 KiB, UTF-8 without NUL), carries the header the console
// shows, and is wired into the New script form and its help.
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import { REFERENCE_SCRIPTS, referenceScript } from '../lib/reference-scripts.js'

const ui = join(dirname(fileURLToPath(import.meta.url)), '..')
const root = join(ui, '..', '..')

test('@feature:tasks reference scripts: unique ids, server limits, header', () => {
  assert.ok(REFERENCE_SCRIPTS.length >= 8)
  assert.equal(new Set(REFERENCE_SCRIPTS.map(s => s.id)).size, REFERENCE_SCRIPTS.length)
  assert.equal(new Set(REFERENCE_SCRIPTS.map(s => s.name)).size, REFERENCE_SCRIPTS.length)
  for (const s of REFERENCE_SCRIPTS) {
    assert.match(s.id, /^[a-z0-9-]+$/, s.id)
    assert.ok(s.name.length > 0 && [...s.name].length <= 80, `${s.id} name`)
    assert.ok([...s.description].length <= 500, `${s.id} description`)
    assert.ok(Buffer.byteLength(s.body) <= 65536, `${s.id} size`)
    assert.ok(!s.body.includes('\0'), `${s.id} NUL`)
    assert.ok(s.body.startsWith('#!/bin/sh\n'), `${s.id} shebang`)
    assert.match(s.body, /^# remotehound: idempotent$/m, `${s.id} idempotent marker`)
    assert.match(s.body, /^PATH=\/usr\/sbin:\/usr\/bin:\/sbin:\/bin/m, `${s.id} fixed PATH`)
    assert.ok(!/\$\{/.test(s.body), `${s.id} has no dollar-brace (String.raw would interpolate it)`)
    if (!s.changes) assert.match(s.description, /Read-only/, `${s.id} says it is read-only`)
  }
  assert.equal(referenceScript('power-save').name, 'Power save mode')
  assert.equal(referenceScript('nope'), null)
})

test('@feature:tasks reference scripts parse as POSIX sh', () => {
  for (const s of REFERENCE_SCRIPTS) {
    const r = spawnSync('sh', ['-n'], { input: s.body, encoding: 'utf8' })
    assert.equal(r.status, 0, `${s.id}: ${r.stderr}`)
  }
})

test('@feature:tasks reference scripts are offered in the New script form, with help and docs', () => {
  const form = readFileSync(join(ui, 'screens', 'task-run.js'), 'utf8')
  assert.match(form, /from '\.\.\/lib\/reference-scripts\.js'/)
  assert.match(form, /id: 'tasks\.script_reference'/)
  const registry = JSON.parse(readFileSync(join(ui, 'help', 'registry.json'), 'utf8'))
  assert.ok(registry.fields['tasks.script_reference'])
  const doc = readFileSync(join(root, 'docs', 'user', 'tasks.md'), 'utf8')
  for (const s of REFERENCE_SCRIPTS) assert.ok(doc.includes(`**${s.name}**`), `docs list ${s.name}`)
})
