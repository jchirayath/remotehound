/**
 * Provisioning codes (ADR-0011): reusable enrollment codes for build scripts. Pure helpers for the
 * Enroll screen — no DOM, no network — so node:test can import them.
 * The limits must match internal/enroll/provision.go (a UI test checks them).
 */

export const PROV_LIMITS = { maxUses: 100, defaultUses: 10, maxDays: 365, defaultDays: 90, maxKeep: 100 }

/** Machine types a provisioning code can be for: one of them is required (never "any"). */
export const PROV_OS = [
  { value: 'linux', label: 'Linux' },
  { value: 'windows', label: 'Windows' },
  { value: 'macos', label: 'macOS' },
]

/** Task levels a provisioning code may allow. Custom is never offered (ADR-0011). */
export const PROV_TASKS = [
  { value: 'off', label: 'Off: no device tasks' },
  { value: 'catalog', label: 'Catalog: built-in tasks only' },
]

export const PROV_EXPIRY = [[7, '7 days'], [30, '30 days'], [90, '90 days'], [180, '180 days'], [365, '365 days']]

export const PROV_STATE = {
  open: { label: 'Open', tone: 'info' },
  used_up: { label: 'Used up', tone: 'neutral' },
  expired: { label: 'Expired', tone: 'neutral' },
}

/** The environment variable a build script reads the code from. */
export const PROV_ENV = 'RH_PROVISION_CODE'

/**
 * Checks the create form before it is sent; returns {field: message} (empty when fine). The server
 * checks the same again.
 * @param {{label:string, os:string, max_uses:number|null, ttl_days:number|null, task_cap:string, keep_newest?:string|number|null}} f
 */
export function validateProvision(f) {
  const e = {}
  const label = String(f.label || '').trim()
  if (!label) e.label = 'Give it a name you will recognize in e-mails and on devices.'
  else if (label.length > 64) e.label = 'Use at most 64 characters.'
  if (!PROV_OS.some(o => o.value === f.os)) e.os = 'Choose the machine type: Linux, Windows or macOS.'
  const n = Number(f.max_uses)
  if (!Number.isInteger(n) || n < 1 || n > PROV_LIMITS.maxUses) e.max_uses = `Between 1 and ${PROV_LIMITS.maxUses}.`
  const d = Number(f.ttl_days)
  if (!Number.isInteger(d) || d < 1 || d > PROV_LIMITS.maxDays) e.ttl_days = `Between 1 and ${PROV_LIMITS.maxDays} days.`
  if (!PROV_TASKS.some(t => t.value === f.task_cap)) e.task_cap = 'Off or catalog.'
  if (!keepOff(f.keep_newest)) {
    const k = Number(f.keep_newest)
    if (!Number.isInteger(k) || k < 1 || k > PROV_LIMITS.maxKeep) e.keep_newest = `Between 1 and ${PROV_LIMITS.maxKeep}, or leave it empty to keep every machine.`
  }
  return e
}

/** The POST /api/v1/provisioning-codes body for a valid form. */
export function provisionBody(f) {
  const b = { label: String(f.label).trim(), os: f.os, max_uses: Number(f.max_uses), ttl_days: Number(f.ttl_days), task_cap: f.task_cap, replace: !!f.replace }
  if (f.group_id) b.group_id = f.group_id
  if (!keepOff(f.keep_newest)) b.keep_newest = Number(f.keep_newest)
  return b
}

/** Keep newest N is off when the field is empty (or 0, as the server reports off). */
function keepOff(v) {
  return v === undefined || v === null || String(v).trim() === '' || Number(v) === 0
}

/** The list's Options column: "tasks: catalog, replaces, keeps newest 3". */
export function optionsText(p) {
  return [p.task_cap === 'catalog' ? 'tasks: catalog' : 'tasks: off', p.replace ? 'replaces' : '',
    p.keep_newest > 0 ? `keeps newest ${p.keep_newest}` : ''].filter(Boolean).join(', ')
}

/** "3 of 10 left". */
export function usesText(p) {
  const left = Math.max(0, Number(p.uses_left ?? (p.max_uses - p.uses)) || 0)
  return `${left} of ${p.max_uses} left`
}

/**
 * A whole build-script example around the unattended command (which reads $RH_PROVISION_CODE and
 * never contains the code). The code itself comes from the build system's secret store.
 * @param {'linux'|'macos'|'windows'} os
 * @param {string} command the server's command_unattended
 */
export function buildScriptExample(os, command) {
  if (!command) return ''
  if (os === 'windows') {
    return [
      '# Runs as SYSTEM / Administrator (az vm run-command, CustomScriptExtension).',
      `# ${PROV_ENV} comes from your secret store (e.g. Key Vault); never echo it.`,
      '# Never pass it as a parameter, not even a protected one: Windows logs it. See /docs/provisioning.',
      `if (-not $env:${PROV_ENV}) { throw '${PROV_ENV} is not set' }`,
      command,
      '$rc = $LASTEXITCODE  # 0 connected, 2 enrolled but not online yet (it keeps trying)',
      `Remove-Item Env:${PROV_ENV}`,
      "if ($rc -ne 0 -and $rc -ne 2) { throw \"RemoteHound enrollment failed (exit $rc)\" }",
      '"RemoteHound: this machine is enrolled (exit $rc)"',
    ].join('\n')
  }
  return [
    '#!/bin/sh',
    '# Runs as root (cloud-init, CustomScript). Needs curl 7.55 or later.',
    `# ${PROV_ENV} comes from your secret store (e.g. Key Vault); never echo it.`,
    'set -eu',
    `: "\${${PROV_ENV}:?${PROV_ENV} is not set}"`,
    command,
    `unset ${PROV_ENV}`,
  ].join('\n')
}
