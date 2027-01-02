/**
 * The Security scan cards on a device's Health tab (ADR-0025), for admins (device.scan) only. Not a route.
 * Data: GET /api/v1/devices/{id}/scan. "Scan now…" opens the Run dialog (task-run.js) with security.scan.
 * The state never reads as clean when something was not checked. Subjects come from the device and are
 * hostile text: they only ever go into text nodes (h()).
 */
import { h, append, replace } from '../lib/dom.js'
import { icon } from '../lib/icons.js'
import { api } from '../lib/api.js'
import { can } from '../lib/session.js'
import { fieldHelp } from '../lib/help.js'
import { number, plural } from '../lib/format.js'
import { badge, banner, button, codeBlock, emptyState, exactTime, iconButton, kv, load, relTime, toast } from '../lib/ui.js'
import { raiseCommand, taskCapability } from '../lib/tasks-data.js'
import {
  SCAN_TASK, areaLabel, countsText, coverageStatus, gaps, groupFindings, isNew, reasonText, scanClientProblem, scanState, severity, severityCounts, sortCoverage, subjectText, toolsText,
} from '../lib/scan-data.js'
import { openRunDialog } from './task-run.js'

const sentence = (b) => { b.classList.add('badge--sentence'); return b }
const sevBadge = (s, text) => { const v = severity(s); return sentence(badge(text || v.label, v.tone, v.icon)) }

/** One line per subject: what, how often, when, and whether it is new since the last scan. */
function subjectRow(f, scan) {
  const facts = [f.count ? plural(f.count, 'time') : null, f.last_at ? h('span', null, 'last ', exactTime(f.last_at)) : null].filter(Boolean)
  return h('li', { class: 'scan-subject' },
    h('span', { class: 'mono wrap' }, subjectText(f) || '—'),
    isNew(f, scan) ? sentence(badge('New', 'brand')) : null,
    facts.length ? h('span', { class: 'muted' }, facts.map((x, i) => [i ? ' · ' : '', x])) : null)
}

function checkItem(c, scan) {
  return h('li', { class: `health-issue scan-check scan-check--${severity(c.severity).tone}` },
    h('div', { class: 'health-issue__head' }, sevBadge(c.severity), h('strong', { class: 'health-issue__title' }, c.title)),
    h('ul', { class: 'scan-subjects', 'aria-label': `Found by: ${c.title}` }, c.items.map(f => subjectRow(f, scan))),
    c.why ? h('p', null, h('span', { class: 'muted' }, 'Why it matters: '), c.why) : null,
    c.fix ? h('p', null, h('span', { class: 'muted' }, 'What to do: '), c.fix) : null)
}

/** An area's checks; advice alone (low and info) starts closed, so it does not bury the rest. */
function areaBlock(a, scan) {
  const urgent = ['critical', 'high', 'medium'].some(s => a.counts[s])
  return h('details', { class: 'disclosure scan-area', open: urgent },
    h('summary', null, h('span', { class: 'scan-area__title' }, a.label), ' ', h('span', null, `(${countsText(a.counts)})`)),
    h('ul', { class: 'health-issues', 'aria-label': `${a.label} findings` }, a.checks.map(c => checkItem(c, scan))))
}

function card(id, title, ...children) {
  return h('section', { class: 'card', 'aria-labelledby': id }, h('h2', { id, class: 'card__title' }, title), children)
}

/**
 * @param {HTMLElement} box the region to fill
 * @param {object} device
 * @param {AbortSignal} [signal]
 */
export function scanSection(box, device, signal) {
  const path = `/api/v1/devices/${encodeURIComponent(device.id)}/scan`
  const reload = () => load(box, { load: () => api.get(path, null, { signal }).then(r => r.data), render: cards })

  /** Why the device cannot scan now, with what to do about it; null when it can. */
  function notReady() {
    const cap = taskCapability(device)
    if (!cap.ok) {
      const el = h('div', null, banner('info', 'This device cannot be scanned now', cap.reason))
      if (cap.raisable && ['macos', 'linux'].includes(device.os)) {
        append(el, h('div', { class: 'task-raise' }, h('p', { class: 'field__label' }, 'Turn on catalog tasks on the machine, as root:'), codeBlock(raiseCommand(device.os, 'catalog'), { label: 'Copy the command' })))
      }
      return el
    }
    const old = scanClientProblem(device)
    return old ? banner('info', 'This device cannot be scanned yet', old) : null
  }

  function cards(scan) {
    const r = scan.latest
    const st = scanState(scan)
    const blocked = notReady()
    const run = can('tasks.run') && !blocked
      ? button({ label: 'Scan now…', icon: 'domain.action.probe', size: 'sm', variant: r ? 'secondary' : 'primary',
        onClick: () => openRunDialog({ task: SCAN_TASK, deviceIds: [device.id], onSaved: () => toast('Scan requested', { tone: 'success', detail: 'Follow it on the Tasks tab. The result shows here when the scan is done.' }) }) })
      : null
    const why = gaps(scan)
    const counts = severityCounts(scan.counts)
    const head = h('section', { class: 'card', 'aria-labelledby': 'scan-h' },
      h('div', { class: 'card__head' }, h('h2', { id: 'scan-h', class: 'card__title' }, 'Security scan'),
        h('div', { class: 'btn-row' }, run, iconButton({ icon: 'action.refresh', label: 'Reload the security scan', onClick: reload }))),
      blocked,
      r ? kv([
        ['Result', sentence(badge(st.label, st.tone, st.icon)), fieldHelp('device.scan_state')],
        counts.length ? ['By severity', h('span', { class: 'chips' }, counts.map(([s, n]) => sevBadge(s, `${n} ${severity(s).label.toLowerCase()}`))), fieldHelp('device.scan_severity')] : null,
        ['Last scan', exactTime(scan.checked_at)],
        ['Level', String(r.level), fieldHelp('device.scan_level')],
        ['Compared with', scan.compared_at ? h('span', null, 'the scan of ', exactTime(scan.compared_at)) : 'Nothing yet: no earlier scan at this level or higher', fieldHelp('device.scan_compared')],
      ]) : emptyState('device.scan'),
      why.length ? h('div', { class: 'banner banner--warning', role: 'status' }, icon('status.warning'),
        h('div', { class: 'banner__text' }, h('strong', null, 'This scan is incomplete'), why.map(t => h('p', null, t)),
          scan.counts && !counts.length ? h('p', null, 'No findings in the parts that were checked. That does not mean the device is clean.') : null)) : null,
      r?.baseline === 'new' ? banner('info', 'This scan started the baseline', fieldHelp('device.scan_baseline')) : null,
      r && scan.complete && !counts.length ? h('p', { class: 'muted' }, fieldHelp('device.scan_clean')) : null)
    if (!r) return h('div', { class: 'health__cards' }, head)

    const groups = groupFindings(r.findings)
    const findings = groups.length ? card('scan-find-h', `Findings (${r.findings.length})`,
      r.capped ? h('p', { class: 'muted' }, 'The device found more than it may send. The most serious findings are shown; fix them and scan again.') : null,
      groups.map(a => areaBlock(a, scan))) : null

    const coverage = card('scan-cover-h', 'What was checked',
      h('ul', { class: 'scan-coverage', 'aria-label': 'Parts of the scan' }, sortCoverage(r.coverage).map(c => {
        const cs = coverageStatus(c.status)
        const reason = reasonText(c)
        return h('li', null, h('span', { class: 'scan-coverage__area' }, areaLabel(c.area, c.title)), sentence(badge(cs.label, cs.tone, cs.icon)),
          reason ? h('span', { class: 'scan-coverage__why' }, reason) : null)
      })),
      kv([
        ['Tools used', toolsText(r.tools) || 'None: only what the operating system has', fieldHelp('device.scan_tools')],
        r.files !== undefined ? ['Files scanned', number(r.files)] : null,
        r.lynis_index !== undefined ? ['Lynis hardening index', `${r.lynis_index} of 100`, fieldHelp('device.scan_lynis')] : null,
        r.window_days ? ['Sign-ins looked at', `the last ${plural(r.window_days, 'day')}`] : null,
      ]))

    const gone = scan.resolved || []
    const resolved = gone.length ? card('scan-gone-h', `Gone since the earlier scan (${gone.length})`,
      h('ul', { class: 'scan-subjects', 'aria-label': 'Findings that are gone' }, gone.map(f => h('li', { class: 'scan-subject' },
        icon('status.success', { size: 'sm' }), h('span', null, f.title || f.id), h('span', { class: 'mono wrap' }, subjectText(f)), h('span', { class: 'muted' }, `was ${severity(f.severity).label.toLowerCase()}`))))) : null

    const hist = scan.history || []
    const history = hist.length > 1 ? card('scan-hist-h', `Scan history (${hist.length} of the last 5)`,
      h('ol', { class: 'health-history', 'aria-label': 'Security scans, newest first' }, hist.map(x => h('li', null,
        relTime(x.collected_at), h('span', { class: 'muted' }, ' · '), `level ${x.level}`, h('span', { class: 'muted' }, ' · '), countsText(x.counts), x.complete ? '' : ', incomplete')))) : null
    return h('div', { class: 'health__cards' }, head, findings, coverage, resolved, history)
  }

  replace(box)
  return reload()
}
