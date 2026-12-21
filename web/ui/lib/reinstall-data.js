/**
 * Pure helpers for "Reinstall the client" (ADR-0019). No DOM and no network, so node:test can import them.
 */
import { absoluteTime } from './format.js'

/** Only macOS and Linux devices enrolled with the install script; the server checks again. */
export function mayReinstall(device) {
  return device.status === 'active' && device.transport === 'ssh-r' && (device.os === 'macos' || device.os === 'linux')
}

/** What to tell the person above the command. */
export function reinstallSteps(answer) {
  const who = answer.user ? `as ${answer.user}, without sudo` : 'as someone who may use sudo'
  return {
    title: 'Run this on the device, in a terminal',
    body: `Run it ${who}. It works until ${absoluteTime(answer.expires_at)}; if it stops half way, run it again.`,
  }
}
