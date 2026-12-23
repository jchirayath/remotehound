/**
 * A key pair for a terminal-access certificate (ADR-0021 5c), made in the browser with WebCrypto:
 * the public key goes to POST /api/v1/me/terminal/certificates, the private key only to a file the
 * person downloads. No DOM and no network, so node:test can import it (tests/ssh-cert.test.mjs).
 *
 * Formats (OpenSSH PROTOCOL.key and RFC 8709): the public key is one authorized_keys line
 * `ssh-ed25519 <base64 of string("ssh-ed25519") string(pub)> <comment>`; the private key is an
 * unencrypted `openssh-key-v1` file, which OpenSSH reads with `-i` or `ssh-add`. A certificate the
 * server returns is saved next to it as `<name>-cert.pub`, where OpenSSH looks for it.
 */

const ALG = 'ssh-ed25519'
const enc = new TextEncoder()

/** uint32, big-endian. */
function u32(n) {
  return Uint8Array.of((n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255)
}

/** SSH `string`: uint32 length, then the bytes. */
function str(b) {
  const bytes = typeof b === 'string' ? enc.encode(b) : b
  return concat(u32(bytes.length), bytes)
}

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let i = 0
  for (const p of parts) { out.set(p, i); i += p.length }
  return out
}

function b64(bytes) {
  let s = ''
  for (const c of bytes) s += String.fromCharCode(c)
  return btoa(s)
}

/** The public key blob: string("ssh-ed25519") string(pub). */
export function publicBlob(pub) {
  if (pub?.length !== 32) throw new Error('an ed25519 public key is 32 bytes')
  return concat(str(ALG), str(pub))
}

/** One authorized_keys line. */
export function publicLine(pub, comment = '') {
  return `${ALG} ${b64(publicBlob(pub))}${comment ? ` ${comment}` : ''}`
}

/**
 * The unencrypted openssh-key-v1 private key file for a 32-byte seed and its public key.
 * @param {Uint8Array} seed @param {Uint8Array} pub @param {string} comment
 * @param {number} check a random uint32 (OpenSSH writes it twice; a wrong passphrase shows as a mismatch)
 */
export function privateKeyFile(seed, pub, comment, check) {
  if (seed?.length !== 32) throw new Error('an ed25519 seed is 32 bytes')
  let priv = concat(u32(check), u32(check), str(ALG), str(pub), str(concat(seed, pub)), str(comment || ''))
  const pad = []
  for (let i = 1; (priv.length + pad.length) % 8 !== 0; i++) pad.push(i)
  priv = concat(priv, Uint8Array.from(pad))
  const body = concat(enc.encode('openssh-key-v1\0'), str('none'), str('none'), str(''), u32(1), str(publicBlob(pub)), str(priv))
  const lines = b64(body).match(/.{1,70}/g)
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${lines.join('\n')}\n-----END OPENSSH PRIVATE KEY-----\n`
}

/**
 * A new key pair. WebCrypto's PKCS #8 export of an Ed25519 key is a fixed 48-byte structure whose
 * last 32 bytes are the seed (RFC 8410).
 * @returns {Promise<{publicLine: string, privateKey: string}>}
 */
export async function newJumpKey(comment, subtle = globalThis.crypto?.subtle, random = globalThis.crypto) {
  if (!subtle) throw new Error('This browser cannot make keys (WebCrypto is missing).')
  let pair
  try {
    pair = await subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify'])
  } catch {
    throw new Error('This browser cannot make ed25519 keys. Use a current Chrome, Edge, Firefox or Safari, or add your own key instead.')
  }
  const pub = new Uint8Array(await subtle.exportKey('raw', pair.publicKey))
  const pkcs8 = new Uint8Array(await subtle.exportKey('pkcs8', pair.privateKey))
  if (pub.length !== 32 || pkcs8.length !== 48) throw new Error('Unexpected key format from this browser.')
  const seed = pkcs8.slice(16)
  const check = random.getRandomValues(new Uint32Array(1))[0]
  const out = { publicLine: publicLine(pub, comment), privateKey: privateKeyFile(seed, pub, comment, check) }
  seed.fill(0)
  pkcs8.fill(0)
  return out
}

/** File names: `rh-<host>-<YYYYMMDD-HHMM>` (UTC end of the window), and its certificate beside it. */
export function keyFileNames(host, validBefore) {
  const d = new Date(validBefore)
  const p = (n) => String(n).padStart(2, '0')
  const stamp = Number.isNaN(d.getTime()) ? 'key'
    : `${d.getUTCFullYear()}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}-${p(d.getUTCHours())}${p(d.getUTCMinutes())}`
  const safe = String(host || 'remotehound').replace(/[^A-Za-z0-9.-]/g, '-').slice(0, 60) || 'remotehound'
  const key = `rh-${safe}-${stamp}`
  return { key, cert: `${key}-cert.pub` }
}

/**
 * The commands to load the downloaded files into ssh-agent until the window ends, then delete them:
 * ssh-add takes the `-cert.pub` beside the key, and refuses a key file others can read.
 */
export function agentCommand(names, validBefore, now = Date.now()) {
  const secs = Math.max(60, Math.floor((new Date(validBefore).getTime() - now) / 1000))
  const f = `~/Downloads/${names.key}`
  return `chmod 600 ${f} && ssh-add -t ${secs} ${f} && rm ${f} ${f}-cert.pub`
}
