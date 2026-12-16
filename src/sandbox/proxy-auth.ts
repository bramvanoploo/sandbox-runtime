import { timingSafeEqual } from 'node:crypto'

const PROXY_USER_CMD_PREFIX = 'srt.'
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/

/**
 * Maximum length of an encoded command attribution key carried in the proxy
 * username. SOCKS5 username field is 1 byte length-prefixed (max 255 bytes),
 * so `srt.` (4) + 240 leaves generous headroom for both HTTP and SOCKS5.
 */
export const MAX_PROXY_USER_KEY_LENGTH = 240

/**
 * Largest UTF-8 `commandId` that still encodes within
 * {@link MAX_PROXY_USER_KEY_LENGTH} base64url characters (180 bytes → 240).
 * Callers bound `commandId` to this so the attribution key is never truncated:
 * a truncated key aliases every id sharing its prefix and can split a
 * surrogate pair, which decodes to a different string than the map key.
 */
export const MAX_COMMAND_ID_BYTES = 180

/** Throw when `commandId` cannot round-trip through the proxy username. */
export function assertCommandIdEncodable(commandId: string): void {
  if (Buffer.byteLength(commandId, 'utf8') > MAX_COMMAND_ID_BYTES) {
    throw new Error(
      `commandId must be at most ${MAX_COMMAND_ID_BYTES} UTF-8 bytes to fit the ${MAX_PROXY_USER_KEY_LENGTH}-character proxy username`,
    )
  }
}

/**
 * Encode a command attribution key (`commandId`) into the proxy username
 * (`srt.<base64url>`). Returns `'srt'` if `commandId` is undefined/empty or
 * if its encoded form exceeds {@link MAX_PROXY_USER_KEY_LENGTH}.
 */
export function encodeProxyUser(commandId: string | undefined): string {
  if (!commandId) return 'srt'
  const encoded = Buffer.from(commandId, 'utf8').toString('base64url')
  if (encoded.length === 0 || encoded.length > MAX_PROXY_USER_KEY_LENGTH) {
    return 'srt'
  }
  return `${PROXY_USER_CMD_PREFIX}${encoded}`
}

/**
 * Decode the command attribution key from an authenticated proxy username, or
 * undefined for the plain `'srt'` username.
 */
export function decodeProxyUser(user: string | undefined): string | undefined {
  if (!user || !user.startsWith(PROXY_USER_CMD_PREFIX)) return undefined
  const payload = user.slice(PROXY_USER_CMD_PREFIX.length)
  if (
    payload.length === 0 ||
    payload.length > MAX_PROXY_USER_KEY_LENGTH ||
    !BASE64URL_RE.test(payload)
  ) {
    return undefined
  }
  try {
    return Buffer.from(payload, 'base64url').toString('utf8')
  } catch {
    return undefined
  }
}

function isValidProxyUsername(user: string | undefined): boolean {
  if (user === 'srt') return true
  if (!user || !user.startsWith(PROXY_USER_CMD_PREFIX)) return false
  const payload = user.slice(PROXY_USER_CMD_PREFIX.length)
  return (
    payload.length > 0 &&
    payload.length <= MAX_PROXY_USER_KEY_LENGTH &&
    BASE64URL_RE.test(payload)
  )
}

/**
 * Credential check shared by the local HTTP and SOCKS proxies: user must be
 * `"srt"` or `"srt.<base64url-commandId>"`, password the per-session token.
 * The length guard is required by timingSafeEqual and leaks nothing — the
 * token length is fixed for the session.
 */
export function verifyProxyToken(
  user: string | undefined,
  gotPassword: string,
  token: string,
): boolean {
  const got = Buffer.from(gotPassword)
  const expected = Buffer.from(token)
  return (
    isValidProxyUsername(user) &&
    got.length === expected.length &&
    timingSafeEqual(got, expected)
  )
}
