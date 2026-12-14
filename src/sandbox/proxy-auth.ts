import { timingSafeEqual } from 'node:crypto'

/**
 * Credential check shared by the local HTTP and SOCKS proxies: user "srt"
 * (fixed public label, plain ===), password the per-session token (the
 * secret). The length guard is required by timingSafeEqual and leaks
 * nothing — the token length is fixed for the session.
 */
export function verifyProxyToken(
  user: string | undefined,
  gotPassword: string,
  token: string,
): boolean {
  const got = Buffer.from(gotPassword)
  const expected = Buffer.from(token)
  return (
    user === 'srt' &&
    got.length === expected.length &&
    timingSafeEqual(got, expected)
  )
}
