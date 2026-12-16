/**
 * The network filter's verdict, shared by the manager's filterNetworkRequest
 * and the HTTP/SOCKS proxy options. Plain booleans remain valid (plain
 * allow/deny); an object may carry `reason` and an optional custom `message`
 * surfaced in the 403 response body.
 */
export type NetworkFilterVerdict =
  | boolean
  | {
      allowed: boolean
      reason?: 'port' | 'denied' | 'allowlist'
      message?: string
      /** Optional callback invoked once the request clears proxy checks and the resolved-address guard. */
      onAllowed?: () => void
    }

/** The verdict's onAllowed callback, if any (plain booleans carry none). */
export function onAllowedOf(
  verdict: NetworkFilterVerdict,
): (() => void) | undefined {
  return typeof verdict === 'object' ? verdict.onAllowed : undefined
}
