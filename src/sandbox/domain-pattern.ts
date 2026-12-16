/**
 * Domain-pattern matching shared between runtime host filtering
 * (sandbox-manager) and config-time validation (sandbox-config).
 * Lives in its own module so the schema can import it without pulling
 * in sandbox-manager (which imports the schema — circular).
 */

import { isIP } from 'node:net'
import { canonicalizeHost, stripBrackets } from './parent-proxy.js'

export interface ParsedNetworkPattern {
  /** Normalized host pattern: '*', '*.example.com', 'example.com', 'localhost', canonical IPv4, or canonical unbracketed IPv6. */
  host: string
  /** Optional destination port (1–65535). Undefined means all ports. */
  port?: number
}

const DNS_LABEL_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$/
const PORT_RE = /^[1-9]\d{0,4}$/
// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_RE = /[\x00-\x1f\x7f]/

function parsePort(portStr: string): number | null {
  if (!PORT_RE.test(portStr)) return null
  const port = Number(portStr)
  return port >= 1 && port <= 65535 ? port : null
}

/**
 * Parse and validate a network host/domain/IP rule with optional `:port`.
 *
 * Accepted forms:
 *   - `*` or `*:port` (callers disallow `*` in `allowedDomains`)
 *   - `localhost` or `localhost:port`
 *   - `example.com` or `example.com:port`
 *   - `*.example.com` or `*.example.com:port`
 *   - IPv4 literal (`127.0.0.1`, `127.0.0.1:8080`)
 *   - IPv6 literal (`::1`, `[::1]`, `[::1]:8080`; brackets required with `:port`)
 *
 * Returns `null` if invalid.
 */
export function parseNetworkPattern(raw: string): ParsedNetworkPattern | null {
  if (
    !raw ||
    /\s/.test(raw) ||
    raw.includes('://') ||
    raw.includes('/') ||
    raw.includes('%') ||
    CONTROL_CHAR_RE.test(raw)
  ) {
    return null
  }

  // Bracketed IPv6 (with or without :port).
  if (raw.startsWith('[')) {
    const match = /^\[([^\]]+)\](?::(.*))?$/.exec(raw)
    if (!match) return null
    const inner = match[1]!
    if (isIP(inner) !== 6) return null
    const canonical = canonicalizeHost(inner)
    if (!canonical) return null
    if (match[2] !== undefined) {
      const port = parsePort(match[2])
      if (port === null) return null
      return { host: canonical, port }
    }
    return { host: canonical }
  }

  // Bare IPv6 (no brackets, no port).
  if (isIP(raw) === 6) {
    const canonical = canonicalizeHost(raw)
    return canonical ? { host: canonical } : null
  }

  // Domain, wildcard domain, localhost, IPv4, or '*', with optional single :port.
  const firstColon = raw.indexOf(':')
  let hostPart = raw
  let port: number | undefined
  if (firstColon !== -1) {
    // Reject multiple colons (unbracketed IPv6 + port or stray colons).
    if (raw.indexOf(':', firstColon + 1) !== -1) return null
    hostPart = raw.slice(0, firstColon)
    const parsedPort = parsePort(raw.slice(firstColon + 1))
    if (parsedPort === null) return null
    port = parsedPort
  }

  if (!hostPart) return null

  if (hostPart === '*') {
    return port !== undefined ? { host: '*', port } : { host: '*' }
  }

  if (hostPart.toLowerCase() === 'localhost') {
    return port !== undefined
      ? { host: 'localhost', port }
      : { host: 'localhost' }
  }

  if (isIP(hostPart) === 4) {
    const canonical = canonicalizeHost(hostPart)
    if (!canonical) return null
    return port !== undefined ? { host: canonical, port } : { host: canonical }
  }

  // Domain or *.domain wildcard.
  const isWildcard = hostPart.startsWith('*.')
  const domain = isWildcard ? hostPart.slice(2) : hostPart
  if (
    domain.includes('*') ||
    !domain.includes('.') ||
    domain.startsWith('.') ||
    domain.endsWith('.')
  ) {
    return null
  }
  const parts = domain.split('.')
  if (parts.length < 2 || !parts.every(p => DNS_LABEL_RE.test(p))) {
    return null
  }
  // Reject all-numeric TLDs (e.g. 999.999.999.999 or hex IPv4 0x7f.0.0.1) —
  // valid IPv4 was already handled above, and RFC 1123/3696 forbid numeric TLDs.
  if (/^\d+$/.test(parts[parts.length - 1]!)) {
    return null
  }

  const normalizedHost = (isWildcard ? '*.' : '') + domain.toLowerCase()
  return port !== undefined
    ? { host: normalizedHost, port }
    : { host: normalizedHost }
}

/**
 * Match a hostname against a host/domain/network pattern (ignoring any `:port`
 * suffix on `pattern`).
 *
 * Patterns:
 *   - `*` matches everything (deny-all; the schema only accepts this in
 *     deniedDomains).
 *   - `*.example.com` matches any strict subdomain of example.com.
 *   - anything else matches exactly (case-insensitive, or canonical IP).
 *
 * Wildcard suffix matching is refused for IP literals so an IPv6 zone-ID
 * payload like `::ffff:1.2.3.4%x.allowed.com` cannot pass `.endsWith()`
 * while the OS connects to the bare IP. isValidHost already rejects `%`,
 * but we refuse here too for defence in depth.
 *
 * A pattern that does not parse matches nothing (fail closed).
 */
function matchHostPattern(hostname: string, hostPattern: string): boolean {
  const bare = stripBrackets(hostname)
  const h = (isIP(bare) ? (canonicalizeHost(bare) ?? bare) : bare).toLowerCase()
  if (hostPattern === '*') return true
  if (hostPattern.startsWith('*.')) {
    if (isIP(h)) return false
    const baseDomain = hostPattern.substring(2)
    return (
      h.length > baseDomain.length + 1 &&
      !h.startsWith('.') &&
      h.endsWith('.' + baseDomain)
    )
  }
  return h === hostPattern
}

export function matchesDomainPattern(
  hostname: string,
  pattern: string,
): boolean {
  const parsed = parseNetworkPattern(pattern)
  return parsed !== null && matchHostPattern(hostname, parsed.host)
}

/**
 * Match a destination `(hostname, port)` against a network rule (which may
 * include an optional `:port` constraint).
 */
export function matchesNetworkRule(
  hostname: string,
  port: number,
  pattern: string,
): boolean {
  const parsed = parseNetworkPattern(pattern)
  if (!parsed) return false
  if (parsed.port !== undefined && parsed.port !== port) return false
  return matchHostPattern(hostname, parsed.host)
}

export interface IpLiteralRule {
  range: string
  port?: number
}

/**
 * Extract IP-literal entries (with optional `:port`) from a list of network
 * rules (`allowedDomains` or `deniedDomains`). Hostname and wildcard entries
 * are ignored.
 */
export function ipLiteralRules(patterns: readonly string[]): IpLiteralRule[] {
  const out: IpLiteralRule[] = []
  for (const pattern of patterns) {
    const parsed = parseNetworkPattern(pattern)
    if (!parsed) continue
    if (isIP(parsed.host) !== 0) {
      out.push(
        parsed.port !== undefined
          ? { range: parsed.host, port: parsed.port }
          : { range: parsed.host },
      )
    }
  }
  return out
}

/**
 * Decide whether a per-credential `injectHosts` entry is reachable via
 * `network.allowedDomains` — i.e. every concrete host that could match
 * `injectHost` is allowed by at least one entry in `allowedDomains`.
 *
 * For an exact `injectHost` (`api.github.com`) this is just
 * `matchesDomainPattern` against each allowed pattern (ignoring any `:port`).
 *
 * For a wildcard `injectHost` (`*.X`), an exact allowedDomain can never
 * cover it (it admits only one host), so coverage requires an allowed
 * wildcard `*.Y` whose base is `X` or an ancestor of `X` — e.g.
 * `*.api.github.com` is covered by `*.github.com`.
 */
export function isInjectHostCoveredByAllowedDomains(
  injectHost: string,
  allowedDomains: readonly string[],
): boolean {
  const injectHostPattern =
    parseNetworkPattern(injectHost)?.host ?? injectHost.toLowerCase()
  if (!injectHostPattern.startsWith('*.')) {
    return allowedDomains.some(p => matchesDomainPattern(injectHostPattern, p))
  }
  const injectBase = injectHostPattern.slice(2).toLowerCase()
  return allowedDomains.some(p => {
    const allowedHost = parseNetworkPattern(p)?.host ?? p.toLowerCase()
    if (allowedHost === '*') return true
    if (!allowedHost.startsWith('*.')) return false
    const allowedBase = allowedHost.slice(2)
    return injectBase === allowedBase || injectBase.endsWith('.' + allowedBase)
  })
}
