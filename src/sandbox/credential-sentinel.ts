/**
 * Per-session sentinel registry for credential masking.
 *
 * A masked credential's real value is replaced inside the sandbox with a
 * sentinel of the form `fake_value_<uuid4>`. The sandboxed process sees only
 * the sentinel; the host-side proxy substitutes sentinel→real on egress to
 * allowlisted destinations. The map lives only in process memory — it is
 * never written to disk and never logged.
 */

import { randomUUID } from 'node:crypto'
import type { IncomingHttpHeaders } from 'node:http'
import { logForDebugging } from '../utils/debug.js'

export const SENTINEL_PREFIX = 'fake_value_'

/** Upper bound on distinct sentinels per session; fail loud rather than grow memory without bound. */
export const MAX_SENTINELS_PER_SESSION = 8192

/** Canonical destination a forwarded request is headed to. */
export interface CredentialTarget {
  readonly host: string
  readonly port?: number
}

/** Predicate matching a destination (host and optional port) against one injectHosts pattern. */
export type HostMatcher = (target: CredentialTarget, pattern: string) => boolean

// Matches any character disallowed in HTTP header values (control bytes
// including CR/LF/NUL/DEL and non-Latin-1 code points > 0xff), matching
// Node's validateHeaderValue so injection never throws ERR_INVALID_CHAR or
// smuggles headers.
const HEADER_UNSAFE_RE = /[^\t\x20-\x7e\x80-\xff]/

// Injection is skipped for header-unsafe values (fail closed), which would
// otherwise look like a mystery auth failure upstream — say why once, by name
// only (never the value).
function warnIfHeaderUnsafe(name: string, headerSafe: boolean): void {
  if (!headerSafe) {
    logForDebugging(
      `[credential-sentinel] credential "${name}" has a value with characters ` +
        'not allowed in HTTP header values; injection is skipped for it ' +
        '(the placeholder passes through and upstream auth will fail)',
      { level: 'warn' },
    )
  }
}

interface SentinelEntry {
  readonly name: string
  readonly sentinel: string
  readonly hasPrefix: boolean
  realValue: string
  headerSafe: boolean
  injectHosts: readonly string[]
  /** False for paired secrets (e.g. AWS_SECRET_ACCESS_KEY) used only for signing. */
  substitutable: boolean
}

/**
 * Sentinel↔real-value map for one sandbox session, keyed by credential name.
 *
 * Each credential carries its own `injectHosts` list, and substitution is
 * gated per sentinel: a sentinel is swapped to its real value only when the
 * destination matches THAT credential's hosts. This prevents laundering
 * credential A through credential B's allowlisted host by sending A's
 * sentinel there — the proxy leaves A's sentinel intact on B's host.
 *
 * Keying on name (not value) means two env vars holding the same secret get
 * distinct sentinels, so each can have an independent host list.
 */
export class SentinelRegistry {
  private readonly byName = new Map<string, SentinelEntry>()
  private readonly bySentinel = new Map<string, SentinelEntry>()

  /**
   * Return the sentinel for the credential named `name`, minting a fresh one
   * on first use. The sentinel is `fake_value_<uuid4>`: long enough that an
   * accidental collision with legitimate header content is negligible, and
   * free of shell/URL metacharacters so it survives `--setenv` and
   * `env NAME=value` unquoted.
   *
   * Idempotent on `name`: a repeat call returns the same sentinel and updates
   * `realValue`/`injectHosts` in place so `updateConfig()` can change either
   * without invalidating sentinels the sandboxed process has already read.
   */
  register(
    name: string,
    realValue: string,
    injectHosts: readonly string[],
  ): string {
    return this.registerWithSentinel(
      name,
      SENTINEL_PREFIX + randomUUID(),
      realValue,
      injectHosts,
    )
  }

  /**
   * Like {@link register}, but with a caller-minted sentinel instead of the
   * default `fake_value_<uuid4>` — used when the fake must keep the real
   * value's shape (e.g. a structurally valid JWT for `decode: "jwt"`), so
   * client-side parsers inside the sandbox don't choke on it.
   *
   * Same idempotency contract as {@link register}: if `name` is already
   * registered, the EXISTING sentinel is returned (and `sentinel` discarded)
   * so a re-register never invalidates a fake the sandboxed process has
   * already read. The caller must mint sentinels with enough entropy that
   * collisions with real content are negligible (embed a uuid4).
   */
  registerWithSentinel(
    name: string,
    sentinel: string,
    realValue: string,
    injectHosts: readonly string[],
  ): string {
    const existing = this.byName.get(name)
    if (existing !== undefined) {
      existing.realValue = realValue
      existing.headerSafe = !HEADER_UNSAFE_RE.test(realValue)
      existing.injectHosts = injectHosts
      warnIfHeaderUnsafe(name, existing.headerSafe)
      return existing.sentinel
    }
    if (this.bySentinel.has(sentinel)) {
      throw new Error(
        `SentinelRegistry: sentinel collision when registering "${name}"`,
      )
    }
    if (this.size >= MAX_SENTINELS_PER_SESSION) {
      throw new Error(
        `SentinelRegistry: session sentinel cap (${MAX_SENTINELS_PER_SESSION}) reached; ` +
          'refusing to grow unbounded. Restart the session or reduce distinct credentials.',
      )
    }
    const hasPrefix = sentinel.startsWith(SENTINEL_PREFIX)
    const headerSafe = !HEADER_UNSAFE_RE.test(realValue)
    const entry: SentinelEntry = {
      name,
      sentinel,
      hasPrefix,
      realValue,
      headerSafe,
      injectHosts,
      substitutable: true,
    }
    warnIfHeaderUnsafe(name, headerSafe)
    this.byName.set(name, entry)
    this.bySentinel.set(sentinel, entry)
    return sentinel
  }

  /**
   * Toggle whether a registered credential's sentinel may be raw-substituted
   * into headers and bodies. Paired HMAC secrets (AWS_SECRET_ACCESS_KEY) and
   * AWS_SESSION_TOKEN are set to false so they can only be used by SigV4
   * re-signing, not echoed back through arbitrary headers or request bodies.
   */
  setSubstitutable(name: string, substitutable: boolean): void {
    const entry = this.byName.get(name)
    if (entry !== undefined) {
      entry.substitutable = substitutable
    }
  }

  /**
   * Update `injectHosts` on surviving entries in place (e.g. on live
   * `updateConfig()`). Entries for which `resolve(name)` returns undefined
   * are left untouched.
   */
  updateInjectHosts(
    resolve: (name: string) => readonly string[] | undefined,
  ): void {
    for (const [name, entry] of this.byName) {
      const next = resolve(name)
      if (next !== undefined) {
        entry.injectHosts = next
      }
    }
  }

  /** Whether `name` has a registered entry (used by the file-build cache). */
  hasName(name: string): boolean {
    return this.byName.has(name)
  }

  /** Real value for `sentinel`, or undefined if not registered. */
  lookupReal(sentinel: string): string | undefined {
    return this.bySentinel.get(sentinel)?.realValue
  }

  /**
   * Names of the registered credentials whose `injectHosts` cover `target`.
   * Diagnostic helper: the proxy uses it to warn when a host is exempted from
   * TLS termination (so substitution can never run there) but a masked
   * credential is configured for injection at it.
   */
  namesInjectableAt(target: CredentialTarget, matches: HostMatcher): string[] {
    const names: string[] = []
    for (const e of this.byName.values()) {
      if (e.injectHosts.some(p => matches(target, p))) {
        names.push(e.name)
      }
    }
    return names
  }

  /** Iterate registered `[sentinel, realValue]` pairs. */
  *entries(): IterableIterator<[string, string]> {
    for (const e of this.bySentinel.values()) yield [e.sentinel, e.realValue]
  }

  /**
   * Byte pairs eligible for streaming body substitution at `target`.
   * Unlike header substitution, body values need not satisfy HTTP header
   * character restrictions — any UTF-8 string is valid in a request body.
   */
  bodySubstitutionsFor(
    target: CredentialTarget,
    matches: HostMatcher,
  ): Array<{ sentinel: Buffer; realValue: Buffer }> {
    if (this.bySentinel.size === 0) return []
    const out: Array<{ sentinel: Buffer; realValue: Buffer }> = []
    for (const e of this.bySentinel.values()) {
      if (!e.substitutable) continue
      if (!e.injectHosts.some(p => matches(target, p))) continue
      out.push({
        sentinel: Buffer.from(e.sentinel, 'utf8'),
        realValue: Buffer.from(e.realValue, 'utf8'),
      })
    }
    return out
  }

  /** Number of registered sentinels. */
  get size(): number {
    return this.bySentinel.size
  }

  /** Drop entries whose credential name does not satisfy `keep`. */
  prune(keep: (name: string) => boolean): void {
    for (const [name, entry] of this.byName) {
      if (!keep(name)) {
        this.byName.delete(name)
        this.bySentinel.delete(entry.sentinel)
      }
    }
  }

  /** Drop every mapping. Called on session teardown. */
  clear(): void {
    this.byName.clear()
    this.bySentinel.clear()
  }

  /**
   * Replace registered sentinels found in `headers` with their real values,
   * in place. Each sentinel substitutes only when `target` matches one of
   * THAT credential's `injectHosts` patterns (via `matches`); a sentinel
   * whose host list does not cover `target` is left as the useless fake.
   *
   * Scans all header values rather than a fixed set — a sentinel showing up
   * anywhere is the substitution trigger, regardless of header name
   * (Authorization, X-Api-Key, Private-Token, ...).
   *
   * The caller remains responsible for transport gating (TLS-terminated path
   * unless `allowPlaintextInject`).
   */
  substituteInHeaders(
    headers: IncomingHttpHeaders,
    target: CredentialTarget,
    matches: HostMatcher,
  ): void {
    if (this.bySentinel.size === 0) return
    // Pre-filter eligible, header-safe entries for target once per request
    // and split prefixed vs unprefixed sentinels so registering a single JWT
    // sentinel does not disable the SENTINEL_PREFIX fast path for all others.
    const prefixed: SentinelEntry[] = []
    const unprefixed: SentinelEntry[] = []
    for (const e of this.bySentinel.values()) {
      if (!e.substitutable || !e.headerSafe) continue
      if (!e.injectHosts.some(p => matches(target, p))) continue
      if (e.hasPrefix) prefixed.push(e)
      else unprefixed.push(e)
    }
    if (prefixed.length === 0 && unprefixed.length === 0) return

    for (const [name, value] of Object.entries(headers)) {
      if (value === undefined) continue
      if (Array.isArray(value)) {
        // Clone the array rather than mutating in place so callers sharing
        // req.headers array references (e.g. set-cookie) never observe mutated
        // real secrets.
        headers[name] = value.map(v =>
          this.substituteInString(v, prefixed, unprefixed),
        )
      } else {
        headers[name] = this.substituteInString(value, prefixed, unprefixed)
      }
    }
  }

  private substituteInString(
    s: string,
    prefixed: readonly SentinelEntry[],
    unprefixed: readonly SentinelEntry[],
  ): string {
    let out = s
    if (prefixed.length > 0 && out.includes(SENTINEL_PREFIX)) {
      for (const e of prefixed) {
        if (out.includes(e.sentinel)) {
          out = out.split(e.sentinel).join(e.realValue)
        }
      }
    }
    for (const e of unprefixed) {
      if (out.includes(e.sentinel)) {
        out = out.split(e.sentinel).join(e.realValue)
      }
    }
    return out
  }
}
