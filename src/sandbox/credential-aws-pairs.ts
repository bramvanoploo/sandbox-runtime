/**
 * Linked AWS credential pairs for SigV4 re-signing.
 */
import type { IncomingHttpHeaders } from 'node:http'
import { logForDebugging } from '../utils/debug.js'
import {
  detectSigv4,
  parseSigv4Authorization,
  signSigv4,
  singleHeader,
  UNSIGNED_PAYLOAD,
} from './aws-sigv4.js'
import { isWholeValueMask } from './credential-mask-env.js'
import type {
  CredentialTarget,
  HostMatcher,
  SentinelRegistry,
} from './credential-sentinel.js'
import { canonicalizeHost } from './parent-proxy.js'
import type {
  AwsPairConfig,
  CredentialEnvVarConfig,
  Sigv4Config,
} from './sandbox-config.js'

export const AWS_ACCESS_KEY_ID_VAR = 'AWS_ACCESS_KEY_ID'
export const AWS_SECRET_ACCESS_KEY_VAR = 'AWS_SECRET_ACCESS_KEY'
export const AWS_SESSION_TOKEN_VAR = 'AWS_SESSION_TOKEN'

const CONVENTIONAL_PAIR_VARS = [
  AWS_ACCESS_KEY_ID_VAR,
  AWS_SECRET_ACCESS_KEY_VAR,
  AWS_SESSION_TOKEN_VAR,
]

/**
 * True when any explicit `awsPairs` entry claims one of the conventional
 * `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN` names
 * (per-name, not per-pair). Shared by {@link registerAwsPairs} and
 * credential-sync so auto-detection and live sync agree.
 */
export function isConventionalPairClaimed(
  explicitPairs: readonly AwsPairConfig[],
): boolean {
  const names = new Set(
    explicitPairs.flatMap(p => [
      p.accessKeyIdVar,
      p.secretAccessKeyVar,
      ...(p.sessionTokenVar ? [p.sessionTokenVar] : []),
    ]),
  )
  return CONVENTIONAL_PAIR_VARS.some(n => names.has(n))
}

export interface AwsPairEntry {
  /** Env var the access-key-id sentinel came from. */
  name: string
  secretAccessKeyVar: string
  sessionTokenVar?: string
  /** Whether this pair came from an explicit `credentials.awsPairs` entry. */
  explicit: boolean
  accessKeyIdSentinel: string
  realAccessKeyId: string
  realSecretAccessKey: string
  realSessionToken?: string
  /** Per-member injectHosts lists; destination must match every list. */
  injectHostGroups: readonly (readonly string[])[]
}

export type Sigv4UnsupportedPolicy = 'deny' | 'passthrough'

export interface ResolvedSigv4Policies {
  streaming: Sigv4UnsupportedPolicy
  presigned: Sigv4UnsupportedPolicy
  sigv4a: Sigv4UnsupportedPolicy
}

export type Sigv4Plan =
  | { action: 'deny'; reason: string }
  | { action: 'passthrough' }
  | {
      action: 'resign'
      payloadHash: string | undefined
      signedHeaders: readonly string[]
      apply(
        fwdHeaders: IncomingHttpHeaders,
        hostHeader: string,
        payloadHash: string,
      ): void
    }

export type PlanSigv4 = (
  method: string,
  requestTarget: string,
  headers: IncomingHttpHeaders,
  target: CredentialTarget,
) => Sigv4Plan | undefined

export interface AwsPairSyncResolution {
  injectHostGroups: readonly (readonly string[])[]
  keepSessionToken: boolean
}

/**
 * In-memory registry of linked AWS credential pairs keyed by the
 * access-key-id sentinel.
 */
export class AwsPairRegistry {
  private readonly bySentinel = new Map<string, AwsPairEntry>()

  register(pair: AwsPairEntry): void {
    this.bySentinel.set(pair.accessKeyIdSentinel, pair)
  }

  lookup(accessKeyIdSentinel: string): AwsPairEntry | undefined {
    return this.bySentinel.get(accessKeyIdSentinel)
  }

  /**
   * Apply a live config update: drop pairs whose constituent variables or
   * explicit pair spec no longer resolve, clear revoked session tokens, and
   * update `injectHostGroups` on survivors.
   *
   * Returns secret/session-token variable names that are no longer part of
   * any active pair so callers can restore standalone `substitutable` flags.
   */
  sync(
    resolve: (entry: AwsPairEntry) => AwsPairSyncResolution | undefined,
  ): string[] {
    const released = new Set<string>()
    const stillPaired = new Set<string>()
    for (const [sentinel, entry] of this.bySentinel) {
      const next = resolve(entry)
      if (next === undefined) {
        this.bySentinel.delete(sentinel)
        released.add(entry.secretAccessKeyVar)
        if (entry.sessionTokenVar) released.add(entry.sessionTokenVar)
        continue
      }
      entry.injectHostGroups = next.injectHostGroups
      stillPaired.add(entry.secretAccessKeyVar)
      if (!next.keepSessionToken) {
        delete entry.realSessionToken
        if (entry.sessionTokenVar) released.add(entry.sessionTokenVar)
      } else if (entry.sessionTokenVar) {
        stillPaired.add(entry.sessionTokenVar)
      }
    }
    return [...released].filter(name => !stillPaired.has(name))
  }

  get size(): number {
    return this.bySentinel.size
  }

  clear(): void {
    this.bySentinel.clear()
  }
}

/**
 * Register AWS credential pairs from masked env vars. Automatically detects
 * the conventional `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` /
 * `AWS_SESSION_TOKEN` trio unless an explicit `awsPairs` entry already claims
 * any of those variable names.
 */
export function registerAwsPairs(
  envVars: readonly CredentialEnvVarConfig[],
  awsPairs: readonly AwsPairConfig[] | undefined,
  allowedDomains: readonly string[],
  setEnvVars: Readonly<Record<string, string>>,
  registry: AwsPairRegistry,
  env: NodeJS.ProcessEnv = process.env,
  sentinelRegistry?: SentinelRegistry,
): void {
  const specs: Array<{ spec: AwsPairConfig; explicit: boolean }> = (
    awsPairs ?? []
  ).map(spec => ({ spec, explicit: true }))
  if (!isConventionalPairClaimed(awsPairs ?? [])) {
    specs.push({
      spec: {
        accessKeyIdVar: AWS_ACCESS_KEY_ID_VAR,
        secretAccessKeyVar: AWS_SECRET_ACCESS_KEY_VAR,
        sessionTokenVar: AWS_SESSION_TOKEN_VAR,
      },
      explicit: false,
    })
  }

  const wholeValueEntry = (name: string): CredentialEnvVarConfig | undefined =>
    envVars.find(v => v.name === name && isWholeValueMask(v))
  const maskedSentinel = (name: string): string | undefined =>
    wholeValueEntry(name) !== undefined ? setEnvVars[name] : undefined

  for (const { spec, explicit } of specs) {
    const akidSentinel = maskedSentinel(spec.accessKeyIdVar)
    const secretMasked = maskedSentinel(spec.secretAccessKeyVar) !== undefined
    const realAkid = env[spec.accessKeyIdVar]
    const realSecret = env[spec.secretAccessKeyVar]
    if (
      akidSentinel === undefined ||
      !secretMasked ||
      realAkid === undefined ||
      realSecret === undefined
    ) {
      if (secretMasked !== (akidSentinel !== undefined)) {
        const msg =
          `[sandbox-runtime] WARNING: exactly one half of the ` +
          `"${spec.accessKeyIdVar}" / "${spec.secretAccessKeyVar}" credential ` +
          `pair is masked, so no AWS credential pair was registered. The ` +
          `masked half is substituted into requests with nothing to re-sign ` +
          `them — SigV4 requests will fail upstream. Mask both variables ` +
          `(whole-value) to enable re-signing.`
        console.warn(msg)
        logForDebugging(msg, { level: 'warn' })
      }
      continue
    }
    const akidEntry = wholeValueEntry(spec.accessKeyIdVar)!
    const secretEntry = wholeValueEntry(spec.secretAccessKeyVar)!
    const sessionEntry =
      spec.sessionTokenVar !== undefined
        ? wholeValueEntry(spec.sessionTokenVar)
        : undefined
    const sessionSentinel =
      spec.sessionTokenVar !== undefined
        ? maskedSentinel(spec.sessionTokenVar)
        : undefined
    const rawSessionToken =
      sessionSentinel !== undefined && spec.sessionTokenVar !== undefined
        ? env[spec.sessionTokenVar]
        : undefined
    // Match AWS SDK behaviour: empty AWS_SESSION_TOKEN="" means no session token.
    const realSessionToken =
      rawSessionToken !== undefined && rawSessionToken !== ''
        ? rawSessionToken
        : undefined
    const injectHostGroups: Array<readonly string[]> = [
      akidEntry.injectHosts ?? allowedDomains,
      secretEntry.injectHosts ?? allowedDomains,
    ]
    if (realSessionToken !== undefined && sessionEntry !== undefined) {
      injectHostGroups.push(sessionEntry.injectHosts ?? allowedDomains)
    }
    // Never raw-substitute HMAC secret keys or session tokens into arbitrary
    // headers or request bodies; only SigV4 re-signing should use them.
    sentinelRegistry?.setSubstitutable(spec.secretAccessKeyVar, false)
    if (spec.sessionTokenVar !== undefined && sessionSentinel !== undefined) {
      sentinelRegistry?.setSubstitutable(spec.sessionTokenVar, false)
    }
    registry.register({
      name: spec.accessKeyIdVar,
      secretAccessKeyVar: spec.secretAccessKeyVar,
      ...(spec.sessionTokenVar !== undefined
        ? { sessionTokenVar: spec.sessionTokenVar }
        : {}),
      explicit,
      accessKeyIdSentinel: akidSentinel,
      realAccessKeyId: realAkid,
      realSecretAccessKey: realSecret,
      ...(realSessionToken !== undefined ? { realSessionToken } : {}),
      injectHostGroups,
    })
    logForDebugging(
      `[credential-aws] registered SigV4 pair for ` +
        `${spec.accessKeyIdVar}/${spec.secretAccessKeyVar}` +
        (realSessionToken !== undefined ? ` (+session token)` : ''),
    )
  }
}

export function resolveSigv4Policies(
  config: Sigv4Config | undefined,
): ResolvedSigv4Policies {
  return {
    streaming: config?.streaming ?? 'deny',
    presigned: config?.presigned ?? 'deny',
    sigv4a: config?.sigv4a ?? 'deny',
  }
}

/**
 * Build the per-request SigV4 planner hook run by the TLS-terminating proxy.
 */
export function createSigv4Planner(
  registry: AwsPairRegistry,
  config: Sigv4Config | undefined,
  matches: HostMatcher,
): PlanSigv4 {
  const policies = resolveSigv4Policies(config)
  return (method, requestTarget, headers, target) => {
    if (registry.size === 0) return undefined
    const detected = detectSigv4(headers, requestTarget)
    if (detected === null) return undefined
    const pair = registry.lookup(detected.accessKeyId)
    if (pair === undefined) return undefined
    const canonical = canonicalizeHost(target.host) ?? target.host
    if (
      !pair.injectHostGroups.every(group =>
        group.some(p => matches({ host: canonical, port: target.port }, p)),
      )
    ) {
      return undefined
    }

    if (detected.kind !== 'header-sigv4') {
      const denyKind: keyof ResolvedSigv4Policies | undefined =
        policies[detected.kind] === 'deny'
          ? detected.kind
          : detected.presigned && policies.presigned === 'deny'
            ? 'presigned'
            : undefined
      if (denyKind === undefined) {
        logForDebugging(
          `[credential-aws] ${detected.kind} request with masked ` +
            `credential passed through un-resigned per ` +
            `credentials.sigv4.${detected.kind} (its signature covers ` +
            `the placeholder secret and will fail upstream)`,
        )
        return { action: 'passthrough' }
      }
      return {
        action: 'deny',
        reason:
          `AWS SigV4 ${denyKind} request uses a masked credential ` +
          `but cannot be re-signed by the sandbox proxy; denied by ` +
          `policy. Set credentials.sigv4.${denyKind} to ` +
          `"passthrough" to forward it unmodified (it will fail ` +
          `upstream: the signature covers the masked placeholder).`,
      }
    }

    const auth = parseSigv4Authorization(singleHeader(headers.authorization))
    if (auth === null) {
      return {
        action: 'deny',
        reason:
          'AWS SigV4 request uses a masked credential but its ' +
          'Authorization header is malformed; the proxy cannot re-sign it.',
      }
    }
    const amzDate = singleHeader(headers['x-amz-date'])
    if (amzDate === undefined) {
      return {
        action: 'deny',
        reason:
          'AWS SigV4 request uses a masked credential but carries no ' +
          'x-amz-date header; the proxy cannot re-sign it.',
      }
    }

    const signedHeaders = [...auth.signedHeaders]
    for (const name of signedHeaders) {
      if (name === 'host') continue
      if (
        name === 'x-amz-security-token' &&
        pair.realSessionToken !== undefined
      ) {
        continue
      }
      if (headers[name] === undefined) {
        return {
          action: 'deny',
          reason:
            `AWS SigV4 request uses a masked credential but signed ` +
            `header "${name}" is missing; the proxy cannot re-sign it.`,
        }
      }
    }
    if (
      pair.realSessionToken !== undefined &&
      !signedHeaders.includes('x-amz-security-token')
    ) {
      signedHeaders.push('x-amz-security-token')
    }

    const contentSha = singleHeader(headers['x-amz-content-sha256'])
    return {
      action: 'resign',
      payloadHash:
        contentSha === UNSIGNED_PAYLOAD ? UNSIGNED_PAYLOAD : undefined,
      signedHeaders,
      apply(fwdHeaders, hostHeader, payloadHash) {
        if (pair.realSessionToken !== undefined) {
          fwdHeaders['x-amz-security-token'] = pair.realSessionToken
        }
        if (
          fwdHeaders['x-amz-content-sha256'] !== undefined &&
          contentSha !== UNSIGNED_PAYLOAD
        ) {
          fwdHeaders['x-amz-content-sha256'] = payloadHash
        }
        const { authorization } = signSigv4({
          method,
          requestTarget,
          headers: fwdHeaders,
          hostHeader,
          signedHeaders,
          payloadHash,
          amzDate,
          scope: {
            date: auth.date,
            region: auth.region,
            service: auth.service,
          },
          accessKeyId: pair.realAccessKeyId,
          secretAccessKey: pair.realSecretAccessKey,
        })
        fwdHeaders.authorization = authorization
      },
    }
  }
}
