/**
 * Credential registry synchronization used by `updateConfig()`: prune and
 * refresh masked sentinels and AWS SigV4 pairs against the new config.
 */
import {
  AWS_ACCESS_KEY_ID_VAR,
  AWS_SECRET_ACCESS_KEY_VAR,
  AWS_SESSION_TOKEN_VAR,
  type AwsPairRegistry,
} from './credential-aws-pairs.js'
import type { SentinelRegistry } from './credential-sentinel.js'
import type { CredentialsConfig } from './sandbox-config.js'
import { normalizePathForSandbox } from './sandbox-utils.js'

/**
 * Prune removed/downgraded credentials, update `injectHosts` on surviving
 * sentinels, sync AWS SigV4 pairs, and restore `substitutable = true` on any
 * secret/session-token sentinel that is no longer part of an active pair.
 */
export function syncCredentialsOnUpdateConfig(
  credentials: CredentialsConfig | undefined,
  allowedDomains: readonly string[],
  sentinelRegistry: SentinelRegistry,
  awsPairRegistry: AwsPairRegistry,
): void {
  if (!credentials) {
    sentinelRegistry.clear()
    awsPairRegistry.clear()
    return
  }

  const envInjectByName = new Map<string, readonly string[]>()
  const wholeValueEnvInjectByName = new Map<string, readonly string[]>()
  for (const v of credentials.envVars ?? []) {
    if (v.mode === 'mask') {
      const hosts = v.injectHosts ?? allowedDomains
      envInjectByName.set(v.name, hosts)
      if (v.extract === undefined && v.decode === undefined) {
        wholeValueEnvInjectByName.set(v.name, hosts)
      }
    }
  }
  const fileInjectByPath = new Map<string, readonly string[]>()
  for (const f of credentials.files ?? []) {
    if (f.mode === 'mask') {
      fileInjectByPath.set(
        normalizePathForSandbox(f.path),
        f.injectHosts ?? allowedDomains,
      )
    }
  }
  const stripCaptureSuffix = (s: string): string =>
    s.replace(/#(?:jwt\d+\.[^#]+|\d+)$/, '')
  const resolveInjectHosts = (
    entryName: string,
  ): readonly string[] | undefined => {
    if (entryName.startsWith('env:')) {
      const rest = entryName.slice(4)
      const hashIdx = rest.indexOf('#')
      const base = hashIdx === -1 ? rest : rest.slice(0, hashIdx)
      return envInjectByName.get(base)
    }
    if (entryName.startsWith('file:')) {
      const base = stripCaptureSuffix(entryName.slice(5))
      return fileInjectByPath.get(base)
    }
    return envInjectByName.get(entryName)
  }
  sentinelRegistry.prune(
    entryName => resolveInjectHosts(entryName) !== undefined,
  )
  sentinelRegistry.updateInjectHosts(resolveInjectHosts)

  const explicitPairs = credentials.awsPairs ?? []
  const explicitNames = new Set(
    explicitPairs.flatMap(p => [
      p.accessKeyIdVar,
      p.secretAccessKeyVar,
      ...(p.sessionTokenVar ? [p.sessionTokenVar] : []),
    ]),
  )
  const conventionalAllowed = ![
    AWS_ACCESS_KEY_ID_VAR,
    AWS_SECRET_ACCESS_KEY_VAR,
    AWS_SESSION_TOKEN_VAR,
  ].some(n => explicitNames.has(n))

  const releasedVars = awsPairRegistry.sync(entry => {
    const specActive = entry.explicit
      ? explicitPairs.some(
          p =>
            p.accessKeyIdVar === entry.name &&
            p.secretAccessKeyVar === entry.secretAccessKeyVar &&
            p.sessionTokenVar === entry.sessionTokenVar,
        )
      : conventionalAllowed &&
        entry.name === AWS_ACCESS_KEY_ID_VAR &&
        entry.secretAccessKeyVar === AWS_SECRET_ACCESS_KEY_VAR
    if (!specActive) return undefined
    const akidHosts = wholeValueEnvInjectByName.get(entry.name)
    const secretHosts = wholeValueEnvInjectByName.get(entry.secretAccessKeyVar)
    if (!akidHosts || !secretHosts) return undefined
    const sessionHosts = entry.sessionTokenVar
      ? wholeValueEnvInjectByName.get(entry.sessionTokenVar)
      : undefined
    const keepSessionToken =
      entry.realSessionToken !== undefined && sessionHosts !== undefined
    return {
      injectHostGroups: keepSessionToken
        ? [akidHosts, secretHosts, sessionHosts!]
        : [akidHosts, secretHosts],
      keepSessionToken,
    }
  })

  for (const varName of releasedVars) {
    sentinelRegistry.setSubstitutable(varName, true)
  }
}
