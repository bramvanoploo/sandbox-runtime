/**
 * Credential env-var masking.
 *
 * For a `credentials.envVars` entry with `mode: "mask"`, srt reads the real
 * value from the host environment, registers one or more sentinels in the
 * {@link SentinelRegistry}, and sets the variable to the fake value inside
 * the sandbox (bwrap `--setenv` on Linux, the env preamble on macOS). The
 * proxy substitutes sentinel→real on egress to the entry's injectHosts.
 *
 * Without `extract`, masking is **whole-value**: one sentinel replaces the
 * entire value. With `extract`, masking is **structured**: a regex picks
 * out the credential span(s) and only those are replaced, so a tool that
 * parses the value (e.g. a `DATABASE_URL` connection string) still sees
 * valid syntax. See {@link extractAndSubstitute} and
 * {@link CredentialEnvVarConfigSchema}.
 */

import { randomUUID } from 'node:crypto'
import { logForDebugging } from '../utils/debug.js'
import { maskJwtClaims, mintFakeJwt, verifyJwt } from './credential-decode.js'
import { extractAndSubstitute } from './credential-extract.js'
import type { CredentialEnvVarConfig } from './sandbox-config.js'
import type { SentinelRegistry } from './credential-sentinel.js'

/**
 * Sentinel-registry key prefix for structured (extract) env-var captures.
 * Whole-value env masking keys on the bare variable name; extract captures
 * key on `env:<NAME>#<i>` so the two forms — and masked files, which use
 * `file:<path>` — can never collide (env var names cannot contain `:`).
 */
const ENV_EXTRACT_KEY_PREFIX = 'env:'

/** Result of {@link buildMaskedEnvVars}. */
export interface MaskedEnvBuildResult {
  /** NAME → fake value to set inside the sandbox. */
  setEnvVars: Record<string, string>
  /**
   * Names of `mode: "mask"` entries that degraded to unset at runtime —
   * populated when `extract` matches nothing and the entry's
   * `onExtractNoMatch` is `"deny"`. Callers union these into the
   * unset-env set so the credential value is withheld rather than
   * exposed (the env analog of a file degrading to `mode: "deny"`).
   */
  degradeToUnsetNames: string[]
}

/**
 * Applies the entry's `onExtractNoMatch` policy when a mask entry's
 * credential could not be extracted or verified: `extract` matched
 * nothing, or a `decode: "jwt"` value did not verify as a JWT. `cause`
 * names the failure for the warning/error text; `effect` describes what
 * happens to the protected content in the warning text (default: the
 * whole variable is unprotected). Returns the resolved policy (default
 * "warn") so callers branch on the outcome instead of re-reading the
 * config — "error" throws, "deny" pushed the name into
 * `degradeToUnsetNames`.
 */
function handleExtractionFailure(
  v: CredentialEnvVarConfig,
  cause: string,
  degradeToUnsetNames: string[],
  effect = 'The variable is left UNPROTECTED (visible as-is inside the sandbox).',
): 'warn' | 'deny' | 'error' {
  const onNoMatch = v.onExtractNoMatch ?? 'warn'
  if (onNoMatch === 'error') {
    throw new Error(
      `credentials.envVars entry "${v.name}": ${cause} ` +
        `(onExtractNoMatch: "error"). Fix the config, change to ` +
        `"warn"/"deny", or remove the entry.`,
    )
  }
  if (onNoMatch === 'deny') {
    logForDebugging(
      `[credential-mask] ${v.name} has ${cause} — unsetting the variable.`,
      { level: 'warn' },
    )
    degradeToUnsetNames.push(v.name)
    return onNoMatch
  }
  const msg =
    `[sandbox-runtime] WARNING: credentials.envVars entry ` +
    `"${v.name}" has ${cause}. ${effect} Fix the config, ` +
    `set onExtractNoMatch to "deny" or "error", or remove the entry.`
  console.warn(msg)
  logForDebugging(msg, { level: 'warn' })
  return onNoMatch
}

function maskJwtValue(
  name: string,
  token: string,
  maskClaims: readonly string[] | undefined,
  injectHosts: readonly string[],
  registry: SentinelRegistry,
): string | null {
  if (!verifyJwt(token)) return null
  if (maskClaims?.length) {
    const masked = maskJwtClaims(token, maskClaims, (claim, val) =>
      registry.register(`${name}#${claim}`, val, injectHosts),
    )
    if (masked === null) return null
    const skipped = maskClaims.filter(c => !masked.claimSentinels.has(c))
    if (skipped.length > 0) {
      logForDebugging(
        `[credential-mask] env var "${name}": maskClaims ` +
          `${JSON.stringify(skipped)} absent or non-string in the ` +
          `JWT — skipped.`,
      )
    }
    return registry.registerWithSentinel(
      name,
      masked.fakeToken,
      token,
      injectHosts,
    )
  }
  return registry.registerWithSentinel(
    name,
    mintFakeJwt(randomUUID()),
    token,
    injectHosts,
  )
}

/**
 * For each `mode: "mask"` env-var entry: read the real value from `env`,
 * build the fake value (whole-value or structured per `extract`), register
 * sentinels in `registry`, and return the set-env map plus any entries
 * that degraded to unset.
 *
 * Whole-value mode (no `extract`): one sentinel keyed on the bare variable
 * name whose real value is the entire env value; the fake value *is* the
 * sentinel.
 *
 * Structured mode (`extract` set): one sentinel per distinct captured
 * value, keyed `env:<NAME>#<i>`; the fake value is the real value with
 * each captured span replaced by its sentinel. If the regex matches
 * nothing, the entry's `onExtractNoMatch` decides:
 * - `"warn"` (default): skip the entry with a loud stderr warning —
 *   fail-open, the variable passes through with its real value;
 * - `"deny"`: push the name to `degradeToUnsetNames` — fail-closed, the
 *   variable is unset inside the sandbox;
 * - `"error"`: throw, so nothing runs until the regex is fixed.
 *
 * With `decode: "jwt"` + `extract`, each captured span is verified
 * individually. Spans that do not verify follow the same policy as a
 * no-match: `"error"` throws, `"deny"` unsets the whole variable, and
 * `"warn"` (default) keeps the masking of the verified spans but emits a
 * loud stderr warning naming the unverified ones (they pass through with
 * their real values).
 *
 * Decoded mode (`decode: "jwt"`): the whole value is verified as a JWT
 * and replaced by a JWT-shaped fake registered as a caller-minted
 * sentinel; with `maskClaims`, each named top-level payload claim present
 * with a string value gets its own sentinel (keyed `env:<NAME>#<claim>`)
 * and the token is rebuilt around the modified payload — BOTH the whole
 * rebuilt token and each claim sentinel are registered under the same
 * injectHosts. A value that does not verify — or, with `maskClaims`,
 * verifies but has no named claim present as a string — fails open with a
 * loud stderr warning.
 *
 * A masked variable with no value in `env` is skipped — there is nothing
 * to protect, and emitting an unset (or set) var would change tool
 * behaviour (presence checks would flip).
 *
 * `mode: "deny"` entries are ignored here; the caller handles them
 * directly (they need no registry or host environment access).
 */
export function buildMaskedEnvVars(
  envVars: readonly CredentialEnvVarConfig[],
  allowedDomains: readonly string[],
  registry: SentinelRegistry,
  env: Record<string, string | undefined> = process.env,
): MaskedEnvBuildResult {
  const setEnvVars: Record<string, string> = {}
  const degradeToUnsetNames: string[] = []
  for (const v of envVars) {
    if (v.mode !== 'mask') continue
    const real = env[v.name]
    if (real === undefined) continue

    const injectHosts = v.injectHosts ?? allowedDomains

    if (v.extract === undefined && v.decode === undefined) {
      // Whole-value: one sentinel for the entire value.
      setEnvVars[v.name] = registry.register(v.name, real, injectHosts)
      continue
    }

    if (v.decode === 'jwt' && v.extract === undefined) {
      const fake = maskJwtValue(
        `${ENV_EXTRACT_KEY_PREFIX}${v.name}`,
        real,
        v.maskClaims,
        injectHosts,
        registry,
      )
      if (fake === null) {
        const cause = v.maskClaims?.length
          ? `decode "jwt" with maskClaims ${JSON.stringify(v.maskClaims)} that matched no verified JWT with maskable string claims`
          : `decode "jwt" but its value did not verify as a JWT`
        handleExtractionFailure(v, cause, degradeToUnsetNames)
        continue
      }
      setEnvVars[v.name] = fake
      continue
    }

    const pattern = v.extract!
    let maskedCount = 0
    let unverifiedCount = 0
    const extracted = extractAndSubstitute(real, pattern, (cap, i) => {
      const key = `${ENV_EXTRACT_KEY_PREFIX}${v.name}#${i}`
      if (v.decode === 'jwt') {
        const fake = maskJwtValue(key, cap, v.maskClaims, injectHosts, registry)
        if (fake === null) {
          // This capture did not verify as a JWT, so it passes through with
          // its real value. Count it so we can fail closed or warn loudly —
          // silently shipping an unmasked real credential inside a value we
          // report as "masked" is exactly the failure mode to avoid.
          unverifiedCount++
          return cap
        }
        maskedCount++
        return fake
      }
      maskedCount++
      return registry.register(key, cap, injectHosts)
    })
    if (extracted === null || maskedCount === 0) {
      const cause =
        v.decode === 'jwt'
          ? v.maskClaims?.length
            ? `decode "jwt" with extract "${pattern}" that matched no verified JWT with maskable claims (maskClaims: ${JSON.stringify(v.maskClaims)})`
            : `decode "jwt" with extract "${pattern}" that matched no verified JWT`
          : `extract pattern "${pattern}" that matched nothing in the variable's value`
      handleExtractionFailure(v, cause, degradeToUnsetNames)
      continue
    }
    if (unverifiedCount > 0) {
      // Some captures did not verify as a JWT. "error"/"deny" fail the whole
      // entry closed (withholding the value); the default "warn" keeps the
      // partial masking but makes the unmasked spans loud instead of silent.
      const cause =
        `extract "${pattern}" matched ${unverifiedCount} span(s) that ` +
        `did not verify as a JWT`
      const policy = v.onExtractNoMatch ?? 'warn'
      if (policy !== 'warn') {
        // Prune any sentinels registered for earlier verified spans of this
        // failing entry before denying or throwing.
        const prefix = `${ENV_EXTRACT_KEY_PREFIX}${v.name}#`
        registry.prune(k => !k.startsWith(prefix))
      }
      handleExtractionFailure(
        v,
        cause,
        degradeToUnsetNames,
        'Those spans are passed through UNMASKED (real values visible inside the sandbox).',
      )
      if (policy !== 'warn') continue
      // "warn": verified spans stay masked; unverified spans pass through.
    }
    setEnvVars[v.name] = extracted.fakeContent
  }
  return { setEnvVars, degradeToUnsetNames }
}
