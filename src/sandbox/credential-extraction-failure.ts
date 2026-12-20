/**
 * Shared `onExtractNoMatch` policy handling for env var and file credential
 * maskers: one place that turns an extraction failure into warn / deny /
 * error with per-kind message wording.
 */
import { logForDebugging } from '../utils/debug.js'

export type ExtractionFailureKind = 'envVars' | 'files'

/** Per-kind message fragments for the deny log and warn text. */
const KIND_TEXT: Record<
  ExtractionFailureKind,
  { effect: string; denyActionText: string; warnCauseSuffix: string }
> = {
  envVars: {
    effect:
      'The variable is left UNPROTECTED (visible as-is inside the sandbox).',
    denyActionText: 'unsetting the variable',
    warnCauseSuffix: '',
  },
  files: {
    effect: 'The file is left UNPROTECTED (readable as-is inside the sandbox).',
    denyActionText: 'degrading to mode "deny"',
    warnCauseSuffix: ' in the file',
  },
}

/**
 * Shared handler for regex/JSON extraction failures across env var and file
 * credential maskers. Returns the resolved action (`'warn' | 'deny' | 'error'`)
 * so callers branch on the outcome instead of re-reading the config — "error"
 * throws, "deny" runs `onDeny`, "warn" logs loudly. `effect` overrides the
 * kind's default effect sentence in the warn text.
 */
export function handleCredentialExtractionFailure(opts: {
  kind: ExtractionFailureKind
  label: string
  onNoMatch: 'warn' | 'deny' | 'error' | undefined
  cause: string
  onDeny: () => void
  effect?: string
}): 'warn' | 'deny' | 'error' {
  const text = KIND_TEXT[opts.kind]
  const onNoMatch = opts.onNoMatch ?? 'warn'
  if (onNoMatch === 'error') {
    throw new Error(
      `credentials.${opts.kind} entry "${opts.label}": ${opts.cause} ` +
        `(onExtractNoMatch: "error"). Fix the config, change to ` +
        `"warn"/"deny", or remove the entry.`,
    )
  }
  if (onNoMatch === 'deny') {
    logForDebugging(
      `[credential-mask] ${opts.label} has ${opts.cause} — ${text.denyActionText}.`,
      { level: 'warn' },
    )
    opts.onDeny()
    return 'deny'
  }
  const msg =
    `[sandbox-runtime] WARNING: credentials.${opts.kind} entry ` +
    `"${opts.label}" has ${opts.cause}${text.warnCauseSuffix}. ` +
    `${opts.effect ?? text.effect} Fix the config, set onExtractNoMatch to ` +
    `"deny" or "error", or remove the entry.`
  console.warn(msg)
  logForDebugging(msg, { level: 'warn' })
  return 'warn'
}
