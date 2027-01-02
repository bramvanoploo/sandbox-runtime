/**
 * Shared classification of credential entries.
 *
 * Neutral home for predicates that span the credential family (env masking,
 * file masking, AWS pair detection, live sync) so no single consumer module
 * owns a rule the others depend on.
 */
import type { CredentialMode } from './sandbox-config.js'

/**
 * True when a credential entry is masked whole-value: `mode: "mask"` with
 * neither `extract` nor `decode` set (one sentinel replaces the entire
 * value). Shared by env masking, file masking, AWS pair detection, and
 * credential sync so all four agree on what "whole-value" means.
 */
export function isWholeValueMask(entry: {
  mode: CredentialMode
  extract?: string
  decode?: 'jwt'
}): boolean {
  return (
    entry.mode === 'mask' &&
    entry.extract === undefined &&
    entry.decode === undefined
  )
}
