/**
 * Streaming sentinel→real substitution for forwarded HTTP request bodies.
 */
import type { IncomingHttpHeaders, IncomingMessage } from 'node:http'
import { Transform } from 'node:stream'
import { logForDebugging } from '../utils/debug.js'
import { BODYLESS_METHODS } from './request-filter.js'
import type { CredentialTarget } from './credential-sentinel.js'

export interface BodySubstitutionPair {
  sentinel: Buffer
  realValue: Buffer
}

export type GetBodySubstitutions = (
  target: CredentialTarget,
) => BodySubstitutionPair[] | undefined

/** True when substitution cannot change the body length. */
export function allLengthMatched(
  pairs: readonly BodySubstitutionPair[],
): boolean {
  return pairs.every(p => p.sentinel.length === p.realValue.length)
}

/**
 * Build the substitution Transform for one forwarded request, or undefined
 * when the body should keep a bare pipe.
 */
export function prepareBodySubstitution(
  getBodySubstitutions: GetBodySubstitutions | undefined,
  req: IncomingMessage,
  fwdHeaders: IncomingHttpHeaders,
  target: CredentialTarget,
  options?: { preserveContentLength?: boolean },
): Transform | undefined {
  if (getBodySubstitutions === undefined) return undefined
  const te = req.headers['transfer-encoding']
  const cl = req.headers['content-length']
  // A 0-byte body cannot contain any sentinel; avoid turning Content-Length: 0
  // into Transfer-Encoding: chunked.
  if (te === undefined && cl !== undefined && Number(cl) === 0) {
    return undefined
  }
  const declaresBody = cl !== undefined || te !== undefined
  if (
    BODYLESS_METHODS.has((req.method ?? 'GET').toUpperCase()) &&
    !declaresBody
  ) {
    return undefined
  }
  const rawPairs = getBodySubstitutions(target)
  const pairs = rawPairs?.filter(p => p.sentinel.length > 0)
  if (!pairs?.length) return undefined
  if (req.headers['content-encoding'] !== undefined) {
    logForDebugging(
      `[body-substitution] ${target.host}: request body has Content-Encoding ` +
        `"${String(req.headers['content-encoding'])}"; masked-credential ` +
        `substitution skipped — a sentinel in this body reaches the ` +
        `upstream as the fake value`,
      { level: 'warn' },
    )
    return undefined
  }
  if (!allLengthMatched(pairs)) {
    if (
      options?.preserveContentLength &&
      fwdHeaders['content-length'] !== undefined
    ) {
      logForDebugging(
        `[body-substitution] ${target.host}: skipping length-changing body ` +
          `substitution to preserve Content-Length for UNSIGNED-PAYLOAD SigV4`,
        { level: 'warn' },
      )
      return undefined
    }
    delete fwdHeaders['content-length']
  }
  return createBodySubstitutionTransform(pairs)
}

function substitute(
  work: Buffer,
  pairs: readonly BodySubstitutionPair[],
  maxLen: number,
): { out: Buffer; tail: Buffer } {
  const parts: Buffer[] = []
  let pos = 0
  for (;;) {
    let matchIdx = -1
    let matchPair: BodySubstitutionPair | undefined
    for (const p of pairs) {
      const i = work.indexOf(p.sentinel, pos)
      if (i !== -1 && (matchIdx === -1 || i < matchIdx)) {
        matchIdx = i
        matchPair = p
      }
    }
    if (matchPair === undefined) break
    parts.push(work.subarray(pos, matchIdx), matchPair.realValue)
    pos = matchIdx + matchPair.sentinel.length
  }
  const tailStart = Math.max(pos, work.length - (maxLen - 1))
  parts.push(work.subarray(pos, tailStart))
  return {
    out: Buffer.concat(parts),
    tail: Buffer.from(work.subarray(tailStart)),
  }
}

/**
 * Boundary-safe Transform replacing every sentinel byte sequence with its
 * real value without buffering the whole body.
 */
export function createBodySubstitutionTransform(
  pairs: readonly BodySubstitutionPair[],
): Transform {
  const activePairs = pairs.filter(p => p.sentinel.length > 0)
  if (activePairs.length === 0) {
    return new Transform({
      transform(chunk, _encoding, callback) {
        callback(null, chunk)
      },
    })
  }
  const maxLen = Math.max(...activePairs.map(p => p.sentinel.length))
  let carry: Buffer | undefined
  return new Transform({
    transform(chunk, encoding, callback) {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, encoding)
      const work = carry?.length ? Buffer.concat([carry, buf]) : buf
      const { out, tail } = substitute(work, activePairs, maxLen)
      carry = tail
      callback(null, out)
    },
    flush(callback) {
      callback(null, carry?.length ? carry : undefined)
    },
  })
}
