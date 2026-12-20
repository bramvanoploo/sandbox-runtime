/**
 * Shared HTTP request/response forwarding helpers for the plain-HTTP proxy
 * (`http-proxy.ts`). The TLS-terminating proxy keeps its own inline variant.
 */
import type {
  IncomingHttpHeaders,
  IncomingMessage,
  ServerResponse,
} from 'node:http'
import type { Readable } from 'node:stream'
import {
  applyHeaderEdits,
  decideAndRespond,
  type FilterRequestCallback,
  type MutateForwardedHeaders,
  refuseEchoMethod,
  type RequestDecision,
} from './request-filter.js'
import {
  type GetBodySubstitutions,
  prepareBodySubstitution,
} from './body-substitution.js'
import type { CredentialTarget } from './credential-sentinel.js'
import { stripHopByHop } from './parent-proxy.js'

export interface PrepareForwardedRequestOptions {
  req: IncomingMessage
  res: ServerResponse
  absUrl: string
  dest: CredentialTarget
  /** Normalized Host header to send upstream. */
  hostHeader: string
  /** Whether the upstream leg is TLS-encrypted (controls `setHeaders` safety). */
  canSetHeaders: boolean
  filterRequest?: FilterRequestCallback
  mutateHeaders?: MutateForwardedHeaders
  getBodySubstitutions?: GetBodySubstitutions
  /** Skip `mutateHeaders` and `prepareBodySubstitution` (e.g. SigV4 passthrough). */
  skipMutation?: boolean
  preserveContentLength?: boolean
  signal: AbortSignal
}

export interface PreparedForwardedRequest {
  decision?: RequestDecision
  fwdHeaders: IncomingHttpHeaders
  outboundBody: Readable
}

/**
 * Run echo-method refusal, optional `filterRequest` decision, hop-by-hop
 * stripping, header edits, sentinel mutation, and streaming body substitution.
 *
 * Returns `null` when the request was already answered (denied, refused, or
 * client disconnected).
 */
export async function prepareForwardedRequest(
  opts: PrepareForwardedRequestOptions,
): Promise<PreparedForwardedRequest | null> {
  const {
    req,
    res,
    absUrl,
    dest,
    hostHeader,
    canSetHeaders,
    filterRequest,
    mutateHeaders,
    getBodySubstitutions,
    skipMutation,
    preserveContentLength,
    signal,
  } = opts

  if (
    (filterRequest || mutateHeaders || getBodySubstitutions) &&
    refuseEchoMethod(req, res)
  ) {
    return null
  }

  let body: Readable = req
  let decision: RequestDecision | undefined
  if (filterRequest) {
    const out = await decideAndRespond(
      filterRequest,
      req,
      res,
      absUrl,
      signal,
      {
        canSetHeaders,
      },
    )
    if (out === null) return null
    body = out.body
    decision = out.decision
  }
  if (res.destroyed || res.closed || req.socket.destroyed) {
    if (body !== req) body.destroy()
    return null
  }

  const fwdHeaders = {
    ...stripHopByHop(req.headers),
    host: hostHeader,
  }
  applyHeaderEdits(fwdHeaders, decision)
  if (!skipMutation) {
    mutateHeaders?.(fwdHeaders, dest)
  }

  const bodyTransform = skipMutation
    ? undefined
    : prepareBodySubstitution(getBodySubstitutions, req, fwdHeaders, dest, {
        preserveContentLength,
      })
  let outboundBody: Readable = body
  if (bodyTransform) {
    // Guard error events immediately so a client reset during async upstream
    // setup cannot emit an unhandled 'error' and crash the host.
    bodyTransform.on('error', () => {})
    body.on('error', err => bodyTransform.destroy(err))
    outboundBody = body.pipe(bodyTransform)
  }

  return { decision, fwdHeaders, outboundBody }
}
