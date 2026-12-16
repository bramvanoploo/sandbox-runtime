/**
 * AWS Signature Version 4 protocol code for the TLS-terminating proxy.
 *
 * A masked AWS credential hands the sandboxed process a fake access key id
 * and secret, so any SigV4 signature the client computes is an HMAC over
 * the fake secret. The proxy therefore re-signs: keep the client's credential
 * scope, signed-header set, and x-amz-date, and recompute the signature with
 * the real secret over the request forwarded upstream.
 */
import { createHash, createHmac } from 'node:crypto'
import type { IncomingHttpHeaders } from 'node:http'

export const SIGV4_ALGORITHM = 'AWS4-HMAC-SHA256'
export const SIGV4A_ALGORITHM = 'AWS4-ECDSA-P256-SHA256'
export const UNSIGNED_PAYLOAD = 'UNSIGNED-PAYLOAD'

export type DetectedSigv4Kind =
  | 'header-sigv4'
  | 'streaming'
  | 'presigned'
  | 'sigv4a'

export interface DetectedSigv4 {
  kind: DetectedSigv4Kind
  accessKeyId: string
  /** True when detected from query-string parameters (including presigned SigV4A). */
  presigned?: boolean
}

export interface ParsedSigv4Authorization {
  accessKeyId: string
  date: string
  region: string
  service: string
  signedHeaders: string[]
  signature: string
}

export interface Sigv4Scope {
  date: string
  region: string
  service: string
}

export interface CanonicalRequestInput {
  method: string
  requestTarget: string
  headers: IncomingHttpHeaders
  hostHeader: string
  signedHeaders: readonly string[]
  payloadHash: string
  scope: Sigv4Scope
}

export interface SignSigv4Input extends CanonicalRequestInput {
  amzDate: string
  accessKeyId: string
  secretAccessKey: string
}

export interface SignedSigv4 {
  authorization: string
  signature: string
  canonicalRequest: string
  stringToSign: string
}

/** First value of a possibly-repeated header, or undefined. */
export function singleHeader(
  v: string | string[] | undefined,
): string | undefined {
  return Array.isArray(v) ? v[0] : v
}

function credentialAccessKeyId(auth: string): string | undefined {
  const m = /Credential=([^/,\s]+)\//.exec(auth)
  return m?.[1]
}

/**
 * Classify a request's SigV4 shape from headers and the request-target
 * only (no body inspection). Returns null when the request carries no
 * recognizable SigV4 signature.
 */
export function detectSigv4(
  headers: IncomingHttpHeaders,
  requestTarget: string,
): DetectedSigv4 | null {
  const auth = singleHeader(headers.authorization)
  if (auth !== undefined && auth.startsWith(SIGV4A_ALGORITHM)) {
    const akid = credentialAccessKeyId(auth)
    if (akid !== undefined) return { kind: 'sigv4a', accessKeyId: akid }
  } else if (auth !== undefined && auth.startsWith(SIGV4_ALGORITHM)) {
    const akid = credentialAccessKeyId(auth)
    if (akid !== undefined) {
      const contentSha = singleHeader(headers['x-amz-content-sha256'])
      const kind: DetectedSigv4Kind = contentSha?.startsWith('STREAMING-')
        ? 'streaming'
        : 'header-sigv4'
      return { kind, accessKeyId: akid }
    }
  }

  const q = requestTarget.indexOf('?')
  if (q === -1) return null
  const params = new URLSearchParams(requestTarget.slice(q + 1))
  const alg = params.get('X-Amz-Algorithm')
  if (alg !== SIGV4_ALGORITHM && alg !== SIGV4A_ALGORITHM) return null
  if (!params.has('X-Amz-Signature')) return null
  const credential = params.get('X-Amz-Credential')
  if (!credential) return null
  const akid = credential.split('/')[0]
  if (!akid) return null
  return alg === SIGV4A_ALGORITHM
    ? { kind: 'sigv4a', accessKeyId: akid, presigned: true }
    : { kind: 'presigned', accessKeyId: akid }
}

/**
 * Parse an `AWS4-HMAC-SHA256 Credential=..., SignedHeaders=..., Signature=...`
 * Authorization header value.
 */
export function parseSigv4Authorization(
  auth: string | undefined,
): ParsedSigv4Authorization | null {
  if (!auth || !auth.startsWith(SIGV4_ALGORITHM)) return null
  const cred = /Credential=([^,\s]+)/.exec(auth)?.[1]
  const signedHeaders = /SignedHeaders=([^,\s]+)/.exec(auth)?.[1]
  const signature = /Signature=([0-9a-fA-F]+)/.exec(auth)?.[1]
  if (!cred || !signedHeaders || !signature) return null
  const parts = cred.split('/')
  if (parts.length !== 5 || parts[4] !== 'aws4_request') return null
  const [accessKeyId, date, region, service] = parts
  if (!accessKeyId || !date || !region || !service) return null
  return {
    accessKeyId,
    date,
    region,
    service,
    signedHeaders: signedHeaders.split(';').map(h => h.toLowerCase()),
    signature,
  }
}

/** Strict RFC 3986 percent-encoding (also encodes `!'()*`). */
export function uriEncode(s: string): string {
  return encodeURIComponent(s).replace(
    /[!'()*]/g,
    c => '%' + c.charCodeAt(0).toString(16).toUpperCase(),
  )
}

/** Canonical URI per SigV4 (S3 preserves raw path; all others normalize & double-encode). */
export function canonicalUri(rawPath: string, service: string): string {
  if (rawPath === '') return '/'
  if (service === 's3') return rawPath
  const segments: string[] = []
  for (const seg of rawPath.split('/')) {
    if (seg === '' || seg === '.') continue
    if (seg === '..') segments.pop()
    else segments.push(seg)
  }
  const trailing = segments.length > 0 && rawPath.endsWith('/') ? '/' : ''
  const normalized = `/${segments.join('/')}${trailing}`
  return uriEncode(normalized).replace(/%2F/gi, '/')
}

function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s)
  } catch {
    return s
  }
}

/** Canonical query string per SigV4. */
export function canonicalQueryString(rawQuery: string): string {
  if (rawQuery === '') return ''
  const pairs: Array<[string, string]> = []
  for (const part of rawQuery.split('&')) {
    if (part === '') continue
    const eq = part.indexOf('=')
    const rawKey = eq === -1 ? part : part.slice(0, eq)
    const rawValue = eq === -1 ? '' : part.slice(eq + 1)
    pairs.push([uriEncode(safeDecode(rawKey)), uriEncode(safeDecode(rawValue))])
  }
  pairs.sort(([ak, av], [bk, bv]) =>
    ak < bk ? -1 : ak > bk ? 1 : av < bv ? -1 : av > bv ? 1 : 0,
  )
  return pairs.map(([k, v]) => `${k}=${v}`).join('&')
}

function trimall(value: string): string {
  return value.trim().replace(/[ \t]+/g, ' ')
}

/** Build the SigV4 canonical request. */
export function buildCanonicalRequest(input: CanonicalRequestInput): string {
  const q = input.requestTarget.indexOf('?')
  const rawPath =
    q === -1 ? input.requestTarget : input.requestTarget.slice(0, q)
  const rawQuery = q === -1 ? '' : input.requestTarget.slice(q + 1)
  const names = [...input.signedHeaders].map(h => h.toLowerCase()).sort()
  const headerLines: string[] = []
  for (const name of names) {
    const value = name === 'host' ? input.hostHeader : input.headers[name]
    if (value === undefined) {
      throw new Error(`signed header "${name}" is missing from the request`)
    }
    const canonical = Array.isArray(value)
      ? value.map(trimall).join(',')
      : trimall(String(value))
    headerLines.push(`${name}:${canonical}`)
  }
  return [
    input.method.toUpperCase(),
    canonicalUri(rawPath, input.scope.service),
    canonicalQueryString(rawQuery),
    headerLines.join('\n') + '\n',
    names.join(';'),
    input.payloadHash,
  ].join('\n')
}

export function sha256Hex(data: string | Buffer): string {
  return createHash('sha256').update(data).digest('hex')
}

function hmac(key: string | Buffer, data: string): Buffer {
  return createHmac('sha256', key).update(data, 'utf8').digest()
}

export function buildStringToSign(
  canonicalRequest: string,
  amzDate: string,
  scope: Sigv4Scope,
): string {
  return [
    SIGV4_ALGORITHM,
    amzDate,
    `${scope.date}/${scope.region}/${scope.service}/aws4_request`,
    sha256Hex(canonicalRequest),
  ].join('\n')
}

export function deriveSigningKey(
  secretAccessKey: string,
  scope: Sigv4Scope,
): Buffer {
  const kDate = hmac(`AWS4${secretAccessKey}`, scope.date)
  const kRegion = hmac(kDate, scope.region)
  const kService = hmac(kRegion, scope.service)
  return hmac(kService, 'aws4_request')
}

/** Sign a request with SigV4. */
export function signSigv4(input: SignSigv4Input): SignedSigv4 {
  const canonicalRequest = buildCanonicalRequest(input)
  const stringToSign = buildStringToSign(
    canonicalRequest,
    input.amzDate,
    input.scope,
  )
  const signature = createHmac(
    'sha256',
    deriveSigningKey(input.secretAccessKey, input.scope),
  )
    .update(stringToSign, 'utf8')
    .digest('hex')
  const names = [...input.signedHeaders].map(h => h.toLowerCase()).sort()
  const scopeStr = `${input.scope.date}/${input.scope.region}/${input.scope.service}/aws4_request`
  return {
    authorization:
      `${SIGV4_ALGORITHM} Credential=${input.accessKeyId}/${scopeStr}, ` +
      `SignedHeaders=${names.join(';')}, Signature=${signature}`,
    signature,
    canonicalRequest,
    stringToSign,
  }
}
