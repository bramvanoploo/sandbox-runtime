/**
 * Request-level filter hook and HTTP proxy request/response hardening helpers.
 *
 * Library consumers supply a `filterRequest` callback via
 * `network.filterRequest`. It receives the parsed HTTP request (web-standard
 * `Request`) and returns a decision. Applies to plain HTTP through the proxy
 * and, when `tlsTerminate` is configured, to terminated HTTPS.
 */

import type {
  IncomingHttpHeaders,
  IncomingMessage,
  ServerResponse,
} from 'node:http'
import { isIP } from 'node:net'
import { Readable } from 'node:stream'
import { logForDebugging } from '../utils/debug.js'
import { stripHopByHop } from './parent-proxy.js'
import { isResolvedAddressDenied } from './resolved-address-guard.js'
import type { CredentialTarget } from './credential-sentinel.js'

export type AmbiguousRequestTargetMode = 'refuse' | 'asSpelled' | 'normalize'

export type RequestDecision = {
  action: 'allow' | 'deny'
  /**
   * Human-readable reason. For denials this is surfaced to the sandboxed
   * client in the response body so the agent can tell a policy block from a
   * network failure.
   */
  reason?: string
  /** Optional HTTP status code for denials (400-599; defaults to 403). */
  status?: number
  /** Optional reason code for the denial marker header. */
  mark?: string
  /** Headers to set on the forwarded request (allow decisions only). */
  setHeaders?: Array<[string, string]>
  /** Header names to remove from the forwarded request (allow decisions only). */
  removeHeaders?: string[]
  /** Optional response observer invoked once upstream response headers arrive. */
  onResponse?: (
    status: number,
    headers: IncomingHttpHeaders,
  ) => void | Promise<void>
}

/**
 * Called once per HTTP request that the proxy parses.
 *
 * - `request` is a web-standard `Request`: method, URL, headers, and a lazy
 *   `request.body` stream (one branch of a tee — reading it does not consume
 *   the bytes that get forwarded upstream). `request.signal` aborts when the
 *   client disconnects.
 * - **Throwing or rejecting denies the request.** This is the failure
 *   contract for a security boundary: a buggy policy fails closed.
 */
export type FilterRequestCallback = (
  request: Request,
) => Promise<RequestDecision>

/**
 * Mutate the headers that will be sent upstream, in place.
 *
 * Runs after the allow/deny decision and hop-by-hop stripping, immediately
 * before the upstream request is built. `target` carries the canonical
 * destination host (the CONNECT target on the TLS-terminated path, or the
 * absolute-URI host on the plain-HTTP path) — never the client-supplied
 * Host header, which is spoofable.
 */
export type MutateForwardedHeaders = (
  headers: IncomingHttpHeaders,
  target: CredentialTarget,
) => void

export const BODYLESS_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])
const FETCH_BODYLESS_METHODS = new Set(['GET', 'HEAD'])
/** Methods whose response echoes the request; never forwarded through filterRequest. */
const ECHO_METHODS = new Set(['TRACE', 'TRACK'])

export const DEFAULT_DENY_TAG = 'blocked-by-sandbox-runtime'
const HEADER_NAME_RE = /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/
const PLAINTEXT_HEADER_SET_REASON =
  'the allow decision sets headers, and headers are not set on plain-HTTP ' +
  'requests unless network.allowPlaintextHeaderSet is enabled; nothing was forwarded'

function hasRequestBodyHeaders(req: IncomingMessage): boolean {
  const cl = req.headers['content-length']
  if (cl !== undefined) {
    const n = Number(cl)
    if (!Number.isFinite(n) || n > 0) return true
  }
  return req.headers['transfer-encoding'] !== undefined
}

function isValidHeaderValue(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i)
    if ((code < 0x20 && code !== 0x09) || code === 0x7f || code > 0xff) {
      return false
    }
  }
  return true
}

function malformedDecisionReason(decision: unknown): string | undefined {
  if (typeof decision !== 'object' || decision === null) return 'not an object'
  const d = decision as Record<string, unknown>
  if (d.action !== 'allow' && d.action !== 'deny') return 'unknown action'
  if (d.reason !== undefined && typeof d.reason !== 'string') {
    return 'reason is not a string'
  }
  if (d.status !== undefined && typeof d.status !== 'number') {
    return 'status is not a number'
  }
  if (
    d.mark !== undefined &&
    (typeof d.mark !== 'string' || !HEADER_NAME_RE.test(d.mark))
  ) {
    return 'mark is not a reason code'
  }
  if (d.action === 'deny') return undefined
  if (d.onResponse !== undefined && typeof d.onResponse !== 'function') {
    return 'onResponse is not a function'
  }
  const removals = d.removeHeaders
  if (removals !== undefined) {
    if (!Array.isArray(removals)) return 'removeHeaders is not an array'
    for (const name of removals) {
      if (typeof name !== 'string' || !HEADER_NAME_RE.test(name)) {
        return 'removeHeaders holds an invalid header name'
      }
    }
  }
  const sets = d.setHeaders
  if (sets !== undefined) {
    if (!Array.isArray(sets)) return 'setHeaders is not an array'
    for (const entry of sets) {
      if (!Array.isArray(entry) || entry.length !== 2) {
        return 'setHeaders holds an entry that is not a [name, value] pair'
      }
      const [name, value] = entry as [unknown, unknown]
      if (typeof name !== 'string' || !HEADER_NAME_RE.test(name)) {
        return 'setHeaders holds an invalid header name'
      }
      if (typeof value !== 'string' || !isValidHeaderValue(value)) {
        return 'setHeaders holds an invalid header value'
      }
    }
  }
  return undefined
}

export interface DecideResult {
  body: Readable
  decision: RequestDecision
}

/**
 * Refuse TRACE/TRACK with 405 so upstream servers cannot echo proxy-injected
 * headers or credentials back to the sandbox. Returns true when refused.
 */
export function refuseEchoMethod(
  req: IncomingMessage,
  res: ServerResponse,
): boolean {
  const method = (req.method ?? 'GET').toUpperCase()
  if (!ECHO_METHODS.has(method)) return false
  respondDenied(
    res,
    `the ${method} method is not forwarded`,
    'method_refused',
    405,
    req,
  )
  req.resume()
  return true
}

/**
 * Forward an upstream response to the client: strip hop-by-hop and configured
 * response headers, notify `decision.onResponse`, write head, and pipe body.
 */
export function forwardUpstreamResponse(
  upRes: IncomingMessage,
  res: ServerResponse,
  decision: RequestDecision | undefined,
  stripResponseHeaders: readonly string[] | undefined,
): void {
  upRes.on('error', () => res.destroy())
  if (res.destroyed || res.headersSent) {
    upRes.destroy()
    return
  }
  const statusCode = upRes.statusCode ?? 502
  const outHeaders = stripHopByHop(upRes.headers)
  if (stripResponseHeaders) {
    removeHeadersFolded(outHeaders, stripResponseHeaders)
  }
  notifyResponse(decision, statusCode, outHeaders)
  res.writeHead(statusCode, outHeaders)
  upRes.pipe(res)
}

/**
 * Build a `Request`, run the callback, and if denied write the denial response
 * and return `null`. On allow, returns `{ body, decision }` where `body` is the
 * stream the caller must pipe upstream.
 */
export async function decideAndRespond(
  filterRequest: FilterRequestCallback,
  req: IncomingMessage,
  res: ServerResponse,
  url: string,
  signal: AbortSignal,
  options?: { canSetHeaders?: boolean },
): Promise<DecideResult | null> {
  if (refuseEchoMethod(req, res)) return null
  const method = (req.method ?? 'GET').toUpperCase()

  let forCallback: ReadableStream<Uint8Array> | undefined
  let forUpstream: Readable = req
  if (FETCH_BODYLESS_METHODS.has(method)) {
    // Web Fetch forbids attaching a body to GET/HEAD; reject requests that
    // smuggle a body on these methods rather than forwarding it uninspected.
    if (hasRequestBodyHeaders(req)) {
      if (!res.headersSent) {
        res.writeHead(400, {
          'Content-Type': 'text/plain',
          Connection: 'close',
        })
        res.end('Bad Request: body not allowed on ' + method + '\n')
      } else {
        res.destroy()
      }
      req.resume()
      return null
    }
    forUpstream = Readable.from([])
  } else {
    const web = Readable.toWeb(req) as ReadableStream<Uint8Array>
    const [a, b] = web.tee()
    forCallback = a
    forUpstream = Readable.fromWeb(b)
    // Prevent client RST/abort during async filterRequest from triggering
    // an unhandled 'error' event before the caller pipes forUpstream.
    forUpstream.on('error', () => {})
  }

  let webReq: Request
  try {
    webReq = new Request(url, {
      method: req.method,
      headers: incomingHeaders(req),
      signal,
      ...(forCallback ? { body: forCallback, duplex: 'half' as const } : {}),
    })
  } catch (err) {
    // Malformed URL/headers from the client — deny rather than crash.
    deny(
      res,
      {
        action: 'deny',
        reason: `malformed request: ${(err as Error).message}`,
      },
      req,
    )
    void forCallback?.cancel().catch(() => {})
    forUpstream.destroy()
    return null
  }

  let decision: RequestDecision
  try {
    decision = await filterRequest(webReq)
  } catch (err) {
    decision = {
      action: 'deny',
      reason: `filterRequest threw: ${(err as Error).message}`,
    }
  }

  const malformed = malformedDecisionReason(decision)
  if (malformed !== undefined) {
    decision = {
      action: 'deny',
      reason: `malformed filterRequest decision: ${malformed}`,
    }
  }

  const canSetHeaders = options?.canSetHeaders ?? true
  if (
    !canSetHeaders &&
    decision.action === 'allow' &&
    (decision.setHeaders?.length ?? 0) > 0
  ) {
    decision = {
      action: 'deny',
      reason: PLAINTEXT_HEADER_SET_REASON,
      mark: 'plaintext_header_set',
    }
  }

  // Cancel the callback's tee branch whenever it is not locked — including
  // when the callback only read a prefix and released its reader — so tee()
  // does not buffer an entire large upload in memory.
  if (forCallback && !forCallback.locked) {
    void forCallback.cancel().catch(() => {})
  }

  if (decision.action === 'allow') {
    logForDebugging(`[request-filter] allow ${req.method} ${url}`)
    return { body: forUpstream, decision }
  }

  deny(res, decision, req)
  forUpstream.destroy()
  return null
}

function deny(
  res: ServerResponse,
  decision: RequestDecision,
  req: IncomingMessage,
): void {
  const reason = decision.reason ?? 'denied by filterRequest'
  const s = decision.status
  const status =
    s !== undefined && Number.isInteger(s) && s >= 400 && s <= 599 ? s : 403
  respondDenied(res, reason, decision.mark ?? DEFAULT_DENY_TAG, status, req)
}

/**
 * Write a standard policy-denial response (default 403) with `X-Proxy-Error`.
 *
 * When the client accepts HTML (browsers), the same denial is rendered as a
 * self-contained "Blocked by Sandbox" page instead of a bare text/plain line.
 * Pass `req` to enable that negotiation; omit it (the TLS-terminated path) to
 * keep the plain response.
 */
export function respondDenied(
  res: ServerResponse,
  reason: string,
  tag = DEFAULT_DENY_TAG,
  status = 403,
  req?: IncomingMessage,
): void {
  logForDebugging(`[request-filter] deny: ${reason}`)
  if (res.headersSent || res.destroyed) {
    res.destroy()
    return
  }
  const wantsHtml =
    req !== undefined &&
    (req.headers.accept ?? '').toLowerCase().includes('text/html')
  res.writeHead(status, {
    'Content-Type': wantsHtml ? 'text/html; charset=utf-8' : 'text/plain',
    'X-Proxy-Error': tag,
  })
  res.end(wantsHtml ? blockedHtmlPage(req, tag, reason) : reason + '\n')
}

const HTML_ESCAPES: Record<string, string> = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
}

/** Escape untrusted text (host, denial reason) before interpolating into HTML. */
function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, c => HTML_ESCAPES[c]!)
}

/** Self-contained "Blocked by Sandbox" page for HTML clients. */
function blockedHtmlPage(
  req: IncomingMessage,
  tag: string,
  reason: string,
): string {
  const target = req.headers.host ?? req.url ?? ''
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Blocked by Sandbox</title>
<style>
  body { margin: 0; min-height: 100vh; display: grid; place-items: center;
         background: #0b0d12; color: #e6e8ee;
         font: 16px/1.55 system-ui, sans-serif; }
  .card { max-width: 32rem; margin: 1.5rem; padding: 2rem; text-align: center;
          border: 1px solid #232733; border-radius: 12px; background: #12151d; }
  .shield { font-size: 2.5rem; animation: pulse 2s ease-in-out infinite; }
  @keyframes pulse { 0%, 100% { opacity: .6; } 50% { opacity: 1; } }
  h1 { margin: .5rem 0; font-size: 1.4rem; }
  code { padding: .15rem .4rem; border-radius: 6px; background: #1c212c; }
  .reason { color: #fca5a5; }
  .muted { color: #9aa3b2; }
</style>
</head>
<body>
<main class="card">
  <div class="shield" aria-hidden="true">&#128683;</div>
  <h1>Blocked by Sandbox</h1>
  <p>The sandbox network policy denied this request.</p>
  <p><code>${escapeHtml(target)}</code></p>
  <p class="reason">${escapeHtml(reason)}</p>
  <p class="muted"><code>${escapeHtml(tag)}</code></p>
</main>
</body>
</html>
`
}

/**
 * Answer a failed upstream leg: a resolved-address refusal is a policy
 * denial (403); anything else is a 502, or destroy once headers are sent.
 */
export function respondUpstreamError(
  res: ServerResponse,
  err: unknown,
  req?: IncomingMessage,
): void {
  if (isResolvedAddressDenied(err)) {
    respondDenied(res, err.message, 'address_not_allowed', 403, req)
  } else if (!res.headersSent) {
    res.writeHead(502, { 'Content-Type': 'text/plain' })
    res.end('Bad Gateway')
  } else {
    res.destroy()
  }
}

/**
 * Normalize a request-target into origin form (resolving dot segments, `%2e`,
 * and leading duplicate slashes). Accepts origin form, absolute http(s) URI,
 * or `*` for OPTIONS.
 */
export function normalizeRequestTarget(
  raw: string,
  method?: string,
): string | undefined {
  if (raw === '*') return method?.toUpperCase() === 'OPTIONS' ? raw : undefined
  let url: URL
  try {
    url = new URL(raw.startsWith('/') ? `http://origin.invalid${raw}` : raw)
  } catch {
    return undefined
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return undefined
  return `${url.pathname.replace(/^\/{2,}/, '/')}${url.search}`
}

const MALFORMED_TARGET = 'malformed request-target'
const AMBIGUOUS_TARGET =
  'ambiguous request-target: as spelled and normalized it names different ' +
  'paths (a dot segment, leading slashes or "\\"); nothing was forwarded ' +
  '(network.ambiguousRequestTarget in the sandbox\'s configuration is "refuse")'

const percentEncoded = (text: string): string =>
  Buffer.from(text).toString('hex').toUpperCase().replace(/../g, '%$&')

export interface ReadRequestTargetResult {
  spelled?: string
  normalized?: string
  ambiguous?: boolean
  forwarded?: string
  refusal?: string
}

/**
 * Parse and classify a request-target according to `mode`:
 * - `'refuse'`: refuse targets whose spelled and normalized forms diverge
 *   (dot segments, leading `//`, backslashes)
 * - `'asSpelled'`: forward the origin-form spelling verbatim
 * - `'normalize'`: forward the URL-normalized path
 */
export function readRequestTarget(
  raw: string,
  method: string | undefined,
  mode: AmbiguousRequestTargetMode,
): ReadRequestTargetResult {
  const target = raw.replace(/#.*/s, '')
  // eslint-disable-next-line no-control-regex
  const ascii = target.replace(/[^\0-\x7f]+/g, percentEncoded)
  const normalized = normalizeRequestTarget(ascii, method)
  let spelled = ascii.replace(/^https?:\/\/[^/?#\\]+/i, '')
  if (spelled === '' || spelled.startsWith('?')) spelled = '/' + spelled
  if (normalized === undefined || !/^(?:\*|\/[!-~]*)$/.test(spelled)) {
    return { refusal: MALFORMED_TARGET }
  }
  if (/[\ufffd\ud800-\udfff]/u.test(target)) {
    return {
      spelled,
      refusal: `${MALFORMED_TARGET}: it holds bytes that are not UTF-8, or U+FFFD`,
    }
  }
  const [a, b] = [spelled, normalized].map(t =>
    t.replace(/["'<>^`{}]/g, percentEncoded),
  )
  const ambiguous = a !== b && a !== b + '?'
  const forwarded =
    mode === 'normalize'
      ? normalized
      : mode === 'asSpelled' || !ambiguous
        ? spelled
        : undefined
  return {
    spelled,
    normalized,
    ambiguous,
    forwarded,
    refusal: forwarded === undefined ? AMBIGUOUS_TARGET : undefined,
  }
}

export function respondRefusedTarget(
  res: ServerResponse,
  refusal = MALFORMED_TARGET,
  mark?: string,
): string {
  logForDebugging(`[proxy] ${refusal}`, { level: 'warn' })
  respondDenied(
    res,
    refusal,
    mark ??
      (refusal === AMBIGUOUS_TARGET
        ? 'ambiguous-request-target'
        : DEFAULT_DENY_TAG),
    400,
  )
  return refusal
}

/**
 * Fold a header name for comparison: lowercase with `_` and `.` mapped to `-`.
 */
export function foldHeaderName(name: string): string {
  return name.toLowerCase().replace(/[_.]/g, '-')
}

const UNSETTABLE_HEADERS = new Set([
  'host',
  'connection',
  'keep-alive',
  'proxy-connection',
  'transfer-encoding',
  'te',
  'trailer',
  'upgrade',
  'content-length',
])

/** Remove every header whose folded name is in `names`, in place. */
export function removeHeadersFolded(
  headers: IncomingHttpHeaders,
  names: readonly string[],
): void {
  const drop = new Set<string>()
  for (const n of names) drop.add(foldHeaderName(n))
  if (drop.size === 0) return
  for (const k of Object.keys(headers)) {
    if (drop.has(foldHeaderName(k))) delete headers[k]
  }
}

/**
 * Apply an allow decision's `removeHeaders` and `setHeaders` in place.
 * Framing headers are never removed or overwritten.
 */
export function applyHeaderEdits(
  headers: IncomingHttpHeaders,
  decision: RequestDecision | undefined,
): void {
  if (!decision || decision.action !== 'allow') return
  const sets = new Map<string, { name: string; values: string[] }>()
  for (const [name, value] of decision.setHeaders ?? []) {
    const folded = foldHeaderName(name)
    if (UNSETTABLE_HEADERS.has(folded)) continue
    const entry = sets.get(folded) ?? { name: name.toLowerCase(), values: [] }
    if (!/[\r\n\0]/.test(value)) entry.values.push(value)
    sets.set(folded, entry)
  }
  const removals = (decision.removeHeaders ?? []).filter(
    n => !UNSETTABLE_HEADERS.has(foldHeaderName(n)),
  )
  removeHeadersFolded(headers, [...removals, ...sets.keys()])
  for (const { name, values } of sets.values()) {
    if (values.length > 0) {
      headers[name] = values.length === 1 ? values[0] : values
    }
  }
}

function logResponseFailure(err: unknown): void {
  logForDebugging(
    `[request-filter] onResponse failed: ${err instanceof Error ? err.message : String(err)}`,
    { level: 'error' },
  )
}

/** Call an allow decision's `onResponse`, containing any errors/rejections. */
export function notifyResponse(
  decision: RequestDecision | undefined,
  status: number,
  headers: IncomingHttpHeaders,
): void {
  if (!decision?.onResponse) return
  const copy: IncomingHttpHeaders = {}
  for (const [name, value] of Object.entries(headers)) {
    copy[name] = Array.isArray(value) ? [...value] : value
  }
  try {
    const returned = decision.onResponse(status, copy)
    if (
      typeof returned === 'object' &&
      returned !== null &&
      typeof (returned as Promise<unknown>).then === 'function'
    ) {
      void (returned as Promise<unknown>).then(undefined, logResponseFailure)
    }
  } catch (err) {
    logResponseFailure(err)
  }
}

/** Extract all Host header values from `req.rawHeaders`. */
export function hostHeaderValues(rawHeaders: readonly string[]): string[] {
  const out: string[] = []
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    if (rawHeaders[i]!.toLowerCase() === 'host') {
      out.push(rawHeaders[i + 1]!)
    }
  }
  return out
}

function hostAndPort(h: string): { host: string; port: string } | undefined {
  let host = h
  let rest = ''
  if (h.startsWith('[')) {
    const end = h.indexOf(']')
    if (end < 0) return undefined
    host = h.slice(1, end)
    rest = h.slice(end + 1)
    if (isIP(host) !== 6) return undefined
  } else {
    const i = h.indexOf(':')
    if (i >= 0) {
      host = h.slice(0, i)
      rest = h.slice(i)
    }
    if (/[[\]]/.test(host)) return undefined
  }
  if (rest === '') return { host, port: '' }
  const port = rest.slice(1)
  if (rest[0] !== ':' || port === '' || /[[\]:]/.test(port)) return undefined
  return { host, port }
}

function namesTarget(
  authority: string,
  want: string,
  target: { port: number; defaultPort: number },
): boolean {
  const parsed = hostAndPort(authority)
  if (parsed === undefined || parsed.host.toLowerCase() !== want) return false
  return parsed.port === ''
    ? target.port === target.defaultPort
    : parsed.port === String(target.port)
}

/**
 * Return a reason string when a request's Host header, TLS SNI, or
 * absolute-form authority disagrees with the allowed target `(hostname, port)`.
 */
export function hostMismatch(
  hostHeaders: readonly string[],
  serverName: string | undefined,
  target: { hostname: string; port: number; defaultPort: number },
  requestTargetAuthority?: string,
): string | undefined {
  const want = target.hostname.toLowerCase()
  if (serverName !== undefined && serverName.toLowerCase() !== want) {
    return 'TLS server name does not match the request target'
  }
  if (
    requestTargetAuthority !== undefined &&
    !namesTarget(requestTargetAuthority, want, target)
  ) {
    return 'request-target authority does not match the request target'
  }
  if (hostHeaders.length === 0) return undefined
  if (hostHeaders.length > 1) return 'more than one Host header'
  if (!namesTarget(hostHeaders[0]!, want, target)) {
    return 'Host header does not match the request target'
  }
  return undefined
}

function incomingHeaders(req: IncomingMessage): Headers {
  const h = new Headers()
  for (const [k, v] of Object.entries(req.headers)) {
    if (v === undefined) continue
    if (Array.isArray(v)) {
      for (const vv of v) h.append(k, vv)
    } else {
      h.append(k, v)
    }
  }
  return h
}
