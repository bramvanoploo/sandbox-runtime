/**
 * In-process TLS termination for HTTPS traffic through the forward proxy.
 *
 * When a MitmCA is configured, the forward proxy hands CONNECT requests here
 * instead of opening an opaque byte tunnel. We terminate the client's TLS
 * with a per-host leaf cert (see mitm-leaf.ts), parse the decrypted stream
 * as HTTP/1.1, and re-issue each request upstream over a real TLS
 * connection. The optional `filterRequest` callback runs on each parsed
 * request before it is forwarded.
 */

import {
  createServer as createHttpsServer,
  request as httpsRequest,
  Agent as HttpsAgent,
} from 'node:https'
import {
  request as httpRequest,
  Agent,
  type IncomingMessage,
  type ServerResponse,
} from 'node:http'
import { connect, isIP, type LookupFunction, type Socket } from 'node:net'
import { connect as tlsConnect } from 'node:tls'
import { unlink } from 'node:fs'
import type { Duplex, Readable } from 'node:stream'
import { logForDebugging } from '../utils/debug.js'
import type { MitmCA } from './mitm-ca.js'
import {
  decideAndRespond,
  type FilterRequestCallback,
  type MutateForwardedHeaders,
} from './request-filter.js'
import { mintLeafCert, secureContextFor } from './mitm-leaf.js'
import {
  connectViaParentProxy,
  resolveParentProxyUrl,
  stripHopByHop,
  type ResolvedParentProxy,
} from './parent-proxy.js'
import { createPrivateUnixSocketPath } from './sandbox-temp-dir.js'

/**
 * True if `buf` starts with a TLS Handshake record header.
 *
 * Three bytes: content type 0x16 (Handshake) + legacy_record_version
 * 0x03,0x00–0x03. RFC 8446 §5.1 froze the record-layer version (TLS 1.3+
 * negotiate via the supported_versions extension, the wire header stays
 * ≤0x0303), so this holds for current and future TLS. Same predicate as
 * mitmproxy `starts_like_tls_record`; nginx `ssl_preread` routes on byte 0
 * alone and HAProxy `req.ssl_hello_type` reads 9 bytes to also extract the
 * handshake type — 3 is the established middle ground for "is this TLS".
 *
 * Routing heuristic, not a security check: a non-TLS stream that happens to
 * start 16 03 0x is handed to the TLS server, which then rejects it properly.
 */
export function looksLikeClientHello(buf: Buffer): boolean {
  return (
    buf.length >= 3 && buf[0] === 0x16 && buf[1] === 0x03 && buf[2]! <= 0x03
  )
}

/**
 * Wait for the client's first post-CONNECT bytes and report whether they look
 * like a TLS ClientHello. The caller must already have written the
 * `200 Connection Established` line — clients don't send until they see it.
 *
 * Any bytes consumed here are returned in `.head` so the caller can forward
 * them to whichever downstream (terminate or opaque tunnel) it picks. The
 * socket is left paused so further bytes buffer until the downstream
 * `pipe()` resumes it.
 */
const PEEK_TIMEOUT_MS = 10_000

export function peekForClientHello(
  socket: Duplex,
  head: Buffer,
): Promise<{ isTLS: boolean; head: Buffer; ended: boolean }> {
  if (head.length >= 3) {
    return Promise.resolve({
      isTLS: looksLikeClientHello(head),
      head,
      ended: false,
    })
  }
  return new Promise(resolve => {
    let buf = head
    let settled = false
    const done = (ended = false) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      socket.pause()
      socket.removeListener('data', onData)
      socket.removeListener('end', onEnd)
      socket.removeListener('close', onEnd)
      resolve({ isTLS: looksLikeClientHello(buf), head: buf, ended })
    }
    const onEnd = () => done(true)
    const timer = setTimeout(() => done(false), PEEK_TIMEOUT_MS)
    timer.unref?.()
    const onData = (chunk: Buffer) => {
      // Pause synchronously so anything after this chunk buffers for the
      // downstream pipe() rather than being dropped in flowing mode.
      socket.pause()
      buf = buf.length ? Buffer.concat([buf, chunk]) : chunk
      if (buf.length >= 3) return done(false)
      socket.resume()
    }
    socket.on('data', onData)
    socket.once('end', onEnd)
    socket.once('close', onEnd)
  })
}

export type TerminateTarget = {
  hostname: string
  port: number
  /**
   * Additional trusted CA(s) for the proxy's outbound TLS leg. Unset → system
   * roots + NODE_EXTRA_CA_CERTS. Primarily a test seam (NODE_EXTRA_CA_CERTS
   * is read at process start, so tests can't set it from inside the suite).
   */
  upstreamCA?: string | Buffer | Array<string | Buffer>
  /** Optional parent HTTP(S) proxy to tunnel upstream TLS through. */
  parentProxy?: ResolvedParentProxy
  /** Optional custom DNS lookup (e.g. resolved-IP denylist enforcement). */
  lookup?: LookupFunction
}

/**
 * Terminate the client's TLS on `socket`, parse the decrypted HTTP/1.1
 * stream, and forward each request to `target` over a fresh upstream TLS
 * connection.
 *
 * Preconditions: the caller has already validated `target` against the
 * domain allowlist; this function does not re-check it.
 *
 * Implementation: we stand up a short-lived https.Server on a unix socket
 * and pipe the client socket through it. The Node-idiomatic alternative —
 * feeding the raw socket to a non-listening server via
 * `emit('connection', socket)` — is not implemented by Bun's https.Server,
 * and SRT runs under both runtimes. A per-connection server lets the
 * request handler close over `target` (which carries the originally-
 * requested host:port) without socket-keyed lookups.
 */
export function terminateAndForward(
  ca: MitmCA,
  filterRequest: FilterRequestCallback | undefined,
  mutateHeaders: MutateForwardedHeaders | undefined,
  socket: Duplex,
  head: Buffer,
  target: TerminateTarget,
): void {
  // ALPN advertises HTTP/1.1 only — terminating HTTP/2 would require a frame
  // parser; clients negotiate down. Always pin to target.hostname (ignoring
  // arbitrary client SNI) so a sandboxed process cannot mint certs for
  // unallowed domains or exhaust host memory via random SNI names.
  const baseLeaf = mintLeafCert(ca, target.hostname)
  const inner = createHttpsServer({
    ALPNProtocols: ['http/1.1'],
    cert: baseLeaf.certPem,
    key: baseLeaf.keyPem,
    SNICallback: (_servername, cb) => {
      try {
        cb(null, secureContextFor(ca, target.hostname))
      } catch (err) {
        cb(err as Error)
      }
    },
  })

  // Keep-alive agent scoped to this tunnel: sequential requests through one
  // CONNECT tunnel reuse a single upstream socket instead of paying a fresh
  // TCP+TLS handshake per request. Destroyed when the client socket closes so
  // idle sockets never outlive the tunnel. The parent-proxy path keeps fresh
  // sockets per request (each needs its own CONNECT through the parent).
  const upstreamAgent = new HttpsAgent({ keepAlive: true })
  socket.once('close', () => upstreamAgent.destroy())

  inner.on('request', (req, res) => {
    void forwardUpstream(
      filterRequest,
      mutateHeaders,
      req,
      res,
      target,
      upstreamAgent,
    ).catch(err => {
      logForDebugging(
        `[tls-terminate] unexpected forward error: ${(err as Error).message}`,
        { level: 'error' },
      )
      if (!res.headersSent) {
        res.writeHead(500, { 'Content-Type': 'text/plain' })
        res.end('Internal Server Error')
      } else {
        res.destroy()
      }
    })
  })
  inner.on('tlsClientError', (err, sock) => {
    logForDebugging(
      `[tls-terminate] client TLS error for ${target.hostname}: ${err.message}`,
      { level: 'error' },
    )
    sock.destroy()
  })
  inner.on('upgrade', (_req, sock) => {
    // WebSocket / non-HTTP over TLS — out of scope for now. Answer with a
    // real HTTP status instead of an opaque reset so the client fails with
    // a legible reason; excludeDomains is the documented way to tunnel
    // such hosts opaquely.
    sock.write(
      'HTTP/1.1 426 Upgrade Required\r\n' +
        'Connection: close\r\n' +
        'Content-Length: 0\r\n' +
        '\r\n',
    )
    sock.end()
    logForDebugging('[tls-terminate] upgrade request refused', {
      level: 'warn',
    })
  })

  const sockPath = createPrivateUnixSocketPath('tt')
  let cleaned = false
  const cleanup = () => {
    if (cleaned) return
    cleaned = true
    inner.close()
    unlink(sockPath, () => {})
  }
  socket.once('close', cleanup)
  inner.on('error', err => {
    logForDebugging(
      `[tls-terminate] inner server listen failed: ${err.message}`,
      { level: 'error' },
    )
    socket.destroy()
    cleanup()
  })
  inner.listen(sockPath, () => {
    if (socket.destroyed) {
      cleanup()
      return
    }
    const loop = connect({ path: sockPath })
    loop.on('error', err => {
      logForDebugging(`[tls-terminate] inner loopback failed: ${err.message}`, {
        level: 'error',
      })
      socket.destroy()
      cleanup()
    })
    loop.once('connect', () => {
      // Single-use listener: close & unlink immediately once the loopback
      // connection is established; active sockets continue until close.
      cleanup()
      // The caller wrote `200 Connection Established` before sniffing for the
      // ClientHello; `head` holds whatever the sniff consumed.
      if (head.length) loop.write(head)
      socket.pipe(loop)
      loop.pipe(socket)
    })
    socket.on('error', () => loop.destroy())
    socket.once('close', () => {
      loop.destroy()
      cleanup()
    })
    loop.once('close', () => {
      socket.destroy()
      cleanup()
    })
  })
  inner.unref()
}

/**
 * Per-request Agent that hands back a pre-built tunnel socket. `agent: false`
 * would silently disable createConnection (the one-off agent falls back to a
 * plain TCP connect to the default host); a fresh instance per request keeps
 * the no-pooling semantics agent:false was meant to provide.
 */
class TunnelAgent extends Agent {
  constructor(private readonly tunnel: Socket) {
    super()
  }
  override createConnection(): Socket {
    return this.tunnel
  }
}

const TLS_HANDSHAKE_TIMEOUT_MS = 30_000

async function forwardUpstream(
  filterRequest: FilterRequestCallback | undefined,
  mutateHeaders: MutateForwardedHeaders | undefined,
  req: IncomingMessage,
  res: ServerResponse,
  target: TerminateTarget,
  upstreamAgent: HttpsAgent,
): Promise<void> {
  const path = originFormPath(req.url)
  if (path === null) {
    res.writeHead(400, { 'Content-Type': 'text/plain' })
    res.end('Bad Request')
    return
  }
  const hostBracketed =
    isIP(target.hostname) === 6 ? `[${target.hostname}]` : target.hostname
  const host =
    target.port === 443 ? hostBracketed : `${hostBracketed}:${target.port}`

  const reqAc = new AbortController()
  res.once('close', () => reqAc.abort())

  let body: Readable = req
  if (filterRequest) {
    // Always derive the URL from the verified CONNECT target so
    // filterRequest sees the actual upstream destination.
    const out = await decideAndRespond(
      filterRequest,
      req,
      res,
      `https://${host}${path}`,
      reqAc.signal,
    )
    if (out === null) return
    body = out
  }
  if (res.destroyed || res.closed) {
    if (body !== req) body.destroy()
    return
  }

  // Bun's https.request verifies the upstream cert against headers.host
  // verbatim (including ":port"), which never matches a SAN. Drop the host
  // header and let the runtime derive it from {host, port} — same wire value,
  // correct verification under both Node and Bun.
  const fwdHeaders = stripHopByHop(req.headers)
  delete fwdHeaders.host
  // Header mutation runs after the allow decision and before the outbound
  // request. The upstream TLS handshake completes before any HTTP bytes are
  // written, so mutated headers never reach an unverified server.
  mutateHeaders?.(fwdHeaders, target.hostname)

  const handleUpRes = (upRes: IncomingMessage) => {
    upRes.on('error', () => res.destroy())
    if (res.destroyed || res.headersSent) {
      upRes.destroy()
      return
    }
    res.writeHead(upRes.statusCode ?? 502, stripHopByHop(upRes.headers))
    upRes.pipe(res)
  }

  const parentUrl = resolveParentProxyUrl(target.parentProxy, target.hostname, {
    isHttps: true,
  })
  let upstream: ReturnType<typeof httpsRequest>
  if (parentUrl) {
    let tunnelSocket: Socket
    try {
      tunnelSocket = await connectViaParentProxy(
        parentUrl,
        target.hostname,
        target.port,
        reqAc.signal,
      )
    } catch (err) {
      logForDebugging(
        `[tls-terminate] parent proxy connect to ${target.hostname}:${target.port} failed: ${(err as Error).message}`,
        { level: 'error' },
      )
      if (!res.destroyed && !res.headersSent) {
        res.writeHead(502, { 'Content-Type': 'text/plain' })
        res.end('Bad Gateway')
      } else {
        res.destroy()
      }
      return
    }
    // Attach error listener immediately after resolve to avoid an unhandled
    // error event if the parent proxy RSTs before tlsConnect attaches.
    const swallowTunnelErr = () => {}
    tunnelSocket.on('error', swallowTunnelErr)
    if (res.destroyed || res.closed) {
      tunnelSocket.destroy()
      return
    }
    const tlsSocket = await new Promise<ReturnType<typeof tlsConnect>>(
      (resolve, reject) => {
        if (reqAc.signal.aborted) {
          tunnelSocket.destroy()
          reject(new Error('client closed before TLS handshake'))
          return
        }
        const ts = tlsConnect({
          socket: tunnelSocket,
          // Always pass host so checkServerIdentity verifies target.hostname
          // (not tunnelSocket.remoteAddress, which is the parent proxy IP)
          // even when servername is omitted for IP literals per RFC 6066.
          host: target.hostname,
          ...(isIP(target.hostname) ? {} : { servername: target.hostname }),
          ...(target.upstreamCA ? { ca: target.upstreamCA } : {}),
        })
        tunnelSocket.removeListener('error', swallowTunnelErr)
        let settled = false
        const cleanup = () => {
          clearTimeout(timer)
          reqAc.signal.removeEventListener('abort', onAbort)
          ts.removeListener('error', onErr)
          ts.removeListener('close', onClose)
          ts.removeListener('secureConnect', onSecure)
        }
        const fail = (err: Error) => {
          if (settled) return
          settled = true
          cleanup()
          ts.destroy()
          tunnelSocket.destroy()
          reject(err)
        }
        const onErr = (err: Error) => fail(err)
        const onClose = () =>
          fail(new Error('TLS socket closed during handshake'))
        const onAbort = () =>
          fail(new Error('client closed during TLS handshake'))
        const onSecure = () => {
          if (settled) return
          settled = true
          cleanup()
          resolve(ts)
        }
        const timer = setTimeout(
          () => fail(new Error('upstream TLS handshake timed out')),
          TLS_HANDSHAKE_TIMEOUT_MS,
        )
        timer.unref?.()
        reqAc.signal.addEventListener('abort', onAbort, { once: true })
        ts.once('error', onErr)
        ts.once('close', onClose)
        ts.once('secureConnect', onSecure)
      },
    ).catch(err => {
      logForDebugging(
        `[tls-terminate] upstream TLS over parent proxy failed: ${(err as Error).message}`,
        { level: 'error' },
      )
      if (!res.destroyed && !res.headersSent) {
        res.writeHead(502, { 'Content-Type': 'text/plain' })
        res.end('Bad Gateway')
      } else {
        res.destroy()
      }
      return null
    })
    if (!tlsSocket) return
    if (res.destroyed || res.closed) {
      tlsSocket.on('error', () => {})
      tlsSocket.destroy()
      return
    }
    const tunnel: Socket = tlsSocket
    fwdHeaders.host = host
    upstream = httpRequest(
      {
        path,
        method: req.method,
        headers: fwdHeaders,
        agent: new TunnelAgent(tunnel),
      },
      handleUpRes,
    )
  } else {
    upstream = httpsRequest(
      {
        host: target.hostname,
        port: target.port,
        path,
        method: req.method,
        headers: fwdHeaders,
        ...(isIP(target.hostname) ? {} : { servername: target.hostname }),
        ...(target.upstreamCA ? { ca: target.upstreamCA } : {}),
        ...(target.lookup ? { lookup: target.lookup } : {}),
        agent: upstreamAgent,
      },
      handleUpRes,
    )
  }

  upstream.on('error', err => {
    logForDebugging(
      `[tls-terminate] upstream ${target.hostname}:${target.port} failed: ${err.message}`,
      { level: 'error' },
    )
    if (!res.headersSent) {
      res.writeHead(502, { 'Content-Type': 'text/plain' })
      res.end('Bad Gateway')
    } else {
      res.destroy()
    }
  })

  body.on('error', () => upstream.destroy())
  res.on('close', () => {
    // Parent-proxy sockets are single-use (one CONNECT per request): always
    // tear down. On the keep-alive path a normally-completed response hands
    // its socket back to the tunnel's pool — destroy only when the client
    // went away mid-response.
    if (parentUrl || (!upstream.destroyed && !res.writableEnded)) {
      upstream.destroy()
    }
  })
  body.pipe(upstream)
}

function originFormPath(reqUrl: string | undefined): string | null {
  const raw = reqUrl ?? '/'
  if (raw.startsWith('/')) return raw
  if (raw === '*') return '/'
  try {
    const u = new URL(raw)
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null
    return `${u.pathname}${u.search}` || '/'
  } catch {
    return null
  }
}
