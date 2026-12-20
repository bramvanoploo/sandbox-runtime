/**
 * In-process TLS termination for HTTPS traffic through the forward proxy.
 *
 * When a MitmCA is configured, the forward proxy hands CONNECT requests here
 * instead of opening an opaque byte tunnel. We terminate the client's TLS
 * with a per-host leaf cert (see mitm-leaf.ts), parse the decrypted stream
 * as HTTP/1.1, and re-issue each request upstream over a real TLS
 * connection. The optional `filterRequest`, credential substitution, body
 * substitution, and AWS SigV4 re-signing hooks run on each parsed request
 * before it is forwarded.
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
import { connect as tlsConnect, type TLSSocket } from 'node:tls'
import { unlink } from 'node:fs'
import type { Duplex, Readable } from 'node:stream'
import { logForDebugging } from '../utils/debug.js'
import type { MitmCA } from './mitm-ca.js'
import {
  applyHeaderEdits,
  decideAndRespond,
  forwardUpstreamResponse,
  hostHeaderValues,
  hostMismatch,
  readRequestTarget,
  refuseEchoMethod,
  respondDenied,
  respondRefusedTarget,
  respondUpstreamError,
  type AmbiguousRequestTargetMode,
  type FilterRequestCallback,
  type MutateForwardedHeaders,
  type RequestDecision,
} from './request-filter.js'
import { mintLeafCert, secureContextFor } from './mitm-leaf.js'
import {
  connectViaParentProxy,
  resolveParentProxyUrl,
  stripHopByHop,
  type ResolvedParentProxy,
} from './parent-proxy.js'
import { createPrivateUnixSocketPath } from './sandbox-temp-dir.js'
import { sha256Hex, UNSIGNED_PAYLOAD } from './aws-sigv4.js'
import type { PlanSigv4 } from './credential-aws-pairs.js'
import {
  prepareBodySubstitution,
  type GetBodySubstitutions,
} from './body-substitution.js'
import { wireLookupToAllowed } from './resolved-address-guard.js'

/**
 * True if `buf` starts with a TLS Handshake record header.
 */
export function looksLikeClientHello(buf: Buffer): boolean {
  return (
    buf.length >= 3 && buf[0] === 0x16 && buf[1] === 0x03 && buf[2]! <= 0x03
  )
}

/**
 * Extract the SNI host_name (RFC 6066 extension 0x0000) directly from a TLS
 * ClientHello record buffer. Works identically under both Node and Bun
 * (regardless of whether the runtime invokes `SNICallback`).
 */
export function extractClientHelloSni(buf: Buffer): string | undefined {
  if (!looksLikeClientHello(buf) || buf.length < 43) return undefined
  const recordLen = buf.readUInt16BE(3)
  const recordEnd = Math.min(buf.length, 5 + recordLen)
  let offset = 5
  // Handshake type 0x01 = ClientHello, followed by 3-byte length
  if (offset + 4 > recordEnd || buf[offset] !== 0x01) return undefined
  offset += 4
  // client_version (2) + random (32)
  offset += 34
  if (offset + 1 > recordEnd) return undefined
  // session_id
  const sessionIdLen = buf[offset]!
  offset += 1 + sessionIdLen
  if (offset + 2 > recordEnd) return undefined
  // cipher_suites
  const cipherSuitesLen = buf.readUInt16BE(offset)
  offset += 2 + cipherSuitesLen
  if (offset + 1 > recordEnd) return undefined
  // compression_methods
  const compLen = buf[offset]!
  offset += 1 + compLen
  if (offset + 2 > recordEnd) return undefined
  // extensions
  const extTotalLen = buf.readUInt16BE(offset)
  offset += 2
  const extEnd = Math.min(recordEnd, offset + extTotalLen)
  while (offset + 4 <= extEnd) {
    const extType = buf.readUInt16BE(offset)
    const extLen = buf.readUInt16BE(offset + 2)
    offset += 4
    if (offset + extLen > extEnd) break
    if (extType === 0x0000 && extLen >= 5) {
      let sniOff = offset + 2 // skip server_name_list length
      const sniEnd = offset + extLen
      while (sniOff + 3 <= sniEnd) {
        const nameType = buf[sniOff]!
        const nameLen = buf.readUInt16BE(sniOff + 1)
        sniOff += 3
        if (sniOff + nameLen > sniEnd) break
        if (nameType === 0x00) {
          return buf.subarray(sniOff, sniOff + nameLen).toString('ascii')
        }
        sniOff += nameLen
      }
    }
    offset += extLen
  }
  return undefined
}

const DEFAULT_PEEK_TIMEOUT_MS = 10_000
const DEFAULT_TLS_HANDSHAKE_TIMEOUT_MS = 30_000
const MAX_CLIENT_HELLO_PEEK_BYTES = 16 * 1024
export const MAX_SIGV4_RESIGN_BODY_BYTES = 10 * 1024 * 1024 // 10 MiB

/** Upstream TLS sockets that have completed their initial handshake (for keep-alive reuse). */
const connectedUpstreamSockets = new WeakSet<Socket>()

function isPeekComplete(buf: Buffer): boolean {
  if (buf.length < 3) return false
  if (!looksLikeClientHello(buf)) return true
  if (buf.length < 5) return false
  const recordLen = buf.readUInt16BE(3)
  return buf.length >= Math.min(5 + recordLen, MAX_CLIENT_HELLO_PEEK_BYTES)
}

export function peekForClientHello(
  socket: Duplex,
  head: Buffer,
  timeoutMs = DEFAULT_PEEK_TIMEOUT_MS,
): Promise<{
  isTLS: boolean
  head: Buffer
  ended: boolean
  timedOut: boolean
}> {
  if (isPeekComplete(head)) {
    return Promise.resolve({
      isTLS: looksLikeClientHello(head),
      head,
      ended: false,
      timedOut: false,
    })
  }
  return new Promise(resolve => {
    let buf = head
    let settled = false
    const done = (ended = false, timedOut = false) => {
      if (settled) return
      settled = true
      clearTimeout(timer)
      socket.pause()
      socket.removeListener('data', onData)
      socket.removeListener('end', onEnd)
      socket.removeListener('close', onEnd)
      resolve({ isTLS: looksLikeClientHello(buf), head: buf, ended, timedOut })
    }
    const onEnd = () => done(true, false)
    const timer = setTimeout(() => done(false, true), timeoutMs)
    timer.unref?.()
    const onData = (chunk: Buffer) => {
      socket.pause()
      buf = buf.length ? Buffer.concat([buf, chunk]) : chunk
      if (isPeekComplete(buf)) return done(false, false)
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
  upstreamCA?: string | Buffer | Array<string | Buffer>
  /** Live getters so `updateConfig()` applies to open keep-alive tunnels. */
  getFilterRequest?: () => FilterRequestCallback | undefined
  getMutateHeaders?: () => MutateForwardedHeaders | undefined
  getParentProxy?: () => ResolvedParentProxy | undefined
  getLookup?: () => LookupFunction | undefined
  /** Timeout for client & upstream TLS handshakes (default 30_000ms). */
  getHandshakeTimeoutMs?: () => number | undefined
  /** Enforce that HTTP Host header and TLS SNI match the CONNECT target. */
  getRequireHostMatch?: () => boolean
  /** Policy for ambiguous request-targets (dot segments, `//`, `\`). */
  getAmbiguousRequestTarget?: () => AmbiguousRequestTargetMode | undefined
  /** Response headers to strip (folded name matching) before returning to client. */
  getStripResponseHeaders?: () => readonly string[] | undefined
  /** Streaming sentinel→real body substitution provider. */
  getBodySubstitutions?: () => GetBodySubstitutions | undefined
  /** AWS SigV4 re-signing planner for masked AWS credentials. */
  getPlanSigv4?: () => PlanSigv4 | undefined
  /** Maximum request body bytes buffered for SigV4 payload hashing. */
  maxSigv4BodyBytes?: number
  /** Invoked once when the terminated tunnel closes (for active tunnel accounting). */
  onClose?: () => void
  /** Optional callback invoked once the tunnel clears proxy checks and the resolved-address guard. */
  onAllowed?: () => void
}

export function terminateAndForward(
  ca: MitmCA,
  socket: Duplex,
  head: Buffer,
  target: TerminateTarget,
): void {
  const handshakeTimeoutMs =
    target.getHandshakeTimeoutMs?.() ?? DEFAULT_TLS_HANDSHAKE_TIMEOUT_MS
  let clientServerName: string | undefined = extractClientHelloSni(head)

  const baseLeaf = mintLeafCert(ca, target.hostname)
  const inner = createHttpsServer({
    ALPNProtocols: ['http/1.1'],
    cert: baseLeaf.certPem,
    key: baseLeaf.keyPem,
    handshakeTimeout: handshakeTimeoutMs,
    SNICallback: (servername, cb) => {
      if (servername) {
        clientServerName = servername
      }
      try {
        cb(null, secureContextFor(ca, target.hostname))
      } catch (err) {
        cb(err as Error)
      }
    },
  })

  // Enforce client TLS handshake timeout explicitly so stalled handshakes
  // terminate promptly even on runtimes that ignore https.Server.handshakeTimeout.
  let handshakeTimer: ReturnType<typeof setTimeout> | undefined = setTimeout(
    () => {
      handshakeTimer = undefined
      logForDebugging(
        `[tls-terminate] client TLS handshake timed out for ${target.hostname} after ${handshakeTimeoutMs}ms`,
        { level: 'warn' },
      )
      socket.destroy()
    },
    handshakeTimeoutMs,
  )
  handshakeTimer.unref?.()
  const clearHandshakeTimer = () => {
    if (handshakeTimer !== undefined) {
      clearTimeout(handshakeTimer)
      handshakeTimer = undefined
    }
  }
  inner.once('secureConnection', (tlsSock: TLSSocket) => {
    clearHandshakeTimer()
    if (!clientServerName && tlsSock.servername) {
      clientServerName = tlsSock.servername
    }
  })

  const upstreamAgent = new HttpsAgent({ keepAlive: true })
  let notifiedClose = false
  const notifyClosed = () => {
    if (notifiedClose) return
    notifiedClose = true
    clearHandshakeTimer()
    upstreamAgent.destroy()
    target.onClose?.()
  }
  socket.once('close', notifyClosed)

  inner.on('request', (req, res) => {
    clearHandshakeTimer()
    const effectiveSni =
      (clientServerName ?? (req.socket as TLSSocket).servername) || undefined
    void forwardUpstream(req, res, target, upstreamAgent, effectiveSni).catch(
      err => {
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
      },
    )
  })
  inner.on('tlsClientError', (err, sock) => {
    logForDebugging(
      `[tls-terminate] client TLS error for ${target.hostname}: ${err.message}`,
      { level: 'error' },
    )
    sock.destroy()
  })
  inner.on('upgrade', (_req, sock) => {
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
    notifyClosed()
  })
  inner.listen(sockPath, () => {
    if (socket.destroyed) {
      cleanup()
      notifyClosed()
      return
    }
    const loop = connect({ path: sockPath })
    loop.on('error', err => {
      logForDebugging(`[tls-terminate] inner loopback failed: ${err.message}`, {
        level: 'error',
      })
      socket.destroy()
      cleanup()
      notifyClosed()
    })
    loop.once('connect', () => {
      cleanup()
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
      notifyClosed()
    })
  })
  inner.unref()
}

class TunnelAgent extends Agent {
  constructor(private readonly tunnel: Socket) {
    super()
  }
  override createConnection(): Socket {
    return this.tunnel
  }
}

async function bufferStreamUpTo(
  stream: Readable,
  maxBytes: number,
): Promise<{ ok: true; data: Buffer } | { ok: false }> {
  const chunks: Buffer[] = []
  let total = 0
  for await (const chunk of stream) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk as string)
    total += buf.length
    if (total > maxBytes) {
      stream.destroy()
      return { ok: false }
    }
    chunks.push(buf)
  }
  return { ok: true, data: Buffer.concat(chunks, total) }
}

async function forwardUpstream(
  req: IncomingMessage,
  res: ServerResponse,
  target: TerminateTarget,
  upstreamAgent: HttpsAgent,
  clientServerName: string | undefined,
): Promise<void> {
  const filterRequest = target.getFilterRequest?.()
  const mutateHeaders = target.getMutateHeaders?.()
  const getBodySubstitutions = target.getBodySubstitutions?.()
  const planSigv4 = target.getPlanSigv4?.()
  const requireHostMatch = target.getRequireHostMatch?.() ?? false
  const ambiguousRequestTarget = target.getAmbiguousRequestTarget?.()
  const stripResponseHeaders = target.getStripResponseHeaders?.()
  const parentProxy = target.getParentProxy?.()
  const lookup = target.getLookup?.()
  const handshakeTimeoutMs =
    target.getHandshakeTimeoutMs?.() ?? DEFAULT_TLS_HANDSHAKE_TIMEOUT_MS

  let path: string
  let absAuthority: string | undefined
  const rawUrl = req.url ?? '/'
  if (/^https?:\/\//i.test(rawUrl)) {
    const m = /^https?:\/\/([^/?#\\]+)/i.exec(rawUrl)
    absAuthority = m?.[1]
  }

  if (ambiguousRequestTarget !== undefined) {
    const parsedTarget = readRequestTarget(
      rawUrl,
      req.method,
      ambiguousRequestTarget,
    )
    if (parsedTarget.forwarded === undefined) {
      respondRefusedTarget(res, parsedTarget.refusal)
      req.resume()
      return
    }
    path = parsedTarget.forwarded
  } else {
    const p = originFormPath(req.url)
    if (p === null) {
      res.writeHead(400, { 'Content-Type': 'text/plain' })
      res.end('Bad Request')
      return
    }
    path = p
  }

  if (requireHostMatch) {
    const mismatch = hostMismatch(
      hostHeaderValues(req.rawHeaders),
      clientServerName,
      { hostname: target.hostname, port: target.port, defaultPort: 443 },
      absAuthority,
    )
    if (mismatch !== undefined) {
      respondDenied(res, mismatch, 'host-mismatch', 403)
      req.resume()
      return
    }
  }

  if (
    (filterRequest || mutateHeaders || planSigv4 || getBodySubstitutions) &&
    refuseEchoMethod(req, res)
  ) {
    return
  }

  const hostBracketed =
    isIP(target.hostname) === 6 ? `[${target.hostname}]` : target.hostname
  const host =
    target.port === 443 ? hostBracketed : `${hostBracketed}:${target.port}`

  const reqAc = new AbortController()
  res.once('close', () => reqAc.abort())

  let body: Readable = req
  let decision: RequestDecision | undefined
  if (filterRequest) {
    const urlPath = path === '*' ? '/' : path
    const out = await decideAndRespond(
      filterRequest,
      req,
      res,
      `https://${host}${urlPath}`,
      reqAc.signal,
      { canSetHeaders: true },
    )
    if (out === null) return
    body = out.body
    decision = out.decision
  }
  if (res.destroyed || res.closed) {
    if (body !== req) body.destroy()
    return
  }

  const fwdHeaders = stripHopByHop(req.headers)
  delete fwdHeaders.host
  applyHeaderEdits(fwdHeaders, decision)

  // Plan BEFORE sentinel substitution: the pair registry is keyed by the
  // masked access-key-id sentinel, and `mutateHeaders` rewrites it to the real
  // key, after which detection can no longer find the pair. `apply` still runs
  // below, after mutation, so the signature covers the real header values.
  const sigv4Plan = planSigv4?.(req.method ?? 'GET', path, fwdHeaders, {
    host: target.hostname,
    port: target.port,
  })
  if (sigv4Plan?.action === 'deny') {
    respondDenied(res, sigv4Plan.reason, 'sigv4-denied', 403)
    if (body !== req) body.destroy()
    else req.resume()
    return
  }

  const isSigv4Passthrough = sigv4Plan?.action === 'passthrough'
  if (!isSigv4Passthrough) {
    mutateHeaders?.(fwdHeaders, { host: target.hostname, port: target.port })
  }

  const bodyTransform = isSigv4Passthrough
    ? undefined
    : prepareBodySubstitution(
        getBodySubstitutions,
        req,
        fwdHeaders,
        { host: target.hostname, port: target.port },
        {
          preserveContentLength:
            sigv4Plan?.action === 'resign' &&
            sigv4Plan.payloadHash === UNSIGNED_PAYLOAD,
        },
      )
  let outboundBody: Readable = body
  const destroyOutboundBody = () => {
    if (bodyTransform) bodyTransform.destroy()
    if (body !== req) body.destroy()
  }
  if (bodyTransform) {
    // Guard error events immediately so a client reset during async parent-proxy
    // or upstream TLS setup cannot emit an unhandled 'error' and crash the host.
    bodyTransform.on('error', () => {})
    body.on('error', err => bodyTransform.destroy(err))
    outboundBody = body.pipe(bodyTransform)
  }

  let bufferedBody: Buffer | undefined
  if (sigv4Plan?.action === 'resign') {
    if (sigv4Plan.payloadHash === UNSIGNED_PAYLOAD) {
      sigv4Plan.apply(fwdHeaders, host, UNSIGNED_PAYLOAD)
    } else {
      const maxBytes = target.maxSigv4BodyBytes ?? MAX_SIGV4_RESIGN_BODY_BYTES
      const buffered = await bufferStreamUpTo(outboundBody, maxBytes)
      if (!buffered.ok) {
        respondDenied(
          res,
          `Request body exceeds ${maxBytes} bytes limit for AWS SigV4 re-signing`,
          'sigv4-body-too-large',
          413,
        )
        destroyOutboundBody()
        if (body === req) req.resume()
        return
      }
      bufferedBody = buffered.data
      delete fwdHeaders['transfer-encoding']
      const shouldSetContentLength =
        bufferedBody.length > 0 ||
        req.headers['content-length'] !== undefined ||
        req.headers['transfer-encoding'] !== undefined ||
        sigv4Plan.signedHeaders.includes('content-length')
      if (shouldSetContentLength) {
        fwdHeaders['content-length'] = String(bufferedBody.length)
      }
      sigv4Plan.apply(fwdHeaders, host, sha256Hex(bufferedBody))
    }
  }

  const handleUpRes = (upRes: IncomingMessage) =>
    forwardUpstreamResponse(upRes, res, decision, stripResponseHeaders)

  const parentUrl = resolveParentProxyUrl(parentProxy, target.hostname, {
    isHttps: true,
  })
  const onAllowed = target.onAllowed
  let upstream: ReturnType<typeof httpsRequest>
  if (parentUrl) {
    onAllowed?.()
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
      destroyOutboundBody()
      respondUpstreamError(res, err)
      return
    }
    const swallowTunnelErr = () => {}
    tunnelSocket.on('error', swallowTunnelErr)
    if (res.destroyed || res.closed) {
      tunnelSocket.destroy()
      destroyOutboundBody()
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
          host: target.hostname,
          ...(isIP(target.hostname) ? {} : { servername: target.hostname }),
          ...(target.upstreamCA ? { ca: target.upstreamCA } : {}),
        })
        tunnelSocket.removeListener('error', swallowTunnelErr)
        let settled = false
        const cleanup = () => {
          clearTimeout(timer)
          reqAc.signal.removeEventListener('abort', onAbort)
          // Keep a noop error listener so neither ts.destroy() nor the await
          // gap before TunnelAgent attaches its handler can emit uncaught 'error'.
          ts.on('error', () => {})
          ts.removeListener('error', onErr)
          ts.removeListener('close', onClose)
          ts.removeListener('secureConnect', onSecure)
        }
        const fail = (err: Error) => {
          if (settled) return
          settled = true
          cleanup()
          ts.destroy()
          tunnelSocket.on('error', () => {})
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
          handshakeTimeoutMs,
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
      respondUpstreamError(res, err)
      return null
    })
    if (!tlsSocket) {
      destroyOutboundBody()
      return
    }
    if (res.destroyed || res.closed) {
      tlsSocket.on('error', () => {})
      tlsSocket.destroy()
      destroyOutboundBody()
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
    const effectiveLookup = wireLookupToAllowed(
      lookup,
      target.hostname,
      onAllowed,
    )
    upstream = httpsRequest(
      {
        host: target.hostname,
        port: target.port,
        path,
        method: req.method,
        headers: fwdHeaders,
        ...(isIP(target.hostname) ? {} : { servername: target.hostname }),
        ...(target.upstreamCA ? { ca: target.upstreamCA } : {}),
        ...(effectiveLookup ? { lookup: effectiveLookup } : {}),
        agent: upstreamAgent,
      },
      handleUpRes,
    )
    // Start the handshake timer immediately so runtimes that emit 'socket'
    // only after TLS connects (or report a default protocol before handshake)
    // still enforce handshakeTimeoutMs.
    let hsTimer: ReturnType<typeof setTimeout> | undefined = setTimeout(() => {
      hsTimer = undefined
      upstream.destroy(new Error('upstream TLS handshake timed out'))
    }, handshakeTimeoutMs)
    hsTimer.unref?.()
    const clearHsTimer = () => {
      if (hsTimer !== undefined) {
        clearTimeout(hsTimer)
        hsTimer = undefined
      }
    }
    let assignedSock: Socket | undefined
    upstream.once('socket', sock => {
      assignedSock = sock
      if (connectedUpstreamSockets.has(sock)) {
        clearHsTimer()
        onAllowed?.()
        return
      }
      const tlsSock = sock as TLSSocket
      tlsSock.once('secureConnect', () => {
        connectedUpstreamSockets.add(sock)
        clearHsTimer()
      })
      tlsSock.once('error', clearHsTimer)
      tlsSock.once('close', clearHsTimer)
    })
    upstream.once('response', () => {
      if (assignedSock) connectedUpstreamSockets.add(assignedSock)
      clearHsTimer()
      onAllowed?.()
    })
    upstream.once('error', clearHsTimer)
    upstream.once('close', clearHsTimer)
  }
  upstream.on('error', err => {
    logForDebugging(
      `[tls-terminate] upstream ${target.hostname}:${target.port} failed: ${err.message}`,
      { level: 'error' },
    )
    respondUpstreamError(res, err)
  })

  res.on('close', () => {
    if (parentUrl || (!upstream.destroyed && !res.writableEnded)) {
      upstream.destroy()
    }
  })

  if (bufferedBody !== undefined) {
    upstream.end(bufferedBody)
  } else {
    outboundBody.on('error', () => upstream.destroy())
    outboundBody.pipe(upstream)
  }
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
