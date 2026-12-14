import type { AddressInfo, LookupFunction, Socket } from 'node:net'
import type { Duplex, Readable } from 'node:stream'
import type { IncomingMessage, Server } from 'node:http'
import { Agent, createServer } from 'node:http'
import { request as httpRequest } from 'node:http'
import { request as httpsRequest } from 'node:https'
import { connect, isIP } from 'node:net'
import { URL } from 'node:url'
import { logForDebugging } from '../utils/debug.js'
import { verifyProxyToken } from './proxy-auth.js'
import { CRL_PATH, type MitmCA } from './mitm-ca.js'
import {
  decideAndRespond,
  type FilterRequestCallback,
  type MutateForwardedHeaders,
} from './request-filter.js'
import {
  peekForClientHello,
  terminateAndForward,
} from './tls-terminate-proxy.js'
import type { ResolvedParentProxy } from './parent-proxy.js'
import {
  canonicalizeHost,
  connectViaParentProxy,
  dialDirect,
  isValidHost,
  openConnectTunnel,
  proxyAuthHeader,
  resolveParentProxyUrl,
  stripBrackets,
  stripHopByHop,
} from './parent-proxy.js'

export interface HttpProxyServerOptions {
  filter(
    port: number,
    host: string,
    socket: Socket | Duplex,
  ): Promise<FilterVerdict> | FilterVerdict

  /**
   * Optional function to get the MITM proxy socket path for a given host.
   * If returns a socket path, the request will be routed through that MITM proxy.
   * If returns undefined, the request will be handled directly.
   */
  getMitmSocketPath?(host: string): string | undefined

  /**
   * If present, CONNECT requests are TLS-terminated in-process and the
   * decrypted HTTP forwarded upstream over real TLS, instead of opening an
   * opaque byte tunnel. Mutually exclusive with getMitmSocketPath at the
   * config layer (sandbox-manager rejects both being set).
   */
  mitmCA?: MitmCA

  /**
   * Per-host opt-out of TLS termination; consulted only when `mitmCA` is
   * set. Return false to leave that CONNECT as an opaque byte tunnel
   * (still hostname-allowlisted via `filter`, but not content-inspected —
   * the same posture as the non-tlsTerminate path), so the sandboxed
   * client performs its own TLS handshake end-to-end with the upstream.
   *
   * Use for upstreams the proxy must not re-originate: mTLS services
   * (only the in-sandbox client holds the client certificate) and
   * certificate-pinning clients that reject the MITM CA. Note that
   * `getFilterRequest` and `getMutateHeaders` never see the HTTPS traffic to
   * these hosts; plain-HTTP proxy requests to them are unaffected (those
   * are readable without termination and keep the normal request pipeline).
   *
   * Absent, or returning true, means today's behaviour: terminate.
   */
  shouldTerminateTLS?(hostname: string, port: number): boolean

  /**
   * Per-request filter; runs on plain-HTTP proxy requests and on terminated
   * HTTPS requests. Looked up per request so `updateConfig()` can swap the
   * callback on a live proxy. See request-filter.ts.
   */
  getFilterRequest?: () => FilterRequestCallback | undefined

  /**
   * Mutate forwarded headers on the TLS-terminated path, after the allow
   * decision and before the upstream request is built. Looked up per request
   * so `updateConfig()` can swap the callback on a live proxy. The upstream
   * leg is always cert-verified (rejectUnauthorized defaults to true), so
   * the TLS handshake fails before any mutated header bytes reach an
   * unverified server. See {@link MutateForwardedHeaders}.
   */
  getMutateHeaders?: () => MutateForwardedHeaders | undefined

  /**
   * Mutate forwarded headers on the plain-HTTP path. Separate from
   * `getMutateHeaders` so callers can wire the TLS path only — credential
   * injection over plaintext is opt-in. Looked up per request so
   * `updateConfig()` can swap the callback on a live proxy.
   */
  getMutateHeadersPlaintext?: () => MutateForwardedHeaders | undefined

  /**
   * Additional trusted CA(s) for the terminating proxy's outbound TLS leg.
   * Unset → system roots + NODE_EXTRA_CA_CERTS. Primarily a test seam.
   */
  tlsTerminateUpstreamCA?: string | Buffer | Array<string | Buffer>

  /**
   * Optional upstream HTTP proxy. When present, direct-connect traffic (i.e.
   * not routed via mitmProxy) is tunnelled through this parent instead of
   * connecting directly. NO_PROXY-matched hosts still connect directly.
   * Read per request, so an updateConfig() re-resolution takes effect on
   * the running server without re-initialize.
   */
  getParentProxy?: () => ResolvedParentProxy | undefined

  /**
   * Per-session bearer token. When set, every CONNECT and absolute-URI
   * request must carry `Proxy-Authorization: Basic base64("srt:<token>")`
   * or it gets a 407. Without this, any host process can dial 127.0.0.1
   * and reach the filter callback.
   */
  proxyAuthToken?: string

  /**
   * Optional custom DNS lookup for direct outbound connections (e.g. to
   * validate resolved IPs against deniedDomains and prevent DNS rebinding).
   */
  lookup?: LookupFunction
}

/**
 * The filter's verdict. Plain booleans remain valid (plain allow/deny);
 * an object may carry `reason: 'port'` so the 403 points at the right
 * config knob — the port gate denied it, not the domain allowlist.
 */
export type FilterVerdict = boolean | { allowed: boolean; reason?: 'port' }

function denialResponse(v: FilterVerdict): { error: string; message: string } {
  return typeof v === 'object' && v.reason === 'port'
    ? {
        error: 'blocked-by-port',
        message: 'Connection blocked by port policy',
      }
    : {
        error: 'blocked-by-allowlist',
        message: 'Connection blocked by network allowlist',
      }
}

export function createHttpProxyServer(options: HttpProxyServerOptions): Server {
  const server = createServer()
  const mitmAgents = new Map<string, Agent>()
  server.once('close', () => {
    for (const agent of mitmAgents.values()) {
      agent.destroy()
    }
    mitmAgents.clear()
  })

  const checkAuth = (got: string | undefined): boolean => {
    if (!options.proxyAuthToken) return true
    const m = /^basic\s+([a-z0-9+/=]+)\s*$/i.exec(got ?? '')
    if (!m) return false
    const decoded = Buffer.from(m[1]!, 'base64').toString('utf8')
    const sep = decoded.indexOf(':')
    if (sep <= 0) return false
    // Match the SOCKS5 proxy's credential shape (verifyProxyToken,
    // proxy-auth.ts).
    return verifyProxyToken(
      decoded.slice(0, sep),
      decoded.slice(sep + 1),
      options.proxyAuthToken,
    )
  }

  // Handle CONNECT requests for HTTPS traffic
  server.on('connect', async (req, socket, head) => {
    ;(socket as Socket).setNoDelay(true)
    // Attach error handler immediately to prevent unhandled errors
    socket.on('error', err => {
      logForDebugging(`Client socket error: ${err.message}`, { level: 'error' })
    })

    // Track client liveness so we can abort the upstream dial if they bail.
    let clientGone = false
    let wrote200 = false
    const dialAc = new AbortController()
    socket.once('close', () => {
      clientGone = true
      dialAc.abort()
    })

    try {
      if (!checkAuth(req.headers['proxy-authorization'])) {
        socket.end(
          'HTTP/1.1 407 Proxy Authentication Required\r\n' +
            'Proxy-Authenticate: Basic realm="srt"\r\n\r\n',
        )
        return
      }
      const target = parseConnectTarget(req.url!)
      if (!target || !isValidHost(target.hostname)) {
        logForDebugging(`Invalid CONNECT request: ${req.url}`, {
          level: 'error',
        })
        socket.end('HTTP/1.1 400 Bad Request\r\n\r\n')
        return
      }
      const { hostname: rawHostname, port } = target
      const hostname = canonicalizeHost(rawHostname) ?? rawHostname

      const verdict = await options.filter(port, rawHostname, socket)
      const allowed = typeof verdict === 'boolean' ? verdict : verdict.allowed
      if (!allowed) {
        logForDebugging(`Connection blocked to ${hostname}:${port}`, {
          level: 'error',
        })
        const denial = denialResponse(verdict)
        socket.end(
          'HTTP/1.1 403 Forbidden\r\n' +
            'Content-Type: text/plain\r\n' +
            `X-Proxy-Error: ${denial.error}\r\n` +
            '\r\n' +
            denial.message,
        )
        return
      }

      const activeFilterRequest = options.getFilterRequest?.()
      const activeMutateHeaders = options.getMutateHeaders?.()

      // Decide upstream route:
      //   in-process TLS termination
      //   > external MITM unix socket
      //   > parent HTTP proxy
      //   > direct
      if (
        options.mitmCA &&
        (options.shouldTerminateTLS?.(hostname, port) ?? true)
      ) {
        if (clientGone) return
        socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
        wrote200 = true
        const peeked = await peekForClientHello(socket, head)
        if (clientGone || (peeked.ended && peeked.head.length === 0)) {
          socket.destroy()
          return
        }
        if (peeked.isTLS) {
          terminateAndForward(
            options.mitmCA,
            activeFilterRequest,
            activeMutateHeaders,
            socket,
            peeked.head,
            {
              hostname,
              port,
              upstreamCA: options.tlsTerminateUpstreamCA,
              parentProxy: options.getParentProxy?.(),
              lookup: options.lookup,
            },
          )
          return
        }
        if (activeFilterRequest) {
          logForDebugging(
            `[tls-terminate] blocking non-TLS CONNECT to ${hostname}:${port} while filterRequest is active`,
            { level: 'warn' },
          )
          socket.destroy()
          return
        }
        logForDebugging(
          `[tls-terminate] non-TLS bytes on CONNECT ${hostname}:${port}; opaque-tunnelling`,
        )
        // peekForClientHello widens head to Buffer<ArrayBufferLike>; the
        // bytes came from socket reads/concat, never shared memory, so
        // narrowing back to the connect event's NonSharedBuffer is safe.
        head = peeked.head as typeof head
      } else if (options.mitmCA) {
        logForDebugging(
          `[tls-terminate] policy exempts ${hostname}:${port}; opaque-tunnelling`,
        )
      }

      const mitmSocketPath = options.getMitmSocketPath?.(hostname)
      const parentUrl = mitmSocketPath
        ? undefined
        : resolveParentProxyUrl(options.getParentProxy?.(), hostname, {
            isHttps: true,
          })

      let upstream: Socket
      try {
        if (mitmSocketPath) {
          logForDebugging(
            `Routing CONNECT ${hostname}:${port} through MITM proxy at ${mitmSocketPath}`,
          )
          upstream = await openConnectTunnel({
            dial: () => connect({ path: mitmSocketPath }),
            readyEvent: 'connect',
            destHost: hostname,
            destPort: port,
            signal: dialAc.signal,
          })
        } else if (parentUrl) {
          upstream = await connectViaParentProxy(
            parentUrl,
            hostname,
            port,
            dialAc.signal,
          )
        } else {
          upstream = await dialDirect(
            hostname,
            port,
            undefined,
            dialAc.signal,
            options.lookup,
          )
        }
        // Attach error listener immediately so an immediate post-connect RST
        // cannot fire an unhandled 'error' event before pipe() attaches.
        upstream.on('error', err => {
          logForDebugging(`CONNECT tunnel failed: ${err.message}`, {
            level: 'error',
          })
          socket.destroy()
        })
        upstream.setNoDelay(true)
      } catch (err) {
        logForDebugging(`CONNECT tunnel failed: ${(err as Error).message}`, {
          level: 'error',
        })
        // If we already sent 200 (mitmCA sniff path), an HTTP status line now
        // would land inside the tunnel as payload. Just close.
        if (wrote200) socket.destroy()
        else socket.end('HTTP/1.1 502 Bad Gateway\r\n\r\n')
        return
      }

      if (clientGone) {
        upstream.destroy()
        return
      }

      if (!wrote200) {
        socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      }
      // Forward any bytes the client sent in the same packet as the CONNECT
      // (Node delivers these as the `head` buffer, not via the socket stream),
      // plus anything the ClientHello sniff consumed when mitmCA is on.
      if (head.length) upstream.write(head)
      upstream.pipe(socket)
      socket.pipe(upstream)

      socket.on('close', () => upstream.destroy())
      upstream.on('close', () => socket.destroy())
    } catch (err) {
      logForDebugging(`Error handling CONNECT: ${err}`, { level: 'error' })
      if (wrote200) socket.destroy()
      else socket.end('HTTP/1.1 500 Internal Server Error\r\n\r\n')
    }
  })

  // Handle regular HTTP requests
  server.on('request', async (req, res) => {
    try {
      // Serve the empty CRL for Schannel's revocation check on MITM-minted
      // leaves (see MitmCA.crlDer). CryptoAPI fetches the leaf's
      // cRLDistributionPoints URL over plain HTTP with no
      // Proxy-Authorization, so this must precede both the auth check and
      // the `new URL(req.url)` parse below (which requires absolute-form).
      // Match on pathname so both origin-form (`GET /srt.crl`, what
      // CryptoAPI sends) and absolute-form (`GET http://…/srt.crl`, what a
      // proxy-aware fetcher would send) resolve; the base is ignored for
      // the absolute case.
      if (options.mitmCA && req.method === 'GET' && isCrlRequest(req.url)) {
        res.writeHead(200, {
          'Content-Type': 'application/pkix-crl',
          'Content-Length': options.mitmCA.crlDer.length,
        })
        res.end(options.mitmCA.crlDer)
        return
      }
      if (!checkAuth(req.headers['proxy-authorization'])) {
        res.writeHead(407, { 'Proxy-Authenticate': 'Basic realm="srt"' })
        res.end()
        return
      }
      let url: URL
      try {
        url = new URL(req.url!)
      } catch {
        res.writeHead(400, { 'Content-Type': 'text/plain' })
        res.end('Bad Request')
        return
      }
      if (url.protocol !== 'http:' && url.protocol !== 'https:') {
        res.writeHead(400, { 'Content-Type': 'text/plain' })
        res.end('Bad Request')
        return
      }
      const rawHostname = stripBrackets(url.hostname)
      const hostname = canonicalizeHost(rawHostname) ?? rawHostname
      const port = url.port
        ? parseInt(url.port, 10)
        : url.protocol === 'https:'
          ? 443
          : 80
      const hostBracketed = hostname.includes(':') ? `[${hostname}]` : hostname
      const normalizedHostHeader = url.port
        ? `${hostBracketed}:${url.port}`
        : hostBracketed

      const verdict = await options.filter(port, rawHostname, req.socket)
      const allowed = typeof verdict === 'boolean' ? verdict : verdict.allowed
      if (!allowed) {
        logForDebugging(`HTTP request blocked to ${hostname}:${port}`, {
          level: 'error',
        })
        const denial = denialResponse(verdict)
        res.writeHead(403, {
          'Content-Type': 'text/plain',
          'X-Proxy-Error': denial.error,
        })
        res.end(denial.message)
        return
      }

      // Client may have disconnected while we awaited the filter; bail now
      // rather than dialing an upstream nobody will read from.
      if (req.socket.destroyed) return

      // Decide upstream route: MITM unix socket > parent HTTP proxy > direct.
      const mitmSocketPath = options.getMitmSocketPath?.(hostname)
      const parentUrl = mitmSocketPath
        ? undefined
        : resolveParentProxyUrl(options.getParentProxy?.(), hostname, {
            isHttps: url.protocol === 'https:',
          })

      // Reconstruct the absolute URI from canonicalized components rather than
      // forwarding the client's raw req.url. This ensures filterRequest and the
      // upstream proxy see exactly the host we allowlist-checked.
      const absUrl = `${url.protocol}//${normalizedHostHeader}${url.pathname}${url.search}`

      // Per-request filter applies to plain HTTP too — otherwise a sandboxed
      // client could bypass it by using http:// where the upstream serves it.
      // Runs BEFORE credential header mutation so filterRequest never sees
      // unmasked real secrets.
      const activeFilterRequest = options.getFilterRequest?.()
      let body: Readable = req
      if (activeFilterRequest) {
        const ac = new AbortController()
        res.once('close', () => ac.abort())
        const out = await decideAndRespond(
          activeFilterRequest,
          req,
          res,
          absUrl,
          ac.signal,
        )
        if (out === null) return
        body = out
      }
      if (res.destroyed || res.closed || req.socket.destroyed) {
        if (body !== req) body.destroy()
        return
      }

      const fwdHeaders = {
        ...stripHopByHop(req.headers),
        host: normalizedHostHeader,
      }
      const activeMutatePlaintext = options.getMutateHeadersPlaintext?.()
      activeMutatePlaintext?.(fwdHeaders, hostname)

      const forwardResponse = (proxyRes: IncomingMessage) => {
        proxyRes.on('error', () => res.destroy())
        if (res.destroyed || res.headersSent) {
          proxyRes.destroy()
          return
        }
        res.writeHead(
          proxyRes.statusCode ?? 502,
          stripHopByHop(proxyRes.headers),
        )
        proxyRes.pipe(res)
      }

      let proxyReq
      if (mitmSocketPath) {
        logForDebugging(
          `Routing HTTP ${req.method} ${hostname}:${port} through MITM proxy at ${mitmSocketPath}`,
        )
        let mitmAgent = mitmAgents.get(mitmSocketPath)
        if (!mitmAgent) {
          mitmAgent = new Agent({
            // @ts-expect-error - socketPath is valid but not in types
            socketPath: mitmSocketPath,
          })
          mitmAgents.set(mitmSocketPath, mitmAgent)
        }
        proxyReq = httpRequest(
          {
            agent: mitmAgent,
            path: absUrl,
            method: req.method,
            headers: fwdHeaders,
          },
          forwardResponse,
        )
      } else if (parentUrl) {
        const parentHost = stripBrackets(parentUrl.hostname)
        const parentPort =
          Number(parentUrl.port) || (parentUrl.protocol === 'https:' ? 443 : 80)
        const auth = proxyAuthHeader(parentUrl)
        const requestFn =
          parentUrl.protocol === 'https:' ? httpsRequest : httpRequest
        proxyReq = requestFn(
          {
            hostname: parentHost,
            port: parentPort,
            path: absUrl,
            method: req.method,
            headers: auth
              ? { ...fwdHeaders, 'proxy-authorization': auth }
              : fwdHeaders,
          },
          forwardResponse,
        )
      } else if (url.protocol === 'https:') {
        proxyReq = httpsRequest(
          {
            hostname,
            port,
            path: url.pathname + url.search,
            method: req.method,
            headers: fwdHeaders,
            ...(isIP(hostname) ? {} : { servername: hostname }),
            ...(options.tlsTerminateUpstreamCA
              ? { ca: options.tlsTerminateUpstreamCA }
              : {}),
            ...(options.lookup ? { lookup: options.lookup } : {}),
          },
          forwardResponse,
        )
      } else {
        proxyReq = httpRequest(
          {
            hostname,
            port,
            path: url.pathname + url.search,
            method: req.method,
            headers: fwdHeaders,
            ...(options.lookup ? { lookup: options.lookup } : {}),
          },
          forwardResponse,
        )
      }

      proxyReq.on('error', err => {
        logForDebugging(`Proxy request failed: ${err.message}`, {
          level: 'error',
        })
        if (!res.headersSent) {
          res.writeHead(502, { 'Content-Type': 'text/plain' })
          res.end('Bad Gateway')
        } else {
          res.destroy()
        }
      })

      body.on('error', () => proxyReq.destroy())
      // Tear down the upstream request if the client goes away mid-flight.
      res.on('close', () => proxyReq.destroy())

      body.pipe(proxyReq)
    } catch (err) {
      logForDebugging(`Error handling HTTP request: ${err}`, { level: 'error' })
      if (!res.headersSent) {
        res.writeHead(500, { 'Content-Type': 'text/plain' })
        res.end('Internal Server Error')
      } else {
        res.destroy()
      }
    }
  })

  function isCrlRequest(rawUrl: string | undefined): boolean {
    if (!rawUrl) return false
    if (rawUrl === CRL_PATH) return true
    try {
      const parsed = new URL(rawUrl)
      if (parsed.pathname !== CRL_PATH) return false
      const parsedPort =
        parsed.port || (parsed.protocol === 'https:' ? '443' : '80')
      if (options.mitmCA?.crlUrl) {
        const crlParsed = new URL(options.mitmCA.crlUrl)
        const expectedPort =
          crlParsed.port || (crlParsed.protocol === 'https:' ? '443' : '80')
        if (parsedPort !== expectedPort) return false
      } else {
        const addr = server.address()
        if (!addr || typeof addr !== 'object') return false
        if (parsedPort !== String((addr as AddressInfo).port)) return false
      }
      const host = stripBrackets(parsed.hostname.toLowerCase())
      return host === '127.0.0.1' || host === 'localhost' || host === '::1'
    } catch {
      return false
    }
  }

  return server
}

/**
 * Parse a CONNECT request-target into host + port. Handles both plain
 * `host:port` and bracketed IPv6 `[::1]:port`.
 */
function parseConnectTarget(
  target: string,
): { hostname: string; port: number } | undefined {
  const m =
    /^\[([^\]]+)\]:(\d+)$/.exec(target) ?? /^([^:]+):(\d+)$/.exec(target)
  if (!m) return undefined
  const port = Number(m[2])
  if (!Number.isInteger(port) || port < 1 || port > 65535) return undefined
  return { hostname: m[1]!, port }
}
