import type { LookupFunction, Socket } from 'node:net'
import type { Duplex } from 'node:stream'
import type { IncomingMessage, Server } from 'node:http'
import { Agent, createServer } from 'node:http'
import { request as httpRequest } from 'node:http'
import { request as httpsRequest } from 'node:https'
import { connect, isIP } from 'node:net'
import { URL } from 'node:url'
import { logForDebugging } from '../utils/debug.js'
import { decodeProxyUser, verifyProxyToken } from './proxy-auth.js'
import type { MitmCA } from './mitm-ca.js'
import { prepareForwardedRequest } from './http-forward.js'
import {
  forwardUpstreamResponse,
  hostHeaderValues,
  hostMismatch,
  readRequestTarget,
  respondDenied,
  respondRefusedTarget,
  respondUpstreamError,
  type AmbiguousRequestTargetMode,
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
} from './parent-proxy.js'
import {
  isResolvedAddressDenied,
  wireLookupToAllowed,
} from './resolved-address-guard.js'
import { type NetworkFilterVerdict, onAllowedOf } from './filter-verdict.js'
import type { PlanSigv4 } from './credential-aws-pairs.js'
import { type GetBodySubstitutions } from './body-substitution.js'

const DEFAULT_MAX_TERMINATED_TUNNELS = 256

export interface HttpProxyServerOptions {
  filter(
    port: number,
    host: string,
    socket: Socket | Duplex,
    commandId?: string,
  ): Promise<NetworkFilterVerdict> | NetworkFilterVerdict

  /**
   * Optional function to get the MITM proxy socket path for a given host.
   */
  getMitmSocketPath?(host: string): string | undefined

  /**
   * If present, CONNECT requests are TLS-terminated in-process and the
   * decrypted HTTP forwarded upstream over real TLS.
   */
  mitmCA?: MitmCA

  /** Per-host opt-out of TLS termination; consulted only when `mitmCA` is set. */
  shouldTerminateTLS?(hostname: string, port: number): boolean

  /** Per-request filter; looked up per request so `updateConfig()` can swap it live. */
  getFilterRequest?: () => FilterRequestCallback | undefined

  /** Mutate forwarded headers on the TLS-terminated path. */
  getMutateHeaders?: () => MutateForwardedHeaders | undefined

  /** Mutate forwarded headers on the plain-HTTP path. */
  getMutateHeadersPlaintext?: () => MutateForwardedHeaders | undefined

  /** Streaming body substitution provider for the TLS-terminated path. */
  getBodySubstitutions?: () => GetBodySubstitutions | undefined

  /** Streaming body substitution provider for the plain-HTTP path. */
  getBodySubstitutionsPlaintext?: () => GetBodySubstitutions | undefined

  /** AWS SigV4 re-signing planner for the TLS-terminated path. */
  getPlanSigv4?: () => PlanSigv4 | undefined

  /** Additional trusted CA(s) for the terminating proxy's outbound TLS leg. */
  tlsTerminateUpstreamCA?: string | Buffer | Array<string | Buffer>

  /** Max concurrent TLS-terminated CONNECT tunnels (default: 256). */
  getMaxTerminatedTunnels?: () => number | undefined

  /** TLS handshake timeout in milliseconds (default: 30_000). */
  getHandshakeTimeoutMs?: () => number | undefined

  /** Refuse opaque (non-TLS-terminated) CONNECT tunnels with 403. */
  getRefuseOpaqueTunnels?: () => boolean | undefined

  /** Enforce Host header / SNI agreement with allowed request target. */
  getRequireHostMatch?: () => boolean | undefined

  /** Policy for ambiguous request-targets (`refuse` | `asSpelled` | `normalize`). */
  getAmbiguousRequestTarget?: () => AmbiguousRequestTargetMode | undefined

  /** Allow `filterRequest` `setHeaders` on plaintext HTTP (default: false). */
  getAllowPlaintextHeaderSet?: () => boolean | undefined

  /** Response headers to strip (folded name matching) on forwarded responses. */
  getStripResponseHeaders?: () => readonly string[] | undefined

  /** Optional upstream HTTP proxy. */
  getParentProxy?: () => ResolvedParentProxy | undefined

  /** Per-session bearer token. */
  proxyAuthToken?: string

  /** Optional custom DNS lookup for direct outbound connections. */
  lookup?: LookupFunction

  /** Port-aware variant of `lookup`. */
  lookupForPort?: (port: number) => LookupFunction
}

function denialResponse(v: NetworkFilterVerdict): {
  error: string
  message: string
} {
  if (typeof v === 'object') {
    if (v.reason === 'port') {
      return {
        error: 'blocked-by-port',
        message: v.message ?? 'Connection blocked by port policy',
      }
    }
    return {
      error: 'blocked-by-allowlist',
      message: v.message ?? 'Connection blocked by network allowlist',
    }
  }
  return {
    error: 'blocked-by-allowlist',
    message: 'Connection blocked by network allowlist',
  }
}

export function createHttpProxyServer(options: HttpProxyServerOptions): Server {
  const server = createServer()
  const mitmAgents = new Map<string, Agent>()
  let terminatedTunnels = 0

  server.once('close', () => {
    for (const agent of mitmAgents.values()) {
      agent.destroy()
    }
    mitmAgents.clear()
  })

  const checkAuth = (
    got: string | undefined,
  ): { ok: boolean; commandId?: string } => {
    if (!options.proxyAuthToken) return { ok: true }
    const m = /^basic\s+([a-z0-9+/=]+)\s*$/i.exec(got ?? '')
    if (!m) return { ok: false }
    const decoded = Buffer.from(m[1]!, 'base64').toString('utf8')
    const sep = decoded.indexOf(':')
    if (sep <= 0) return { ok: false }
    const user = decoded.slice(0, sep)
    const password = decoded.slice(sep + 1)
    if (!verifyProxyToken(user, password, options.proxyAuthToken)) {
      return { ok: false }
    }
    return { ok: true, commandId: decodeProxyUser(user) }
  }

  // Handle CONNECT requests for HTTPS traffic
  server.on('connect', async (req, socket, head) => {
    ;(socket as Socket).setNoDelay(true)
    socket.on('error', err => {
      logForDebugging(`Client socket error: ${err.message}`, { level: 'error' })
    })

    let clientGone = false
    let wrote200 = false
    const dialAc = new AbortController()
    socket.once('close', () => {
      clientGone = true
      dialAc.abort()
    })

    try {
      const authResult = checkAuth(req.headers['proxy-authorization'])
      if (!authResult.ok) {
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

      const verdict = await options.filter(
        port,
        rawHostname,
        socket,
        authResult.commandId,
      )
      const allowed = typeof verdict === 'boolean' ? verdict : verdict.allowed
      if (!allowed) {
        logForDebugging(`Connection blocked to ${hostname}:${port}`, {
          level: 'error',
        })
        // Refuse silently: browsers map a refused CONNECT status to a
        // misleading ERR_TUNNEL_CONNECTION_FAILED interstitial ("this site
        // doesn't support a secure connection"); a closed tunnel reads as
        // ERR_PROXY_CONNECTION_FAILED ("This site can't be reached"). The
        // denial stays observable via the event stream and debug log.
        socket.destroy()
        return
      }

      const onAllowed = onAllowedOf(verdict)

      const activeFilterRequest = options.getFilterRequest?.()
      const refuseOpaqueTunnels = options.getRefuseOpaqueTunnels?.() ?? false
      const handshakeTimeoutMs = options.getHandshakeTimeoutMs?.()
      const dialLookup = options.lookupForPort?.(port) ?? options.lookup

      if (
        options.mitmCA &&
        (options.shouldTerminateTLS?.(hostname, port) ?? true)
      ) {
        const maxTunnels =
          options.getMaxTerminatedTunnels?.() ?? DEFAULT_MAX_TERMINATED_TUNNELS
        if (terminatedTunnels >= maxTunnels) {
          const reason =
            `the sandbox's limit of ${maxTunnels} TLS-terminated tunnels at ` +
            'once is reached; the limit is network.tlsTerminate.maxTunnels'
          logForDebugging(`[tls-terminate] ${reason}`, { level: 'warn' })
          socket.end(
            'HTTP/1.1 503 Service Unavailable\r\n' +
              'Content-Type: text/plain\r\n' +
              'X-Proxy-Error: tunnel-limit-reached\r\n' +
              '\r\n' +
              reason +
              '\n',
          )
          return
        }

        if (clientGone) return
        // Reserve the tunnel slot synchronously before awaiting the ClientHello
        // peek so concurrent CONNECT bursts cannot bypass maxTunnels.
        terminatedTunnels++
        let slotReleased = false
        const releaseTunnelSlot = () => {
          if (slotReleased) return
          slotReleased = true
          terminatedTunnels = Math.max(0, terminatedTunnels - 1)
        }
        try {
          socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
          wrote200 = true
          const peeked = await peekForClientHello(
            socket,
            head,
            handshakeTimeoutMs,
          )
          if (
            clientGone ||
            peeked.timedOut ||
            (peeked.ended && peeked.head.length === 0)
          ) {
            if (peeked.timedOut) {
              logForDebugging(
                `[tls-terminate] ClientHello peek timed out for ${hostname}:${port}`,
                { level: 'warn' },
              )
            }
            releaseTunnelSlot()
            socket.destroy()
            return
          }
          if (peeked.isTLS) {
            terminateAndForward(options.mitmCA, socket, peeked.head, {
              hostname,
              port,
              upstreamCA: options.tlsTerminateUpstreamCA,
              getFilterRequest: options.getFilterRequest,
              getMutateHeaders: options.getMutateHeaders,
              getParentProxy: options.getParentProxy,
              getLookup: () => options.lookupForPort?.(port) ?? options.lookup,
              getHandshakeTimeoutMs: options.getHandshakeTimeoutMs,
              getRequireHostMatch: () =>
                options.getRequireHostMatch?.() ?? false,
              getAmbiguousRequestTarget: options.getAmbiguousRequestTarget,
              getStripResponseHeaders: options.getStripResponseHeaders,
              getBodySubstitutions: options.getBodySubstitutions,
              getPlanSigv4: options.getPlanSigv4,
              onClose: releaseTunnelSlot,
              onAllowed,
            })
            return
          }
          releaseTunnelSlot()
          if (activeFilterRequest || refuseOpaqueTunnels) {
            logForDebugging(
              `[tls-terminate] blocking non-TLS CONNECT to ${hostname}:${port}`,
              { level: 'warn' },
            )
            socket.destroy()
            return
          }
          logForDebugging(
            `[tls-terminate] non-TLS bytes on CONNECT ${hostname}:${port}; opaque-tunnelling`,
          )
          head = peeked.head as typeof head
        } catch (err) {
          releaseTunnelSlot()
          throw err
        }
      } else if (refuseOpaqueTunnels) {
        const reason =
          'Opaque CONNECT tunnels are refused by sandbox policy ' +
          '(network.refuseOpaqueTunnels is true)'
        logForDebugging(`[proxy] ${reason} for ${hostname}:${port}`, {
          level: 'warn',
        })
        socket.end(
          'HTTP/1.1 403 Forbidden\r\n' +
            'Content-Type: text/plain\r\n' +
            'X-Proxy-Error: opaque-tunnel-refused\r\n' +
            '\r\n' +
            reason +
            '\n',
        )
        return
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
          onAllowed?.()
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
          onAllowed?.()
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
            wireLookupToAllowed(dialLookup, hostname, onAllowed),
          )
        }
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
        if (wrote200) {
          socket.destroy()
        } else if (isResolvedAddressDenied(err)) {
          socket.end(
            'HTTP/1.1 403 Forbidden\r\n' +
              'Content-Type: text/plain\r\n' +
              'X-Proxy-Error: address_not_allowed\r\n' +
              '\r\n' +
              err.message +
              '\n',
          )
        } else {
          socket.end('HTTP/1.1 502 Bad Gateway\r\n\r\n')
        }
        return
      }

      if (clientGone) {
        upstream.destroy()
        return
      }

      if (!wrote200) {
        socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      }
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
      const authResult = checkAuth(req.headers['proxy-authorization'])
      if (!authResult.ok) {
        res.writeHead(407, { 'Proxy-Authenticate': 'Basic realm="srt"' })
        res.end()
        return
      }
      let url: URL
      try {
        // Proxies normally receive absolute-form, but tolerate origin-form
        // (`GET /path HTTP/1.1`) by resolving against the Host header —
        // otherwise such clients get a bare 400 even for allow-listed hosts.
        // The Host is only used to locate the origin; requireHostMatch
        // (below) still gates disagreements on the forwarded request.
        const rawTarget = req.url!
        url =
          rawTarget.startsWith('http://') || rawTarget.startsWith('https://')
            ? new URL(rawTarget)
            : new URL(rawTarget, `http://${req.headers.host ?? ''}`)
      } catch {
        res.writeHead(400, { 'Content-Type': 'text/plain' })
        res.end('Bad Request')
        return
      }
      if (!url.hostname) {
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
      const defaultPort = url.protocol === 'https:' ? 443 : 80
      const port = url.port ? parseInt(url.port, 10) : defaultPort
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        res.writeHead(400, { 'Content-Type': 'text/plain' })
        res.end('Bad Request')
        return
      }
      const hostBracketed = hostname.includes(':') ? `[${hostname}]` : hostname
      const normalizedHostHeader = url.port
        ? `${hostBracketed}:${url.port}`
        : hostBracketed

      const verdict = await options.filter(
        port,
        rawHostname,
        req.socket,
        authResult.commandId,
      )
      const allowed = typeof verdict === 'boolean' ? verdict : verdict.allowed
      if (!allowed) {
        logForDebugging(`HTTP request blocked to ${hostname}:${port}`, {
          level: 'error',
        })
        const denial = denialResponse(verdict)
        respondDenied(res, denial.message, denial.error, 403, req)
        return
      }

      if (req.socket.destroyed) return

      const onAllowed = onAllowedOf(verdict)

      const requireHostMatch = options.getRequireHostMatch?.() ?? false
      if (requireHostMatch) {
        const mismatch = hostMismatch(
          hostHeaderValues(req.rawHeaders),
          undefined,
          { hostname, port, defaultPort },
        )
        if (mismatch !== undefined) {
          respondDenied(res, mismatch, 'host-mismatch', 403, req)
          req.resume()
          return
        }
      }

      const ambiguousMode = options.getAmbiguousRequestTarget?.()
      let reqPath = `${url.pathname}${url.search}`
      if (ambiguousMode !== undefined) {
        const parsedTarget = readRequestTarget(
          req.url ?? '/',
          req.method,
          ambiguousMode,
        )
        if (parsedTarget.forwarded === undefined) {
          respondRefusedTarget(res, parsedTarget.refusal)
          req.resume()
          return
        }
        reqPath = parsedTarget.forwarded
      }

      const mitmSocketPath = options.getMitmSocketPath?.(hostname)
      const parentUrl = mitmSocketPath
        ? undefined
        : resolveParentProxyUrl(options.getParentProxy?.(), hostname, {
            isHttps: url.protocol === 'https:',
          })

      const absUrl = `${url.protocol}//${normalizedHostHeader}${reqPath}`

      const activeFilterRequest = options.getFilterRequest?.()
      const activeMutatePlaintext = options.getMutateHeadersPlaintext?.()
      const activeBodySubstitutionsPlaintext =
        options.getBodySubstitutionsPlaintext?.()
      const allowPlaintextHeaderSet =
        options.getAllowPlaintextHeaderSet?.() ?? false
      const upstreamEncrypted =
        url.protocol === 'https:' &&
        !mitmSocketPath &&
        (!parentUrl || parentUrl.protocol === 'https:')

      const ac = new AbortController()
      res.once('close', () => ac.abort())
      const prepared = await prepareForwardedRequest({
        req,
        res,
        absUrl,
        dest: { host: hostname, port },
        hostHeader: normalizedHostHeader,
        canSetHeaders: upstreamEncrypted || allowPlaintextHeaderSet,
        filterRequest: activeFilterRequest,
        mutateHeaders: activeMutatePlaintext,
        getBodySubstitutions: activeBodySubstitutionsPlaintext,
        signal: ac.signal,
      })
      if (prepared === null) return
      const { decision, fwdHeaders, outboundBody } = prepared

      const stripResponseHeaders = options.getStripResponseHeaders?.()
      const forwardResponse = (proxyRes: IncomingMessage) =>
        forwardUpstreamResponse(proxyRes, res, decision, stripResponseHeaders)

      let proxyReq
      if (mitmSocketPath) {
        onAllowed?.()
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
        onAllowed?.()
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
        const dialLookup = options.lookupForPort?.(port) ?? options.lookup
        const effectiveLookup = wireLookupToAllowed(
          dialLookup,
          hostname,
          onAllowed,
        )
        proxyReq = httpsRequest(
          {
            hostname,
            port,
            path: reqPath,
            method: req.method,
            headers: fwdHeaders,
            ...(isIP(hostname) ? {} : { servername: hostname }),
            ...(options.tlsTerminateUpstreamCA
              ? { ca: options.tlsTerminateUpstreamCA }
              : {}),
            ...(effectiveLookup ? { lookup: effectiveLookup } : {}),
          },
          forwardResponse,
        )
      } else {
        const dialLookup = options.lookupForPort?.(port) ?? options.lookup
        const effectiveLookup = wireLookupToAllowed(
          dialLookup,
          hostname,
          onAllowed,
        )
        proxyReq = httpRequest(
          {
            hostname,
            port,
            path: reqPath,
            method: req.method,
            headers: fwdHeaders,
            ...(effectiveLookup ? { lookup: effectiveLookup } : {}),
          },
          forwardResponse,
        )
      }

      if (onAllowed && !mitmSocketPath && !parentUrl) {
        proxyReq.once('socket', sock => {
          if (!sock.connecting) onAllowed()
        })
        proxyReq.once('response', () => onAllowed())
      }

      // Idle timeout, not a total deadline: a stalled upstream is dropped
      // after 30s of inactivity, while an active slow upload keeps flowing.
      proxyReq.setTimeout(30_000, () => {
        proxyReq.destroy(new Error('Upstream request idle for 30000ms'))
      })

      proxyReq.on('error', err => {
        logForDebugging(`Proxy request failed: ${err.message}`, {
          level: 'error',
        })
        respondUpstreamError(res, err, req)
      })

      outboundBody.on('error', () => proxyReq.destroy())
      res.on('close', () => {
        if (!res.writableEnded) proxyReq.destroy()
      })

      outboundBody.pipe(proxyReq)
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

  return server
}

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
