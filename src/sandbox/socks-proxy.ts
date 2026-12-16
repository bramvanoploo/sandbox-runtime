import { type LookupFunction, type Socket } from 'net'
import { createServer } from '@pondwader/socks5-server'
import { logForDebugging } from '../utils/debug.js'
import { decodeProxyUser, verifyProxyToken } from './proxy-auth.js'
import type { ResolvedParentProxy } from './parent-proxy.js'
import {
  canonicalizeHost,
  connectViaParentProxy,
  dialDirect,
  isValidHost,
  resolveParentProxyUrl,
} from './parent-proxy.js'
import { wireLookupToAllowed } from './resolved-address-guard.js'
import { type NetworkFilterVerdict, onAllowedOf } from './filter-verdict.js'

const SOCKS_HANDSHAKE_TIMEOUT_MS = 30_000
const MAX_EARLY_BUFFER_BYTES = 64 * 1024

export interface SocksProxyServerOptions {
  filter(
    port: number,
    host: string,
    commandId?: string,
  ): Promise<NetworkFilterVerdict> | NetworkFilterVerdict

  /**
   * Optional upstream HTTP proxy. When present, SOCKS CONNECT requests are
   * tunnelled through the parent's HTTP CONNECT instead of dialing directly.
   * NO_PROXY-matched hosts still connect directly. Read per connection, so
   * an updateConfig() re-resolution takes effect without re-initialize.
   */
  getParentProxy?: () => ResolvedParentProxy | undefined

  /**
   * Per-session token (same value as the HTTP proxy's). When set, the
   * server requires SOCKS5 username/password auth and only accepts
   * user "srt" with this token as the password.
   */
  proxyAuthToken?: string

  /**
   * Optional dynamic guard: when returning true (e.g. while `network.filterRequest`
   * is active), SOCKS5 connections are rejected so clients cannot bypass
   * HTTP request inspection via an opaque SOCKS tunnel.
   */
  isBlocked?: () => boolean

  /**
   * Optional custom DNS lookup for direct outbound connections (e.g. to
   * validate resolved IPs against deniedDomains and prevent DNS rebinding).
   */
  lookup?: LookupFunction

  /**
   * Port-aware variant of `lookup`, allowing port-scoped `deniedDomains`
   * rules (e.g. `127.0.0.1:8080`) to be enforced on resolved IPs.
   */
  lookupForPort?: (port: number) => LookupFunction
}

export interface SocksProxyWrapper {
  /**
   * Hand an already-accepted socket to the SOCKS state machine. Used by the
   * mux front-end after first-byte sniffing. The socket must carry the full
   * SOCKS greeting starting at byte 0 (i.e. any peeked bytes already
   * `unshift()`ed back). Replicates the library's own accept path
   * (`setNoDelay()` + `_handleConnection`) and tracks the socket so
   * `close()` can force-destroy it.
   */
  handleConnection(socket: Socket): void
  /** Force-destroy all injected connections. */
  close(): Promise<void>
}

export function createSocksProxyServer(
  options: SocksProxyServerOptions,
): SocksProxyWrapper {
  const socksServer = createServer()

  // The package has no public API for injecting a pre-authenticated socket,
  // so connections are driven through its private _handleConnection (see
  // handleConnection below). Guard the private method: a release that
  // renames or removes it must fail loudly at startup instead of breaking
  // every SOCKS connection silently at runtime.
  if (typeof socksServer._handleConnection !== 'function') {
    throw new Error(
      '@pondwader/socks5-server does not expose _handleConnection — the ' +
        'installed version is incompatible with sandbox-runtime. Pin the ' +
        'dependency to a known-good version.',
    )
  }

  const connCommandIds = new WeakMap<object, string | undefined>()
  const connOnAllowed = new WeakMap<object, () => void>()

  if (options.proxyAuthToken) {
    // Same credential shape as the HTTP proxy's checkAuth (proxy-auth.ts).
    const token = options.proxyAuthToken
    socksServer.setAuthHandler((conn, accept, deny) => {
      if (verifyProxyToken(conn.username, conn.password ?? '', token)) {
        connCommandIds.set(conn, decodeProxyUser(conn.username))
        accept()
      } else {
        logForDebugging('SOCKS auth rejected', { level: 'error' })
        deny()
      }
    })
  }

  socksServer.setRulesetValidator(async conn => {
    try {
      if (options.isBlocked?.()) {
        logForDebugging(
          'SOCKS connection blocked while network.filterRequest is active',
          { level: 'warn' },
        )
        return false
      }
      const hostname = conn.destAddress
      const port = conn.destPort

      // SOCKS5 DOMAINNAME is a raw length-prefixed byte string with zero
      // validation from the protocol or the library. Reject control chars
      // (null bytes, CRLF) here so they never reach the allowlist matcher,
      // where string suffix matching would be trivially fooled.
      if (!isValidHost(hostname)) {
        logForDebugging(
          `Rejecting malformed SOCKS host: ${JSON.stringify(hostname)}`,
          { level: 'error' },
        )
        return false
      }
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        logForDebugging(`Rejecting invalid SOCKS port: ${port}`, {
          level: 'error',
        })
        return false
      }

      logForDebugging(`Connection request to ${hostname}:${port}`)

      const verdict = await options.filter(
        port,
        hostname,
        connCommandIds.get(conn),
      )
      const allowed = typeof verdict === 'boolean' ? verdict : verdict.allowed

      if (!allowed) {
        logForDebugging(`Connection blocked to ${hostname}:${port}`, {
          level: 'error',
        })
        return false
      }

      const verdictOnAllowed = onAllowedOf(verdict)
      if (verdictOnAllowed) {
        connOnAllowed.set(conn, verdictOnAllowed)
      }

      logForDebugging(`Connection allowed to ${hostname}:${port}`)
      return true
    } catch (error) {
      logForDebugging(`Error validating connection: ${error}`, {
        level: 'error',
      })
      return false
    }
  })

  // Override the default connection handler so we can route through a parent
  // HTTP proxy when one is configured. The default handler does a straight
  // net.connect() which fails when direct egress is blocked.
  socksServer.setConnectionHandler((conn, sendStatus) => {
    if (conn.socket.destroyed) return
    const host = canonicalizeHost(conn.destAddress) ?? conn.destAddress
    const port = conn.destPort

    // Track client liveness so we can abort the upstream dial if they bail.
    let clientGone = false
    let upstreamRef: Socket | undefined
    const dialAc = new AbortController()

    // @pondwader/socks5-server calls socket.resume() synchronously right after
    // connectionHandler returns; buffer any pipelined client bytes that arrive
    // while our async upstream dial is still in flight so they are not dropped.
    const earlyChunks: Buffer[] = []
    let earlyBytes = 0
    const onEarlyData = (chunk: Buffer) => {
      earlyChunks.push(chunk)
      earlyBytes += chunk.length
      if (earlyBytes >= MAX_EARLY_BUFFER_BYTES) {
        conn.socket.pause()
      }
    }
    conn.socket.on('data', onEarlyData)

    conn.socket.once('close', () => {
      clientGone = true
      conn.socket.removeListener('data', onEarlyData)
      dialAc.abort()
      upstreamRef?.destroy()
    })
    conn.socket.on('error', () => {
      conn.socket.removeListener('data', onEarlyData)
      dialAc.abort()
      upstreamRef?.destroy()
    })

    // The manager's allowVerdict closure already dedupes repeated calls.
    const onAllowed = connOnAllowed.get(conn)
    connOnAllowed.delete(conn)

    // SOCKS is an opaque TCP tunnel — semantically identical to HTTP
    // CONNECT — so always prefer HTTPS_PROXY if set, regardless of dest port.
    const parentUrl = resolveParentProxyUrl(options.getParentProxy?.(), host, {
      isHttps: true,
    })

    const dialLookup = options.lookupForPort?.(port) ?? options.lookup
    let open: Promise<Socket>
    if (parentUrl) {
      onAllowed?.()
      open = connectViaParentProxy(parentUrl, host, port, dialAc.signal)
    } else {
      open = dialDirect(
        host,
        port,
        undefined,
        dialAc.signal,
        wireLookupToAllowed(dialLookup, host, onAllowed),
      )
    }

    open
      .then(upstream => {
        upstreamRef = upstream
        upstream.setNoDelay(true)
        upstream.on('error', () => conn.socket.destroy())
        conn.socket.removeListener('data', onEarlyData)
        if (clientGone || conn.socket.destroyed) {
          upstream.destroy()
          return
        }
        ;(conn.socket as Socket).setTimeout?.(0)
        sendStatus('REQUEST_GRANTED')
        for (const chunk of earlyChunks) {
          upstream.write(chunk)
        }
        earlyChunks.length = 0
        upstream.pipe(conn.socket)
        conn.socket.pipe(upstream)
        upstream.on('close', () => conn.socket.destroy())
      })
      .catch(err => {
        conn.socket.removeListener('data', onEarlyData)
        earlyChunks.length = 0
        logForDebugging(
          `SOCKS connect to ${host}:${port} failed: ${(err as Error).message}`,
          { level: 'error' },
        )
        if (!clientGone && !conn.socket.destroyed) {
          try {
            sendStatus('HOST_UNREACHABLE')
          } catch {
            // socket may have closed between the check and the write
          }
        }
      })
  })

  // Track every injected client socket so close() can tear them down
  // immediately. A SOCKS connection mid-`dialDirect()` (30s timeout) or
  // mid-relay would otherwise hold reset() open past bun's test timeout.
  // The library's internal net.Server is never .listen()ed — the mux owns
  // accept — so there's no listener to close; we only destroy sockets.
  const openSockets = new Set<Socket>()

  return {
    handleConnection(socket: Socket): void {
      socket.setNoDelay()
      // Guard against stalled SOCKS5 handshakes leaking FDs indefinitely;
      // cleared once REQUEST_GRANTED transitions the socket into relay mode.
      socket.setTimeout(SOCKS_HANDSHAKE_TIMEOUT_MS, () => {
        logForDebugging('SOCKS handshake timed out; destroying socket')
        socket.destroy()
      })
      openSockets.add(socket)
      socket.once('close', () => openSockets.delete(socket))
      socksServer._handleConnection(socket)
    },
    async close(): Promise<void> {
      for (const socket of openSockets) socket.destroy()
      openSockets.clear()
    },
  }
}
