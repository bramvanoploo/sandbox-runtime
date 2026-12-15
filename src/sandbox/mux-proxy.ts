import { createServer, connect, type Server, type Socket } from 'node:net'
import type { Server as HttpServer } from 'node:http'
import { unlink } from 'node:fs/promises'
import { logForDebugging } from '../utils/debug.js'
import { createPrivateUnixSocketPath } from './sandbox-temp-dir.js'

/**
 * First-byte values that select the SOCKS handler. SOCKS5's greeting is
 * `VER NMETHODS METHODS...` with VER=0x05; SOCKS4's CONNECT is
 * `VN CD DSTPORT...` with VN=0x04. Everything else on this port is HTTP:
 * request methods start with an ASCII uppercase letter (>= 0x41 'A'),
 * h2-prior-knowledge starts `PRI ` (0x50), and a stray TLS ClientHello
 * starts 0x16 — none of which collide with 0x04/0x05. A one-byte peek is
 * therefore an unambiguous discriminator.
 */
const SOCKS_FIRST_BYTES = new Set([0x04, 0x05])

export interface MuxProxyOptions {
  /**
   * The HTTP CONNECT/absolute-URI proxy. Must NOT already be listening;
   * the mux owns its listen lifecycle on a private unix socket.
   */
  httpServer: HttpServer
  /**
   * Per-connection SOCKS entry point. The mux calls this with a socket
   * whose peeked first byte has been `unshift()`ed back, so the handler
   * sees the full SOCKS greeting starting at byte 0.
   */
  handleSocksConnection: (socket: Socket) => void
  /**
   * How long to wait for the client's first byte before destroying the
   * connection. Guards against connect-then-stall clients holding a slot.
   */
  firstByteTimeoutMs?: number
}

export interface MuxProxyServer {
  /**
   * Start the HTTP backend unix socket listener and then bind the front-end
   * TCP listener on `127.0.0.1:0`, returning the bound front-end port.
   */
  listen(): Promise<number>
  /** Tear down front-end, backend, and all open client sockets. */
  close(): Promise<void>
  /** unref() both listeners so they don't keep the event loop alive. */
  unref(): void
}

const DEFAULT_FIRST_BYTE_TIMEOUT_MS = 10_000

function listenServer(
  s: Server | HttpServer,
  start: (onListening: () => void) => void,
): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    s.once('error', reject)
    start(() => {
      s.removeListener('error', reject)
      resolve()
    })
  })
}

/**
 * Single-port proxy front-end that dispatches each connection to either the
 * SOCKS handler or the HTTP proxy based on the first byte the client sends.
 *
 * The HTTP leg cannot use `httpServer.emit('connection', socket)` because
 * Bun's `http.Server` does not implement that injection path (Node does).
 * Instead the HTTP backend listens on a private unix socket — and the mux
 * pipes the client socket to it. SOCKS connections are handed directly to the
 * library's per-connection entry, no extra hop.
 */
export function createMuxProxyServer(opts: MuxProxyOptions): MuxProxyServer {
  const firstByteTimeoutMs =
    opts.firstByteTimeoutMs ?? DEFAULT_FIRST_BYTE_TIMEOUT_MS

  // Where the HTTP backend listens. Set during listen().
  let backendSocketPath: string | undefined

  // Track every accepted client socket so close() can tear them down
  // immediately rather than waiting for in-flight tunnels to drain.
  const openSockets = new Set<Socket>()

  function dispatchHttp(client: Socket): void {
    if (backendSocketPath === undefined) {
      // Backend listens before the front-end binds; this guard is
      // defense-in-depth in case a future change reorders them.
      logForDebugging('mux: HTTP dispatch before backend bound; dropping', {
        level: 'error',
      })
      client.destroy()
      return
    }
    const upstream = connect(backendSocketPath)
    upstream.setNoDelay(true)
    let connected = false
    upstream.once('connect', () => {
      connected = true
    })
    upstream.on('error', err => {
      const code = (err as NodeJS.ErrnoException).code ?? 'ERR'
      logForDebugging(
        `mux: HTTP backend dial failed: ${(err as Error).message}`,
        { level: 'error' },
      )
      if (!client.destroyed) {
        if (connected) {
          client.destroy()
        } else {
          client.end(
            `HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n` +
              `mux backend dial failed (${code})\n`,
          )
        }
      }
    })
    client.on('error', () => upstream.destroy())
    client.once('close', () => upstream.destroy())
    upstream.once('close', () => {
      // Do not RST the client if we already wrote a 502 error response before
      // connecting — let client.end() flush cleanly.
      if (connected || !client.writableEnded) {
        client.destroy()
      }
    })
    client.pipe(upstream)
    upstream.pipe(client)
  }

  const server = createServer(client => {
    client.setNoDelay(true)
    openSockets.add(client)
    client.on('error', err =>
      logForDebugging(`mux: client socket error: ${err.message}`),
    )

    const timer = setTimeout(() => {
      logForDebugging('mux: first-byte timeout; destroying connection')
      client.destroy()
    }, firstByteTimeoutMs)
    // Don't let a pending sniff keep the process alive.
    if (typeof timer.unref === 'function') timer.unref()

    client.once('close', () => {
      clearTimeout(timer)
      openSockets.delete(client)
    })

    client.once('readable', () => {
      clearTimeout(timer)
      const peek = client.read(1) as Buffer | null
      if (!peek || peek.length === 0) {
        // EOF before any byte — client connected and closed.
        client.destroy()
        return
      }
      client.unshift(peek)
      if (SOCKS_FIRST_BYTES.has(peek[0]!)) {
        opts.handleSocksConnection(client)
      } else {
        dispatchHttp(client)
      }
    })
  })

  return {
    async listen(): Promise<number> {
      const path = createPrivateUnixSocketPath('mux')
      // A prior process with the same PID may have crashed without
      // unlinking; clear any stale file so listen() doesn't EADDRINUSE.
      await unlink(path).catch(() => {})
      await listenServer(opts.httpServer, cb =>
        opts.httpServer.listen(path, cb),
      )
      backendSocketPath = path
      logForDebugging(`mux: HTTP backend listening on ${path}`)

      await listenServer(server, cb => server.listen(0, '127.0.0.1', cb))
      const addr = server.address()
      if (!addr || typeof addr !== 'object') {
        throw new Error('Failed to get mux proxy server port')
      }
      return addr.port
    },
    async close(): Promise<void> {
      for (const s of openSockets) s.destroy()
      openSockets.clear()
      await new Promise<void>(resolve => server.close(() => resolve()))
      // The mux owns httpServer's listen lifecycle, so it owns close too.
      // sandbox-manager.reset() additionally calls forceCloseHttpServer()
      // for closeAllConnections() semantics; double-close is a no-op.
      await new Promise<void>(resolve => opts.httpServer.close(() => resolve()))
      if (backendSocketPath) {
        await unlink(backendSocketPath).catch(() => {})
        backendSocketPath = undefined
      }
    },
    unref(): void {
      server.unref()
      opts.httpServer.unref()
    },
  }
}
