import { type LookupFunction, type Socket } from 'node:net'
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
import {
  ResolvedAddressDeniedError,
  wireLookupToAllowed,
} from './resolved-address-guard.js'
import { type NetworkFilterVerdict, onAllowedOf } from './filter-verdict.js'

const SOCKS_HANDSHAKE_TIMEOUT_MS = 30_000
const MAX_EARLY_BUFFER_BYTES = 64 * 1024

// RFC 1928 reply codes
const REP_SUCCEEDED = 0x00
const REP_CONNECTION_NOT_ALLOWED = 0x02
const REP_HOST_UNREACHABLE = 0x04
const REP_COMMAND_NOT_SUPPORTED = 0x07
const REP_ADDRESS_TYPE_NOT_SUPPORTED = 0x08

// RFC 1928 address types
const ATYP_IPV4 = 0x01
const ATYP_DOMAIN = 0x03
const ATYP_IPV6 = 0x04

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
   * Hand an already-accepted socket to the SOCKS5 state machine. Used by the
   * mux front-end after first-byte sniffing. The socket must carry the full
   * SOCKS greeting starting at byte 0 (i.e. any peeked bytes already
   * `unshift()`ed back).
   */
  handleConnection(socket: Socket): void
  /** Force-destroy all injected connections. */
  close(): Promise<void>
}

function sendSocksReply(socket: Socket, rep: number): void {
  if (socket.destroyed) return
  try {
    // VER=5, REP, RSV=0, ATYP=IPv4(1), BND.ADDR=0.0.0.0, BND.PORT=0
    socket.write(Buffer.from([0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
  } catch {
    // socket may have closed between the check and the write
  }
}

function formatIpv6(buf: Buffer): string {
  const parts: string[] = []
  for (let i = 0; i < 16; i += 2) {
    parts.push(buf.readUInt16BE(i).toString(16))
  }
  return parts.join(':')
}

/** One parsed SOCKS5 frame from the client byte stream (RFC 1928). */
type SocksFrame =
  | { kind: 'incomplete' }
  /** Protocol violation: drop the connection without a reply. */
  | { kind: 'protocol-error' }
  /** Send `response` verbatim (method-select / auth-status), then close. */
  | { kind: 'reject'; response: Buffer }
  /** Send a full reply (sendSocksReply), then close. */
  | { kind: 'reply'; rep: number }
  | { kind: 'greeting'; consumed: number; methods: Buffer }
  | { kind: 'auth'; consumed: number; username: string; password: string }
  | {
      kind: 'request'
      consumed: number
      command: number
      host: string
      port: number
    }

/**
 * Parse one complete frame from `buf` for the given handshake phase. Pure:
 * no socket writes, no state. Returns 'incomplete' when more bytes are
 * needed; the caller retries on the next data event.
 */
function parseSocksFrame(
  phase: 'greeting' | 'auth' | 'request',
  buf: Buffer,
): SocksFrame {
  if (phase === 'greeting') {
    if (buf.length < 2) return { kind: 'incomplete' }
    if (buf[0] !== 0x05) return { kind: 'protocol-error' }
    const nMethods = buf[1]!
    if (buf.length < 2 + nMethods) return { kind: 'incomplete' }
    return {
      kind: 'greeting',
      consumed: 2 + nMethods,
      methods: buf.subarray(2, 2 + nMethods),
    }
  }
  if (phase === 'auth') {
    if (buf.length < 2) return { kind: 'incomplete' }
    if (buf[0] !== 0x01) {
      return { kind: 'reject', response: Buffer.from([0x01, 0x01]) }
    }
    const ulen = buf[1]!
    if (buf.length < 3 + ulen) return { kind: 'incomplete' }
    const plen = buf[2 + ulen]!
    if (buf.length < 3 + ulen + plen) return { kind: 'incomplete' }
    return {
      kind: 'auth',
      consumed: 3 + ulen + plen,
      username: buf.subarray(2, 2 + ulen).toString('utf8'),
      password: buf.subarray(3 + ulen, 3 + ulen + plen).toString('utf8'),
    }
  }
  // request
  if (buf.length < 4) return { kind: 'incomplete' }
  if (buf[0] !== 0x05) return { kind: 'protocol-error' }
  const atyp = buf[3]!
  let host: string
  let headerLen: number
  if (atyp === ATYP_IPV4) {
    headerLen = 4 + 4 + 2
    if (buf.length < headerLen) return { kind: 'incomplete' }
    host = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`
  } else if (atyp === ATYP_DOMAIN) {
    if (buf.length < 5) return { kind: 'incomplete' }
    const dlen = buf[4]!
    headerLen = 4 + 1 + dlen + 2
    if (buf.length < headerLen) return { kind: 'incomplete' }
    host = buf.subarray(5, 5 + dlen).toString('utf8')
  } else if (atyp === ATYP_IPV6) {
    headerLen = 4 + 16 + 2
    if (buf.length < headerLen) return { kind: 'incomplete' }
    host = formatIpv6(buf.subarray(4, 20))
  } else {
    return { kind: 'reply', rep: REP_ADDRESS_TYPE_NOT_SUPPORTED }
  }
  return {
    kind: 'request',
    consumed: headerLen,
    command: buf[1]!,
    host,
    port: buf.readUInt16BE(headerLen - 2),
  }
}

export function createSocksProxyServer(
  options: SocksProxyServerOptions,
): SocksProxyWrapper {
  const openSockets = new Set<Socket>()

  function handleSocksConnection(socket: Socket): void {
    type Phase = 'greeting' | 'auth' | 'request' | 'connecting' | 'relay'
    let phase: Phase = 'greeting'
    let buf: Buffer = Buffer.alloc(0)
    let commandId: string | undefined
    let clientGone = false
    let upstreamRef: Socket | undefined
    const dialAc = new AbortController()
    const earlyChunks: Buffer[] = []
    let earlyBytes = 0

    const cleanup = () => {
      clientGone = true
      socket.removeListener('data', onData)
      dialAc.abort()
      upstreamRef?.destroy()
      earlyChunks.length = 0
    }

    socket.once('close', cleanup)
    // 'error' is always followed by 'close', and cleanup is idempotent, so
    // the error path gets the same full teardown (clientGone, earlyChunks)
    // instead of a partial duplicate.
    socket.on('error', cleanup)

    const startConnect = async (rawHost: string, port: number) => {
      phase = 'connecting'
      if (buf.length > 0) {
        earlyChunks.push(buf)
        earlyBytes += buf.length
        buf = Buffer.alloc(0)
        if (earlyBytes >= MAX_EARLY_BUFFER_BYTES) socket.pause()
      }

      if (options.isBlocked?.()) {
        logForDebugging(
          'SOCKS connection blocked while network.filterRequest is active',
          { level: 'warn' },
        )
        sendSocksReply(socket, REP_CONNECTION_NOT_ALLOWED)
        socket.end()
        return
      }
      if (!isValidHost(rawHost)) {
        logForDebugging(
          `Rejecting malformed SOCKS host: ${JSON.stringify(rawHost)}`,
          { level: 'error' },
        )
        sendSocksReply(socket, REP_CONNECTION_NOT_ALLOWED)
        socket.end()
        return
      }
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        logForDebugging(`Rejecting invalid SOCKS port: ${port}`, {
          level: 'error',
        })
        sendSocksReply(socket, REP_CONNECTION_NOT_ALLOWED)
        socket.end()
        return
      }

      let verdict: NetworkFilterVerdict
      try {
        logForDebugging(`Connection request to ${rawHost}:${port}`)
        verdict = await options.filter(port, rawHost, commandId)
      } catch (error) {
        logForDebugging(`Error validating connection: ${error}`, {
          level: 'error',
        })
        sendSocksReply(socket, REP_CONNECTION_NOT_ALLOWED)
        socket.end()
        return
      }
      if (clientGone || socket.destroyed) return

      const allowed = typeof verdict === 'boolean' ? verdict : verdict.allowed
      if (!allowed) {
        logForDebugging(`Connection blocked to ${rawHost}:${port}`, {
          level: 'error',
        })
        sendSocksReply(socket, REP_CONNECTION_NOT_ALLOWED)
        socket.end()
        return
      }

      const host = canonicalizeHost(rawHost) ?? rawHost
      const onAllowed = onAllowedOf(verdict)
      const parentUrl = resolveParentProxyUrl(
        options.getParentProxy?.(),
        host,
        {
          isHttps: true,
        },
      )
      const dialLookup = options.lookupForPort?.(port) ?? options.lookup

      let upstream: Socket
      try {
        if (parentUrl) {
          onAllowed?.()
          upstream = await connectViaParentProxy(
            parentUrl,
            host,
            port,
            dialAc.signal,
          )
        } else {
          upstream = await dialDirect(
            host,
            port,
            undefined,
            dialAc.signal,
            wireLookupToAllowed(dialLookup, host, onAllowed),
          )
        }
      } catch (err) {
        earlyChunks.length = 0
        logForDebugging(
          `SOCKS connect to ${host}:${port} failed: ${(err as Error).message}`,
          { level: 'error' },
        )
        if (!clientGone && !socket.destroyed) {
          const rep =
            err instanceof ResolvedAddressDeniedError
              ? REP_CONNECTION_NOT_ALLOWED
              : REP_HOST_UNREACHABLE
          sendSocksReply(socket, rep)
          socket.end()
        }
        return
      }

      upstreamRef = upstream
      upstream.setNoDelay(true)
      upstream.on('error', () => socket.destroy())
      socket.removeListener('data', onData)
      if (clientGone || socket.destroyed) {
        upstream.destroy()
        return
      }
      phase = 'relay'
      socket.setTimeout(0)
      sendSocksReply(socket, REP_SUCCEEDED)
      for (const chunk of earlyChunks) {
        upstream.write(chunk)
      }
      earlyChunks.length = 0
      upstream.pipe(socket)
      socket.pipe(upstream)
      upstream.on('close', () => socket.destroy())
    }

    const processBuffer = (): void => {
      while (
        buf.length > 0 &&
        (phase === 'greeting' || phase === 'auth' || phase === 'request')
      ) {
        const frame = parseSocksFrame(phase, buf)
        if (frame.kind === 'incomplete') return
        if (frame.kind === 'protocol-error') {
          socket.destroy()
          return
        }
        if (frame.kind === 'reject') {
          socket.write(frame.response)
          socket.end()
          return
        }
        if (frame.kind === 'reply') {
          sendSocksReply(socket, frame.rep)
          socket.end()
          return
        }
        if (frame.kind === 'greeting') {
          buf = buf.subarray(frame.consumed)
          if (options.proxyAuthToken) {
            if (!frame.methods.includes(0x02)) {
              socket.write(Buffer.from([0x05, 0xff]))
              socket.end()
              return
            }
            socket.write(Buffer.from([0x05, 0x02]))
            phase = 'auth'
          } else {
            if (!frame.methods.includes(0x00)) {
              socket.write(Buffer.from([0x05, 0xff]))
              socket.end()
              return
            }
            socket.write(Buffer.from([0x05, 0x00]))
            phase = 'request'
          }
        } else if (frame.kind === 'auth') {
          buf = buf.subarray(frame.consumed)
          if (
            verifyProxyToken(
              frame.username,
              frame.password,
              options.proxyAuthToken!,
            )
          ) {
            commandId = decodeProxyUser(frame.username)
            socket.write(Buffer.from([0x01, 0x00]))
            phase = 'request'
          } else {
            logForDebugging('SOCKS auth rejected', { level: 'error' })
            socket.write(Buffer.from([0x01, 0x01]))
            socket.end()
            return
          }
        } else {
          buf = buf.subarray(frame.consumed)
          if (frame.command !== 0x01) {
            sendSocksReply(socket, REP_COMMAND_NOT_SUPPORTED)
            socket.end()
            return
          }
          void startConnect(frame.host, frame.port)
          return
        }
      }
    }

    const onData = (chunk: Buffer) => {
      if (phase === 'connecting') {
        earlyChunks.push(chunk)
        earlyBytes += chunk.length
        if (earlyBytes >= MAX_EARLY_BUFFER_BYTES) socket.pause()
        return
      }
      if (phase === 'relay') return
      buf = buf.length > 0 ? Buffer.concat([buf, chunk]) : chunk
      processBuffer()
    }

    socket.on('data', onData)
  }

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
      handleSocksConnection(socket)
    },
    async close(): Promise<void> {
      for (const socket of openSockets) socket.destroy()
      openSockets.clear()
    },
  }
}
