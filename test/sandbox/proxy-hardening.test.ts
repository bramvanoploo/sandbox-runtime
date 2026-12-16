import { describe, test, expect, afterAll, beforeAll } from 'bun:test'
import {
  createServer as createHttpServer,
  request as httpRequest,
  type Server as HttpServer,
} from 'node:http'
import {
  createServer as createHttpsServer,
  type Server as HttpsServer,
} from 'node:https'
import {
  connect,
  createServer as createTcpServer,
  type AddressInfo,
} from 'node:net'
import { connect as tlsConnect } from 'node:tls'
import { ZodError } from 'zod'
import {
  createHttpProxyServer,
  type HttpProxyServerOptions,
} from '../../src/sandbox/http-proxy.js'
import {
  createMitmCA,
  disposeMitmCASync,
  type MitmCA,
} from '../../src/sandbox/mitm-ca.js'
import { mintLeafCert } from '../../src/sandbox/mitm-leaf.js'
import {
  createSandboxManager,
  SandboxInitializeConflictError,
} from '../../src/sandbox/sandbox-manager.js'
import { isSupportedPlatform } from '../helpers/platform.js'
import { resolveParentProxy } from '../../src/sandbox/parent-proxy.js'
import {
  foldHeaderName,
  hostMismatch,
  readRequestTarget,
  removeHeadersFolded,
} from '../../src/sandbox/request-filter.js'

function rawHttpThroughProxy(
  proxyPort: number,
  rawRequest: string,
): Promise<{ statusLine: string; headers: string; body: string }> {
  return new Promise((resolve, reject) => {
    const sock = connect(proxyPort, '127.0.0.1', () => {
      sock.write(rawRequest)
    })
    const chunks: Buffer[] = []
    sock.on('data', d => chunks.push(Buffer.isBuffer(d) ? d : Buffer.from(d)))
    sock.on('error', reject)
    sock.on('end', () => {
      const full = Buffer.concat(chunks).toString('utf8')
      const idx = full.indexOf('\r\n\r\n')
      const head = idx === -1 ? full : full.slice(0, idx)
      const body = idx === -1 ? '' : full.slice(idx + 4)
      const statusLine = head.split('\r\n')[0] ?? ''
      resolve({ statusLine, headers: head, body })
    })
  })
}

function openConnect(
  proxyPort: number,
  authority: string,
): Promise<{
  statusLine: string
  body: string
  socket: ReturnType<typeof connect>
}> {
  return new Promise((resolve, reject) => {
    const sock = connect(proxyPort, '127.0.0.1', () => {
      sock.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\n\r\n`)
    })
    sock.on('error', reject)
    let buf = ''
    const onData = (d: Buffer) => {
      buf += d.toString('latin1')
      const idx = buf.indexOf('\r\n\r\n')
      if (idx === -1) return
      sock.off('data', onData)
      const head = buf.slice(0, idx)
      const rest = buf.slice(idx + 4)
      resolve({
        statusLine: head.split('\r\n')[0] ?? '',
        body: rest,
        socket: sock,
      })
    }
    sock.on('data', onData)
  })
}

describe('request-filter hardening unit helpers', () => {
  test('readRequestTarget handles refuse, asSpelled, and normalize modes', () => {
    const dotSeg = readRequestTarget('/a/../b', 'GET', 'refuse')
    expect(dotSeg.ambiguous).toBe(true)
    expect(dotSeg.forwarded).toBeUndefined()
    expect(dotSeg.refusal).toContain('ambiguous request-target')

    expect(readRequestTarget('/a/../b', 'GET', 'normalize').forwarded).toBe(
      '/b',
    )
    expect(readRequestTarget('/a/../b', 'GET', 'asSpelled').forwarded).toBe(
      '/a/../b',
    )
    expect(
      readRequestTarget('//double', 'GET', 'refuse').forwarded,
    ).toBeUndefined()
    expect(readRequestTarget('/ok/path?x=1', 'GET', 'refuse').forwarded).toBe(
      '/ok/path?x=1',
    )
  })

  test('hostMismatch validates Host header, duplicate Host headers, and TLS SNI', () => {
    const target = { hostname: 'api.example.com', port: 443, defaultPort: 443 }
    expect(
      hostMismatch(['api.example.com'], 'api.example.com', target),
    ).toBeUndefined()
    expect(
      hostMismatch(['api.example.com:443'], 'api.example.com', target),
    ).toBeUndefined()
    expect(hostMismatch(['evil.com'], 'api.example.com', target)).toContain(
      'Host header',
    )
    expect(
      hostMismatch(['api.example.com', 'evil.com'], 'api.example.com', target),
    ).toContain('more than one Host')
    expect(
      hostMismatch(['api.example.com'], 'other.example.com', target),
    ).toContain('TLS server name')
  })

  test('removeHeadersFolded strips - / _ / . separator variants', () => {
    expect(foldHeaderName('X_Custom.Header')).toBe('x-custom-header')
    const headers: Record<string, string | undefined> = {
      'set-cookie': 'a=1',
      x_secret_token: 'xyz',
      'x-keep': 'ok',
    }
    removeHeadersFolded(headers, ['Set-Cookie', 'x-secret-token'])
    expect(headers).toEqual({ 'x-keep': 'ok' })
  })
})

describe('HTTP & TLS proxy hardening integration', () => {
  let upstreamHttp: HttpServer
  let upstreamHttpPort: number
  let upstreamHttps: HttpsServer
  let upstreamHttpsPort: number
  let upstreamCA: MitmCA
  let mitmCA: MitmCA
  let lastSeenPath = ''
  let lastSeenHeaders: Record<string, string | string[] | undefined> = {}

  beforeAll(async () => {
    upstreamCA = createMitmCA({})
    mitmCA = createMitmCA({})
    const leaf = mintLeafCert(upstreamCA, '127.0.0.1')

    upstreamHttp = createHttpServer((req, res) => {
      lastSeenPath = req.url ?? ''
      lastSeenHeaders = req.headers
      res.writeHead(200, {
        'Content-Type': 'text/plain',
        'Set-Cookie': 'session=secret',
        x_internal_debug: 'leak',
        'X-Keep': 'yes',
      })
      res.end('ok')
    })
    await new Promise<void>(r => upstreamHttp.listen(0, '127.0.0.1', r))
    upstreamHttpPort = (upstreamHttp.address() as AddressInfo).port

    upstreamHttps = createHttpsServer(
      { cert: leaf.certPem, key: leaf.keyPem },
      (req, res) => {
        lastSeenPath = req.url ?? ''
        lastSeenHeaders = req.headers
        res.writeHead(200, {
          'Content-Type': 'text/plain',
          'Set-Cookie': 'tls-secret',
          'X-Keep': 'tls-yes',
        })
        res.end('tls-ok')
      },
    )
    await new Promise<void>(r => upstreamHttps.listen(0, '127.0.0.1', r))
    upstreamHttpsPort = (upstreamHttps.address() as AddressInfo).port
  })

  afterAll(async () => {
    await new Promise<void>(r => upstreamHttp.close(() => r()))
    await new Promise<void>(r => upstreamHttps.close(() => r()))
    disposeMitmCASync(upstreamCA)
    disposeMitmCASync(mitmCA)
  })

  async function withProxy(
    opts: Partial<HttpProxyServerOptions>,
    fn: (port: number) => Promise<void>,
  ): Promise<void> {
    const proxy = createHttpProxyServer({
      filter: () => true,
      ...opts,
    })
    await new Promise<void>(r => proxy.listen(0, '127.0.0.1', r))
    const port = (proxy.address() as AddressInfo).port
    try {
      await fn(port)
    } finally {
      proxy.closeAllConnections?.()
      await new Promise<void>(r => proxy.close(() => r()))
    }
  }

  test('refuseOpaqueTunnels rejects CONNECT without mitmCA with 403', async () => {
    await withProxy({ getRefuseOpaqueTunnels: () => true }, async proxyPort => {
      const res = await openConnect(proxyPort, `127.0.0.1:${upstreamHttpsPort}`)
      expect(res.statusLine).toContain('403')
      res.socket.destroy()
    })
  })

  test('requireHostMatch blocks mismatched Host header on plain HTTP', async () => {
    await withProxy({ getRequireHostMatch: () => true }, async proxyPort => {
      const bad = await rawHttpThroughProxy(
        proxyPort,
        `GET http://127.0.0.1:${upstreamHttpPort}/test HTTP/1.1\r\n` +
          `Host: evil.example.com\r\nConnection: close\r\n\r\n`,
      )
      expect(bad.statusLine).toContain('403')
      expect(bad.body).toContain('Host header')

      const ok = await rawHttpThroughProxy(
        proxyPort,
        `GET http://127.0.0.1:${upstreamHttpPort}/test HTTP/1.1\r\n` +
          `Host: 127.0.0.1:${upstreamHttpPort}\r\nConnection: close\r\n\r\n`,
      )
      expect(ok.statusLine).toContain('200')
    })
  })

  test('ambiguousRequestTarget refuses dot-segments in refuse mode and normalizes in normalize mode', async () => {
    await withProxy(
      { getAmbiguousRequestTarget: () => 'refuse' },
      async proxyPort => {
        const res = await rawHttpThroughProxy(
          proxyPort,
          `GET http://127.0.0.1:${upstreamHttpPort}/a/../secret HTTP/1.1\r\n` +
            `Host: 127.0.0.1:${upstreamHttpPort}\r\nConnection: close\r\n\r\n`,
        )
        expect(res.statusLine).toContain('400')
        expect(res.body).toContain('ambiguous request-target')
      },
    )

    await withProxy(
      { getAmbiguousRequestTarget: () => 'normalize' },
      async proxyPort => {
        const res = await rawHttpThroughProxy(
          proxyPort,
          `GET http://127.0.0.1:${upstreamHttpPort}/a/../clean HTTP/1.1\r\n` +
            `Host: 127.0.0.1:${upstreamHttpPort}\r\nConnection: close\r\n\r\n`,
        )
        expect(res.statusLine).toContain('200')
        expect(lastSeenPath).toBe('/clean')
      },
    )
  })

  test('allowPlaintextHeaderSet gates filterRequest setHeaders on plain HTTP; stripResponseHeaders strips response headers', async () => {
    let allowPlaintext = false
    let responseStatusSeen = 0
    await withProxy(
      {
        getAllowPlaintextHeaderSet: () => allowPlaintext,
        getStripResponseHeaders: () => ['set-cookie', 'x-internal-debug'],
        getFilterRequest: () => async () => ({
          action: 'allow',
          setHeaders: [['X-Injected', 'from-filter']],
          removeHeaders: ['X-Drop-Me'],
          onResponse: status => {
            responseStatusSeen = status
          },
        }),
      },
      async proxyPort => {
        const blocked = await rawHttpThroughProxy(
          proxyPort,
          `GET http://127.0.0.1:${upstreamHttpPort}/h HTTP/1.1\r\n` +
            `Host: 127.0.0.1:${upstreamHttpPort}\r\nX-Drop-Me: bye\r\nConnection: close\r\n\r\n`,
        )
        expect(blocked.statusLine).toContain('403')
        expect(blocked.body).toContain('allowPlaintextHeaderSet')

        allowPlaintext = true
        const allowed = await rawHttpThroughProxy(
          proxyPort,
          `GET http://127.0.0.1:${upstreamHttpPort}/h HTTP/1.1\r\n` +
            `Host: 127.0.0.1:${upstreamHttpPort}\r\nX-Drop-Me: bye\r\nConnection: close\r\n\r\n`,
        )
        expect(allowed.statusLine).toContain('200')
        expect(lastSeenHeaders['x-injected']).toBe('from-filter')
        expect(lastSeenHeaders['x-drop-me']).toBeUndefined()
        expect(allowed.headers.toLowerCase()).not.toContain('set-cookie')
        expect(allowed.headers.toLowerCase()).not.toContain('x_internal_debug')
        expect(allowed.headers.toLowerCase()).toContain('x-keep: yes')
        expect(responseStatusSeen).toBe(200)
      },
    )
  })

  test('TRACE method is refused with 405 when filterRequest is active', async () => {
    await withProxy(
      { getFilterRequest: () => async () => ({ action: 'allow' }) },
      async proxyPort => {
        const res = await rawHttpThroughProxy(
          proxyPort,
          `TRACE http://127.0.0.1:${upstreamHttpPort}/ HTTP/1.1\r\n` +
            `Host: 127.0.0.1:${upstreamHttpPort}\r\nConnection: close\r\n\r\n`,
        )
        expect(res.statusLine).toContain('405')
      },
    )
  })

  test('tlsTerminate.maxTunnels caps concurrent terminated tunnels with 503', async () => {
    await withProxy(
      {
        mitmCA,
        tlsTerminateUpstreamCA: upstreamCA.certPem,
        getMaxTerminatedTunnels: () => 1,
      },
      async proxyPort => {
        const first = await openConnect(
          proxyPort,
          `127.0.0.1:${upstreamHttpsPort}`,
        )
        expect(first.statusLine).toContain('200')
        // Complete TLS handshake so the tunnel is active and counted
        // (omit servername for IP literal per RFC 6066).
        const tlsSock = tlsConnect({
          socket: first.socket,
          ca: mitmCA.certPem,
          rejectUnauthorized: false,
        })
        await new Promise<void>((resolve, reject) => {
          tlsSock.once('secureConnect', () => resolve())
          tlsSock.once('error', reject)
        })

        // Second concurrent CONNECT hits maxTunnels=1 → 503
        const second = await openConnect(
          proxyPort,
          `127.0.0.1:${upstreamHttpsPort}`,
        )
        expect(second.statusLine).toContain('503')
        second.socket.destroy()

        // Closing the first tunnel frees the slot
        tlsSock.destroy()
        first.socket.destroy()
        await new Promise(r => setTimeout(r, 30))

        const third = await openConnect(
          proxyPort,
          `127.0.0.1:${upstreamHttpsPort}`,
        )
        expect(third.statusLine).toContain('200')
        third.socket.destroy()
      },
    )
  })

  test('SandboxInitializeConflictError rejects conflicting concurrent initialize() calls while deduping identical ones', async () => {
    const mgr = createSandboxManager()
    const cfgA = {
      network: { allowedDomains: ['example.com'], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    }
    const cfgB = {
      network: { allowedDomains: ['other.com'], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    }
    try {
      const p1 = mgr.initialize(cfgA)
      const pSame = mgr.initialize(cfgA)
      let conflictErr: unknown
      try {
        await mgr.initialize(cfgB)
      } catch (err) {
        conflictErr = err
      }
      await Promise.all([p1, pSame])
      expect(conflictErr).toBeInstanceOf(SandboxInitializeConflictError)
      expect((conflictErr as SandboxInitializeConflictError).code).toBe(
        'initialize_conflict',
      )
    } finally {
      await mgr.reset()
    }
  })

  test('plain HTTP request helper sanity check (no regression)', async () => {
    await withProxy({}, async proxyPort => {
      const status = await new Promise<number | undefined>(
        (resolve, reject) => {
          const req = httpRequest(
            {
              host: '127.0.0.1',
              port: proxyPort,
              path: `http://127.0.0.1:${upstreamHttpPort}/ping`,
            },
            res => {
              res.resume()
              res.on('end', () => resolve(res.statusCode))
            },
          )
          req.on('error', reject)
          req.end()
        },
      )
      expect(status).toBe(200)
    })
  })

  test('TLS-terminated path enforces requireHostMatch (Host & SNI), ambiguousRequestTarget, stripResponseHeaders, and filterRequest setHeaders', async () => {
    const tlsRequest = async (
      proxyPort: number,
      rawReq: string,
      sni?: string,
    ): Promise<string> => {
      const conn = await openConnect(
        proxyPort,
        `127.0.0.1:${upstreamHttpsPort}`,
      )
      expect(conn.statusLine).toContain('200')
      const tlsSock = tlsConnect({
        socket: conn.socket,
        ca: mitmCA.certPem,
        ...(sni ? { servername: sni } : {}),
        rejectUnauthorized: false,
      })
      await new Promise<void>((resolve, reject) => {
        tlsSock.once('secureConnect', () => resolve())
        tlsSock.once('error', reject)
      })
      return new Promise<string>((resolve, reject) => {
        let out = ''
        tlsSock.on('data', d => {
          out += d.toString('utf8')
        })
        tlsSock.once('end', () => resolve(out))
        tlsSock.once('error', reject)
        tlsSock.write(rawReq)
      })
    }

    await withProxy(
      {
        mitmCA,
        tlsTerminateUpstreamCA: upstreamCA.certPem,
        getRequireHostMatch: () => true,
        getAmbiguousRequestTarget: () => 'refuse',
        getStripResponseHeaders: () => ['set-cookie'],
        getAllowPlaintextHeaderSet: () => false,
        getFilterRequest: () => async () => ({
          action: 'allow',
          setHeaders: [['X-From-Tls-Filter', 'ok']],
        }),
      },
      async proxyPort => {
        // Mismatched Host header -> 403
        const badHost = await tlsRequest(
          proxyPort,
          `GET /ok HTTP/1.1\r\nHost: evil.example.com\r\nConnection: close\r\n\r\n`,
        )
        expect(badHost).toContain('403 Forbidden')
        expect(badHost).toContain('Host header')

        // Mismatched TLS SNI -> 403
        const badSni = await tlsRequest(
          proxyPort,
          `GET /ok HTTP/1.1\r\nHost: 127.0.0.1:${upstreamHttpsPort}\r\nConnection: close\r\n\r\n`,
          'spoofed.example.com',
        )
        expect(badSni).toContain('403 Forbidden')
        expect(badSni).toContain('TLS server name')

        // Ambiguous request-target -> 400
        const badPath = await tlsRequest(
          proxyPort,
          `GET /a/../secret HTTP/1.1\r\nHost: 127.0.0.1:${upstreamHttpsPort}\r\nConnection: close\r\n\r\n`,
        )
        expect(badPath).toContain('400 Bad Request')
        expect(badPath).toContain('ambiguous request-target')

        // Valid request -> 200, setHeaders applied on TLS even when allowPlaintextHeaderSet=false, Set-Cookie stripped
        const good = await tlsRequest(
          proxyPort,
          `GET /clean HTTP/1.1\r\nHost: 127.0.0.1:${upstreamHttpsPort}\r\nConnection: close\r\n\r\n`,
        )
        expect(good).toContain('200 OK')
        expect(lastSeenHeaders['x-from-tls-filter']).toBe('ok')
        expect(good.toLowerCase()).not.toContain('set-cookie')
        expect(good.toLowerCase()).toContain('x-keep: tls-yes')
      },
    )
  })

  test('filterRequest malformed decision fails closed (403) and custom deny status/mark are honored', async () => {
    let mode: 'malformed' | 'custom' = 'malformed'
    await withProxy(
      {
        getFilterRequest: () => async () =>
          mode === 'malformed'
            ? ({ action: 'allow', setHeaders: [['Bad Header', 'v']] } as never)
            : {
                action: 'deny',
                status: 451,
                mark: 'legal_block',
                reason: 'unavailable for legal reasons',
              },
      },
      async proxyPort => {
        const res1 = await rawHttpThroughProxy(
          proxyPort,
          `GET http://127.0.0.1:${upstreamHttpPort}/m HTTP/1.1\r\nHost: 127.0.0.1:${upstreamHttpPort}\r\nConnection: close\r\n\r\n`,
        )
        expect(res1.statusLine).toContain('403')
        expect(res1.body).toContain('malformed filterRequest decision')

        mode = 'custom'
        const res2 = await rawHttpThroughProxy(
          proxyPort,
          `GET http://127.0.0.1:${upstreamHttpPort}/m HTTP/1.1\r\nHost: 127.0.0.1:${upstreamHttpPort}\r\nConnection: close\r\n\r\n`,
        )
        expect(res2.statusLine).toContain('451')
        expect(res2.headers).toContain('X-Proxy-Error: legal_block')
        expect(res2.body).toContain('unavailable for legal reasons')
      },
    )
  })

  test('tlsTerminate.handshakeTimeoutMs closes stalled client TLS handshakes promptly', async () => {
    await withProxy(
      {
        mitmCA,
        tlsTerminateUpstreamCA: upstreamCA.certPem,
        getHandshakeTimeoutMs: () => 150,
      },
      async proxyPort => {
        const conn = await openConnect(
          proxyPort,
          `127.0.0.1:${upstreamHttpsPort}`,
        )
        expect(conn.statusLine).toContain('200')
        // Send a 3-byte TLS record prefix and stall — inner HTTPS server handshakeTimeout must close it
        conn.socket.write(Buffer.from([0x16, 0x03, 0x01]))
        const closed = await new Promise<boolean>(resolve => {
          const t = setTimeout(() => resolve(false), 2000)
          conn.socket.once('close', () => {
            clearTimeout(t)
            resolve(true)
          })
        })
        expect(closed).toBe(true)
      },
    )
  })

  test.if(isSupportedPlatform)(
    'SandboxManager E2E: refuseOpaqueTunnels blocks both CONNECT and SOCKS5, and updateConfig hot-swaps proxy hardening',
    async () => {
      const mgr = createSandboxManager()
      await mgr.initialize({
        network: {
          allowedDomains: ['127.0.0.1'],
          deniedDomains: [],
          refuseOpaqueTunnels: true,
        },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      })
      try {
        const proxyPort = mgr.getProxyPort()!
        const token = mgr.getProxyAuthToken()!
        const auth = `Basic ${Buffer.from(`srt:${token}`).toString('base64')}`

        // Opaque CONNECT blocked with 403
        const connectOut = await new Promise<string>((resolve, reject) => {
          const s = connect(proxyPort, '127.0.0.1', () => {
            s.write(
              `CONNECT 127.0.0.1:${upstreamHttpsPort} HTTP/1.1\r\n` +
                `Host: 127.0.0.1:${upstreamHttpsPort}\r\n` +
                `Proxy-Authorization: ${auth}\r\n\r\n`,
            )
          })
          const chunks: Buffer[] = []
          s.on('data', d =>
            chunks.push(Buffer.isBuffer(d) ? d : Buffer.from(d)),
          )
          s.on('error', reject)
          s.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
        })
        expect(connectOut).toContain('403 Forbidden')
        expect(connectOut).toContain('opaque-tunnel-refused')

        // SOCKS5 connection also blocked when refuseOpaqueTunnels is true
        const socksReply = await new Promise<number>((resolve, reject) => {
          const s = connect(proxyPort, '127.0.0.1', () => {
            // Greeting: ver=5, nmethods=1, method=2 (user/pass)
            s.write(Buffer.from([0x05, 0x01, 0x02]))
          })
          let step = 0
          s.on('data', chunk => {
            const b = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
            if (step === 0) {
              step = 1
              const user = Buffer.from('srt')
              const pass = Buffer.from(token)
              s.write(
                Buffer.concat([
                  Buffer.from([0x01, user.length]),
                  user,
                  Buffer.from([pass.length]),
                  pass,
                ]),
              )
            } else if (step === 1) {
              step = 2
              const req = Buffer.alloc(10)
              req[0] = 0x05
              req[1] = 0x01
              req[2] = 0x00
              req[3] = 0x01
              req[4] = 127
              req[5] = 0
              req[6] = 0
              req[7] = 1
              req.writeUInt16BE(upstreamHttpPort, 8)
              s.write(req)
            } else {
              s.destroy()
              resolve(b[1] ?? -1)
            }
          })
          s.on('error', reject)
        })
        expect(socksReply).not.toBe(0x00)

        // Hot-swap stripResponseHeaders + requireHostMatch via updateConfig
        mgr.updateConfig({
          network: {
            allowedDomains: ['127.0.0.1'],
            deniedDomains: [],
            requireHostMatch: true,
            stripResponseHeaders: ['set-cookie'],
          },
          filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
        })
        const res = await rawHttpThroughProxy(
          proxyPort,
          `GET http://127.0.0.1:${upstreamHttpPort}/live HTTP/1.1\r\n` +
            `Host: 127.0.0.1:${upstreamHttpPort}\r\n` +
            `Proxy-Authorization: ${auth}\r\nConnection: close\r\n\r\n`,
        )
        expect(res.statusLine).toContain('200')
        expect(res.headers.toLowerCase()).not.toContain('set-cookie')

        // updateConfig rejects toggling tlsTerminate or allowUnauthenticatedSocksProxy
        expect(() =>
          mgr.updateConfig({
            network: {
              allowedDomains: ['127.0.0.1'],
              deniedDomains: [],
              tlsTerminate: {},
            },
            filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
          }),
        ).toThrow(/tlsTerminate/)
        expect(() =>
          mgr.updateConfig({
            network: {
              allowedDomains: ['127.0.0.1'],
              deniedDomains: [],
              allowUnauthenticatedSocksProxy: true,
            },
            filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
          }),
        ).toThrow(/allowUnauthenticatedSocksProxy/)
      } finally {
        await mgr.reset()
      }
    },
  )

  async function startProxy(opts: Partial<HttpProxyServerOptions>) {
    const proxy = createHttpProxyServer({ filter: () => true, ...opts })
    await new Promise<void>(r => proxy.listen(0, '127.0.0.1', r))
    const port = (proxy.address() as AddressInfo).port
    return { proxy, port }
  }

  test('peekForClientHello timeout destroys socket instead of downgrading to opaque tunnel', async () => {
    const { proxy, port } = await startProxy({
      filter: () => true,
      mitmCA,
      tlsTerminateUpstreamCA: upstreamCA.certPem,
      getHandshakeTimeoutMs: () => 80,
    })
    try {
      const sock = connect(port, '127.0.0.1')
      const closed = new Promise<boolean>(resolve => {
        sock.once('close', () => resolve(true))
      })
      await new Promise<void>((resolve, reject) => {
        sock.once('connect', () => {
          sock.write(
            `CONNECT 127.0.0.1:${upstreamHttpsPort} HTTP/1.1\r\nHost: 127.0.0.1:${upstreamHttpsPort}\r\n\r\n`,
          )
        })
        sock.once('error', reject)
        let b = ''
        const onData = (d: Buffer) => {
          b += d.toString('latin1')
          if (b.includes('\r\n\r\n')) {
            sock.off('data', onData)
            resolve()
          }
        }
        sock.on('data', onData)
      })
      // Send only 2 bytes of a ClientHello and wait out handshakeTimeoutMs;
      // proxy must close the socket rather than fall back to opaque tunnel.
      sock.write(Buffer.from([0x16, 0x03]))
      expect(await closed).toBe(true)
    } finally {
      proxy.closeAllConnections?.()
      await new Promise<void>(r => proxy.close(() => r()))
    }
  })

  test('maxTunnels reserves slots synchronously so concurrent stalled CONNECTs cannot bypass cap', async () => {
    const { proxy, port } = await startProxy({
      filter: () => true,
      mitmCA,
      tlsTerminateUpstreamCA: upstreamCA.certPem,
      getMaxTerminatedTunnels: () => 1,
      getHandshakeTimeoutMs: () => 5000,
    })
    const openRawConnect = () =>
      new Promise<{ sock: ReturnType<typeof connect>; head: string }>(
        (resolve, reject) => {
          const sock = connect(port, '127.0.0.1', () => {
            sock.write(
              `CONNECT 127.0.0.1:${upstreamHttpsPort} HTTP/1.1\r\nHost: 127.0.0.1:${upstreamHttpsPort}\r\n\r\n`,
            )
          })
          sock.once('error', reject)
          let head = ''
          const onData = (d: Buffer) => {
            head += d.toString('latin1')
            if (head.includes('\r\n\r\n')) {
              sock.off('data', onData)
              resolve({ sock, head })
            }
          }
          sock.on('data', onData)
        },
      )
    try {
      // First CONNECT gets 200 and stalls before ClientHello (slot already reserved)
      const first = await openRawConnect()
      expect(first.head).toContain('200 Connection Established')
      try {
        // Second concurrent CONNECT must get 503 immediately
        const second = await openRawConnect()
        expect(second.head).toContain('503 Service Unavailable')
        expect(second.head).toContain('X-Proxy-Error: tunnel-limit-reached')
        second.sock.destroy()
      } finally {
        first.sock.destroy()
      }
    } finally {
      proxy.closeAllConnections?.()
      await new Promise<void>(r => proxy.close(() => r()))
    }
  })

  test('allowPlaintextHeaderSet: false refuses setHeaders on GET https:// over http:// parent proxy, and rejects port 0', async () => {
    const parentProxy = resolveParentProxy({
      http: `http://127.0.0.1:${upstreamHttpPort}`,
      https: `http://127.0.0.1:${upstreamHttpPort}`,
    })
    const { proxy, port } = await startProxy({
      filter: () => true,
      getParentProxy: () => parentProxy,
      getAllowPlaintextHeaderSet: () => false,
      getFilterRequest: () => () => ({
        action: 'allow',
        setHeaders: [['Authorization', 'Bearer SECRET']],
      }),
    })
    try {
      const res = await rawHttpThroughProxy(
        port,
        `GET https://api.example.com/v1 HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n`,
      )
      expect(res.statusLine).toContain('403')
      expect(res.headers).toContain('X-Proxy-Error: plaintext_header_set')

      // Port 0 rejected with 400
      const zeroPort = await rawHttpThroughProxy(
        port,
        `GET http://127.0.0.1:0/ HTTP/1.1\r\nHost: 127.0.0.1:0\r\nConnection: close\r\n\r\n`,
      )
      expect(zeroPort.statusLine).toContain('400')
    } finally {
      proxy.closeAllConnections?.()
      await new Promise<void>(r => proxy.close(() => r()))
    }
  })

  test('TRACE is refused with 405 when credential masking runs without filterRequest; OPTIONS * and live config updates work on open TLS tunnels', async () => {
    let stripHeaders: string[] | undefined = undefined
    let filterFn: HttpProxyServerOptions['getFilterRequest'] = () => undefined
    const { proxy, port } = await startProxy({
      filter: () => true,
      mitmCA,
      tlsTerminateUpstreamCA: upstreamCA.certPem,
      getMutateHeaders: () => () => {},
      getAmbiguousRequestTarget: () => 'refuse',
      getStripResponseHeaders: () => stripHeaders,
      getFilterRequest: () => filterFn?.(),
    })
    try {
      // Open one persistent keep-alive TLS tunnel
      const sock = connect(port, '127.0.0.1')
      await new Promise<void>((resolve, reject) => {
        sock.once('connect', () => {
          sock.write(
            `CONNECT 127.0.0.1:${upstreamHttpsPort} HTTP/1.1\r\nHost: 127.0.0.1:${upstreamHttpsPort}\r\n\r\n`,
          )
        })
        sock.once('error', reject)
        let b = ''
        const onData = (d: Buffer) => {
          b += d.toString('latin1')
          if (b.includes('\r\n\r\n')) {
            sock.off('data', onData)
            resolve()
          }
        }
        sock.on('data', onData)
      })
      const tlsSock = tlsConnect({
        socket: sock,
        ca: mitmCA.certPem,
        rejectUnauthorized: false,
      })
      await new Promise<void>((resolve, reject) => {
        tlsSock.once('secureConnect', () => resolve())
        tlsSock.once('error', reject)
      })

      const sendOne = (raw: string): Promise<string> =>
        new Promise((resolve, reject) => {
          let buf = ''
          const finish = () => {
            tlsSock.off('data', onData)
            tlsSock.off('end', onEnd)
            tlsSock.off('error', onErr)
            resolve(buf)
          }
          const onEnd = () => finish()
          const onErr = (err: Error) => {
            tlsSock.off('data', onData)
            tlsSock.off('end', onEnd)
            reject(err)
          }
          const onData = (d: Buffer) => {
            buf += d.toString('utf8')
            if (buf.includes('\r\n\r\n')) {
              const [headPart, bodyPart = ''] = buf.split('\r\n\r\n')
              const clMatch = /content-length:\s*(\d+)/i.exec(headPart!)
              if (
                (clMatch &&
                  Buffer.byteLength(bodyPart) >= Number(clMatch[1])) ||
                buf.endsWith('0\r\n\r\n')
              ) {
                finish()
              }
            }
          }
          tlsSock.on('data', onData)
          tlsSock.once('end', onEnd)
          tlsSock.once('error', onErr)
          tlsSock.write(raw)
        })

      // 1. TRACE refused with 405 even with filterRequest undefined
      const traceResp = await sendOne(
        `TRACE / HTTP/1.1\r\nHost: 127.0.0.1:${upstreamHttpsPort}\r\n\r\n`,
      )
      expect(traceResp).toContain('405')
      expect(traceResp).toContain('X-Proxy-Error: method_refused')

      // 2. First GET on keep-alive tunnel keeps Set-Cookie
      const firstGet = await sendOne(
        `GET /one HTTP/1.1\r\nHost: 127.0.0.1:${upstreamHttpsPort}\r\n\r\n`,
      )
      expect(firstGet).toContain('200 OK')
      expect(firstGet.toLowerCase()).toContain('set-cookie')

      // 3. Hot-swap stripResponseHeaders + filterRequest on the SAME open tunnel
      stripHeaders = ['set-cookie']
      const seenUrls: string[] = []
      filterFn = () => req => {
        seenUrls.push(req.url)
        return { action: 'allow' }
      }
      const secondGet = await sendOne(
        `GET /two HTTP/1.1\r\nHost: 127.0.0.1:${upstreamHttpsPort}\r\nConnection: close\r\n\r\n`,
      )
      expect(secondGet).toContain('200 OK')
      expect(secondGet.toLowerCase()).not.toContain('set-cookie')
      expect(seenUrls).toEqual([`https://127.0.0.1:${upstreamHttpsPort}/two`])
      // Verify OPTIONS * target parsing produces '*' (normalized safely to '/' for Request URL)
      expect(readRequestTarget('*', 'OPTIONS', 'refuse').forwarded).toBe('*')
      tlsSock.destroy()
    } finally {
      proxy.closeAllConnections?.()
      await new Promise<void>(r => proxy.close(() => r()))
    }
  })

  test('handshakeTimeoutMs bounds direct upstream TLS handshakes that stall', async () => {
    const stalledServer = createTcpServer(sock => {
      sock.resume() // Accept TCP and never send TLS ServerHello
    })
    await new Promise<void>(r => stalledServer.listen(0, '127.0.0.1', r))
    const stalledPort = (stalledServer.address() as AddressInfo).port

    const { proxy, port } = await startProxy({
      filter: () => true,
      mitmCA,
      getHandshakeTimeoutMs: () => 120,
    })
    try {
      const sock = connect(port, '127.0.0.1')
      await new Promise<void>((resolve, reject) => {
        sock.once('connect', () => {
          sock.write(
            `CONNECT 127.0.0.1:${stalledPort} HTTP/1.1\r\nHost: 127.0.0.1:${stalledPort}\r\n\r\n`,
          )
        })
        sock.once('error', reject)
        let b = ''
        const onData = (d: Buffer) => {
          b += d.toString('latin1')
          if (b.includes('\r\n\r\n')) {
            sock.off('data', onData)
            resolve()
          }
        }
        sock.on('data', onData)
      })
      const tlsSock = tlsConnect({
        socket: sock,
        ca: mitmCA.certPem,
        rejectUnauthorized: false,
      })
      await new Promise<void>((resolve, reject) => {
        tlsSock.once('secureConnect', () => resolve())
        tlsSock.once('error', reject)
      })
      const resp = await new Promise<string>((resolve, reject) => {
        let out = ''
        tlsSock.on('data', d => {
          out += d.toString('utf8')
        })
        tlsSock.once('end', () => resolve(out))
        tlsSock.once('error', reject)
        tlsSock.write(
          `GET /stall HTTP/1.1\r\nHost: 127.0.0.1:${stalledPort}\r\nConnection: close\r\n\r\n`,
        )
      })
      expect(resp).toContain('502 Bad Gateway')
    } finally {
      proxy.closeAllConnections?.()
      await new Promise<void>(r => proxy.close(() => r()))
      stalledServer.close()
    }
  })

  test('initialize and updateConfig throw ZodError (not TypeError) on malformed network and dedupe key-reordered configs', async () => {
    const mgr = createSandboxManager()
    let initErr: unknown
    try {
      await mgr.initialize({ network: null } as never)
    } catch (err) {
      initErr = err
    }
    expect(initErr).toBeInstanceOf(ZodError)

    await mgr.initialize({
      network: { allowedDomains: [], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })
    try {
      expect(() => mgr.updateConfig({ network: null } as never)).toThrow(
        ZodError,
      )
    } finally {
      await mgr.reset()
    }

    // Identical concurrent initialize() with reordered keys must dedupe cleanly
    const mgr2 = createSandboxManager()
    try {
      await Promise.all([
        mgr2.initialize({
          network: { allowedDomains: ['example.com'], deniedDomains: [] },
          filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
        }),
        mgr2.initialize({
          filesystem: { denyWrite: [], allowWrite: [], denyRead: [] },
          network: { deniedDomains: [], allowedDomains: ['example.com'] },
        }),
      ])
    } finally {
      await mgr2.reset()
    }
  })
})
