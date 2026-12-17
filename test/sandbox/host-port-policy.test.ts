import { afterAll, beforeAll, describe, expect, it } from 'bun:test'
import { createServer, request, type Server } from 'node:http'
import { connect, type AddressInfo } from 'node:net'
import {
  createSandboxManager,
  type ISandboxManager,
} from '../../src/sandbox/sandbox-manager.js'
import type { SandboxRuntimeConfig } from '../../src/sandbox/sandbox-config.js'
import { isLinux, isMacOS } from '../helpers/platform.js'
import { spawnAsync } from '../helpers/spawn.js'

function startLocalServer(
  host: string,
): Promise<{ server: Server; port: number }> {
  return new Promise((resolve, reject) => {
    const server = createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/plain' })
      res.end('ok')
    })
    server.on('error', reject)
    server.listen(0, host, () => {
      const addr = server.address() as AddressInfo
      resolve({ server, port: addr.port })
    })
  })
}

function closeServer(server: Server | undefined): Promise<void> {
  if (!server) return Promise.resolve()
  return new Promise(resolve => server.close(() => resolve()))
}

function httpViaProxy(
  manager: ISandboxManager,
  destHost: string,
  destPort: number,
): Promise<{ status: number | undefined; xProxyError: string | undefined }> {
  return new Promise((resolve, reject) => {
    const token = manager.getProxyAuthToken()
    const hostHeader = destHost.includes(':') ? `[${destHost}]` : destHost
    const req = request(
      {
        host: '127.0.0.1',
        port: manager.getProxyPort(),
        path: `http://${hostHeader}:${destPort}/`,
        headers: {
          'Proxy-Authorization': `Basic ${Buffer.from(`srt:${token}`).toString('base64')}`,
        },
      },
      res => {
        res.resume()
        res.on('end', () => {
          const header = res.headers['x-proxy-error']
          resolve({
            status: res.statusCode,
            xProxyError: Array.isArray(header) ? header[0] : header,
          })
        })
      },
    )
    req.on('error', reject)
    req.end()
  })
}

function connectViaProxy(
  manager: ISandboxManager,
  destHost: string,
  destPort: number,
): Promise<{ status: number; xProxyError: string | undefined }> {
  return new Promise(resolve => {
    const token = manager.getProxyAuthToken()
    const hostHeader = destHost.includes(':') ? `[${destHost}]` : destHost
    const req = request({
      host: '127.0.0.1',
      port: manager.getProxyPort(),
      method: 'CONNECT',
      path: `${hostHeader}:${destPort}`,
      headers: {
        Host: `${hostHeader}:${destPort}`,
        'Proxy-Authorization': `Basic ${Buffer.from(`srt:${token}`).toString('base64')}`,
      },
    })
    req.on('connect', (res, socket) => {
      socket.destroy()
      const header = res.headers['x-proxy-error']
      resolve({
        status: res.statusCode ?? 0,
        xProxyError: Array.isArray(header) ? header[0] : header,
      })
    })
    req.on('response', res => {
      res.resume()
      const header = res.headers['x-proxy-error']
      resolve({
        status: res.statusCode ?? 0,
        xProxyError: Array.isArray(header) ? header[0] : header,
      })
    })
    // Policy denials close the tunnel without an HTTP response; browsers read
    // that as ERR_PROXY_CONNECTION_FAILED ("This site can't be reached").
    req.on('error', () => resolve({ status: 0, xProxyError: undefined }))
    req.end()
  })
}

/**
 * Minimal SOCKS5 CONNECT with username/password auth (RFC 1929) to test the
 * SOCKS leg of the mux proxy directly. Returns the SOCKS5 reply code (0x00 =
 * succeeded, 0x02 = connection not allowed by ruleset).
 */
function socksConnectViaProxy(
  manager: ISandboxManager,
  destHost: string,
  destPort: number,
): Promise<number> {
  return new Promise((resolve, reject) => {
    const token = manager.getProxyAuthToken()
    const socket = connect(manager.getProxyPort()!, '127.0.0.1')
    const chunks: Buffer[] = []
    let stage: 'greeting' | 'auth' | 'connect' = 'greeting'

    const finish = (code: number) => {
      socket.destroy()
      resolve(code)
    }

    socket.on('error', reject)
    socket.on('connect', () => {
      // Greeting: VER=5, NMETHODS=1, METHOD=0x02 (username/password)
      socket.write(Buffer.from([0x05, 0x01, 0x02]))
    })
    socket.on('data', data => {
      chunks.push(data)
      const buf = Buffer.concat(chunks)
      if (stage === 'greeting' && buf.length >= 2) {
        chunks.length = 0
        if (buf[1] !== 0x02) {
          finish(-1)
          return
        }
        stage = 'auth'
        const user = Buffer.from('srt', 'utf8')
        const pass = Buffer.from(token, 'utf8')
        const authPacket = Buffer.concat([
          Buffer.from([0x01, user.length]),
          user,
          Buffer.from([pass.length]),
          pass,
        ])
        socket.write(authPacket)
      } else if (stage === 'auth' && buf.length >= 2) {
        chunks.length = 0
        if (buf[1] !== 0x00) {
          finish(-1)
          return
        }
        stage = 'connect'
        const hostBuf = Buffer.from(destHost, 'utf8')
        const portBuf = Buffer.alloc(2)
        portBuf.writeUInt16BE(destPort, 0)
        // ATYP=0x03 (domain name) works for hostnames and IP strings in SOCKS5
        const reqPacket = Buffer.concat([
          Buffer.from([0x05, 0x01, 0x00, 0x03, hostBuf.length]),
          hostBuf,
          portBuf,
        ])
        socket.write(reqPacket)
      } else if (stage === 'connect' && buf.length >= 4) {
        finish(buf[1]!)
      }
    })
  })
}

describe('Host:Port Network Policy (HTTP, CONNECT, and SOCKS5)', () => {
  let serverA: Server | undefined
  let serverB: Server | undefined
  let serverV6: Server | undefined
  let portA = 0
  let portB = 0
  let portV6 = 0
  let hasIpv6 = false

  beforeAll(async () => {
    const a = await startLocalServer('127.0.0.1')
    const b = await startLocalServer('127.0.0.1')
    serverA = a.server
    portA = a.port
    serverB = b.server
    portB = b.port
    try {
      const v6 = await startLocalServer('::1')
      serverV6 = v6.server
      portV6 = v6.port
      hasIpv6 = true
    } catch {
      hasIpv6 = false
    }
  })

  afterAll(async () => {
    await Promise.all([
      closeServer(serverA),
      closeServer(serverB),
      closeServer(serverV6),
    ])
  })

  const makeConfig = (
    network: SandboxRuntimeConfig['network'],
  ): SandboxRuntimeConfig => ({
    network,
    filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
  })

  it('allows only the paired host:port on HTTP, CONNECT, and SOCKS5', async () => {
    const mgr = createSandboxManager()
    await mgr.initialize(
      makeConfig({
        allowedDomains: [`127.0.0.1:${portA}`],
        deniedDomains: [],
      }),
    )
    try {
      const okHttp = await httpViaProxy(mgr, '127.0.0.1', portA)
      expect(okHttp.status).toBe(200)

      const blockedHttp = await httpViaProxy(mgr, '127.0.0.1', portB)
      expect(blockedHttp.status).toBe(403)
      expect(blockedHttp.xProxyError).toBe('blocked-by-allowlist')

      const okConnect = await connectViaProxy(mgr, '127.0.0.1', portA)
      expect(okConnect.status).toBe(200)

      const blockedConnect = await connectViaProxy(mgr, '127.0.0.1', portB)
      expect(blockedConnect.status).toBe(0)
      expect(blockedConnect.xProxyError).toBeUndefined()

      const okSocks = await socksConnectViaProxy(mgr, '127.0.0.1', portA)
      expect(okSocks).toBe(0x00)

      const blockedSocks = await socksConnectViaProxy(mgr, '127.0.0.1', portB)
      expect(blockedSocks).toBe(0x02)
    } finally {
      await mgr.reset()
    }
  })

  it('deniedDomains host:port subtracts a specific port while allowing others', async () => {
    const mgr = createSandboxManager()
    await mgr.initialize(
      makeConfig({
        allowedDomains: ['127.0.0.1'],
        deniedDomains: [`127.0.0.1:${portB}`],
      }),
    )
    try {
      expect((await httpViaProxy(mgr, '127.0.0.1', portA)).status).toBe(200)
      expect((await httpViaProxy(mgr, '127.0.0.1', portB)).status).toBe(403)
      expect(await socksConnectViaProxy(mgr, '127.0.0.1', portA)).toBe(0x00)
      expect(await socksConnectViaProxy(mgr, '127.0.0.1', portB)).toBe(0x02)
    } finally {
      await mgr.reset()
    }
  })

  it('deniedDomains *:port blocks that port across all hosts', async () => {
    const mgr = createSandboxManager()
    await mgr.initialize(
      makeConfig({
        allowedDomains: ['127.0.0.1'],
        deniedDomains: [`*:${portB}`],
      }),
    )
    try {
      expect((await httpViaProxy(mgr, '127.0.0.1', portA)).status).toBe(200)
      expect((await httpViaProxy(mgr, '127.0.0.1', portB)).status).toBe(403)
    } finally {
      await mgr.reset()
    }
  })

  it('global allowedPorts cannot be widened by host:port in allowedDomains', async () => {
    const mgr = createSandboxManager()
    await mgr.initialize(
      makeConfig({
        allowedDomains: [`127.0.0.1:${portA}`],
        deniedDomains: [],
        allowedPorts: [portB],
      }),
    )
    try {
      const blocked = await httpViaProxy(mgr, '127.0.0.1', portA)
      expect(blocked.status).toBe(403)
      expect(blocked.xProxyError).toBe('blocked-by-port')
    } finally {
      await mgr.reset()
    }
  })

  it('supports IPv6 [::1]:port rules and canonical matching', async () => {
    if (!hasIpv6) return
    const mgr = createSandboxManager()
    await mgr.initialize(
      makeConfig({
        allowedDomains: [`[::1]:${portV6}`],
        deniedDomains: [],
      }),
    )
    try {
      expect((await httpViaProxy(mgr, '::1', portV6)).status).toBe(200)
      expect((await httpViaProxy(mgr, '0:0:0:0:0:0:0:1', portV6)).status).toBe(
        200,
      )
      expect((await httpViaProxy(mgr, '::1', portV6 + 1)).status).toBe(403)
      expect(await socksConnectViaProxy(mgr, '::1', portV6)).toBe(0x00)
      expect(await socksConnectViaProxy(mgr, '::1', portV6 + 1)).toBe(0x02)
    } finally {
      await mgr.reset()
    }
  })

  it('records structured network denials in SandboxViolationStore', async () => {
    const mgr = createSandboxManager()
    await mgr.initialize(
      makeConfig({
        allowedDomains: [`127.0.0.1:${portA}`],
        deniedDomains: [`127.0.0.1:${portB}`],
        allowedPorts: [portA, portB],
      }),
    )

    const recorded: Array<{
      kind?: string
      host?: string
      port?: number
      reason?: string
    }> = []
    const unsub = mgr.getSandboxViolationStore().onViolation(v => {
      recorded.push({
        kind: v.kind,
        host: v.host,
        port: v.port,
        reason: v.reason,
      })
    })

    try {
      // Denied by deniedDomains (portB)
      expect((await httpViaProxy(mgr, '127.0.0.1', portB)).status).toBe(403)
      // Denied by global allowedPorts
      expect((await httpViaProxy(mgr, '127.0.0.1', portB + 1)).status).toBe(403)
      // Denied by allowlist (not in allowedDomains)
      expect((await httpViaProxy(mgr, 'example.com', portA)).status).toBe(403)

      expect(recorded).toEqual([
        {
          kind: 'network',
          host: '127.0.0.1',
          port: portB,
          reason: 'denied',
        },
        {
          kind: 'network',
          host: '127.0.0.1',
          port: portB + 1,
          reason: 'port',
        },
        {
          kind: 'network',
          host: 'example.com',
          port: portA,
          reason: 'allowlist',
        },
      ])
    } finally {
      unsub()
      await mgr.reset()
    }
  })

  it('enforces port-scoped DNS rebinding blocks and records dns-rebinding violations', async () => {
    const mgr = createSandboxManager()
    await mgr.initialize(
      makeConfig({
        allowedDomains: ['localhost'],
        deniedDomains: [`127.0.0.1:${portB}`, `[::1]:${portB}`],
      }),
    )

    const reasons: Array<{ host?: string; port?: number; reason?: string }> = []
    const unsub = mgr.getSandboxViolationStore().onViolation(v => {
      reasons.push({ host: v.host, port: v.port, reason: v.reason })
    })

    try {
      // localhost on portA is allowed (DNS resolves to loopback, portA is not denied)
      expect((await httpViaProxy(mgr, 'localhost', portA)).status).toBe(200)
      expect(await socksConnectViaProxy(mgr, 'localhost', portA)).toBe(0x00)

      // localhost on portB passes filterNetworkRequest ('localhost' allowed),
      // then resolved-address-guard blocks the resolved loopback IP for portB with 403
      expect((await httpViaProxy(mgr, 'localhost', portB)).status).toBe(403)
      expect(await socksConnectViaProxy(mgr, 'localhost', portB)).not.toBe(0x00)

      expect(
        reasons.some(
          r =>
            r.host === 'localhost' &&
            r.port === portB &&
            r.reason === 'dns-rebinding',
        ),
      ).toBe(true)
    } finally {
      unsub()
      await mgr.reset()
    }
  })

  it('records allowlist violations when ask callback denies or throws', async () => {
    const mgr = createSandboxManager()
    let shouldThrow = false
    await mgr.initialize(
      makeConfig({
        allowedDomains: [],
        deniedDomains: [],
      }),
      async () => {
        if (shouldThrow) throw new Error('callback boom')
        return false
      },
    )

    const recorded: Array<{ host?: string; port?: number; reason?: string }> =
      []
    const unsub = mgr.getSandboxViolationStore().onViolation(v => {
      recorded.push({ host: v.host, port: v.port, reason: v.reason })
    })

    try {
      expect((await httpViaProxy(mgr, 'ask-deny.example', 8080)).status).toBe(
        403,
      )
      shouldThrow = true
      expect((await httpViaProxy(mgr, 'ask-throw.example', 8443)).status).toBe(
        403,
      )

      expect(recorded).toEqual([
        { host: 'ask-deny.example', port: 8080, reason: 'allowlist' },
        { host: 'ask-throw.example', port: 8443, reason: 'allowlist' },
      ])
    } finally {
      unsub()
      await mgr.reset()
    }
  })

  it.if(isLinux || isMacOS)(
    'sandboxed curl reaches allowed 127.0.0.1:port without --noproxy while other ports stay blocked',
    async () => {
      const mgr = createSandboxManager()
      await mgr.initialize(
        makeConfig({
          allowedDomains: [`127.0.0.1:${portA}`],
          deniedDomains: [],
        }),
      )
      try {
        const allowedCmd = await mgr.wrapWithSandbox(
          `curl -sS --max-time 3 http://127.0.0.1:${portA}/`,
        )
        const allowedRes = await spawnAsync(allowedCmd, {
          shell: true,
          encoding: 'utf8',
          timeout: 10_000,
        })
        expect(allowedRes.status).toBe(0)
        expect(allowedRes.stdout).toBe('ok')

        const blockedCmd = await mgr.wrapWithSandbox(
          `curl -s -o /dev/null -w "%{http_code}" --max-time 3 http://127.0.0.1:${portB}/`,
        )
        const blockedRes = await spawnAsync(blockedCmd, {
          shell: true,
          encoding: 'utf8',
          timeout: 10_000,
        })
        expect(blockedRes.stdout.trim()).toBe('403')
      } finally {
        await mgr.reset()
      }
    },
  )
})
