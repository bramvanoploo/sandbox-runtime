import { afterAll, beforeAll, describe, expect, it } from 'bun:test'
import { randomBytes } from 'node:crypto'
import {
  createServer as createHttpServer,
  request as httpRequest,
  type Server as HttpServer,
} from 'node:http'
import { connect, type AddressInfo } from 'node:net'
import {
  createSandboxManager,
  type NetworkAllowedEvent,
} from '../../src/index.js'
import { encodeProxyUser } from '../../src/sandbox/proxy-auth.js'
import { isSupportedPlatform } from '../helpers/platform.js'

function proxyGet(
  proxyPort: number,
  targetUrl: string,
  proxyUser: string,
  token: string,
): Promise<{ status: number | undefined; body: string }> {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        host: '127.0.0.1',
        port: proxyPort,
        path: targetUrl,
        headers: {
          'Proxy-Authorization': `Basic ${Buffer.from(`${proxyUser}:${token}`).toString('base64')}`,
        },
      },
      res => {
        const chunks: Buffer[] = []
        res.on('data', d => chunks.push(d))
        res.on('end', () =>
          resolve({
            status: res.statusCode,
            body: Buffer.concat(chunks).toString('utf8'),
          }),
        )
      },
    )
    req.on('error', reject)
    req.end()
  })
}

function proxyConnect(
  proxyPort: number,
  authority: string,
  proxyUser: string,
  token: string,
): Promise<string> {
  return new Promise((resolve, reject) => {
    const auth = Buffer.from(`${proxyUser}:${token}`).toString('base64')
    const sock = connect(proxyPort, '127.0.0.1', () => {
      sock.write(
        `CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\nProxy-Authorization: Basic ${auth}\r\n\r\n`,
      )
    })
    let buf = ''
    sock.on('data', chunk => {
      buf += chunk.toString('utf8')
      if (buf.includes('\r\n\r\n')) {
        sock.destroy()
        resolve(buf)
      }
    })
    sock.on('end', () => resolve(buf))
    sock.on('error', reject)
  })
}

function socksConnect(
  proxyPort: number,
  user: string,
  pass: string,
  targetHost: string,
  targetPort: number,
): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = connect(proxyPort, '127.0.0.1', () => {
      s.write(Buffer.from([0x05, 0x01, 0x02]))
    })
    let step = 0
    s.on('data', chunk => {
      const b = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
      if (step === 0) {
        step = 1
        const u = Buffer.from(user)
        const p = Buffer.from(pass)
        s.write(
          Buffer.concat([
            Buffer.from([0x01, u.length]),
            u,
            Buffer.from([p.length]),
            p,
          ]),
        )
      } else if (step === 1) {
        step = 2
        const hostBuf = Buffer.from(targetHost, 'utf8')
        const portBuf = Buffer.alloc(2)
        portBuf.writeUInt16BE(targetPort, 0)
        s.write(
          Buffer.concat([
            Buffer.from([0x05, 0x01, 0x00, 0x03, hostBuf.length]),
            hostBuf,
            portBuf,
          ]),
        )
      } else {
        s.destroy()
        resolve(b[1] ?? -1)
      }
    })
    s.on('error', reject)
  })
}

describe.if(isSupportedPlatform)('network_allowed telemetry events', () => {
  let origin: HttpServer
  let originPort: number

  beforeAll(async () => {
    origin = createHttpServer((_req, res) => {
      res.writeHead(200)
      res.end('ok')
    })
    await new Promise<void>(r => origin.listen(0, '127.0.0.1', r))
    originPort = (origin.address() as AddressInfo).port
  })

  afterAll(async () => {
    origin.closeAllConnections?.()
    await new Promise<void>(r => origin.close(() => r()))
  })

  it('emits network_allowed for allowlist, command-allowlist, and ask-callback across HTTP, CONNECT, and SOCKS5', async () => {
    const mgr = createSandboxManager()
    const cmdId = randomBytes(16).toString('base64url')
    const events: NetworkAllowedEvent[] = []
    let askAllow = true

    await mgr.initialize(
      {
        network: {
          allowedDomains: [`127.0.0.1:${originPort}`],
          deniedDomains: ['blocked.example'],
        },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      },
      async () => askAllow,
    )

    try {
      const proxyPort = mgr.getProxyPort()!
      const token = mgr.getProxyAuthToken()!
      const unsub = mgr.onNetworkAllowed(e => events.push(e))

      // 1. Plain HTTP allowlist hit (using shorthand inet_aton host to verify canonicalization)
      const res1 = await proxyGet(
        proxyPort,
        `http://127.1:${originPort}/`,
        'srt',
        token,
      )
      expect(res1.status).toBe(200)
      expect(events).toHaveLength(1)
      expect(events[0]?.host).toBe('127.0.0.1')
      expect(events[0]?.port).toBe(originPort)
      expect(events[0]?.source).toBe('allowlist')
      expect(events[0]?.rule).toBe(`127.0.0.1:${originPort}`)
      expect(events[0]?.command).toBeUndefined()
      expect(events[0]?.timestamp).toBeInstanceOf(Date)

      // 2. CONNECT allowlist hit
      const connectRes = await proxyConnect(
        proxyPort,
        `127.0.0.1:${originPort}`,
        'srt',
        token,
      )
      expect(connectRes).toContain('200 Connection Established')
      expect(events).toHaveLength(2)
      expect(events[1]?.source).toBe('allowlist')
      expect(events[1]?.rule).toBe(`127.0.0.1:${originPort}`)

      // 3. Per-command allowlist hit with commandText attribution
      mgr.updateConfig({
        network: { allowedDomains: [], deniedDomains: ['blocked.example'] },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      })
      mgr.registerCommandNetworkLists(cmdId, {
        allowedDomains: [`127.0.0.1:${originPort}`],
      })
      await mgr.wrapWithSandbox('true', undefined, undefined, undefined, {
        commandId: cmdId,
        commandText: 'my-allowed-cmd',
      })
      const socksReply = await socksConnect(
        proxyPort,
        encodeProxyUser(cmdId),
        token,
        '127.0.0.1',
        originPort,
      )
      expect(socksReply).toBe(0x00)
      expect(events).toHaveLength(3)
      expect(events[2]?.host).toBe('127.0.0.1')
      expect(events[2]?.port).toBe(originPort)
      expect(events[2]?.source).toBe('command-allowlist')
      expect(events[2]?.rule).toBe(`127.0.0.1:${originPort}`)
      expect(events[2]?.command).toBe('my-allowed-cmd')

      // 4. Ask-callback allow hit (no rule field)
      mgr.unregisterCommandNetworkLists(cmdId)
      askAllow = true
      const askAllowRes = await proxyGet(
        proxyPort,
        `http://127.0.0.1:${originPort}/`,
        'srt',
        token,
      )
      expect(askAllowRes.status).toBe(200)
      expect(events).toHaveLength(4)
      expect(events[3]?.source).toBe('ask-callback')
      expect(events[3]?.rule).toBeUndefined()

      // 5. Denied requests emit violation and NOT network_allowed
      askAllow = false
      const deniedByAsk = await proxyGet(
        proxyPort,
        `http://127.0.0.1:${originPort}/`,
        'srt',
        token,
      )
      expect(deniedByAsk.status).toBe(403)
      const deniedByRule = await proxyGet(
        proxyPort,
        'http://blocked.example:80/',
        'srt',
        token,
      )
      expect(deniedByRule.status).toBe(403)
      expect(events).toHaveLength(4)

      const violations = mgr.getSandboxViolationStore().getViolations()
      expect(
        violations.some(
          v => v.kind === 'network' && v.host === 'blocked.example',
        ),
      ).toBe(true)

      // 6. Unsubscribe stops further delivery
      unsub()
      askAllow = true
      const afterUnsub = await proxyGet(
        proxyPort,
        `http://127.0.0.1:${originPort}/`,
        'srt',
        token,
      )
      expect(afterUnsub.status).toBe(200)
      expect(events).toHaveLength(4)
    } finally {
      await mgr.reset()
    }
  })

  it('does not emit network_allowed when resolved-address guard blocks DNS rebinding', async () => {
    const mgr = createSandboxManager()
    const events: NetworkAllowedEvent[] = []

    await mgr.initialize({
      network: {
        allowedDomains: ['localhost'],
        deniedDomains: ['127.0.0.1', '::1'],
      },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })

    try {
      const proxyPort = mgr.getProxyPort()!
      const token = mgr.getProxyAuthToken()!
      mgr.onNetworkAllowed(e => events.push(e))

      // Plain HTTP: localhost passes domain filter, then guard blocks 127.0.0.1 / ::1
      const httpRes = await proxyGet(
        proxyPort,
        `http://localhost:${originPort}/`,
        'srt',
        token,
      )
      expect(httpRes.status).toBe(403)

      // CONNECT: same rebinding block
      const connectRes = await proxyConnect(
        proxyPort,
        `localhost:${originPort}`,
        'srt',
        token,
      )
      expect(connectRes).toContain('403 Forbidden')
      expect(connectRes).toContain('address_not_allowed')

      // SOCKS5: same rebinding block
      const socksRes = await socksConnect(
        proxyPort,
        'srt',
        token,
        'localhost',
        originPort,
      )
      expect(socksRes).not.toBe(0x00)

      expect(events).toHaveLength(0)
      const dnsViolations = mgr
        .getSandboxViolationStore()
        .getViolations()
        .filter(v => v.kind === 'network' && v.reason === 'dns-rebinding')
      expect(dnsViolations.length).toBeGreaterThanOrEqual(3)
    } finally {
      await mgr.reset()
    }
  })

  it('isolates throwing listeners and clears listeners on reset()', async () => {
    const mgr = createSandboxManager()
    const received: NetworkAllowedEvent[] = []

    await mgr.initialize({
      network: {
        allowedDomains: [`127.0.0.1:${originPort}`],
        deniedDomains: [],
      },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })

    try {
      mgr.onNetworkAllowed(() => {
        throw new Error('listener boom')
      })
      mgr.onNetworkAllowed(e => {
        received.push(e)
      })

      const res1 = await proxyGet(
        mgr.getProxyPort()!,
        `http://127.0.0.1:${originPort}/`,
        'srt',
        mgr.getProxyAuthToken()!,
      )
      expect(res1.status).toBe(200)
      expect(received).toHaveLength(1)

      // reset() must clear all listeners so a subsequent session does not invoke them
      await mgr.reset()
      await mgr.initialize({
        network: {
          allowedDomains: [`127.0.0.1:${originPort}`],
          deniedDomains: [],
        },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      })

      const res2 = await proxyGet(
        mgr.getProxyPort()!,
        `http://127.0.0.1:${originPort}/`,
        'srt',
        mgr.getProxyAuthToken()!,
      )
      expect(res2.status).toBe(200)
      expect(received).toHaveLength(1)
    } finally {
      await mgr.reset()
    }
  })
})
