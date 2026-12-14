import { describe, expect, test } from 'bun:test'
import { createServer as createHttpServer } from 'node:http'
import { createServer as createNetServer, connect, type Socket } from 'node:net'
import type { AddressInfo } from 'node:net'
import { resolveParentProxy } from '../../src/sandbox/parent-proxy.js'
import {
  createSocksProxyServer,
  type SocksProxyServerOptions,
} from '../../src/sandbox/socks-proxy.js'

async function startSocksListener(options: SocksProxyServerOptions): Promise<{
  port: number
  close: () => Promise<void>
}> {
  const wrapper = createSocksProxyServer(options)
  const server = createNetServer(sock => wrapper.handleConnection(sock))
  await new Promise<void>(r => server.listen(0, '127.0.0.1', () => r()))
  const port = (server.address() as AddressInfo).port
  return {
    port,
    close: async () => {
      await wrapper.close()
      await new Promise<void>(r => server.close(() => r()))
    },
  }
}

function createByteReader(sock: Socket) {
  let buf: Buffer = Buffer.alloc(0)
  let closed = false
  let err: Error | undefined
  let waiter: (() => void) | undefined

  const wake = () => {
    const w = waiter
    waiter = undefined
    w?.()
  }

  sock.on('data', (chunk: Buffer) => {
    buf = buf.length ? Buffer.concat([buf, chunk]) : chunk
    wake()
  })
  sock.once('error', e => {
    err = e
    wake()
  })
  sock.once('close', () => {
    closed = true
    wake()
  })

  return {
    async read(n: number): Promise<Buffer> {
      while (buf.length < n) {
        if (err) throw err
        if (closed) {
          throw new Error(
            `socket closed after ${buf.length} bytes (expected ${n})`,
          )
        }
        await new Promise<void>(r => {
          waiter = r
        })
      }
      const out = buf.subarray(0, n)
      buf = buf.subarray(n)
      return out
    },
  }
}

async function socks5Connect(
  proxyPort: number,
  destHost: string,
  destPort: number,
  auth?: { user: string; pass: string },
): Promise<{
  sock: Socket
  reader: ReturnType<typeof createByteReader>
  replyCode: number
}> {
  const sock = connect(proxyPort, '127.0.0.1')
  const reader = createByteReader(sock)
  await new Promise<void>((resolve, reject) => {
    sock.once('connect', () => resolve())
    sock.once('error', reject)
  })

  // Method negotiation: 0x02 (user/pass) if auth provided, else 0x00 (no auth)
  const methods = auth
    ? Buffer.from([0x05, 0x01, 0x02])
    : Buffer.from([0x05, 0x01, 0x00])
  sock.write(methods)
  const methodResp = await reader.read(2)
  if (methodResp[0] !== 0x05 || methodResp[1] === 0xff) {
    sock.destroy()
    throw new Error(`SOCKS5 method rejected: ${methodResp.toString('hex')}`)
  }

  if (methodResp[1] === 0x02) {
    if (!auth) {
      sock.destroy()
      throw new Error('Server requested auth but none provided')
    }
    const u = Buffer.from(auth.user)
    const p = Buffer.from(auth.pass)
    sock.write(
      Buffer.concat([
        Buffer.from([0x01, u.length]),
        u,
        Buffer.from([p.length]),
        p,
      ]),
    )
    const authResp = await reader.read(2)
    if (authResp[1] !== 0x00) {
      sock.destroy()
      throw new Error(`SOCKS5 auth failed with code ${authResp[1]}`)
    }
  }

  // CONNECT request with DOMAINNAME (0x03)
  const hostBuf = Buffer.from(destHost)
  const portBuf = Buffer.alloc(2)
  portBuf.writeUInt16BE(destPort)
  sock.write(
    Buffer.concat([
      Buffer.from([0x05, 0x01, 0x00, 0x03, hostBuf.length]),
      hostBuf,
      portBuf,
    ]),
  )

  const hdr = await reader.read(4)
  if (hdr[1] === 0x00) {
    const atyp = hdr[3]
    if (atyp === 0x01) {
      await reader.read(6) // IPv4 + port
    } else if (atyp === 0x03) {
      const len = (await reader.read(1))[0]!
      await reader.read(len + 2)
    } else if (atyp === 0x04) {
      await reader.read(18) // IPv6 + port
    }
  }
  return { sock, reader, replyCode: hdr[1]! }
}

describe('socks-proxy', () => {
  test('tunnels allowed connections and relays bidirectional TCP data', async () => {
    const echo = createNetServer(s => s.pipe(s))
    await new Promise<void>(r => echo.listen(0, '127.0.0.1', () => r()))
    const echoPort = (echo.address() as AddressInfo).port

    const proxy = await startSocksListener({ filter: () => true })
    try {
      const { sock, reader, replyCode } = await socks5Connect(
        proxy.port,
        '127.0.0.1',
        echoPort,
      )
      expect(replyCode).toBe(0x00)
      sock.write('hello-socks')
      const echoed = await reader.read(11)
      expect(echoed.toString()).toBe('hello-socks')
      sock.destroy()
    } finally {
      await proxy.close()
      await new Promise<void>(r => echo.close(() => r()))
    }
  })

  test('enforces proxyAuthToken (rejects bad password and wrong username, accepts srt + token)', async () => {
    const echo = createNetServer(s => s.pipe(s))
    await new Promise<void>(r => echo.listen(0, '127.0.0.1', () => r()))
    const echoPort = (echo.address() as AddressInfo).port

    const proxy = await startSocksListener({
      filter: () => true,
      proxyAuthToken: 'secret-token',
    })
    try {
      // eslint-disable-next-line @typescript-eslint/await-thenable -- bun:test types .rejects.toThrow() as void; the await is required at runtime
      await expect(
        socks5Connect(proxy.port, '127.0.0.1', echoPort, {
          user: 'srt',
          pass: 'wrong-token',
        }),
      ).rejects.toThrow(/auth failed/i)

      // Correct password under a different username is still rejected — the
      // credential shape matches the HTTP proxy's (user "srt" is part of it).
      // eslint-disable-next-line @typescript-eslint/await-thenable -- bun:test types .rejects.toThrow() as void; the await is required at runtime
      await expect(
        socks5Connect(proxy.port, '127.0.0.1', echoPort, {
          user: 'admin',
          pass: 'secret-token',
        }),
      ).rejects.toThrow(/auth failed/i)

      const { sock, replyCode } = await socks5Connect(
        proxy.port,
        '127.0.0.1',
        echoPort,
        {
          user: 'srt',
          pass: 'secret-token',
        },
      )
      expect(replyCode).toBe(0x00)
      sock.destroy()
    } finally {
      await proxy.close()
      await new Promise<void>(r => echo.close(() => r()))
    }
  })

  test('rejects disallowed hosts, thrown filter errors, isBlocked(), and malformed hosts', async () => {
    let blocked = false
    let throwFilter = false
    const proxy = await startSocksListener({
      filter: (_port, host) => {
        if (throwFilter) throw new Error('boom')
        return host === 'allowed.example'
      },
      isBlocked: () => blocked,
    })
    try {
      const denied = await socks5Connect(proxy.port, 'denied.example', 80)
      expect(denied.replyCode).toBe(0x02)
      denied.sock.destroy()

      const malformed = await socks5Connect(
        proxy.port,
        'bad\r\nhost.example',
        80,
      )
      expect(malformed.replyCode).toBe(0x02)
      malformed.sock.destroy()

      blocked = true
      const isBlockedRes = await socks5Connect(
        proxy.port,
        'allowed.example',
        80,
      )
      expect(isBlockedRes.replyCode).toBe(0x02)
      isBlockedRes.sock.destroy()
      blocked = false

      throwFilter = true
      const thrownRes = await socks5Connect(proxy.port, 'allowed.example', 80)
      expect(thrownRes.replyCode).toBe(0x02)
      thrownRes.sock.destroy()
    } finally {
      await proxy.close()
    }
  })

  test('returns HOST_UNREACHABLE (0x04) when upstream port is closed', async () => {
    // Bind and immediately close to get an unused port.
    const tmp = createNetServer()
    await new Promise<void>(r => tmp.listen(0, '127.0.0.1', () => r()))
    const closedPort = (tmp.address() as AddressInfo).port
    await new Promise<void>(r => tmp.close(() => r()))

    const proxy = await startSocksListener({ filter: () => true })
    try {
      const res = await socks5Connect(proxy.port, '127.0.0.1', closedPort)
      expect(res.replyCode).toBe(0x04)
      res.sock.destroy()
    } finally {
      await proxy.close()
    }
  })

  test('routes through getParentProxy() dynamically', async () => {
    const echo = createNetServer(s => s.pipe(s))
    await new Promise<void>(r => echo.listen(0, '127.0.0.1', () => r()))
    const echoPort = (echo.address() as AddressInfo).port

    const connectTargets: string[] = []
    const parent = createHttpServer()
    parent.on('connect', (req, clientSocket) => {
      connectTargets.push(req.url ?? '')
      const up = connect(echoPort, '127.0.0.1', () => {
        clientSocket.write('HTTP/1.1 200 OK\r\n\r\n')
        up.pipe(clientSocket)
        clientSocket.pipe(up)
      })
      up.on('error', () => clientSocket.destroy())
      clientSocket.on('error', () => up.destroy())
    })
    await new Promise<void>(r => parent.listen(0, '127.0.0.1', () => r()))
    const parentPort = (parent.address() as AddressInfo).port

    let currentParent = resolveParentProxy({
      http: `http://127.0.0.1:${parentPort}`,
      noProxy: '',
    })
    const proxy = await startSocksListener({
      filter: () => true,
      getParentProxy: () => currentParent,
    })
    try {
      const { sock, reader, replyCode } = await socks5Connect(
        proxy.port,
        'remote.example',
        443,
      )
      expect(replyCode).toBe(0x00)
      expect(connectTargets).toEqual(['remote.example:443'])
      sock.write('ping')
      expect((await reader.read(4)).toString()).toBe('ping')
      sock.destroy()

      // Dynamic update: clear parentProxy so next connection bypasses it (fails on unresolvable host).
      currentParent = undefined
    } finally {
      await proxy.close()
      parent.closeAllConnections?.()
      await new Promise<void>(r => parent.close(() => r()))
      await new Promise<void>(r => echo.close(() => r()))
    }
  })
})
