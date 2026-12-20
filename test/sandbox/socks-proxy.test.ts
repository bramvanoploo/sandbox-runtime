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

function connected(sock: Socket): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    sock.once('connect', () => resolve())
    sock.once('error', reject)
  })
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
  await connected(sock)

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

  test('negotiation failures: bad version, unacceptable method, token required, bad auth framing', async () => {
    const noToken = await startSocksListener({ filter: () => true })
    try {
      // Bad SOCKS version byte: dropped without any reply bytes.
      const s1 = connect(noToken.port, '127.0.0.1')
      const r1 = createByteReader(s1)
      await connected(s1)
      s1.write(Buffer.from([0x04, 0x01, 0x00]))
      // eslint-disable-next-line @typescript-eslint/await-thenable -- bun:test types .rejects.toThrow() as void; the await is required at runtime
      await expect(r1.read(1)).rejects.toThrow(/closed/)

      // Greeting offers only method 0x01; server requires 0x00 → 0xFF.
      const s2 = connect(noToken.port, '127.0.0.1')
      const r2 = createByteReader(s2)
      await connected(s2)
      s2.write(Buffer.from([0x05, 0x01, 0x01]))
      expect((await r2.read(2)).toString('hex')).toBe('05ff')
    } finally {
      await noToken.close()
    }

    const withToken = await startSocksListener({
      filter: () => true,
      proxyAuthToken: 'secret-token',
    })
    try {
      // Token required but 0x02 not offered → 0xFF.
      const s3 = connect(withToken.port, '127.0.0.1')
      const r3 = createByteReader(s3)
      await connected(s3)
      s3.write(Buffer.from([0x05, 0x01, 0x00]))
      expect((await r3.read(2)).toString('hex')).toBe('05ff')

      // Auth subnegotiation with a bad version byte → [0x01, 0x01] then close.
      const s4 = connect(withToken.port, '127.0.0.1')
      const r4 = createByteReader(s4)
      await connected(s4)
      s4.write(Buffer.from([0x05, 0x01, 0x02]))
      expect((await r4.read(2)).toString('hex')).toBe('0502')
      s4.write(Buffer.from([0x02, 0x00]))
      expect((await r4.read(2)).toString('hex')).toBe('0101')
    } finally {
      await withToken.close()
    }
  })

  test('rejects unsupported ATYP (0x08) and non-CONNECT command (0x07)', async () => {
    const echo = createNetServer(s => s.pipe(s))
    await new Promise<void>(r => echo.listen(0, '127.0.0.1', () => r()))
    const echoPort = (echo.address() as AddressInfo).port

    const proxy = await startSocksListener({ filter: () => true })
    try {
      const portBuf = Buffer.alloc(2)
      portBuf.writeUInt16BE(echoPort)

      // ATYP 0x05 (reserved) → ADDRESS_TYPE_NOT_SUPPORTED.
      const s1 = connect(proxy.port, '127.0.0.1')
      const r1 = createByteReader(s1)
      await connected(s1)
      s1.write(Buffer.from([0x05, 0x01, 0x00]))
      await r1.read(2)
      s1.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x05]), portBuf]))
      expect((await r1.read(4))[1]).toBe(0x08)

      // Command 0x02 (BIND) with a valid domain → COMMAND_NOT_SUPPORTED.
      const hostBuf = Buffer.from('127.0.0.1')
      const s2 = connect(proxy.port, '127.0.0.1')
      const r2 = createByteReader(s2)
      await connected(s2)
      s2.write(Buffer.from([0x05, 0x01, 0x00]))
      await r2.read(2)
      s2.write(
        Buffer.concat([
          Buffer.from([0x05, 0x02, 0x00, 0x03, hostBuf.length]),
          hostBuf,
          portBuf,
        ]),
      )
      expect((await r2.read(4))[1]).toBe(0x07)
    } finally {
      await proxy.close()
      await new Promise<void>(r => echo.close(() => r()))
    }
  })

  test('parses IPv6 ATYP (0x04) and hands the expanded address to the filter', async () => {
    const seenHosts: string[] = []
    const proxy = await startSocksListener({
      filter: (_port, host) => {
        seenHosts.push(host)
        return false
      },
    })
    try {
      const ipv6 = Buffer.alloc(16)
      ipv6[15] = 0x01 // ::1
      const portBuf = Buffer.alloc(2)
      portBuf.writeUInt16BE(80)

      const sock = connect(proxy.port, '127.0.0.1')
      const reader = createByteReader(sock)
      await connected(sock)
      sock.write(Buffer.from([0x05, 0x01, 0x00]))
      await reader.read(2)
      sock.write(
        Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x04]), ipv6, portBuf]),
      )
      const hdr = await reader.read(4)
      expect(hdr[1]).toBe(0x02) // filter denied
      expect(seenHosts).toEqual(['0:0:0:0:0:0:0:1'])
    } finally {
      await proxy.close()
    }
  })

  test('handles a handshake fragmented across multiple TCP segments', async () => {
    const echo = createNetServer(s => s.pipe(s))
    await new Promise<void>(r => echo.listen(0, '127.0.0.1', () => r()))
    const echoPort = (echo.address() as AddressInfo).port

    const proxy = await startSocksListener({
      filter: () => true,
      proxyAuthToken: 'secret-token',
    })
    try {
      const sock = connect(proxy.port, '127.0.0.1')
      const reader = createByteReader(sock)
      await connected(sock)

      // Greeting split: version + method count first, methods byte later.
      sock.write(Buffer.from([0x05, 0x01]))
      sock.write(Buffer.from([0x02]))
      expect((await reader.read(2)).toString('hex')).toBe('0502')

      // Auth split across username bytes, the password length, and the password.
      sock.write(Buffer.from([0x01, 0x03, 0x73])) // ver, ulen=3, 's'
      sock.write(Buffer.concat([Buffer.from('rt'), Buffer.from([0x0c])]))
      sock.write(Buffer.from('secret-token'))
      expect((await reader.read(2)).toString('hex')).toBe('0100')

      // Request split: fixed header, domain length, name, and port.
      const hostBuf = Buffer.from('127.0.0.1')
      const portBuf = Buffer.alloc(2)
      portBuf.writeUInt16BE(echoPort)
      sock.write(Buffer.from([0x05, 0x01, 0x00, 0x03]))
      sock.write(Buffer.from([hostBuf.length]))
      sock.write(hostBuf)
      sock.write(portBuf)

      const hdr = await reader.read(10)
      expect(hdr[1]).toBe(0x00)
      sock.write('fragmented-ok')
      expect((await reader.read(13)).toString()).toBe('fragmented-ok')
      sock.destroy()
    } finally {
      await proxy.close()
      await new Promise<void>(r => echo.close(() => r()))
    }
  })

  test('buffers data sent during CONNECT and flushes it once the tunnel is open', async () => {
    const received: Buffer[] = []
    const echo = createNetServer(s => s.on('data', c => received.push(c)))
    await new Promise<void>(r => echo.listen(0, '127.0.0.1', () => r()))
    const echoPort = (echo.address() as AddressInfo).port

    let releaseFilter: (() => void) | undefined
    const proxy = await startSocksListener({
      filter: () =>
        new Promise<boolean>(resolve => {
          releaseFilter = () => resolve(true)
        }),
    })
    try {
      const sock = connect(proxy.port, '127.0.0.1')
      const reader = createByteReader(sock)
      await connected(sock)
      sock.write(Buffer.from([0x05, 0x01, 0x00]))
      await reader.read(2)
      const hostBuf = Buffer.from('127.0.0.1')
      const portBuf = Buffer.alloc(2)
      portBuf.writeUInt16BE(echoPort)
      sock.write(
        Buffer.concat([
          Buffer.from([0x05, 0x01, 0x00, 0x03, hostBuf.length]),
          hostBuf,
          portBuf,
        ]),
      )
      // Let the server enter the connecting phase (filter still pending)…
      await new Promise(r => setTimeout(r, 50))
      // …and send application data before the tunnel exists.
      sock.write('early-payload')
      releaseFilter?.()

      expect((await reader.read(4))[1]).toBe(0x00)
      const deadline = Date.now() + 2000
      while (
        !Buffer.concat(received).toString('utf8').includes('early-payload')
      ) {
        if (Date.now() > deadline) {
          throw new Error('early data never reached upstream')
        }
        await new Promise(r => setTimeout(r, 20))
      }
      sock.destroy()
    } finally {
      await proxy.close()
      await new Promise<void>(r => echo.close(() => r()))
    }
  })
})
