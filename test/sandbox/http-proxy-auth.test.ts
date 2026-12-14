import { describe, test, expect, beforeAll, afterAll } from 'bun:test'
import { connect, createServer } from 'node:net'
import type { Server, Socket, AddressInfo } from 'node:net'
import { createHttpProxyServer } from '../../src/sandbox/http-proxy.js'

// Regression coverage for the proxyAuthToken gate in http-proxy:
// - the password must match exactly (constant-time compare, so a
//   different-length password also rejects cleanly),
// - the username must be "srt", matching the SOCKS5 proxy and the
//   documented `Basic base64("srt:<token>")` format — a correct
//   password under any other username is rejected.
const TOKEN = 'test-token-0123456789abcdef'

const basic = (userPass: string) => Buffer.from(userPass).toString('base64')

describe('http proxy CONNECT auth', () => {
  let proxy: Server
  let proxyPort: number
  let target: Server
  let targetPort: number

  beforeAll(async () => {
    // Echo server so a successful tunnel can be proven live.
    target = createServer((sock: Socket) => {
      sock.on('data', d => sock.write(d))
    })
    await new Promise<void>(r => target.listen(0, '127.0.0.1', r))
    targetPort = (target.address() as AddressInfo).port

    proxy = createHttpProxyServer({
      filter: () => true,
      proxyAuthToken: TOKEN,
    })
    await new Promise<void>(r => proxy.listen(0, '127.0.0.1', r))
    proxyPort = (proxy.address() as AddressInfo).port
  })

  afterAll(async () => {
    await new Promise<void>(r => proxy.close(() => r()))
    await new Promise<void>(r => target.close(() => r()))
  })

  /**
   * Send a CONNECT to the proxy with the given Proxy-Authorization value
   * (omitted when undefined) and resolve with the response status line and
   * the client socket (a live tunnel on success).
   */
  function connectWith(
    authHeader: string | undefined,
  ): Promise<{ statusLine: string; socket: Socket }> {
    return new Promise((resolve, reject) => {
      const timer = setTimeout(
        () => reject(new Error('no response to CONNECT')),
        5000,
      )
      const sock = connect(proxyPort, '127.0.0.1', () => {
        let req =
          `CONNECT 127.0.0.1:${targetPort} HTTP/1.1\r\n` +
          `Host: 127.0.0.1:${targetPort}\r\n`
        if (authHeader !== undefined) {
          req += `Proxy-Authorization: ${authHeader}\r\n`
        }
        sock.write(`${req}\r\n`)
      })
      sock.on('error', reject)
      let buf = ''
      const onData = (d: Buffer) => {
        buf += d.toString('latin1')
        const idx = buf.indexOf('\r\n\r\n')
        if (idx === -1) return
        clearTimeout(timer)
        sock.off('data', onData)
        resolve({ statusLine: buf.split('\r\n')[0]!, socket: sock })
      }
      sock.on('data', onData)
    })
  }

  test('accepts the token under the "srt" username and opens a live tunnel', async () => {
    const { statusLine, socket } = await connectWith(
      `Basic ${basic(`srt:${TOKEN}`)}`,
    )
    expect(statusLine).toBe('HTTP/1.1 200 Connection Established')
    // Prove the tunnel is live: bytes reach the echo target and come back.
    const echoed = await new Promise<string>(resolve => {
      socket.once('data', d => resolve(d.toString()))
      socket.write('ping')
    })
    expect(echoed).toBe('ping')
    socket.destroy()
  })

  test('rejects the correct password under a wrong username', async () => {
    const { statusLine, socket } = await connectWith(
      `Basic ${basic(`alice:${TOKEN}`)}`,
    )
    expect(statusLine).toContain('407')
    socket.destroy()
  })

  test('rejects a wrong password', async () => {
    const { statusLine, socket } = await connectWith(
      `Basic ${basic('srt:wrong-password')}`,
    )
    expect(statusLine).toContain('407')
    socket.destroy()
  })

  test('rejects a password of a different length', async () => {
    const { statusLine, socket } = await connectWith(
      `Basic ${basic(`srt:${TOKEN}x`)}`,
    )
    expect(statusLine).toContain('407')
    socket.destroy()
  })

  test('rejects a missing Proxy-Authorization header', async () => {
    const { statusLine, socket } = await connectWith(undefined)
    expect(statusLine).toContain('407')
    socket.destroy()
  })

  test('rejects a malformed Proxy-Authorization header', async () => {
    const { statusLine, socket } = await connectWith('Basic !!!not-base64!!!')
    expect(statusLine).toContain('407')
    socket.destroy()
  })
})
