/**
 * Covers the `getMitmSocketPath` routing in createHttpProxyServer: when a
 * hostname resolves to a MITM unix socket, both plain-HTTP (absolute-form)
 * requests and CONNECT tunnels must be forwarded through that socket instead
 * of dialing the destination directly.
 */
import { describe, expect, test } from 'bun:test'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer as createHttpServer } from 'node:http'
import { connect, createServer as createNetServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { AddressInfo, Server } from 'node:net'
import { createHttpProxyServer } from '../../src/sandbox/http-proxy.js'

const TEST_TIMEOUT = 15_000

function listenTcp(server: Server): Promise<number> {
  return new Promise(resolve => {
    server.listen(0, '127.0.0.1', () => {
      resolve((server.address() as AddressInfo).port)
    })
  })
}

function listenUnix(server: Server, path: string): Promise<void> {
  return new Promise(resolve => server.listen(path, () => resolve()))
}

async function closeAll(...servers: Server[]): Promise<void> {
  for (const s of servers) {
    s.closeAllConnections?.()
    await new Promise<void>(r => s.close(() => r()))
  }
}

function rawGet(proxyPort: number, absUrl: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const sock = connect(proxyPort, '127.0.0.1', () => {
      sock.write(
        `GET ${absUrl} HTTP/1.1\r\n` +
          'Host: anyhost.example\r\n' +
          'Connection: close\r\n\r\n',
      )
    })
    let buf = ''
    const timer = setTimeout(() => reject(new Error('timeout')), 5_000)
    sock.on('data', c => (buf += c.toString()))
    sock.on('end', () => {
      clearTimeout(timer)
      resolve(buf)
    })
    sock.on('error', err => {
      clearTimeout(timer)
      reject(err)
    })
  })
}

describe('getMitmSocketPath routing', () => {
  test(
    'plain HTTP (absolute-form) is forwarded through the MITM unix socket',
    async () => {
      const dir = mkdtempSync(join(tmpdir(), 'srt-mitm-route-'))
      const sockPath = join(dir, 'mitm.sock')

      const mitmUp = createHttpServer((req, res) => {
        res.writeHead(200, {
          'content-type': 'text/plain',
          'x-via': 'mitm-socket',
        })
        res.end(`via-mitm ${req.url}`)
      })
      await listenUnix(mitmUp, sockPath)

      const srt = createHttpProxyServer({
        filter: () => true,
        getMitmSocketPath: () => sockPath,
      })
      const proxyPort = await listenTcp(srt)

      try {
        const out = await rawGet(proxyPort, 'http://anyhost.example/x')
        expect(out).toContain('HTTP/1.1 200')
        expect(out.toLowerCase()).toContain('x-via: mitm-socket')
        expect(out).toContain('via-mitm http://anyhost.example/x')
      } finally {
        // srt first: its server 'close' handler destroys the cached mitm
        // agents before the unix upstream goes away.
        await closeAll(srt, mitmUp)
        rmSync(dir, { recursive: true, force: true })
      }
    },
    TEST_TIMEOUT,
  )

  test(
    'CONNECT is tunnelled through the MITM unix socket',
    async () => {
      const dir = mkdtempSync(join(tmpdir(), 'srt-mitm-route-'))
      const sockPath = join(dir, 'mitm.sock')

      const mitmUp = createNetServer(socket => {
        let answered = false
        socket.on('data', chunk => {
          if (!answered) {
            answered = true
            // Swallow the client's CONNECT — openConnectTunnel consumes it as
            // the upstream CONNECT response, so echoing it would leak the
            // request back to the client.
            socket.write('HTTP/1.1 200 Connection Established\r\n\r\n')
            return
          }
          socket.write(chunk) // echo everything after the tunnel is up
        })
      })
      await listenUnix(mitmUp, sockPath)

      const srt = createHttpProxyServer({
        filter: () => true,
        getMitmSocketPath: () => sockPath,
      })
      const proxyPort = await listenTcp(srt)

      try {
        const result = await new Promise<string>((resolve, reject) => {
          const sock = connect(proxyPort, '127.0.0.1', () => {
            sock.write(
              'CONNECT anyhost.example:443 HTTP/1.1\r\n' +
                'Host: anyhost.example:443\r\n\r\n',
            )
          })
          let buf = ''
          let sentPing = false
          const timer = setTimeout(() => reject(new Error('timeout')), 5_000)
          sock.on('data', c => {
            buf += c.toString()
            if (!sentPing && buf.includes('\r\n\r\n')) {
              sentPing = true
              sock.write('ping-through-mitm')
            }
            if (sentPing && buf.includes('ping-through-mitm')) {
              clearTimeout(timer)
              sock.destroy()
              resolve(buf)
            }
          })
          sock.on('error', err => {
            clearTimeout(timer)
            reject(err)
          })
        })
        expect(result.startsWith('HTTP/1.1 200 Connection Established')).toBe(
          true,
        )
        const afterHeaders = result.slice(result.indexOf('\r\n\r\n') + 4)
        expect(afterHeaders).toBe('ping-through-mitm')
      } finally {
        await closeAll(srt, mitmUp)
        rmSync(dir, { recursive: true, force: true })
      }
    },
    TEST_TIMEOUT,
  )
})
