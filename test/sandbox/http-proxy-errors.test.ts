/**
 * Rejection contracts of createHttpProxyServer: malformed input and dead
 * upstreams get legible HTTP statuses instead of hangs or resets. The auth
 * gate itself is covered in http-proxy-auth.test.ts (CONNECT path); this
 * covers the plain-HTTP path's 407 and the 400/502 branches.
 */
import { describe, expect, test, beforeAll, afterAll } from 'bun:test'
import { connect, createServer } from 'node:net'
import type { Server } from 'node:net'
import { createHttpProxyServer } from '../../src/sandbox/http-proxy.js'

const TOKEN = 'errors-test-token'

describe('http proxy rejection contracts', () => {
  let openProxy: Server
  let authProxy: Server
  let portDenyProxy: Server
  let boolDenyProxy: Server

  beforeAll(async () => {
    openProxy = createHttpProxyServer({ filter: () => true })
    authProxy = createHttpProxyServer({
      filter: () => true,
      proxyAuthToken: TOKEN,
    })
    portDenyProxy = createHttpProxyServer({
      filter: () => ({ allowed: false, reason: 'port' }),
    })
    boolDenyProxy = createHttpProxyServer({ filter: () => false })
    await Promise.all(
      [openProxy, authProxy, portDenyProxy, boolDenyProxy].map(
        p => new Promise<void>(r => p.listen(0, '127.0.0.1', () => r())),
      ),
    )
  })

  afterAll(async () => {
    await Promise.all(
      [openProxy, authProxy, portDenyProxy, boolDenyProxy].map(
        p => new Promise<void>(r => p.close(() => r())),
      ),
    )
  })

  const port = (s: Server) => (s.address() as { port: number }).port

  /** Send raw request bytes, resolve with the response up to the header/body split. */
  function rawRequest(proxyPort: number, request: string): Promise<string> {
    return new Promise((resolve, reject) => {
      const sock = connect(proxyPort, '127.0.0.1', () => sock.write(request))
      const timer = setTimeout(() => reject(new Error('no response')), 5_000)
      let buf = ''
      const onData = (c: Buffer) => {
        buf += c.toString()
        if (buf.includes('\r\n\r\n')) {
          clearTimeout(timer)
          sock.off('data', onData)
          resolve(buf)
        }
      }
      sock.on('data', onData)
      sock.once('close', () => {
        clearTimeout(timer)
        resolve(buf)
      })
      sock.once('error', reject)
    })
  }

  test('plain-HTTP request without Proxy-Authorization gets 407', async () => {
    const res = await rawRequest(
      port(authProxy),
      'GET http://127.0.0.1:1/ HTTP/1.1\r\nHost: 127.0.0.1:1\r\nConnection: close\r\n\r\n',
    )
    expect(res).toContain('407')
  })

  test('malformed CONNECT target gets 400', async () => {
    const res = await rawRequest(
      port(openProxy),
      'CONNECT not-a-valid-target HTTP/1.1\r\nHost: not-a-valid-target\r\n\r\n',
    )
    expect(res).toContain('400')
  })

  test('CONNECT to a dead upstream gets 502', async () => {
    // Grab a port, then close the listener so the dial is refused.
    const dead = createServer()
    await new Promise<void>(r => dead.listen(0, '127.0.0.1', () => r()))
    const deadPort = (dead.address() as { port: number }).port
    await new Promise<void>(r => dead.close(() => r()))

    const res = await rawRequest(
      port(openProxy),
      `CONNECT 127.0.0.1:${deadPort} HTTP/1.1\r\nHost: 127.0.0.1:${deadPort}\r\n\r\n`,
    )
    expect(res).toContain('502')
  })

  test('non-HTTP absolute-form protocol gets 400', async () => {
    const res = await rawRequest(
      port(openProxy),
      'GET ftp://example.com/x HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n',
    )
    expect(res).toContain('400')
  })

  test('port-gate denial is reported as blocked-by-port, not allowlist', async () => {
    const res = await rawRequest(
      port(portDenyProxy),
      'CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n',
    )
    expect(res).toContain('403')
    expect(res).toContain('blocked-by-port')
    expect(res).not.toContain('blocked-by-allowlist')
  })

  test('plain-boolean denial still reports blocked-by-allowlist', async () => {
    const res = await rawRequest(
      port(boolDenyProxy),
      'CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n',
    )
    expect(res).toContain('403')
    expect(res).toContain('blocked-by-allowlist')
  })
})
