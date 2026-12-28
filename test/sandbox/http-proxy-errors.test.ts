/**
 * Rejection contracts of createHttpProxyServer: malformed input and dead
 * upstreams get legible HTTP statuses instead of hangs or resets. The auth
 * gate itself is covered in http-proxy-auth.test.ts (CONNECT path); this
 * covers the plain-HTTP path's 407 and the 400/502 branches.
 */
import { describe, expect, test, beforeAll, afterAll } from 'bun:test'
import { createServer } from 'node:net'
import type { Server } from 'node:net'
import { createHttpProxyServer } from '../../src/sandbox/http-proxy.js'
import { rawResponse, rawResponseOrEnd } from '../helpers/raw-http.js'

const TOKEN = 'errors-test-token'

describe('http proxy rejection contracts', () => {
  let openProxy: Server
  let authProxy: Server
  let portDenyProxy: Server
  let boolDenyProxy: Server
  let hostileDenyProxy: Server
  let hostMismatchProxy: Server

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
    // A denial message is operator-controlled text (deniedDomainReasons) and a
    // host is client-controlled: both are interpolated into the HTML page.
    hostileDenyProxy = createHttpProxyServer({
      filter: () => ({
        allowed: false,
        message: '<script>alert(1)</script> & "quoted"',
      }),
    })
    hostMismatchProxy = createHttpProxyServer({
      filter: () => true,
      getRequireHostMatch: () => true,
    })
    await Promise.all(
      [
        openProxy,
        authProxy,
        portDenyProxy,
        boolDenyProxy,
        hostileDenyProxy,
        hostMismatchProxy,
      ].map(p => new Promise<void>(r => p.listen(0, '127.0.0.1', () => r()))),
    )
  })

  afterAll(async () => {
    await Promise.all(
      [
        openProxy,
        authProxy,
        portDenyProxy,
        boolDenyProxy,
        hostileDenyProxy,
        hostMismatchProxy,
      ].map(p => new Promise<void>(r => p.close(() => r()))),
    )
  })

  const port = (s: Server) => (s.address() as { port: number }).port

  test('plain-HTTP request without Proxy-Authorization gets 407', async () => {
    const res = await rawResponse(
      port(authProxy),
      'GET http://127.0.0.1:1/ HTTP/1.1\r\nHost: 127.0.0.1:1\r\nConnection: close\r\n\r\n',
    )
    expect(res).toContain('407')
  })

  test('origin-form request is resolved against Host instead of 400', async () => {
    // 127.0.0.1:1 is unroutable: a parsed request reaches dialDirect and
    // gets 502, whereas a parse failure would be 400.
    const res = await rawResponse(
      port(openProxy),
      'GET / HTTP/1.1\r\nHost: 127.0.0.1:1\r\nConnection: close\r\n\r\n',
    )
    expect(res).toContain('502')
    expect(res).not.toContain('400')
  })

  test('malformed CONNECT target gets 400', async () => {
    const res = await rawResponse(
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

    const res = await rawResponse(
      port(openProxy),
      `CONNECT 127.0.0.1:${deadPort} HTTP/1.1\r\nHost: 127.0.0.1:${deadPort}\r\n\r\n`,
    )
    expect(res).toContain('502')
  })

  test('non-HTTP absolute-form protocol gets 400', async () => {
    const res = await rawResponse(
      port(openProxy),
      'GET ftp://example.com/x HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n',
    )
    expect(res).toContain('400')
  })

  test('CONNECT port-gate denial closes without an HTTP response', async () => {
    const res = await rawResponseOrEnd(
      port(portDenyProxy),
      'CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n',
    )
    expect(res).toBe('')
  })

  test('CONNECT allowlist denial closes without an HTTP response', async () => {
    const res = await rawResponseOrEnd(
      port(boolDenyProxy),
      'CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n',
    )
    expect(res).toBe('')
  })

  test('blocked plain-HTTP request from an HTML client gets a 403 HTML page', async () => {
    const res = await rawResponse(
      port(boolDenyProxy),
      'GET http://example.com/secret HTTP/1.1\r\nHost: example.com\r\n' +
        'Accept: text/html,application/xhtml+xml\r\nConnection: close\r\n\r\n',
      { untilClose: true },
    )
    expect(res).toContain('403')
    expect(res.toLowerCase()).toContain('content-type: text/html')
    // Self-contained page: names the blocked target and the machine-readable reason.
    expect(res).toContain('Blocked by Sandbox')
    expect(res).toContain('example.com')
    expect(res).toContain('blocked-by-allowlist')
  })

  test('blocked plain-HTTP request with a port denial names the port', async () => {
    const res = await rawResponse(
      port(portDenyProxy),
      'GET http://example.com:8080/ HTTP/1.1\r\nHost: example.com:8080\r\n' +
        'Accept: text/html\r\nConnection: close\r\n\r\n',
      { untilClose: true },
    )
    expect(res).toContain('403')
    expect(res.toLowerCase()).toContain('content-type: text/html')
    expect(res).toContain('example.com:8080')
    expect(res).toContain('blocked-by-port')
  })

  test('blocked plain-HTTP request from a non-HTML client stays text/plain', async () => {
    const res = await rawResponse(
      port(boolDenyProxy),
      'GET http://example.com/secret HTTP/1.1\r\nHost: example.com\r\n' +
        'Accept: */*\r\nConnection: close\r\n\r\n',
      { untilClose: true },
    )
    expect(res).toContain('403')
    expect(res.toLowerCase()).toContain('content-type: text/plain')
    expect(res).not.toContain('<html')
    expect(res).toContain('blocked-by-allowlist')
  })

  test('HTML denial page escapes the denial message', async () => {
    const res = await rawResponse(
      port(hostileDenyProxy),
      'GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n' +
        'Accept: text/html\r\nConnection: close\r\n\r\n',
      { untilClose: true },
    )
    expect(res).toContain('403')
    // The denial message is operator-controlled text; raw markup must never
    // reach the response, only entities.
    expect(res).not.toContain('<script>')
    expect(res).toContain('&lt;script&gt;')
    expect(res).toContain('&amp;')
    expect(res).toContain('&quot;')
  })

  test('Accept media types are matched case-insensitively', async () => {
    const res = await rawResponse(
      port(boolDenyProxy),
      'GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n' +
        'Accept: Text/HTML\r\nConnection: close\r\n\r\n',
      { untilClose: true },
    )
    expect(res.toLowerCase()).toContain('content-type: text/html')
  })

  test('host-mismatch denial on plain HTTP gets the same HTML page', async () => {
    const res = await rawResponse(
      port(hostMismatchProxy),
      'GET http://example.com/ HTTP/1.1\r\nHost: other.com\r\n' +
        'Accept: text/html\r\nConnection: close\r\n\r\n',
      { untilClose: true },
    )
    expect(res).toContain('403')
    expect(res.toLowerCase()).toContain('content-type: text/html')
    expect(res).toContain('host-mismatch')
  })
})
