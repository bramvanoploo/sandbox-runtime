import { describe, test, expect, beforeAll, afterAll } from 'bun:test'
import { createServer as createHttpServer } from 'node:http'
import { createServer as createHttpsServer } from 'node:https'
import {
  connect as netConnect,
  createServer as createNetServer,
  type Server,
  type Socket,
  type AddressInfo,
} from 'node:net'
import { connect as tlsConnect, type TLSSocket } from 'node:tls'
import { spawn } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import forge from 'node-forge'
import { createHttpProxyServer } from '../../src/sandbox/http-proxy.js'
import { createMitmCA, disposeMitmCASync } from '../../src/sandbox/mitm-ca.js'
import { mintLeafCert } from '../../src/sandbox/mitm-leaf.js'
import { resolveParentProxy } from '../../src/sandbox/parent-proxy.js'
import {
  extractClientHelloSni,
  peekForClientHello,
} from '../../src/sandbox/tls-terminate-proxy.js'
import { PassThrough } from 'node:stream'

// Committed test-only CA — see test/fixtures/tls-terminate/README.md.
const FIXTURE_DIR = join(import.meta.dir, '..', 'fixtures', 'tls-terminate')
const CA_CERT = join(FIXTURE_DIR, 'ca.crt')
const CA_KEY = join(FIXTURE_DIR, 'ca.key')
const CA_PEM = readFileSync(CA_CERT, 'utf8')

// Drive the proxy with curl so we exercise a real CONNECT-through-proxy
// client. (Bun's https.request ignores createConnection, so an in-process
// client would bypass the proxy.)
describe('tls-terminate-proxy: end-to-end through createHttpProxyServer', () => {
  const ca = createMitmCA({ caCertPath: CA_CERT, caKeyPath: CA_KEY })

  // Upstream HTTPS server. Uses a leaf cert for 127.0.0.1 signed by the
  // fixture CA; the proxy's outbound https.request trusts it via
  // tlsTerminateUpstreamCA. Leaf-only — Bun's TLS client mis-verifies when
  // the root CA is appended to the server chain.
  let upstream: Server
  let upstreamPort: number
  let upstreamConnections = 0
  let proxy: Server
  let proxyPort: number

  beforeAll(async () => {
    const upCert = mintLeafCert(ca, '127.0.0.1')
    const upLeafOnly = upCert.certPem.match(
      /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----\r?\n?/,
    )![0]
    upstream = createHttpsServer(
      { cert: upLeafOnly, key: upCert.keyPem },
      (req, res) => {
        let body = ''
        req.on('data', c => (body += c))
        req.on('end', () => {
          res.writeHead(200, {
            'content-type': 'application/json',
            'x-upstream': 'ok',
          })
          res.end(
            JSON.stringify({
              echoed: body,
              path: req.url,
              method: req.method,
              host: req.headers.host,
            }),
          )
        })
      },
    )
    await new Promise<void>(r => upstream.listen(0, '127.0.0.1', r))
    upstreamPort = (upstream.address() as AddressInfo).port
    upstream.on('connection', () => upstreamConnections++)

    proxy = createHttpProxyServer({
      filter: () => true,
      mitmCA: ca,
      tlsTerminateUpstreamCA: CA_PEM,
    })
    await new Promise<void>(r => proxy.listen(0, '127.0.0.1', () => r()))
    proxyPort = (proxy.address() as AddressInfo).port
  })

  afterAll(async () => {
    await new Promise<void>(r => proxy.close(() => r()))
    await new Promise<void>(r => upstream.close(() => r()))
  })

  test('terminates client TLS, forwards request, pipes response back', async () => {
    const r = await curlViaProxy(
      proxyPort,
      `https://127.0.0.1:${upstreamPort}/hello?a=1`,
      {
        method: 'POST',
        body: 'hi-from-client',
      },
    )
    expect(r.exit).toBe(0)
    expect(r.status).toBe(200)
    expect(r.headers['x-upstream']).toBe('ok')
    const parsed = JSON.parse(r.body)
    expect(parsed.echoed).toBe('hi-from-client')
    expect(parsed.path).toBe('/hello?a=1')
    expect(parsed.method).toBe('POST')
    expect(parsed.host).toBe(`127.0.0.1:${upstreamPort}`)
    // The client saw a leaf cert issued by our fixture CA — proves termination
    // happened (curl verified the chain via --cacert).
    expect(r.stderr).toMatch(/issuer:.*srt-test-ca/)
  })

  test('GET works (no body)', async () => {
    const r = await curlViaProxy(
      proxyPort,
      `https://127.0.0.1:${upstreamPort}/ping`,
    )
    expect(r.exit).toBe(0)
    expect(r.status).toBe(200)
    expect(JSON.parse(r.body).path).toBe('/ping')
  })

  test('absolute-form request-target is normalized (filterRequest + upstream)', async () => {
    // RFC 7230 §5.3.2 absolute-form. Some clients send this inside CONNECT
    // tunnels; without normalization the host concat produced a malformed
    // hostname like `example.comhttps`.
    const seen: string[] = []
    const p = createHttpProxyServer({
      filter: () => true,
      getFilterRequest: () => async r => {
        seen.push(r.url)
        return { action: 'allow' }
      },
      mitmCA: ca,
      tlsTerminateUpstreamCA: CA_PEM,
    })
    await new Promise<void>(r => p.listen(0, '127.0.0.1', () => r()))
    const port = (p.address() as AddressInfo).port
    try {
      const r = await curlViaProxy(
        port,
        `https://127.0.0.1:${upstreamPort}/abs?x=1`,
        { requestTarget: `https://127.0.0.1:${upstreamPort}/abs?x=1` },
      )
      expect(r.exit).toBe(0)
      expect(r.status).toBe(200)
      expect(JSON.parse(r.body).path).toBe('/abs?x=1')
      expect(seen).toEqual([`https://127.0.0.1:${upstreamPort}/abs?x=1`])
      expect(new URL(seen[0]!).hostname).toBe('127.0.0.1')
    } finally {
      await new Promise<void>(r => p.close(() => r()))
    }
  })

  test('upstream connect failure → 502 from the terminating proxy', async () => {
    // Proves we are NOT an opaque tunnel: a tunnel would surface a TLS/TCP
    // error to the client (curl exit 35/56); the terminating proxy speaks
    // HTTP and returns 502 over the established TLS session.
    const r = await curlViaProxy(proxyPort, `https://127.0.0.1:1/`)
    expect(r.exit).toBe(0)
    expect(r.status).toBe(502)
  })

  test('domain filter still gates termination (CONNECT refused)', async () => {
    const blocked = createHttpProxyServer({ filter: () => false, mitmCA: ca })
    await new Promise<void>(r => blocked.listen(0, '127.0.0.1', () => r()))
    const port = (blocked.address() as AddressInfo).port
    try {
      const r = await curlViaProxy(port, `https://127.0.0.1:${upstreamPort}/`)
      // The denial closes the tunnel without a status, so curl fails without
      // ever reaching termination (exit 56 = receive failure on the CONNECT).
      expect(r.exit).not.toBe(0)
    } finally {
      await new Promise<void>(r => blocked.close(() => r()))
    }
  })

  test('without mitmCA, CONNECT is still an opaque tunnel (regression)', async () => {
    const tunnelProxy = createHttpProxyServer({ filter: () => true })
    await new Promise<void>(r => tunnelProxy.listen(0, '127.0.0.1', () => r()))
    const port = (tunnelProxy.address() as AddressInfo).port
    try {
      const r = await curlViaProxy(
        port,
        `https://127.0.0.1:${upstreamPort}/tunnel`,
      )
      expect(r.exit).toBe(0)
      expect(r.status).toBe(200)
      expect(JSON.parse(r.body).path).toBe('/tunnel')
    } finally {
      await new Promise<void>(r => tunnelProxy.close(() => r()))
    }
  })

  test('chains through getParentProxy when target does not bypass it', async () => {
    const connectTargets: string[] = []
    const parent = createHttpServer()
    parent.on('connect', (req, clientSock) => {
      connectTargets.push(req.url ?? '')
      clientSock.write('HTTP/1.1 403 Forbidden\r\n\r\n')
      clientSock.destroy()
    })
    await new Promise<void>(r => parent.listen(0, '127.0.0.1', () => r()))
    const parentPort = (parent.address() as AddressInfo).port

    const chained = createHttpProxyServer({
      filter: () => true,
      mitmCA: ca,
      tlsTerminateUpstreamCA: CA_PEM,
      getParentProxy: () =>
        resolveParentProxy({
          http: `http://127.0.0.1:${parentPort}`,
          noProxy: '',
        }),
    })
    await new Promise<void>(r => chained.listen(0, '127.0.0.1', () => r()))
    const port = (chained.address() as AddressInfo).port
    try {
      const r = await curlViaProxy(port, 'https://upstream.local/via-parent')
      expect(r.exit).toBe(0)
      expect(r.status).toBe(502)
      expect(connectTargets).toEqual(['upstream.local:443'])
    } finally {
      await new Promise<void>(r => chained.close(() => r()))
      parent.closeAllConnections?.()
      await new Promise<void>(r => parent.close(() => r()))
    }
  })

  test('TLS over parent proxy: full round-trip 200 (tunnel → upstream TLS → relay)', async () => {
    // Upstream TLS server with a leaf for upstream.local signed by the
    // fixture CA, so the proxy's outbound tlsConnect (ca: CA_PEM,
    // servername: upstream.local) verifies over the parent's tunnel.
    const upCert = mintLeafCert(ca, 'upstream.local')
    const upLeafOnly = upCert.certPem.match(
      /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----\r?\n?/,
    )![0]
    const tlsUp = createHttpsServer(
      { cert: upLeafOnly, key: upCert.keyPem },
      (req, res) => {
        req.resume()
        req.on('end', () => {
          res.writeHead(200, { 'content-type': 'application/json' })
          res.end(JSON.stringify({ path: req.url, via: 'tls-over-parent' }))
        })
      },
    )
    await new Promise<void>(r => tlsUp.listen(0, '127.0.0.1', r))
    const tlsUpPort = (tlsUp.address() as AddressInfo).port

    // Rewriting parent: any CONNECT tunnels to the TLS upstream regardless
    // of the requested target.
    const parentConnects: string[] = []
    const parent = createHttpServer()
    parent.on('connect', (req, clientSock) => {
      parentConnects.push(req.url ?? '')
      const up = netConnect(tlsUpPort, '127.0.0.1', () => {
        clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n')
        up.pipe(clientSock)
        clientSock.pipe(up)
      })
      up.on('error', () => clientSock.destroy())
    })
    await new Promise<void>(r => parent.listen(0, '127.0.0.1', r))
    const parentPort = (parent.address() as AddressInfo).port

    const chained = createHttpProxyServer({
      filter: () => true,
      mitmCA: ca,
      tlsTerminateUpstreamCA: CA_PEM,
      getParentProxy: () =>
        resolveParentProxy({
          http: `http://127.0.0.1:${parentPort}`,
          noProxy: '',
        }),
    })
    await new Promise<void>(r => chained.listen(0, '127.0.0.1', r))
    const port = (chained.address() as AddressInfo).port
    try {
      const r = await curlViaProxy(port, 'https://upstream.local/via-parent-ok')
      expect(r.exit).toBe(0)
      expect(r.status).toBe(200)
      expect(JSON.parse(r.body)).toEqual({
        path: '/via-parent-ok',
        via: 'tls-over-parent',
      })
      expect(parentConnects).toEqual(['upstream.local:443'])
    } finally {
      await new Promise<void>(r => chained.close(() => r()))
      parent.closeAllConnections?.()
      await new Promise<void>(r => parent.close(() => r()))
      tlsUp.closeAllConnections?.()
      await new Promise<void>(r => tlsUp.close(() => r()))
    }
  })

  test('TLS over parent proxy with a non-TLS upstream fails the handshake → 502', async () => {
    // The parent tunnels the CONNECT fine, but the upstream speaks plaintext:
    // the proxy's outbound TLS handshake gets garbage and must fail closed
    // with 502 instead of hanging or leaking the tunnel. The garbage is sent
    // as a SEPARATE chunk after the 200: Bun's TLS never reads bytes that
    // openConnectTunnel unshifts onto the paused socket before attach (Node
    // does), so a same-chunk write would hang the test under bun only —
    // production runs on Node (engines >= 26.13), where both orderings fail
    // closed. The delay forces the garbage to arrive after tls.connect
    // attaches, exercising the same contract under both runtimes.
    const plainSockets: Socket[] = []
    const plainUp = createNetServer(s => {
      plainSockets.push(s)
      setTimeout(() => s.write('not-tls\r\n'), 30)
    })
    await new Promise<void>(r => plainUp.listen(0, '127.0.0.1', r))
    const plainPort = (plainUp.address() as AddressInfo).port

    const parent = createHttpServer()
    const parentSockets: Socket[] = []
    parent.on('connect', (_req, clientSock) => {
      parentSockets.push(clientSock)
      const up = netConnect(plainPort, '127.0.0.1', () => {
        clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n')
        up.pipe(clientSock)
        clientSock.pipe(up)
      })
      up.on('error', () => clientSock.destroy())
    })
    await new Promise<void>(r => parent.listen(0, '127.0.0.1', r))
    const parentPort = (parent.address() as AddressInfo).port

    const chained = createHttpProxyServer({
      filter: () => true,
      mitmCA: ca,
      tlsTerminateUpstreamCA: CA_PEM,
      getParentProxy: () =>
        resolveParentProxy({
          http: `http://127.0.0.1:${parentPort}`,
          noProxy: '',
        }),
    })
    await new Promise<void>(r => chained.listen(0, '127.0.0.1', r))
    const port = (chained.address() as AddressInfo).port
    try {
      const r = await curlViaProxy(
        port,
        'https://upstream.local/handshake-fails',
      )
      expect(r.status).toBe(502)
    } finally {
      await new Promise<void>(r => chained.close(() => r()))
      // Bun keeps the CONNECT-upgraded connection tracked after
      // closeAllConnections(), so parent.close() would hang — destroy it
      // explicitly (the chaining test above does the same after its 403).
      for (const s of parentSockets) s.destroy()
      parent.closeAllConnections?.()
      await new Promise<void>(r => parent.close(() => r()))
      for (const s of plainSockets) s.destroy()
      await new Promise<void>(r => plainUp.close(() => r()))
    }
  })

  function openConnectTlsTunnel(
    proxyPort: number,
    upstreamPort: number,
  ): Promise<ReturnType<typeof tlsConnect>> {
    return new Promise((resolve, reject) => {
      const sock = netConnect(proxyPort, '127.0.0.1', () => {
        sock.write(
          `CONNECT 127.0.0.1:${upstreamPort} HTTP/1.1\r\nHost: 127.0.0.1:${upstreamPort}\r\n\r\n`,
        )
      })
      let hdr = ''
      const onData = (chunk: Buffer) => {
        hdr += chunk.toString()
        if (!hdr.includes('\r\n\r\n')) return
        sock.off('data', onData)
        sock.off('error', reject)
        const tlsSock = tlsConnect({ socket: sock, rejectUnauthorized: false })
        tlsSock.once('error', reject)
        tlsSock.once('secureConnect', () => {
          tlsSock.off('error', reject)
          resolve(tlsSock)
        })
      }
      sock.on('data', onData)
      sock.on('error', reject)
    })
  }

  test('WebSocket upgrade is refused with a legible 426, not an opaque reset', async () => {
    // Raw socket client (curl won't send a well-formed upgrade handshake):
    // CONNECT, TLS, then a WebSocket upgrade request over the tunnel.
    const tlsSock = await openConnectTlsTunnel(proxyPort, upstreamPort)
    try {
      const response = await new Promise<string>((resolve, reject) => {
        let body = ''
        tlsSock.on('data', chunk => {
          body += chunk.toString()
          if (!body.includes('\r\n\r\n')) return
          resolve(body)
        })
        tlsSock.on('error', reject)
        tlsSock.write(
          'GET /ws HTTP/1.1\r\n' +
            `Host: 127.0.0.1:${upstreamPort}\r\n` +
            'Upgrade: websocket\r\n' +
            'Connection: Upgrade\r\n' +
            'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n' +
            'Sec-WebSocket-Version: 13\r\n\r\n',
        )
      })
      expect(response).toMatch(/^HTTP\/1\.1 426/)
    } finally {
      tlsSock.destroy()
    }
  })

  test('sequential requests on one tunnel reuse the upstream connection', async () => {
    // Keep-alive agent on the direct path: the second request must not pay
    // a fresh TCP+TLS handshake. One CONNECT tunnel, two GETs, one upstream
    // connection.
    upstreamConnections = 0
    const tlsSock = await openConnectTlsTunnel(proxyPort, upstreamPort)
    try {
      const statuses = await new Promise<number[]>((resolve, reject) => {
        let buf = ''
        const statuses: number[] = []
        const sendGet = (path: string) => {
          tlsSock.write(
            `GET ${path} HTTP/1.1\r\nHost: 127.0.0.1:${upstreamPort}\r\n\r\n`,
          )
        }
        tlsSock.on('error', reject)
        tlsSock.on('data', chunk => {
          buf += chunk.toString()
          // Responses are chunked-encoded; each complete response ends
          // with the zero-length chunk marker.
          let end: number
          while ((end = buf.indexOf('\r\n0\r\n\r\n')) !== -1) {
            const resp = buf.slice(0, end + 7)
            buf = buf.slice(end + 7)
            const status = /HTTP\/[\d.]+ (\d+)/.exec(resp)
            if (!status) continue
            statuses.push(Number(status[1]))
            if (statuses.length === 2) {
              resolve(statuses)
              return
            }
            sendGet(`/pool-${statuses.length + 1}`)
          }
        })
        sendGet('/pool-1')
      })
      expect(statuses).toEqual([200, 200])
      expect(upstreamConnections).toBe(1)
    } finally {
      tlsSock.destroy()
    }
  })
})

// Regression: same end-to-end path with an SRT-generated ephemeral CA
// (createMitmCA({})). #259 introduced ephemeral CAs; the leaf-minting AKI
// extension turned out to encode the SKI as a hex string (rather than raw
// bytes) for forge-created CAs, breaking chain verification — caught only
// when testing against a non-fixture CA.
describe('tls-terminate-proxy: end-to-end with ephemeral CA', () => {
  test('curl trusts the ephemeral-CA-signed leaf and round-trips', async () => {
    const ca = createMitmCA({})
    // Upstream uses the FIXTURE CA (same as the other describe) so the
    // proxy's outbound `ca:` value is identical across the file — Bun's
    // https.request caches the first `ca:` process-wide. The regression
    // under test is the client-facing leaf (ephemeral CA → curl), which is
    // covered by mitmCA below + curl --cacert pointing at the ephemeral CA.
    const fixtureCA = createMitmCA({ caCertPath: CA_CERT, caKeyPath: CA_KEY })
    const upCert = mintLeafCert(fixtureCA, '127.0.0.1')
    const upLeafOnly = upCert.certPem.match(
      /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----\r?\n?/,
    )![0]
    const upstream = createHttpsServer(
      { cert: upLeafOnly, key: upCert.keyPem },
      (req, res) => {
        let body = ''
        req.on('data', c => (body += c))
        req.on('end', () => {
          res.writeHead(200, { 'x-upstream': 'ok' })
          res.end(JSON.stringify({ echoed: body, path: req.url }))
        })
      },
    )
    await new Promise<void>(r => upstream.listen(0, '127.0.0.1', r))
    const upstreamPort = (upstream.address() as AddressInfo).port

    const proxy = createHttpProxyServer({
      filter: () => true,
      mitmCA: ca,
      tlsTerminateUpstreamCA: CA_PEM,
    })
    await new Promise<void>(r => proxy.listen(0, '127.0.0.1', () => r()))
    const proxyPort = (proxy.address() as AddressInfo).port

    try {
      const r = await curlViaProxy(
        proxyPort,
        `https://127.0.0.1:${upstreamPort}/hello?a=1`,
        { method: 'POST', body: 'from-ephemeral', cacert: ca.certPath },
      )
      expect(r.exit).toBe(0)
      expect(r.status).toBe(200)
      expect(r.headers['x-upstream']).toBe('ok')
      const parsed = JSON.parse(r.body)
      expect(parsed.echoed).toBe('from-ephemeral')
      expect(parsed.path).toBe('/hello?a=1')
      expect(r.stderr).toMatch(/issuer:.*sandbox-runtime ephemeral CA/)
    } finally {
      await new Promise<void>(r => proxy.close(() => r()))
      await new Promise<void>(r => upstream.close(() => r()))
      disposeMitmCASync(ca)
    }
  })
})

// Per-host termination opt-out (`shouldTerminateTLS`). The scenario it
// exists for is an mTLS upstream: only the in-sandbox client holds the
// client certificate, and it pins the real upstream CA, so the connection
// can only work if the proxy does NOT re-originate it. The upstream here
// requires and verifies a client cert (`rejectUnauthorized: true`) signed
// by the fixture CA, while the proxy MITMs with a *different* (ephemeral)
// CA — the same shape as srt's ephemeral CA vs a real upstream's PKI.
describe('tls-terminate-proxy: per-host termination opt-out (mTLS upstream)', () => {
  // "Real" PKI the upstream + client belong to (fixture CA).
  const realCA = createMitmCA({ caCertPath: CA_CERT, caKeyPath: CA_KEY })
  // The proxy's MITM CA — deliberately a different CA.
  const proxyCA = createMitmCA({})

  let upstream: Server
  let upstreamPort: number
  let tmpDir: string
  let clientCertPath: string
  let clientKeyPath: string

  beforeAll(async () => {
    const upCert = mintLeafCert(realCA, '127.0.0.1')
    const upLeafOnly = upCert.certPem.match(
      /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----\r?\n?/,
    )![0]
    upstream = createHttpsServer(
      {
        cert: upLeafOnly,
        key: upCert.keyPem,
        // True mTLS: the handshake fails unless the peer presents a cert
        // chaining to the fixture CA.
        requestCert: true,
        rejectUnauthorized: true,
        ca: CA_PEM,
      },
      (req, res) => {
        // With rejectUnauthorized: true this handler only runs after the
        // client presented a cert that verified against `ca` — reaching it
        // at all is the mTLS proof. Echo the client CN too where the
        // runtime supports it (Bun's server-side TLSSocket has no
        // getPeerCertificate).
        const tlsSocket = req.socket as TLSSocket
        const clientCN =
          typeof tlsSocket.getPeerCertificate === 'function'
            ? tlsSocket.getPeerCertificate()?.subject?.CN
            : undefined
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end(JSON.stringify({ path: req.url, clientCN: clientCN ?? null }))
      },
    )
    await new Promise<void>(r => upstream.listen(0, '127.0.0.1', r))
    upstreamPort = (upstream.address() as AddressInfo).port

    // Client cert for curl. mintLeafCert only sets EKU serverAuth, which
    // OpenSSL rejects for client authentication, so mint one here.
    const client = mintClientCert(realCA, 'srt-test-client')
    tmpDir = mkdtempSync(join(tmpdir(), 'srt-mtls-test-'))
    clientCertPath = join(tmpDir, 'client.crt')
    clientKeyPath = join(tmpDir, 'client.key')
    writeFileSync(clientCertPath, client.certPem)
    writeFileSync(clientKeyPath, client.keyPem)
  })

  afterAll(async () => {
    await new Promise<void>(r => upstream.close(() => r()))
    disposeMitmCASync(proxyCA)
    rmSync(tmpDir, { recursive: true, force: true })
  })

  const url = () => `https://127.0.0.1:${upstreamPort}/mtls`

  test('terminating proxy cannot reach an mTLS upstream (502): it has no client cert to present', async () => {
    const proxy = createHttpProxyServer({
      filter: () => true,
      mitmCA: proxyCA,
      tlsTerminateUpstreamCA: CA_PEM,
    })
    await new Promise<void>(r => proxy.listen(0, '127.0.0.1', () => r()))
    const port = (proxy.address() as AddressInfo).port
    try {
      // The client cooperates as much as possible: it trusts the MITM CA
      // and offers its client cert. Still fails — the cert is presented to
      // the proxy's listener (which never asks for it), not to the
      // upstream, and the proxy's own outbound leg has no client cert.
      const r = await curlViaProxy(port, url(), {
        cacert: proxyCA.certPath,
        clientCertPath,
        clientKeyPath,
      })
      expect(r.status).toBe(502)
    } finally {
      await new Promise<void>(r => proxy.close(() => r()))
    }
  })

  test('a client that pins the real upstream CA rejects the MITM leaf outright', async () => {
    const proxy = createHttpProxyServer({
      filter: () => true,
      mitmCA: proxyCA,
      tlsTerminateUpstreamCA: CA_PEM,
    })
    await new Promise<void>(r => proxy.listen(0, '127.0.0.1', () => r()))
    const port = (proxy.address() as AddressInfo).port
    try {
      // --cacert is the REAL upstream CA, not the MITM CA: the leaf the
      // proxy mints does not chain to it, so the handshake dies inside the
      // CONNECT tunnel (curl 60). This is what cert-pinning clients hit.
      const r = await curlViaProxy(port, url(), {
        clientCertPath,
        clientKeyPath,
      })
      expect(r.exit).not.toBe(0)
      expect(r.stderr).toMatch(/certificate|issuer/i)
    } finally {
      await new Promise<void>(r => proxy.close(() => r()))
    }
  })

  test('shouldTerminateTLS=false: opaque tunnel, client completes mTLS end-to-end', async () => {
    const seen: Array<[string, number]> = []
    const proxy = createHttpProxyServer({
      filter: () => true,
      mitmCA: proxyCA,
      tlsTerminateUpstreamCA: CA_PEM,
      shouldTerminateTLS: (hostname, port) => {
        seen.push([hostname, port])
        return false
      },
    })
    await new Promise<void>(r => proxy.listen(0, '127.0.0.1', () => r()))
    const port = (proxy.address() as AddressInfo).port
    try {
      // Same pinning client, same client cert — now it works: the tunnel is
      // opaque, so curl handshakes with the real upstream, verifies it
      // against the real CA, and presents its client cert to it.
      const r = await curlViaProxy(port, url(), {
        clientCertPath,
        clientKeyPath,
      })
      expect(r.exit).toBe(0)
      expect(r.status).toBe(200)
      const parsed = JSON.parse(r.body)
      expect(parsed.path).toBe('/mtls')
      // Node reports the verified client cert's CN; Bun's server-side
      // TLSSocket has no getPeerCertificate, so it reports null there.
      if (parsed.clientCN !== null) {
        expect(parsed.clientCN).toBe('srt-test-client')
      }
      // The cert curl saw was the upstream's real one, not a MITM leaf.
      expect(r.stderr).toMatch(/issuer:.*srt-test-ca/)
      expect(r.stderr).not.toMatch(/sandbox-runtime ephemeral CA/)
      expect(seen).toContainEqual(['127.0.0.1', upstreamPort])
    } finally {
      await new Promise<void>(r => proxy.close(() => r()))
    }
  })

  test('shouldTerminateTLS=false without a client cert still fails: the upstream really demands mTLS', async () => {
    // Negative control for the test above — proves the 200 there can only
    // come from curl's client cert being presented and verified end-to-end.
    const proxy = createHttpProxyServer({
      filter: () => true,
      mitmCA: proxyCA,
      tlsTerminateUpstreamCA: CA_PEM,
      shouldTerminateTLS: () => false,
    })
    await new Promise<void>(r => proxy.listen(0, '127.0.0.1', () => r()))
    const port = (proxy.address() as AddressInfo).port
    try {
      const r = await curlViaProxy(port, url())
      // The upstream aborts the handshake inside the opaque tunnel, so curl
      // fails at the TLS layer. (`r.status` would still read 200 here — the
      // proxy's own "200 Connection Established" is the only header block —
      // so the exit code is the meaningful assertion.)
      expect(r.exit).not.toBe(0)
      expect(r.body).toBe('')
    } finally {
      await new Promise<void>(r => proxy.close(() => r()))
    }
  })

  test('shouldTerminateTLS=true keeps terminating (explicit default)', async () => {
    const proxy = createHttpProxyServer({
      filter: () => true,
      mitmCA: proxyCA,
      tlsTerminateUpstreamCA: CA_PEM,
      shouldTerminateTLS: () => true,
    })
    await new Promise<void>(r => proxy.listen(0, '127.0.0.1', () => r()))
    const port = (proxy.address() as AddressInfo).port
    try {
      const r = await curlViaProxy(port, url(), {
        cacert: proxyCA.certPath,
        clientCertPath,
        clientKeyPath,
      })
      expect(r.status).toBe(502)
    } finally {
      await new Promise<void>(r => proxy.close(() => r()))
    }
  })
})

describe('tls-terminate-proxy: extraCaCertPaths lets the client verify an excluded host with a site-local root', () => {
  // The "site-local" PKI: the fixture CA plays the role of an internal root
  // (e.g. an internal mTLS CA) that is in no public root store. The
  // upstream's leaf chains to it.
  const realCA = createMitmCA({ caCertPath: CA_CERT, caKeyPath: CA_KEY })

  let upstream: Server
  let upstreamPort: number

  beforeAll(async () => {
    const upCert = mintLeafCert(realCA, '127.0.0.1')
    const upLeafOnly = upCert.certPem.match(
      /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----\r?\n?/,
    )![0]
    upstream = createHttpsServer(
      { cert: upLeafOnly, key: upCert.keyPem },
      (_req, res) => {
        res.writeHead(200, { 'content-type': 'text/plain' })
        res.end('site-local ok')
      },
    )
    await new Promise<void>(r => upstream.listen(0, '127.0.0.1', r))
    upstreamPort = (upstream.address() as AddressInfo).port
  })

  afterAll(async () => {
    await new Promise<void>(r => upstream.close(() => r()))
    disposeMitmCASync(realCA)
  })

  const url = () => `https://127.0.0.1:${upstreamPort}/extra-ca`

  // This is the regression the field exists for: SRT points the sandboxed
  // child's trust env vars (GIT_SSL_CAINFO, SSL_CERT_FILE, ...) at the trust
  // bundle, REPLACING the tool's own CA config. For an excluded
  // (passthrough) host the child does its own handshake against the real
  // certificate, so unless the site-local root is *in the bundle* the host
  // can never be verified from inside the sandbox.
  test('without extraCaCertPaths the bundle cannot verify the upstream (negative control)', async () => {
    const mitmCA = createMitmCA({})
    const proxy = createHttpProxyServer({
      filter: () => true,
      mitmCA,
      shouldTerminateTLS: () => false,
    })
    await new Promise<void>(r => proxy.listen(0, '127.0.0.1', () => r()))
    const port = (proxy.address() as AddressInfo).port
    try {
      const r = await curlViaProxy(port, url(), {
        cacert: mitmCA.trustBundlePath,
      })
      expect(r.exit).not.toBe(0)
      expect(r.stderr).toMatch(/certificate|issuer/i)
    } finally {
      await new Promise<void>(r => proxy.close(() => r()))
      disposeMitmCASync(mitmCA)
    }
  })

  test('with extraCaCertPaths the bundle verifies the real upstream through the opaque tunnel', async () => {
    const mitmCA = createMitmCA({ extraCaCertPaths: [CA_CERT] })
    const proxy = createHttpProxyServer({
      filter: () => true,
      mitmCA,
      shouldTerminateTLS: () => false,
    })
    await new Promise<void>(r => proxy.listen(0, '127.0.0.1', () => r()))
    const port = (proxy.address() as AddressInfo).port
    try {
      const r = await curlViaProxy(port, url(), {
        cacert: mitmCA.trustBundlePath,
      })
      expect(r.exit).toBe(0)
      expect(r.status).toBe(200)
      expect(r.body).toBe('site-local ok')
      // curl saw the upstream's REAL certificate, not a MITM leaf.
      expect(r.stderr).toMatch(/issuer:.*srt-test-ca/)
      expect(r.stderr).not.toMatch(/sandbox-runtime ephemeral CA/)
    } finally {
      await new Promise<void>(r => proxy.close(() => r()))
      disposeMitmCASync(mitmCA)
    }
  })

  test('terminated hosts still verify against the same bundle (MITM CA is first)', async () => {
    const mitmCA = createMitmCA({ extraCaCertPaths: [CA_CERT] })
    const proxy = createHttpProxyServer({
      filter: () => true,
      mitmCA,
      tlsTerminateUpstreamCA: CA_PEM,
    })
    await new Promise<void>(r => proxy.listen(0, '127.0.0.1', () => r()))
    const port = (proxy.address() as AddressInfo).port
    try {
      const r = await curlViaProxy(port, url(), {
        cacert: mitmCA.trustBundlePath,
      })
      expect(r.exit).toBe(0)
      expect(r.status).toBe(200)
      // On the terminated path curl saw the proxy-minted leaf.
      expect(r.stderr).toMatch(/sandbox-runtime ephemeral CA/)
    } finally {
      await new Promise<void>(r => proxy.close(() => r()))
      disposeMitmCASync(mitmCA)
    }
  })
})

/**
 * Mint a clientAuth leaf signed by `ca` for the mTLS tests. Test-only:
 * the production minter (mintLeafCert) is for server-side MITM leaves and
 * intentionally only carries EKU serverAuth.
 */
function mintClientCert(
  ca: ReturnType<typeof createMitmCA>,
  cn: string,
): { certPem: string; keyPem: string } {
  const { pki, md, random, util } = forge
  const keys = pki.rsa.generateKeyPair(2048)
  const cert = pki.createCertificate()
  cert.publicKey = keys.publicKey
  // 16 random bytes, high bit cleared so the DER INTEGER stays positive.
  const hex = util.bytesToHex(random.getBytesSync(16))
  cert.serialNumber = (parseInt(hex[0]!, 16) & 0x7).toString(16) + hex.slice(1)
  const notBefore = new Date()
  notBefore.setDate(notBefore.getDate() - 1)
  const notAfter = new Date()
  notAfter.setDate(notAfter.getDate() + 30)
  cert.validity.notBefore = notBefore
  cert.validity.notAfter = notAfter
  cert.setSubject([{ name: 'commonName', value: cn }])
  cert.setIssuer(ca.cert.subject.attributes)
  cert.setExtensions([
    { name: 'basicConstraints', cA: false, critical: true },
    { name: 'keyUsage', critical: true, digitalSignature: true },
    { name: 'extKeyUsage', clientAuth: true },
    { name: 'subjectKeyIdentifier' },
  ])
  cert.sign(pki.privateKeyFromPem(ca.keyPem), md.sha256.create())
  return {
    certPem: pki.certificateToPem(cert),
    keyPem: pki.privateKeyToPem(keys.privateKey),
  }
}

type CurlResult = {
  exit: number
  status: number
  headers: Record<string, string>
  body: string
  stderr: string
}

async function curlViaProxy(
  proxyPort: number,
  url: string,
  opts: {
    method?: string
    body?: string
    cacert?: string
    requestTarget?: string
    /** Client certificate + key, for mTLS upstreams. */
    clientCertPath?: string
    clientKeyPath?: string
  } = {},
): Promise<CurlResult> {
  const args = [
    '-sS',
    // Dev machines (and CI shards) may export no_proxy=127.0.0.1,localhost,
    // which would make curl bypass the proxy under test entirely.
    '--noproxy',
    '',
    '-v', // TLS issuer line goes to stderr
    '--proxy',
    `http://127.0.0.1:${proxyPort}`,
    '--cacert',
    opts.cacert ?? CA_CERT,
    '--max-time',
    '10',
    '-D',
    '-', // dump response headers to stdout before body
    '-X',
    opts.method ?? 'GET',
  ]
  if (opts.body !== undefined) args.push('--data-binary', opts.body)
  if (opts.clientCertPath) args.push('--cert', opts.clientCertPath)
  if (opts.clientKeyPath) args.push('--key', opts.clientKeyPath)
  if (opts.requestTarget) args.push('--request-target', opts.requestTarget)
  args.push(url)

  // Async spawn so the in-process proxy/upstream can service the request.
  const child = spawn('curl', args)
  let out = ''
  let stderr = ''
  child.stdout.setEncoding('utf8').on('data', c => (out += c))
  child.stderr.setEncoding('utf8').on('data', c => (stderr += c))
  // Drain both streams to 'end' before reading the exit code — Bun's
  // ChildProcess 'close' can fire before all 'data' events are delivered.
  await Promise.all([
    new Promise<void>(r => child.stdout.once('end', r)),
    new Promise<void>(r => child.stderr.once('end', r)),
  ])
  const exit = await new Promise<number>(resolve =>
    child.on('close', code => resolve(code ?? 1)),
  )

  // -D - prints headers (possibly multiple blocks: CONNECT response, then the
  // real response) followed by body. Take the LAST header block.
  const sep = out.lastIndexOf('\r\n\r\n')
  const headerPart = sep >= 0 ? out.slice(0, sep) : ''
  const body = sep >= 0 ? out.slice(sep + 4) : out
  const blocks = headerPart.split(/\r\n\r\n/)
  const lastHdr = blocks[blocks.length - 1] ?? ''
  const lines = lastHdr.split('\r\n')
  const statusLine = lines.shift() ?? ''
  const m = /HTTP\/[\d.]+ (\d+)/.exec(statusLine)
  const status = m ? Number(m[1]) : 0
  const headers: Record<string, string> = {}
  for (const line of lines) {
    const i = line.indexOf(':')
    if (i > 0)
      headers[line.slice(0, i).toLowerCase()] = line.slice(i + 1).trim()
  }
  return { exit, status, headers, body, stderr }
}

describe('tls-terminate-proxy: SNI pinning regression', () => {
  const ca = createMitmCA({ caCertPath: CA_CERT, caKeyPath: CA_KEY })

  test('mints leaf for CONNECT target.hostname rather than client SNI', async () => {
    const upCert = mintLeafCert(ca, '127.0.0.1')
    const upLeafOnly = upCert.certPem.match(
      /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----\r?\n?/,
    )![0]
    const upstream = createHttpsServer(
      { cert: upLeafOnly, key: upCert.keyPem },
      (_req, res) => {
        res.writeHead(200)
        res.end('ok')
      },
    )
    await new Promise<void>(r => upstream.listen(0, '127.0.0.1', () => r()))
    const upstreamPort = (upstream.address() as AddressInfo).port
    const proxy = createHttpProxyServer({
      filter: () => true,
      mitmCA: ca,
      tlsTerminateUpstreamCA: CA_PEM,
    })
    await new Promise<void>(r => proxy.listen(0, '127.0.0.1', () => r()))
    const proxyPort = (proxy.address() as AddressInfo).port

    try {
      const san = await new Promise<string>((resolve, reject) => {
        const sock = netConnect(proxyPort, '127.0.0.1', () => {
          sock.write(
            `CONNECT 127.0.0.1:${upstreamPort} HTTP/1.1\r\nHost: 127.0.0.1:${upstreamPort}\r\n\r\n`,
          )
        })
        let hdr = ''
        const onData = (chunk: Buffer) => {
          hdr += chunk.toString()
          if (!hdr.includes('\r\n\r\n')) return
          sock.off('data', onData)
          const tlsSock = tlsConnect({
            socket: sock,
            servername: 'evil.attacker.example',
            rejectUnauthorized: false,
          })
          tlsSock.on('secureConnect', () => {
            const cert = tlsSock.getPeerCertificate()
            tlsSock.end()
            resolve(cert.subjectaltname ?? '')
          })
          tlsSock.on('error', reject)
        }
        sock.on('data', onData)
        sock.on('error', reject)
      })
      expect(san).toContain('127.0.0.1')
      expect(san).not.toContain('evil.attacker.example')
    } finally {
      await new Promise<void>(r => proxy.close(() => r()))
      await new Promise<void>(r => upstream.close(() => r()))
    }
  })

  test('peekForClientHello buffers fragmented ClientHello so extractClientHelloSni recovers SNI', async () => {
    const sniHost = 'api.example.com'
    const hostBuf = Buffer.from(sniHost, 'ascii')
    const sniExtData = Buffer.alloc(2 + 1 + 2 + hostBuf.length)
    sniExtData.writeUInt16BE(1 + 2 + hostBuf.length, 0)
    sniExtData[2] = 0x00 // host_name
    sniExtData.writeUInt16BE(hostBuf.length, 3)
    hostBuf.copy(sniExtData, 5)

    const extHeader = Buffer.alloc(4)
    extHeader.writeUInt16BE(0x0000, 0) // server_name
    extHeader.writeUInt16BE(sniExtData.length, 2)
    const exts = Buffer.concat([extHeader, sniExtData])

    const body = Buffer.concat([
      Buffer.from([0x03, 0x03]), // client_version TLS 1.2
      Buffer.alloc(32, 0xab), // random
      Buffer.from([0x00]), // session_id_len = 0
      Buffer.from([0x00, 0x02, 0x13, 0x01]), // cipher_suites
      Buffer.from([0x01, 0x00]), // compression_methods
      Buffer.from([(exts.length >> 8) & 0xff, exts.length & 0xff]),
      exts,
    ])
    const handshake = Buffer.alloc(4 + body.length)
    handshake[0] = 0x01 // ClientHello
    handshake[1] = (body.length >> 16) & 0xff
    handshake[2] = (body.length >> 8) & 0xff
    handshake[3] = body.length & 0xff
    body.copy(handshake, 4)

    const record = Buffer.alloc(5 + handshake.length)
    record[0] = 0x16 // handshake
    record[1] = 0x03
    record[2] = 0x01
    record.writeUInt16BE(handshake.length, 3)
    handshake.copy(record, 5)

    const stream = new PassThrough()
    const peekPromise = peekForClientHello(stream, record.subarray(0, 3), 2000)
    setTimeout(() => {
      stream.write(record.subarray(3, 20))
      stream.write(record.subarray(20))
    }, 10)
    const res = await peekPromise
    expect(res.isTLS).toBe(true)
    expect(res.timedOut).toBe(false)
    expect(extractClientHelloSni(res.head)).toBe(sniHost)
  })
})
