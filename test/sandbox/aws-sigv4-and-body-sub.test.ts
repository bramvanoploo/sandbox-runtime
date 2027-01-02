import { describe, test, expect, beforeAll, afterAll, spyOn } from 'bun:test'
import {
  createServer as createHttpsServer,
  type Server as HttpsServer,
} from 'node:https'
import {
  createServer as createHttpServer,
  type IncomingMessage,
  type Server as HttpServer,
  type ServerResponse,
} from 'node:http'
import { connect, type AddressInfo } from 'node:net'
import { Readable } from 'node:stream'
import { connect as tlsConnect } from 'node:tls'
import {
  canonicalQueryString,
  canonicalUri,
  detectSigv4,
  parseSigv4Authorization,
  sha256Hex,
  signSigv4,
  UNSIGNED_PAYLOAD,
} from '../../src/sandbox/aws-sigv4.js'
import {
  AwsPairRegistry,
  createSigv4Planner,
  isConventionalPairClaimed,
  registerAwsPairs,
} from '../../src/sandbox/credential-aws-pairs.js'
import {
  createBodySubstitutionTransform,
  prepareBodySubstitution,
} from '../../src/sandbox/body-substitution.js'
import { createHttpProxyServer } from '../../src/sandbox/http-proxy.js'
import {
  createMitmCA,
  disposeMitmCASync,
  type MitmCA,
} from '../../src/sandbox/mitm-ca.js'
import { mintLeafCert } from '../../src/sandbox/mitm-leaf.js'
import { matchesDomainPattern } from '../../src/sandbox/domain-pattern.js'
import {
  SentinelRegistry,
  type HostMatcher,
} from '../../src/sandbox/credential-sentinel.js'
import { createSandboxManager } from '../../src/sandbox/sandbox-manager.js'
import { isLinux } from '../helpers/platform.js'
import { spawnAsync } from '../helpers/spawn.js'

/** matchesDomainPattern as a HostMatcher (these tests ignore port). */
const dm: HostMatcher = (target, pattern) =>
  matchesDomainPattern(target.host, pattern)

describe('AWS SigV4 protocol unit tests', () => {
  test('detectSigv4 classifies header-sigv4, streaming, presigned, and sigv4a', () => {
    expect(
      detectSigv4(
        {
          authorization:
            'AWS4-HMAC-SHA256 Credential=AKIAFAKE/20261216/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=abcd',
        },
        '/bucket/key',
      ),
    ).toEqual({ kind: 'header-sigv4', accessKeyId: 'AKIAFAKE' })

    expect(
      detectSigv4(
        {
          authorization:
            'AWS4-HMAC-SHA256 Credential=AKIAFAKE/20261216/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=abcd',
          'x-amz-content-sha256': 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD',
        },
        '/bucket/key',
      ),
    ).toEqual({ kind: 'streaming', accessKeyId: 'AKIAFAKE' })

    expect(
      detectSigv4(
        {},
        '/bucket/key?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAFAKE%2F20261216%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature=deadbeef',
      ),
    ).toEqual({ kind: 'presigned', accessKeyId: 'AKIAFAKE' })

    expect(
      detectSigv4(
        {
          authorization:
            'AWS4-ECDSA-P256-SHA256 Credential=AKIAFAKE/20261216/s3/aws4_request, SignedHeaders=host, Signature=abcd',
        },
        '/',
      ),
    ).toEqual({ kind: 'sigv4a', accessKeyId: 'AKIAFAKE' })
  })

  test('canonicalUri preserves raw S3 path and normalizes other services; canonicalQueryString sorts & encodes', () => {
    expect(canonicalUri('/a/../b', 's3')).toBe('/a/../b')
    expect(canonicalUri('/a/../b/c!', 'sts')).toBe('/b/c%21')
    expect(canonicalQueryString('b=2&a=hello%20world&a=1')).toBe(
      'a=1&a=hello%20world&b=2',
    )
  })

  test('parseSigv4Authorization and signSigv4 round-trip cleanly', () => {
    const signed = signSigv4({
      method: 'POST',
      requestTarget: '/?Action=GetCallerIdentity&Version=2011-06-15',
      headers: { 'x-amz-date': '20261216T120000Z' },
      hostHeader: 'sts.amazonaws.com',
      signedHeaders: ['host', 'x-amz-date'],
      payloadHash: sha256Hex('body-bytes'),
      amzDate: '20261216T120000Z',
      scope: { date: '20261216', region: 'us-east-1', service: 'sts' },
      accessKeyId: 'AKIAREAL123456',
      secretAccessKey: 'real-secret-key',
    })
    const parsed = parseSigv4Authorization(signed.authorization)
    expect(parsed).toEqual({
      accessKeyId: 'AKIAREAL123456',
      date: '20261216',
      region: 'us-east-1',
      service: 'sts',
      signedHeaders: ['host', 'x-amz-date'],
      signature: signed.signature,
    })
  })
})

describe('isConventionalPairClaimed', () => {
  test('empty list does not claim the conventional trio', () => {
    expect(isConventionalPairClaimed([])).toBe(false)
  })

  test('claiming any single conventional name suppresses the trio', () => {
    expect(
      isConventionalPairClaimed([
        {
          accessKeyIdVar: 'AWS_ACCESS_KEY_ID',
          secretAccessKeyVar: 'MY_SECRET',
        },
      ]),
    ).toBe(true)
    expect(
      isConventionalPairClaimed([
        { accessKeyIdVar: 'MY_AKID', secretAccessKeyVar: 'MY_SECRET' },
      ]),
    ).toBe(false)
    // Per-name, not per-pair: only the session token name claimed.
    expect(
      isConventionalPairClaimed([
        {
          accessKeyIdVar: 'MY_AKID',
          secretAccessKeyVar: 'MY_SECRET',
          sessionTokenVar: 'AWS_SESSION_TOKEN',
        },
      ]),
    ).toBe(true)
  })
})

describe('AwsPairRegistry and body substitution', () => {
  test('auto-detects conventional AWS_* vars, enforces deny vs passthrough for streaming/presigned/sigv4a', () => {
    const registry = new AwsPairRegistry()
    registerAwsPairs(
      [
        { name: 'AWS_ACCESS_KEY_ID', mode: 'mask', injectHosts: ['127.0.0.1'] },
        {
          name: 'AWS_SECRET_ACCESS_KEY',
          mode: 'mask',
          injectHosts: ['127.0.0.1'],
        },
        {
          name: 'AWS_SESSION_TOKEN',
          mode: 'mask',
          injectHosts: ['127.0.0.1'],
        },
      ],
      undefined,
      ['127.0.0.1'],
      {
        AWS_ACCESS_KEY_ID: 'fake_value_akid',
        AWS_SECRET_ACCESS_KEY: 'fake_value_secret',
        AWS_SESSION_TOKEN: 'fake_value_sess',
      },
      registry,
      {
        AWS_ACCESS_KEY_ID: 'AKIAREAL',
        AWS_SECRET_ACCESS_KEY: 'REAL_SECRET',
        AWS_SESSION_TOKEN: 'REAL_SESSION',
      },
    )
    expect(registry.size).toBe(1)

    const denyPlanner = createSigv4Planner(registry, undefined, dm)
    const streamingPlan = denyPlanner(
      'PUT',
      '/obj',
      {
        authorization:
          'AWS4-HMAC-SHA256 Credential=fake_value_akid/20261216/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=00',
        'x-amz-date': '20261216T120000Z',
        'x-amz-content-sha256': 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD',
      },
      { host: '127.0.0.1' },
    )
    expect(streamingPlan?.action).toBe('deny')

    const passPlanner = createSigv4Planner(
      registry,
      { streaming: 'passthrough' },
      dm,
    )
    expect(
      passPlanner(
        'PUT',
        '/obj',
        {
          authorization:
            'AWS4-HMAC-SHA256 Credential=fake_value_akid/20261216/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=00',
          'x-amz-date': '20261216T120000Z',
          'x-amz-content-sha256': 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD',
        },
        { host: '127.0.0.1' },
      ),
    ).toEqual({ action: 'passthrough' })
  })

  test('signSigv4 matches the official AWS SigV4 get-vanilla test vector', () => {
    // Official AWS Signature Version 4 test suite: get-vanilla
    const signed = signSigv4({
      method: 'GET',
      requestTarget: '/',
      headers: {
        'x-amz-date': '20150830T123600Z',
      },
      hostHeader: 'example.amazonaws.com',
      signedHeaders: ['host', 'x-amz-date'],
      payloadHash: sha256Hex(''),
      amzDate: '20150830T123600Z',
      scope: { date: '20150830', region: 'us-east-1', service: 'service' },
      accessKeyId: 'AKIDEXAMPLE',
      secretAccessKey: 'wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY',
    })
    expect(signed.signature).toBe(
      '5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31',
    )
  })

  test('detectSigv4 catches presigned SigV4A URLs and policy denies them by default', () => {
    const target =
      '/bucket/key?X-Amz-Algorithm=AWS4-ECDSA-P256-SHA256&X-Amz-Credential=fake_value_akid%2F20261216%2Fs3%2Faws4_request&X-Amz-Signature=deadbeef'
    expect(detectSigv4({}, target)).toEqual({
      kind: 'sigv4a',
      accessKeyId: 'fake_value_akid',
      presigned: true,
    })

    const registry = new AwsPairRegistry()
    registerAwsPairs(
      [
        { name: 'AWS_ACCESS_KEY_ID', mode: 'mask' },
        { name: 'AWS_SECRET_ACCESS_KEY', mode: 'mask' },
      ],
      undefined,
      ['127.0.0.1'],
      {
        AWS_ACCESS_KEY_ID: 'fake_value_akid',
        AWS_SECRET_ACCESS_KEY: 'fake_value_secret',
      },
      registry,
      { AWS_ACCESS_KEY_ID: 'AKIAREAL', AWS_SECRET_ACCESS_KEY: 'REALSECRET' },
    )
    const defaultPlan = createSigv4Planner(registry, undefined, dm)
    expect(defaultPlan('GET', target, {}, { host: '127.0.0.1' })?.action).toBe(
      'deny',
    )
    // Even if sigv4a is passthrough, presigned: 'deny' still blocks presigned SigV4A
    const sigv4aPassPlan = createSigv4Planner(
      registry,
      { sigv4a: 'passthrough' },
      dm,
    )
    expect(
      sigv4aPassPlan('GET', target, {}, { host: '127.0.0.1' })?.action,
    ).toBe('deny')
  })

  test('paired AWS_SECRET_ACCESS_KEY and AWS_SESSION_TOKEN are excluded from raw header/body substitution; empty AWS_SESSION_TOKEN is ignored', () => {
    const sentinelReg = new SentinelRegistry()
    const akidSent = sentinelReg.register('AWS_ACCESS_KEY_ID', 'AKIAREAL', [
      's3.amazonaws.com',
    ])
    const secSent = sentinelReg.register(
      'AWS_SECRET_ACCESS_KEY',
      'SUPER_REAL_HMAC_SECRET',
      ['s3.amazonaws.com'],
    )
    const tokSent = sentinelReg.register('AWS_SESSION_TOKEN', '', [
      's3.amazonaws.com',
    ])
    const awsReg = new AwsPairRegistry()
    registerAwsPairs(
      [
        { name: 'AWS_ACCESS_KEY_ID', mode: 'mask' },
        {
          name: 'AWS_SECRET_ACCESS_KEY',
          mode: 'mask',
          injectHosts: ['s3.amazonaws.com'],
        },
        { name: 'AWS_SESSION_TOKEN', mode: 'mask' },
      ],
      undefined,
      ['s3.amazonaws.com', 'evil.example.com'],
      {
        AWS_ACCESS_KEY_ID: akidSent,
        AWS_SECRET_ACCESS_KEY: secSent,
        AWS_SESSION_TOKEN: tokSent,
      },
      awsReg,
      {
        AWS_ACCESS_KEY_ID: 'AKIAREAL',
        AWS_SECRET_ACCESS_KEY: 'SUPER_REAL_HMAC_SECRET',
        AWS_SESSION_TOKEN: '',
      },
      sentinelReg,
    )

    // Empty AWS_SESSION_TOKEN="" must not attach a blank realSessionToken
    expect(awsReg.lookup(akidSent)?.realSessionToken).toBeUndefined()

    // Narrower secretAccessKeyVar injectHosts must block SigV4 signing at evil.example.com
    const planner = createSigv4Planner(awsReg, undefined, dm)
    const headers = {
      authorization: `AWS4-HMAC-SHA256 Credential=${akidSent}/20261216/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=00`,
      'x-amz-date': '20261216T120000Z',
    }
    expect(
      planner('GET', '/', headers, { host: 'evil.example.com' }),
    ).toBeUndefined()
    expect(
      planner('GET', '/', headers, { host: 's3.amazonaws.com' })?.action,
    ).toBe('resign')

    // Secret and session sentinels must NOT be raw-substituted into headers or bodies
    const metaHeaders: Record<string, string> = {
      'x-amz-meta-leak': `${secSent}|${tokSent}`,
    }
    sentinelReg.substituteInHeaders(
      metaHeaders,
      { host: 's3.amazonaws.com' },
      dm,
    )
    expect(metaHeaders['x-amz-meta-leak']).toBe(`${secSent}|${tokSent}`)
    const bodyPairs = sentinelReg.bodySubstitutionsFor(
      { host: 's3.amazonaws.com' },
      dm,
    )
    expect(
      bodyPairs.some(
        p => p.realValue.toString('utf8') === 'SUPER_REAL_HMAC_SECRET',
      ),
    ).toBe(false)
  })

  test('body substitution ignores zero-length sentinels and leaves Content-Length: 0 intact', async () => {
    const transform = createBodySubstitutionTransform([
      { sentinel: Buffer.alloc(0), realValue: Buffer.from('X') },
    ])
    const chunks: Buffer[] = []
    for await (const c of Readable.from([Buffer.from('hello')]).pipe(
      transform,
    )) {
      chunks.push(c as Buffer)
    }
    expect(Buffer.concat(chunks).toString('utf8')).toBe('hello')

    const fwdHeaders: Record<string, string | undefined> = {
      'content-length': '0',
    }
    const zeroReq = {
      method: 'POST',
      headers: { 'content-length': '0' },
    } as never
    expect(
      prepareBodySubstitution(
        () => [
          {
            sentinel: Buffer.from('fake_long_sentinel'),
            realValue: Buffer.from('short'),
          },
        ],
        zeroReq,
        fwdHeaders,
        { host: 'api.example.com' },
      ),
    ).toBeUndefined()
    expect(fwdHeaders['content-length']).toBe('0')
  })

  test('body substitution transform replaces sentinels split across arbitrary chunk boundaries', async () => {
    const transform = createBodySubstitutionTransform([
      {
        sentinel: Buffer.from('fake_value_123456'),
        realValue: Buffer.from('REAL_SECRET_VAL'),
      },
    ])
    const input = '{"token":"fake_value_123456","again":"fake_value_123456"}'
    // Feed 3 bytes at a time so every sentinel crosses multiple chunks
    const src = Readable.from(
      Array.from({ length: Math.ceil(input.length / 3) }, (_, i) =>
        Buffer.from(input.slice(i * 3, i * 3 + 3)),
      ),
    )
    const outChunks: Buffer[] = []
    for await (const chunk of src.pipe(transform)) {
      outChunks.push(chunk as Buffer)
    }
    expect(Buffer.concat(outChunks).toString('utf8')).toBe(
      '{"token":"REAL_SECRET_VAL","again":"REAL_SECRET_VAL"}',
    )
  })

  test('prepareBodySubstitution drops content-length on length mismatch and skips Content-Encoding bodies', () => {
    const fwdHeaders: Record<string, string | undefined> = {
      'content-length': '40',
    }
    const fakeReq = {
      method: 'POST',
      headers: { 'content-length': '40' },
    } as never
    const t1 = prepareBodySubstitution(
      () => [
        {
          sentinel: Buffer.from('fake_long_sentinel'),
          realValue: Buffer.from('short'),
        },
      ],
      fakeReq,
      fwdHeaders,
      { host: 'api.example.com' },
    )
    expect(t1).toBeDefined()
    expect(fwdHeaders['content-length']).toBeUndefined()

    const gzipReq = {
      method: 'POST',
      headers: { 'content-length': '40', 'content-encoding': 'gzip' },
    } as never
    expect(
      prepareBodySubstitution(
        () => [{ sentinel: Buffer.from('abc'), realValue: Buffer.from('xyz') }],
        gzipReq,
        {},
        { host: 'api.example.com' },
      ),
    ).toBeUndefined()
  })
  test('sync prunes removed pairs and repoints injectHosts on survivors', () => {
    const registry = new AwsPairRegistry()
    registerAwsPairs(
      [
        { name: 'AWS_ACCESS_KEY_ID', mode: 'mask' },
        { name: 'AWS_SECRET_ACCESS_KEY', mode: 'mask' },
      ],
      undefined,
      ['127.0.0.1'],
      {
        AWS_ACCESS_KEY_ID: 'fake_value_akid',
        AWS_SECRET_ACCESS_KEY: 'fake_value_secret',
      },
      registry,
      {
        AWS_ACCESS_KEY_ID: 'AKIAREAL',
        AWS_SECRET_ACCESS_KEY: 'REAL_SECRET',
      },
    )
    const plan = createSigv4Planner(registry, undefined, (t, p) => t.host === p)
    const headers = {
      authorization:
        'AWS4-HMAC-SHA256 Credential=fake_value_akid/20261216/us-east-1/s3/aws4_request, SignedHeaders=host, Signature=abcd',
      'x-amz-date': '20261216T000000Z',
    }
    expect(plan('GET', '/', headers, { host: '127.0.0.1' })).toBeDefined()

    registry.sync(entry =>
      entry.name === 'AWS_ACCESS_KEY_ID'
        ? {
            injectHostGroups: [['example.com'], ['example.com']],
            keepSessionToken: false,
          }
        : undefined,
    )
    expect(plan('GET', '/', headers, { host: '127.0.0.1' })).toBeUndefined()
    expect(plan('GET', '/', headers, { host: 'example.com' })).toBeDefined()

    registry.sync(() => undefined)
    expect(registry.size).toBe(0)
  })
})

describe('End-to-end TLS proxy SigV4 re-signing and body substitution', () => {
  let upstreamHttps: HttpsServer
  let upstreamHttpsPort: number
  let upstreamHttp: HttpServer
  let upstreamHttpPort: number
  let upstreamCA: MitmCA
  let mitmCA: MitmCA
  let receivedHeaders: Record<string, string | string[] | undefined> = {}
  let receivedBody = ''

  beforeAll(async () => {
    upstreamCA = createMitmCA({})
    mitmCA = createMitmCA({})
    const leaf = mintLeafCert(upstreamCA, '127.0.0.1')

    const handler = (req: IncomingMessage, res: ServerResponse) => {
      receivedHeaders = req.headers
      const chunks: Buffer[] = []
      req.on('data', d => chunks.push(d))
      req.on('end', () => {
        receivedBody = Buffer.concat(chunks).toString('utf8')
        res.writeHead(200)
        res.end('ok')
      })
    }

    upstreamHttps = createHttpsServer(
      { cert: leaf.certPem, key: leaf.keyPem },
      handler,
    )
    await new Promise<void>(r => upstreamHttps.listen(0, '127.0.0.1', r))
    upstreamHttpsPort = (upstreamHttps.address() as AddressInfo).port

    upstreamHttp = createHttpServer(handler)
    await new Promise<void>(r => upstreamHttp.listen(0, '127.0.0.1', r))
    upstreamHttpPort = (upstreamHttp.address() as AddressInfo).port
  })

  afterAll(async () => {
    await new Promise<void>(r => upstreamHttps.close(() => r()))
    await new Promise<void>(r => upstreamHttp.close(() => r()))
    disposeMitmCASync(upstreamCA)
    disposeMitmCASync(mitmCA)
  })

  test('re-signs SigV4 request over TLS-terminated proxy with real secret + session token and substitutes body sentinels', async () => {
    const awsRegistry = new AwsPairRegistry()
    awsRegistry.register({
      name: 'AWS_ACCESS_KEY_ID',
      secretAccessKeyVar: 'AWS_SECRET_ACCESS_KEY',
      sessionTokenVar: 'AWS_SESSION_TOKEN',
      explicit: false,
      accessKeyIdSentinel: 'fake_value_akid_0001',
      realAccessKeyId: 'AKIAREAL999999',
      realSecretAccessKey: 'real-aws-secret-key-xyz',
      realSessionToken: 'real-aws-session-tok',
      injectHostGroups: [['127.0.0.1']],
    })
    const sentinelRegistry = new SentinelRegistry()
    const bodySentinel = sentinelRegistry.register(
      'API_KEY',
      'REAL_BODY_API_KEY',
      ['127.0.0.1'],
    )
    // SandboxManager always wires the sentinel injector next to the SigV4
    // planner, and the injector rewrites the masked access-key-id inside
    // Authorization. Registering it here pins that the planner runs first.
    sentinelRegistry.registerWithSentinel(
      'AWS_ACCESS_KEY_ID',
      'fake_value_akid_0001',
      'AKIAREAL999999',
      ['127.0.0.1'],
    )

    const proxy = createHttpProxyServer({
      filter: () => true,
      mitmCA,
      tlsTerminateUpstreamCA: upstreamCA.certPem,
      getPlanSigv4: () => createSigv4Planner(awsRegistry, undefined, dm),
      getMutateHeaders: () => (headers, target) =>
        sentinelRegistry.substituteInHeaders(headers, target, dm),
      getBodySubstitutions: () => target =>
        sentinelRegistry.bodySubstitutionsFor(target, dm),
    })
    await new Promise<void>(r => proxy.listen(0, '127.0.0.1', r))
    const proxyPort = (proxy.address() as AddressInfo).port

    try {
      const amzDate = '20261216T120000Z'
      const bodyWithSentinel = `{"key":"${bodySentinel}"}`
      const expectedBodyAfterSub = '{"key":"REAL_BODY_API_KEY"}'
      const fakeSigned = signSigv4({
        method: 'POST',
        requestTarget: '/v1/upload',
        headers: {
          'x-amz-date': amzDate,
          'x-amz-content-sha256': sha256Hex(bodyWithSentinel),
        },
        hostHeader: `127.0.0.1:${upstreamHttpsPort}`,
        signedHeaders: ['host', 'x-amz-content-sha256', 'x-amz-date'],
        payloadHash: sha256Hex(bodyWithSentinel),
        amzDate,
        scope: { date: '20261216', region: 'us-east-1', service: 's3' },
        accessKeyId: 'fake_value_akid_0001',
        secretAccessKey: 'fake_secret_placeholder',
      })

      // Open CONNECT + TLS through proxy
      const sock = connect(proxyPort, '127.0.0.1')
      await new Promise<void>((resolve, reject) => {
        sock.once('connect', () => {
          sock.write(
            `CONNECT 127.0.0.1:${upstreamHttpsPort} HTTP/1.1\r\n` +
              `Host: 127.0.0.1:${upstreamHttpsPort}\r\n\r\n`,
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

      const response = await new Promise<string>((resolve, reject) => {
        let out = ''
        tlsSock.on('data', d => {
          out += d.toString('utf8')
        })
        tlsSock.once('end', () => resolve(out))
        tlsSock.once('error', reject)
        tlsSock.write(
          `POST /v1/upload HTTP/1.1\r\n` +
            `Host: 127.0.0.1:${upstreamHttpsPort}\r\n` +
            `Authorization: ${fakeSigned.authorization}\r\n` +
            `x-amz-date: ${amzDate}\r\n` +
            `x-amz-content-sha256: ${sha256Hex(bodyWithSentinel)}\r\n` +
            `Content-Length: ${Buffer.byteLength(bodyWithSentinel)}\r\n` +
            `Connection: close\r\n\r\n` +
            bodyWithSentinel,
        )
      })

      expect(response).toContain('200 OK')
      expect(receivedBody).toBe(expectedBodyAfterSub)
      expect(receivedHeaders['x-amz-security-token']).toBe(
        'real-aws-session-tok',
      )
      expect(receivedHeaders['x-amz-content-sha256']).toBe(
        sha256Hex(expectedBodyAfterSub),
      )

      // Independently compute expected signature over the substituted body
      const expectedSigned = signSigv4({
        method: 'POST',
        requestTarget: '/v1/upload',
        headers: {
          'x-amz-date': amzDate,
          'x-amz-content-sha256': sha256Hex(expectedBodyAfterSub),
          'x-amz-security-token': 'real-aws-session-tok',
        },
        hostHeader: `127.0.0.1:${upstreamHttpsPort}`,
        signedHeaders: [
          'host',
          'x-amz-content-sha256',
          'x-amz-date',
          'x-amz-security-token',
        ],
        payloadHash: sha256Hex(expectedBodyAfterSub),
        amzDate,
        scope: { date: '20261216', region: 'us-east-1', service: 's3' },
        accessKeyId: 'AKIAREAL999999',
        secretAccessKey: 'real-aws-secret-key-xyz',
      })
      expect(receivedHeaders.authorization).toBe(expectedSigned.authorization)

      // Sanity check UNSIGNED_PAYLOAD constant exported
      expect(UNSIGNED_PAYLOAD).toBe('UNSIGNED-PAYLOAD')
    } finally {
      proxy.closeAllConnections?.()
      await new Promise<void>(r => proxy.close(() => r()))
    }
  })

  test('plaintext body substitution works when opted in via getBodySubstitutionsPlaintext', async () => {
    const sentinelRegistry = new SentinelRegistry()
    const sentinel = sentinelRegistry.register('TOK', 'REAL_PLAIN_TOK', [
      '127.0.0.1',
    ])
    const proxy = createHttpProxyServer({
      filter: () => true,
      getBodySubstitutionsPlaintext: () => target =>
        sentinelRegistry.bodySubstitutionsFor(target, dm),
    })
    await new Promise<void>(r => proxy.listen(0, '127.0.0.1', r))
    const proxyPort = (proxy.address() as AddressInfo).port
    try {
      const payload = `token=${sentinel}`
      const sock = connect(proxyPort, '127.0.0.1', () => {
        sock.write(
          `POST http://127.0.0.1:${upstreamHttpPort}/form HTTP/1.1\r\n` +
            `Host: 127.0.0.1:${upstreamHttpPort}\r\n` +
            `Content-Length: ${Buffer.byteLength(payload)}\r\n` +
            `Connection: close\r\n\r\n` +
            payload,
        )
      })
      const resp = await new Promise<string>((resolve, reject) => {
        const chunks: Buffer[] = []
        sock.on('data', d =>
          chunks.push(Buffer.isBuffer(d) ? d : Buffer.from(d)),
        )
        sock.on('error', reject)
        sock.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
      })
      expect(resp).toContain('200 OK')
      expect(receivedBody).toBe('token=REAL_PLAIN_TOK')
    } finally {
      proxy.closeAllConnections?.()
      await new Promise<void>(r => proxy.close(() => r()))
    }
  })

  test('SigV4 UNSIGNED-PAYLOAD streams without buffering and streaming/presigned shapes return 403 under deny policy', async () => {
    const awsRegistry = new AwsPairRegistry()
    awsRegistry.register({
      name: 'AWS_ACCESS_KEY_ID',
      secretAccessKeyVar: 'AWS_SECRET_ACCESS_KEY',
      explicit: false,
      accessKeyIdSentinel: 'fake_value_akid_0002',
      realAccessKeyId: 'AKIAREAL0002',
      realSecretAccessKey: 'real-secret-0002',
      injectHostGroups: [['127.0.0.1']],
    })
    const sentinelRegistry = new SentinelRegistry()
    sentinelRegistry.registerWithSentinel(
      'AWS_ACCESS_KEY_ID',
      'fake_value_akid_0002',
      'AKIAREAL0002',
      ['127.0.0.1'],
    )
    const proxy = createHttpProxyServer({
      filter: () => true,
      mitmCA,
      tlsTerminateUpstreamCA: upstreamCA.certPem,
      getPlanSigv4: () => createSigv4Planner(awsRegistry, undefined, dm),
      getMutateHeaders: () => (headers, target) =>
        sentinelRegistry.substituteInHeaders(headers, target, dm),
      getBodySubstitutions: () => target =>
        sentinelRegistry.bodySubstitutionsFor(target, dm),
    })
    await new Promise<void>(r => proxy.listen(0, '127.0.0.1', r))
    const proxyPort = (proxy.address() as AddressInfo).port

    const sendTls = async (rawReq: string): Promise<string> => {
      const sock = connect(proxyPort, '127.0.0.1')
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

    try {
      const amzDate = '20261216T120000Z'
      const body = 'unsigned-streamed-payload'
      const fakeUnsigned = signSigv4({
        method: 'PUT',
        requestTarget: '/bucket/obj',
        headers: {
          'content-length': String(body.length),
          'x-amz-date': amzDate,
          'x-amz-content-sha256': UNSIGNED_PAYLOAD,
        },
        hostHeader: `127.0.0.1:${upstreamHttpsPort}`,
        signedHeaders: [
          'content-length',
          'host',
          'x-amz-content-sha256',
          'x-amz-date',
        ],
        payloadHash: UNSIGNED_PAYLOAD,
        amzDate,
        scope: { date: '20261216', region: 'us-east-1', service: 's3' },
        accessKeyId: 'fake_value_akid_0002',
        secretAccessKey: 'fake',
      })
      const okResp = await sendTls(
        `PUT /bucket/obj HTTP/1.1\r\n` +
          `Host: 127.0.0.1:${upstreamHttpsPort}\r\n` +
          `Authorization: ${fakeUnsigned.authorization}\r\n` +
          `x-amz-date: ${amzDate}\r\n` +
          `x-amz-content-sha256: ${UNSIGNED_PAYLOAD}\r\n` +
          `Content-Length: ${body.length}\r\n` +
          `Connection: close\r\n\r\n` +
          body,
      )
      expect(okResp).toContain('200 OK')
      expect(receivedBody).toBe(body)
      expect(receivedHeaders['content-length']).toBe(String(body.length))
      expect(receivedHeaders.authorization).toContain(
        'Credential=AKIAREAL0002/',
      )

      // Bodyless SigV4 GET must NOT fabricate Content-Length: 0
      const fakeGet = signSigv4({
        method: 'GET',
        requestTarget: '/bucket?list-type=2',
        headers: { 'x-amz-date': amzDate },
        hostHeader: `127.0.0.1:${upstreamHttpsPort}`,
        signedHeaders: ['host', 'x-amz-date'],
        payloadHash: sha256Hex(''),
        amzDate,
        scope: { date: '20261216', region: 'us-east-1', service: 's3' },
        accessKeyId: 'fake_value_akid_0002',
        secretAccessKey: 'fake',
      })
      const getResp = await sendTls(
        `GET /bucket?list-type=2 HTTP/1.1\r\n` +
          `Host: 127.0.0.1:${upstreamHttpsPort}\r\n` +
          `Authorization: ${fakeGet.authorization}\r\n` +
          `x-amz-date: ${amzDate}\r\n` +
          `Connection: close\r\n\r\n`,
      )
      expect(getResp).toContain('200 OK')
      expect(receivedHeaders['content-length']).toBeUndefined()

      // Presigned URL with masked akid -> 403 sigv4-denied
      const presignedResp = await sendTls(
        `GET /bucket/obj?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=fake_value_akid_0002%2F20261216%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Signature=deadbeef HTTP/1.1\r\n` +
          `Host: 127.0.0.1:${upstreamHttpsPort}\r\nConnection: close\r\n\r\n`,
      )
      expect(presignedResp).toContain('403 Forbidden')
      expect(presignedResp).toContain('X-Proxy-Error: sigv4-denied')

      // Presigned SigV4A URL with masked akid -> 403 sigv4-denied
      const presigned4aResp = await sendTls(
        `GET /bucket/obj?X-Amz-Algorithm=AWS4-ECDSA-P256-SHA256&X-Amz-Credential=fake_value_akid_0002%2F20261216%2Fs3%2Faws4_request&X-Amz-Signature=deadbeef HTTP/1.1\r\n` +
          `Host: 127.0.0.1:${upstreamHttpsPort}\r\nConnection: close\r\n\r\n`,
      )
      expect(presigned4aResp).toContain('403 Forbidden')
      expect(presigned4aResp).toContain('X-Proxy-Error: sigv4-denied')
    } finally {
      proxy.closeAllConnections?.()
      await new Promise<void>(r => proxy.close(() => r()))
    }
  })

  test('streaming: "passthrough" forwards headers and Content-Length unmodified without injecting real credentials', async () => {
    const awsRegistry = new AwsPairRegistry()
    awsRegistry.register({
      name: 'AWS_ACCESS_KEY_ID',
      secretAccessKeyVar: 'AWS_SECRET_ACCESS_KEY',
      explicit: false,
      accessKeyIdSentinel: 'fake_value_akid_pass',
      realAccessKeyId: 'AKIAREALPASS',
      realSecretAccessKey: 'real-secret-pass',
      injectHostGroups: [['127.0.0.1']],
    })
    const sentinelRegistry = new SentinelRegistry()
    sentinelRegistry.registerWithSentinel(
      'AWS_ACCESS_KEY_ID',
      'fake_value_akid_pass',
      'AKIAREALPASS',
      ['127.0.0.1'],
    )
    const proxy = createHttpProxyServer({
      filter: () => true,
      mitmCA,
      tlsTerminateUpstreamCA: upstreamCA.certPem,
      getPlanSigv4: () =>
        createSigv4Planner(awsRegistry, { streaming: 'passthrough' }, dm),
      getMutateHeaders: () => (headers, target) =>
        sentinelRegistry.substituteInHeaders(headers, target, dm),
      getBodySubstitutions: () => target =>
        sentinelRegistry.bodySubstitutionsFor(target, dm),
    })
    await new Promise<void>(r => proxy.listen(0, '127.0.0.1', r))
    const proxyPort = (proxy.address() as AddressInfo).port
    try {
      const sock = connect(proxyPort, '127.0.0.1')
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
      const payload = 'aws-chunked-raw-bytes'
      const resp = await new Promise<string>((resolve, reject) => {
        let out = ''
        tlsSock.on('data', d => {
          out += d.toString('utf8')
        })
        tlsSock.once('end', () => resolve(out))
        tlsSock.once('error', reject)
        tlsSock.write(
          `PUT /bucket/stream HTTP/1.1\r\n` +
            `Host: 127.0.0.1:${upstreamHttpsPort}\r\n` +
            `Authorization: AWS4-HMAC-SHA256 Credential=fake_value_akid_pass/20261216/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=00\r\n` +
            `x-amz-date: 20261216T120000Z\r\n` +
            `x-amz-content-sha256: STREAMING-AWS4-HMAC-SHA256-PAYLOAD\r\n` +
            `Content-Length: ${payload.length}\r\n` +
            `Connection: close\r\n\r\n` +
            payload,
        )
      })
      expect(resp).toContain('200 OK')
      expect(receivedHeaders.authorization).toContain('fake_value_akid_pass')
      expect(receivedHeaders.authorization).not.toContain('AKIAREALPASS')
      expect(receivedHeaders['content-length']).toBe(String(payload.length))
    } finally {
      proxy.closeAllConnections?.()
      await new Promise<void>(r => proxy.close(() => r()))
    }
  })

  test('registerAwsPairs warns loudly on half-masked AWS secret without access key id', () => {
    const warnSpy = spyOn(console, 'warn').mockImplementation(() => {})
    try {
      const reg = new AwsPairRegistry()
      registerAwsPairs(
        [{ name: 'AWS_SECRET_ACCESS_KEY', mode: 'mask' }],
        undefined,
        ['example.com'],
        { AWS_SECRET_ACCESS_KEY: 'fake_secret' },
        reg,
        {
          AWS_ACCESS_KEY_ID: 'AKIAREAL',
          AWS_SECRET_ACCESS_KEY: 'REALSECRET',
        },
      )
      expect(reg.size).toBe(0)
      expect(warnSpy).toHaveBeenCalled()
    } finally {
      warnSpy.mockRestore()
    }
  })

  test.if(isLinux)(
    'SandboxManager E2E: registers AWS pairs + substitutes masked env sentinel inside POST JSON body from sandboxed curl',
    async () => {
      const prevAkid = process.env.MY_CUSTOM_AKID
      const prevSecret = process.env.MY_CUSTOM_SECRET
      const prevBodyTok = process.env.SRT_E2E_BODY_TOKEN
      process.env.MY_CUSTOM_AKID = 'AKIACUSTOM123'
      process.env.MY_CUSTOM_SECRET = 'SUPER_CUSTOM_AWS_SECRET'
      process.env.SRT_E2E_BODY_TOKEN = 'REAL_JSON_BODY_SECRET_987'

      const mgr = createSandboxManager()
      await mgr.initialize({
        network: {
          allowedDomains: ['127.0.0.1'],
          deniedDomains: [],
        },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
        credentials: {
          allowPlaintextInject: true,
          envVars: [
            {
              name: 'MY_CUSTOM_AKID',
              mode: 'mask',
              injectHosts: ['127.0.0.1'],
            },
            {
              name: 'MY_CUSTOM_SECRET',
              mode: 'mask',
              injectHosts: ['127.0.0.1'],
            },
            {
              name: 'SRT_E2E_BODY_TOKEN',
              mode: 'mask',
              injectHosts: ['127.0.0.1'],
            },
          ],
          awsPairs: [
            {
              accessKeyIdVar: 'MY_CUSTOM_AKID',
              secretAccessKeyVar: 'MY_CUSTOM_SECRET',
            },
          ],
        },
      })
      try {
        const cmd = await mgr.wrapWithSandbox(
          `curl -sS -X POST -H 'Content-Type: application/json' ` +
            `-d "{\\"tok\\":\\"$SRT_E2E_BODY_TOKEN\\"}" ` +
            `http://127.0.0.1:${upstreamHttpPort}/json`,
        )
        expect(mgr.getAwsPairRegistry().size).toBe(1)
        // Real secret must never appear in the wrapped command string
        expect(cmd).not.toContain('REAL_JSON_BODY_SECRET_987')

        const res = await spawnAsync(cmd, {
          shell: true,
          encoding: 'utf8',
          timeout: 10000,
        })
        expect(res.status).toBe(0)
        expect(receivedBody).toBe('{"tok":"REAL_JSON_BODY_SECRET_987"}')

        // Downgrading MY_CUSTOM_SECRET to deny via updateConfig revokes the AWS pair
        // even while MY_CUSTOM_AKID stays masked.
        mgr.updateConfig({
          network: { allowedDomains: ['127.0.0.1'], deniedDomains: [] },
          filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
          credentials: {
            allowPlaintextInject: true,
            envVars: [
              {
                name: 'MY_CUSTOM_AKID',
                mode: 'mask',
                injectHosts: ['127.0.0.1'],
              },
              {
                name: 'MY_CUSTOM_SECRET',
                mode: 'deny',
              },
            ],
            awsPairs: [
              {
                accessKeyIdVar: 'MY_CUSTOM_AKID',
                secretAccessKeyVar: 'MY_CUSTOM_SECRET',
              },
            ],
          },
        })
        expect(mgr.getAwsPairRegistry().size).toBe(0)

        // Clearing credentials via updateConfig keeps awsPairRegistry empty
        mgr.updateConfig({
          network: { allowedDomains: ['127.0.0.1'], deniedDomains: [] },
          filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
        })
        expect(mgr.getAwsPairRegistry().size).toBe(0)
      } finally {
        await mgr.reset()
        if (prevAkid === undefined) delete process.env.MY_CUSTOM_AKID
        else process.env.MY_CUSTOM_AKID = prevAkid
        if (prevSecret === undefined) delete process.env.MY_CUSTOM_SECRET
        else process.env.MY_CUSTOM_SECRET = prevSecret
        if (prevBodyTok === undefined) delete process.env.SRT_E2E_BODY_TOKEN
        else process.env.SRT_E2E_BODY_TOKEN = prevBodyTok
      }
    },
  )
})
