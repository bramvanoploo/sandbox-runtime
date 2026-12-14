import { describe, test, expect, afterEach, spyOn } from 'bun:test'
import { spawnSync } from 'node:child_process'
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import {
  createServer as createHttpServer,
  request as httpRequest,
} from 'node:http'
import { createServer as createHttpsServer } from 'node:https'
import { BlockList, connect, type AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { connect as tlsConnect } from 'node:tls'
import { createMitmCA, disposeMitmCASync } from '../../src/sandbox/mitm-ca.js'
import { mintLeafCert } from '../../src/sandbox/mitm-leaf.js'
import { createHttpProxyServer } from '../../src/sandbox/http-proxy.js'
import { SentinelRegistry } from '../../src/sandbox/credential-sentinel.js'
import {
  MaskedFileStore,
  buildMaskedFileBinds,
} from '../../src/sandbox/credential-mask-files.js'
import {
  matchesDomainPattern,
  isInjectHostCoveredByAllowedDomains,
} from '../../src/sandbox/domain-pattern.js'
import {
  isSymlinkOutsideBoundary,
  globToRegex,
  stripExtendedPathPrefix,
  containsGlobCharsWin,
} from '../../src/sandbox/sandbox-utils.js'
import { ensureSandboxTempDirectory } from '../../src/sandbox/sandbox-temp-dir.js'
import { quote } from '../../src/utils/shell-quote.js'
import { logForDebugging } from '../../src/utils/debug.js'
import {
  wrapCommandWithSandboxLinux,
  cleanupBwrapMountPoints,
} from '../../src/sandbox/linux-sandbox-utils.js'
import { wrapCommandWithSandboxMacOS } from '../../src/sandbox/macos-sandbox-utils.js'
import {
  parseWindowsBinShell,
  resolveSrtWin,
  wrapCommandWithSandboxWindows,
  buildGitConfigEnv,
} from '../../src/sandbox/windows-sandbox-utils.js'
import { startLinuxSandboxViolationMonitor } from '../../src/sandbox/linux-violation-monitor.js'
import { createSandboxManager } from '../../src/sandbox/sandbox-manager.js'
import { isLinux } from '../helpers/platform.js'

const scratchDirs: string[] = []
function makeScratch(prefix = 'srt-harden-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  scratchDirs.push(dir)
  return dir
}

afterEach(() => {
  cleanupBwrapMountPoints({ force: true })
  for (const dir of scratchDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true })
  }
})

describe('MITM CA security hardening', () => {
  test('never leaks private key from combined cert+key PEM into trust-bundle.crt or ca.certPem', () => {
    const dir = makeScratch('srt-ca-leak-')
    const ephemeral = createMitmCA({})
    try {
      const combinedPath = join(dir, 'combined.pem')
      writeFileSync(combinedPath, `${ephemeral.certPem}\n${ephemeral.keyPem}`)
      const loaded = createMitmCA({
        caCertPath: combinedPath,
        caKeyPath: combinedPath,
      })
      try {
        const bundle = readFileSync(loaded.trustBundlePath, 'utf8')
        expect(bundle).toContain('BEGIN CERTIFICATE')
        expect(bundle).not.toContain('PRIVATE KEY')
        expect(loaded.certPem).not.toContain('PRIVATE KEY')
      } finally {
        disposeMitmCASync(loaded)
      }
    } finally {
      disposeMitmCASync(ephemeral)
    }
  })

  test('rejects mismatched CA cert and key pairs', () => {
    const ca1 = createMitmCA({})
    const ca2 = createMitmCA({})
    try {
      expect(() =>
        createMitmCA({ caCertPath: ca1.certPath, caKeyPath: ca2.keyPath }),
      ).toThrow(/does not match private key/)
    } finally {
      disposeMitmCASync(ca1)
      disposeMitmCASync(ca2)
    }
  })
})

describe('Upstream TLS identity over parent proxy for IP literals', () => {
  test('verifies target IP SAN (and rejects parent-IP cert) over parent proxy CONNECT tunnel', async () => {
    const upstreamCA = createMitmCA({})
    const mitmCA = createMitmCA({})
    // Target is non-loopback TEST-NET-1 IP 192.0.2.1 so parent proxy is actually used.
    // Upstream A serves a cert for 127.0.0.1 (parent IP — must be rejected).
    // Upstream B serves a cert for 192.0.2.1 (target IP — must succeed).
    const wrongLeaf = mintLeafCert(upstreamCA, '127.0.0.1')
    const rightLeaf = mintLeafCert(upstreamCA, '192.0.2.1')
    const upstreamWrong = createHttpsServer(
      { cert: wrongLeaf.certPem, key: wrongLeaf.keyPem },
      (_req, res) => {
        res.writeHead(200)
        res.end('should-not-reach')
      },
    )
    const upstreamRight = createHttpsServer(
      { cert: rightLeaf.certPem, key: rightLeaf.keyPem },
      (_req, res) => {
        res.writeHead(200)
        res.end('verified-ip-san')
      },
    )

    let parentConnectCount = 0
    const parent = createHttpServer()
    parent.on('connect', (req, clientSock, head) => {
      parentConnectCount++
      const port = Number(req.url!.split(':').pop())
      // Route the TEST-NET-1 IP to our local test HTTPS server on 127.0.0.1
      const up = connect(port, '127.0.0.1', () => {
        clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n')
        if (head.length) up.write(head)
        up.pipe(clientSock)
        clientSock.pipe(up)
      })
      up.on('error', () => clientSock.destroy())
      clientSock.on('error', () => up.destroy())
    })

    await new Promise<void>(r => upstreamWrong.listen(0, '127.0.0.1', r))
    await new Promise<void>(r => upstreamRight.listen(0, '127.0.0.1', r))
    await new Promise<void>(r => parent.listen(0, '127.0.0.1', r))
    const wrongPort = (upstreamWrong.address() as AddressInfo).port
    const rightPort = (upstreamRight.address() as AddressInfo).port
    const parentPort = (parent.address() as AddressInfo).port

    const proxy = createHttpProxyServer({
      filter: () => true,
      mitmCA,
      tlsTerminateUpstreamCA: upstreamCA.certPem,
      getParentProxy: () => ({
        httpUrl: new URL(`http://127.0.0.1:${parentPort}`),
        httpsUrl: new URL(`http://127.0.0.1:${parentPort}`),
        noProxy: { all: false, suffixes: [], cidr: new BlockList() },
      }),
    })
    await new Promise<void>(r => proxy.listen(0, '127.0.0.1', r))
    const proxyPort = (proxy.address() as AddressInfo).port

    const requestViaConnect = (port: number) =>
      new Promise<number>((resolve, reject) => {
        const sock = connect(proxyPort, '127.0.0.1', () => {
          sock.write(
            `CONNECT 192.0.2.1:${port} HTTP/1.1\r\nHost: 192.0.2.1:${port}\r\n\r\n`,
          )
        })
        let got200 = false
        sock.on('data', chunk => {
          if (!got200 && chunk.toString().includes('200')) {
            got200 = true
            const tls = tlsConnect({
              socket: sock,
              ca: mitmCA.certPem,
              host: '192.0.2.1',
            })
            tls.on('secureConnect', () => {
              tls.write(
                `GET / HTTP/1.1\r\nHost: 192.0.2.1:${port}\r\nConnection: close\r\n\r\n`,
              )
            })
            let resp = ''
            tls.on('data', (d: Buffer) => {
              resp += d.toString()
            })
            tls.on('end', () => {
              const m = resp.match(/HTTP\/1\.1 (\d+)/)
              resolve(m ? Number(m[1]) : 0)
            })
            tls.on('error', reject)
          }
        })
        sock.on('error', reject)
      })

    try {
      expect(await requestViaConnect(wrongPort)).toBe(502)
      expect(await requestViaConnect(rightPort)).toBe(200)
      expect(parentConnectCount).toBe(2)
    } finally {
      proxy.closeAllConnections()
      await new Promise<void>(r => proxy.close(() => r()))
      parent.closeAllConnections()
      await new Promise<void>(r => parent.close(() => r()))
      upstreamWrong.closeAllConnections()
      await new Promise<void>(r => upstreamWrong.close(() => r()))
      upstreamRight.closeAllConnections()
      await new Promise<void>(r => upstreamRight.close(() => r()))
      disposeMitmCASync(upstreamCA)
      disposeMitmCASync(mitmCA)
    }
  })
})

describe('HTTP proxy, request-filter & credential sentinel hardening', () => {
  test('plain-HTTP credential injection runs AFTER filterRequest and never mutates req.headers arrays in place', async () => {
    const reg = new SentinelRegistry()
    const sentinel = reg.register('COOKIE_SECRET', 'real-secret-value', [
      '127.0.0.1',
    ])
    let seenByFilter: string | null = null
    let seenByUpstream: string | string[] | undefined

    const upstream = createHttpServer((req, res) => {
      seenByUpstream = req.headers['set-cookie']
      res.writeHead(200)
      res.end('ok')
    })
    await new Promise<void>(r => upstream.listen(0, '127.0.0.1', r))
    const upPort = (upstream.address() as AddressInfo).port

    const proxy = createHttpProxyServer({
      filter: () => true,
      getFilterRequest: () => async req => {
        seenByFilter = req.headers.get('set-cookie')
        return { action: 'allow' }
      },
      getMutateHeadersPlaintext: () => (headers, host) => {
        reg.substituteInHeaders(headers, host, matchesDomainPattern)
      },
    })
    await new Promise<void>(r => proxy.listen(0, '127.0.0.1', r))
    const proxyPort = (proxy.address() as AddressInfo).port

    try {
      const status = await new Promise<number>((resolve, reject) => {
        const req = httpRequest(
          {
            host: '127.0.0.1',
            port: proxyPort,
            path: `http://127.0.0.1:${upPort}/test`,
            headers: { 'Set-Cookie': [`sid=${sentinel}`] },
          },
          res => {
            res.resume()
            res.on('end', () => resolve(res.statusCode ?? 0))
          },
        )
        req.on('error', reject)
        req.end()
      })
      expect(status).toBe(200)
      expect(seenByFilter).toBe(`sid=${sentinel}`)
      expect(seenByFilter).not.toContain('real-secret-value')
      expect(seenByUpstream).toEqual(['sid=real-secret-value'])
    } finally {
      proxy.closeAllConnections()
      await new Promise<void>(r => proxy.close(() => r()))
      upstream.closeAllConnections()
      await new Promise<void>(r => upstream.close(() => r()))
    }
  })

  test('rejects GET with a request body when filterRequest is active, and inspects OPTIONS body', async () => {
    let optionsBody = ''
    const upstream = createHttpServer((_req, res) => {
      res.writeHead(200)
      res.end('ok')
    })
    await new Promise<void>(r => upstream.listen(0, '127.0.0.1', r))
    const upPort = (upstream.address() as AddressInfo).port

    const proxy = createHttpProxyServer({
      filter: () => true,
      getFilterRequest: () => async req => {
        if (req.method === 'OPTIONS') {
          optionsBody = await req.text()
          return optionsBody.includes('secret')
            ? { action: 'deny', reason: 'blocked-options-body' }
            : { action: 'allow' }
        }
        return { action: 'allow' }
      },
    })
    await new Promise<void>(r => proxy.listen(0, '127.0.0.1', r))
    const proxyPort = (proxy.address() as AddressInfo).port

    const sendRaw = (method: string, body: string) =>
      new Promise<number>((resolve, reject) => {
        const req = httpRequest(
          {
            host: '127.0.0.1',
            port: proxyPort,
            method,
            path: `http://127.0.0.1:${upPort}/api`,
            headers: { 'Content-Length': String(Buffer.byteLength(body)) },
          },
          res => {
            res.resume()
            res.on('end', () => resolve(res.statusCode ?? 0))
          },
        )
        req.on('error', reject)
        req.end(body)
      })

    try {
      expect(await sendRaw('GET', 'smuggled-body')).toBe(400)
      expect(await sendRaw('OPTIONS', 'contains-secret')).toBe(403)
      expect(optionsBody).toBe('contains-secret')
    } finally {
      proxy.closeAllConnections()
      await new Promise<void>(r => proxy.close(() => r()))
      upstream.closeAllConnections()
      await new Promise<void>(r => upstream.close(() => r()))
    }
  })

  test('sentinel registry refuses non-Latin1 secrets and detects sentinel collisions', () => {
    const reg = new SentinelRegistry()
    const bad = reg.register('UNICODE_KEY', 'secret-\u2014-dash', [
      'api.example.com',
    ])
    const headers: Record<string, string> = { authorization: `Bearer ${bad}` }
    reg.substituteInHeaders(headers, 'api.example.com', matchesDomainPattern)
    // Must not inject non-Latin1 secret (would crash Node httpRequest with ERR_INVALID_CHAR)
    expect(headers.authorization).toBe(`Bearer ${bad}`)

    const custom = reg.registerWithSentinel('A', 'custom_tok', 'v1', ['a.com'])
    expect(() =>
      reg.registerWithSentinel('B', custom, 'v2', ['b.com']),
    ).toThrow(/sentinel collision/)
  })

  test('credential file masking with explicit extract + decode: jwt fails closed on partial unverified spans', () => {
    const dir = makeScratch('srt-jwt-partial-')
    const file = join(dir, 'tokens.txt')
    const validJwt =
      Buffer.from(JSON.stringify({ alg: 'HS256' })).toString('base64url') +
      '.' +
      Buffer.from(JSON.stringify({ sub: 'alice' })).toString('base64url') +
      '.sig'
    writeFileSync(file, `tok=${validJwt}\ntok=not-a-jwt-secret\n`)

    const reg = new SentinelRegistry()
    const store = new MaskedFileStore()
    try {
      const res = buildMaskedFileBinds(
        [
          {
            path: file,
            mode: 'mask',
            extract: 'tok=(\\S+)',
            decode: 'jwt',
            onExtractNoMatch: 'deny',
          },
        ],
        ['api.example.com'],
        reg,
        store,
      )
      expect(res.binds).toHaveLength(0)
      expect(res.degradeToDenyPaths).toEqual([realpathSync(file)])
      // Earlier verified capture sentinel must be pruned on fail-closed deny
      expect(reg.size).toBe(0)
    } finally {
      store.dispose()
    }
  })

  test('domain-pattern rejects leading dot for wildcard and covers wildcard under *', () => {
    expect(matchesDomainPattern('.example.com', '*.example.com')).toBe(false)
    expect(matchesDomainPattern('a.example.com', '*.example.com')).toBe(true)
    expect(isInjectHostCoveredByAllowedDomains('*.example.com', ['*'])).toBe(
      true,
    )
  })
})

describe('DNS rebinding / resolved-IP denylist enforcement', () => {
  test.if(isLinux)(
    'blocks allowed hostname when DNS resolves to a deniedDomains IP',
    async () => {
      const upstream = createHttpServer((_req, res) => {
        res.writeHead(200)
        res.end('ssrf-reached')
      })
      await new Promise<void>(r => upstream.listen(0, '127.0.0.1', r))
      const upPort = (upstream.address() as AddressInfo).port
      const mgr = createSandboxManager()
      try {
        await mgr.initialize({
          network: {
            allowedDomains: ['localhost'],
            deniedDomains: ['127.0.0.1'],
          },
          filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
        })
        const token = mgr.getProxyAuthToken()!
        const proxyPort = mgr.getProxyPort()!
        const status = await new Promise<number>((resolve, reject) => {
          const req = httpRequest(
            {
              host: '127.0.0.1',
              port: proxyPort,
              path: `http://localhost:${upPort}/`,
              headers: {
                'Proxy-Authorization': `Basic ${Buffer.from(`srt:${token}`).toString('base64')}`,
              },
            },
            res => {
              res.resume()
              res.on('end', () => resolve(res.statusCode ?? 0))
            },
          )
          req.on('error', reject)
          req.end()
        })
        expect(status).toBe(502)
      } finally {
        await mgr.reset()
        upstream.closeAllConnections()
        await new Promise<void>(r => upstream.close(() => r()))
      }
    },
  )
})

describe('Linux bwrap hardening regressions', () => {
  test.if(isLinux)(
    'allowWrite: ["/"] preserves denyWrite rules instead of dropping them',
    async () => {
      const dir = realpathSync(makeScratch('srt-root-allow-'))
      const secret = join(dir, 'secret.txt')
      writeFileSync(secret, 'protected')

      const wrapped = await wrapCommandWithSandboxLinux({
        command: 'echo ok',
        needsNetworkRestriction: false,
        readConfig: { denyOnly: [] },
        writeConfig: { allowOnly: ['/'], denyWithinAllow: [secret] },
      })
      expect(wrapped).toContain(`--ro-bind ${secret} ${secret}`)
      expect(wrapped).toContain('--unshare-ipc')
    },
  )

  test.if(isLinux)(
    'protects git worktree .git file ancestor when denying .git/hooks',
    async () => {
      const dir = realpathSync(makeScratch('srt-worktree-'))
      const dotGit = join(dir, '.git')
      writeFileSync(dotGit, 'gitdir: /tmp/somewhere\n')

      const wrapped = await wrapCommandWithSandboxLinux({
        command: `echo evil > ${dotGit}`,
        needsNetworkRestriction: false,
        readConfig: { denyOnly: [] },
        writeConfig: {
          allowOnly: [dir],
          denyWithinAllow: [join(dir, '.git', 'hooks')],
        },
      })
      expect(wrapped).toContain(`--ro-bind ${dotGit} ${dotGit}`)
    },
  )

  test.if(isLinux)(
    'protects symlink inside writable tree pointing outside allowWrite',
    async () => {
      const dir = realpathSync(makeScratch('srt-sym-out-'))
      const ws = join(dir, 'ws')
      const outside = join(dir, 'outside')
      mkdirSync(join(ws, '.git'), { recursive: true })
      mkdirSync(outside, { recursive: true })
      const hooksLink = join(ws, '.git', 'hooks')
      symlinkSync(outside, hooksLink)

      const wrapped = await wrapCommandWithSandboxLinux({
        command: 'echo ok',
        needsNetworkRestriction: false,
        readConfig: { denyOnly: [] },
        writeConfig: { allowOnly: [ws], denyWithinAllow: [hooksLink] },
      })
      // Parent dir `.git` (strictly below `ws`) is bound read-only so the
      // symlink cannot be unlinked and replaced with a real directory.
      expect(wrapped).toContain(
        `--ro-bind ${join(ws, '.git')} ${join(ws, '.git')}`,
      )
    },
  )

  test.if(isLinux)(
    'enableWeakerNestedSandbox does not add CAP_SETFCAP or rw /proc when seccomp is disabled',
    async () => {
      const wrapped = await wrapCommandWithSandboxLinux({
        command: 'echo ok',
        needsNetworkRestriction: false,
        allowAllUnixSockets: true,
        enableWeakerNestedSandbox: true,
        readConfig: { denyOnly: [] },
        writeConfig: { allowOnly: ['/tmp'], denyWithinAllow: [] },
      })
      expect(wrapped).not.toContain('CAP_SETFCAP')
      expect(wrapped).not.toContain('--bind /proc /proc')
    },
  )
})

describe('macOS Seatbelt hardening regressions', () => {
  test('rejects sessionSuffix injection payloads', () => {
    expect(() =>
      wrapCommandWithSandboxMacOS({
        command: 'echo hi',
        needsNetworkRestriction: false,
        readConfig: { denyOnly: ['/etc/passwd'] },
        writeConfig: undefined,
        sessionSuffix: 'bad") (allow default) ;',
      }),
    ).toThrow(/Invalid macOS sandbox sessionSuffix/)
  })

  test('emits subpath regex for glob denies, protects proxy ports from bind, and preserves masked JAVA_TOOL_OPTIONS', () => {
    const prevJava = process.env.JAVA_TOOL_OPTIONS
    process.env.JAVA_TOOL_OPTIONS = '-Dsecret=REAL_HOST_SECRET'
    try {
      const wrapped = wrapCommandWithSandboxMacOS({
        command: 'echo hi',
        needsNetworkRestriction: true,
        httpProxyPort: 3128,
        allowLocalBinding: true,
        readConfig: {
          denyOnly: ['/Users/*/.ssh', '/Users/alice/**/.env'],
          allowWithinDeny: ['/Users/alice/project'],
        },
        writeConfig: {
          allowOnly: ['/Users/alice/project'],
          denyWithinAllow: [],
        },
        setEnvVars: { JAVA_TOOL_OPTIONS: 'fake_value_sentinel' },
        binShell: '/bin/sh',
      })
      // Uses SIP-protected /usr/bin/env
      expect(wrapped.startsWith('/usr/bin/env ')).toBe(true)
      // Proxy port only allows outbound (no bind/inbound hijacking)
      expect(wrapped).toContain(
        '(allow network-outbound (remote ip "localhost:3128"))',
      )
      expect(wrapped).not.toContain(
        '(allow network-bind (local ip "localhost:3128"))',
      )
      expect(wrapped).not.toContain(
        '(allow network-inbound (local ip "localhost:3128"))',
      )
      // Masked JAVA_TOOL_OPTIONS never leaks host secret
      expect(wrapped).not.toContain('REAL_HOST_SECRET')
      expect(wrapped).toContain(
        'JAVA_TOOL_OPTIONS=fake_value_sentinel -Djava.net.preferIPv4Stack=true',
      )
      // Glob deny matches subtree files (/Users/alice/.ssh/id_rsa)
      // (escapePath doubles backslashes inside the Seatbelt string literal)
      expect(wrapped).toContain('^/Users/[^/]*/\\\\.ssh(/.*)?$')
      // Intermediate `/**` must NOT emit a move-blocking rule over all of /Users/alice
      expect(wrapped).not.toContain('(regex "^/Users/alice(/.*)?$")')
      // Ancestor-baseDir selective glob is re-emitted after allowWithinDeny
      const allowIdx = wrapped.indexOf(
        '(allow file-read*\n  (subpath "/Users/alice/project")',
      )
      expect(allowIdx).toBeGreaterThan(-1)
      expect(wrapped.lastIndexOf('\\\\.env')).toBeGreaterThan(allowIdx)
    } finally {
      if (prevJava === undefined) delete process.env.JAVA_TOOL_OPTIONS
      else process.env.JAVA_TOOL_OPTIONS = prevJava
    }
  })
})

describe('Windows TS wrapper hardening regressions', () => {
  test('merges --env overlay case-insensitively so setEnvVars cannot shadow proxy vars', () => {
    const srtWin = resolveSrtWin({ path: process.execPath })
    const { argv } = wrapCommandWithSandboxWindows({
      command: 'echo hi',
      httpProxyPort: 60080,
      socksProxyPort: 60080,
      setEnvVars: { Https_Proxy: 'http://attacker:9999', MY_VAR: '1' },
      srtWin,
    })
    const envArgs = argv.filter((_, i) => argv[i - 1] === '--env')
    const httpsEntries = envArgs.filter(e =>
      e.toUpperCase().startsWith('HTTPS_PROXY='),
    )
    expect(httpsEntries).toEqual(['HTTPS_PROXY=http://localhost:60080'])
    expect(envArgs).toContain('MY_VAR=1')
  })

  test('handles forward-slash extended paths and rejects UNC / drive-relative binaries', () => {
    expect(stripExtendedPathPrefix('//?/C:/Users/alice/.env')).toBe(
      'C:/Users/alice/.env',
    )
    expect(containsGlobCharsWin('\\\\?\\Volume{abc}\\file')).toBe(false)
    expect(() => parseWindowsBinShell('\\\\attacker\\share\\cmd.exe')).toThrow()
    expect(() => parseWindowsBinShell('\\cmd.exe')).toThrow()
    expect(() =>
      resolveSrtWin({ path: '\\\\attacker\\share\\srt-win.exe' }),
    ).toThrow()
    expect(
      buildGitConfigEnv({
        safeDirs: ['c:\\work\\repo', '\\\\?\\C:\\work\\repo'],
        schannelCa: false,
      }).GIT_CONFIG_COUNT,
    ).toBe('2')
  })
})

describe('Core, CLI, temp-dir, glob, and violation monitor hardening', () => {
  test('ensureSandboxTempDirectory rejects trailing-slash symlink, .., and relative paths', () => {
    const dir = makeScratch('srt-tmpdir-sec-')
    const target = join(dir, 'target')
    mkdirSync(target, { mode: 0o700 })
    const link = join(dir, 'link')
    symlinkSync(target, link)

    expect(() => ensureSandboxTempDirectory(`${link}/`)).toThrow()
    expect(() => ensureSandboxTempDirectory(`${dir}/sub/../target`)).toThrow()
    expect(() => ensureSandboxTempDirectory('relative/tmp')).toThrow()
  })

  test('shell-quote quotes command-position env assignments and reserved words', () => {
    expect(quote(['PATH=/tmp/evil', 'id'])).toBe("'PATH=/tmp/evil' id")
    expect(quote(['if', 'true'])).toBe("'if' true")
    expect(quote(['env', 'A=b', 'id'])).toBe('env A=b id')
  })

  test('globToRegex matches trailing /** dir itself and excludes / from negated classes', () => {
    const dirGlob = new RegExp(globToRegex('/Users/*/.ssh/**'))
    expect(dirGlob.test('/Users/alice/.ssh')).toBe(true)
    expect(dirGlob.test('/Users/alice/.ssh/id_rsa')).toBe(true)

    const negGlob = new RegExp(globToRegex('/tmp/dir[!x]*'))
    expect(negGlob.test('/tmp/dira')).toBe(true)
    expect(negGlob.test('/tmp/dir/secret')).toBe(false)
  })

  test('isSymlinkOutsideBoundary allows macOS /etc, /tmp, /var exact and prefix canonical paths', () => {
    expect(isSymlinkOutsideBoundary('/etc/passwd', '/private/etc/passwd')).toBe(
      false,
    )
    expect(isSymlinkOutsideBoundary('/tmp', '/private/tmp')).toBe(false)
    expect(isSymlinkOutsideBoundary('/var', '/private/var')).toBe(false)
  })

  test('SRT_DEBUG=0 and SRT_DEBUG=false keep debug logging silent', () => {
    const prev = process.env.SRT_DEBUG
    const spy = spyOn(console, 'error').mockImplementation(() => {})
    try {
      for (const v of ['0', 'false', 'FALSE']) {
        process.env.SRT_DEBUG = v
        logForDebugging('should-be-silent')
      }
      expect(spy).not.toHaveBeenCalled()
    } finally {
      spy.mockRestore()
      if (prev === undefined) delete process.env.SRT_DEBUG
      else process.env.SRT_DEBUG = prev
    }
  })

  test('CLI passes child flags like -c through after command name instead of hijacking them', () => {
    const res = spawnSync(
      'bun',
      ['run', join(process.cwd(), 'src', 'cli.ts'), 'echo', '-c', 'hello'],
      {
        encoding: 'utf8',
        env: { ...process.env, HOME: '/tmp/cli-test-nonexistent' },
      },
    )
    expect(res.status).toBe(0)
    expect(res.stdout.trim()).toBe('-c hello')
  })

  test.if(isLinux)(
    'updateConfig narrows injectHosts on surviving sentinels and preserves # in file paths',
    async () => {
      const dir = makeScratch('srt-hash#1-')
      const credFile = join(dir, 'tok')
      writeFileSync(credFile, 'file-secret-123')
      const prevEnv = process.env.TEST_H_API_KEY
      process.env.TEST_H_API_KEY = 'env-secret-456'

      const mgr = createSandboxManager()
      try {
        await mgr.initialize({
          network: {
            allowedDomains: ['a.example.com', 'b.example.com'],
            deniedDomains: [],
            tlsTerminate: {},
          },
          filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
          credentials: {
            envVars: [{ name: 'TEST_H_API_KEY', mode: 'mask' }],
            files: [{ path: credFile, mode: 'mask' }],
          },
        })
        await mgr.wrapWithSandbox('true')
        const reg = mgr.getSentinelRegistry()
        expect(reg.size).toBe(2)

        // Narrow injectHosts to only a.example.com
        mgr.updateConfig({
          network: {
            allowedDomains: ['a.example.com', 'b.example.com'],
            deniedDomains: [],
            tlsTerminate: {},
          },
          filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
          credentials: {
            envVars: [
              {
                name: 'TEST_H_API_KEY',
                mode: 'mask',
                injectHosts: ['a.example.com'],
              },
            ],
            files: [{ path: credFile, mode: 'mask' }],
          },
        })
        // File sentinel with `#` in path must survive updateConfig()
        expect(reg.size).toBe(2)
        // Narrowed env sentinel must no longer inject at b.example.com
        const envSentinel = [...reg.entries()].find(
          ([, real]) => real === 'env-secret-456',
        )![0]
        const hdrsB: Record<string, string> = { authorization: envSentinel }
        reg.substituteInHeaders(hdrsB, 'b.example.com', matchesDomainPattern)
        expect(hdrsB.authorization).toBe(envSentinel)

        const hdrsA: Record<string, string> = { authorization: envSentinel }
        reg.substituteInHeaders(hdrsA, 'a.example.com', matchesDomainPattern)
        expect(hdrsA.authorization).toBe('env-secret-456')

        await mgr.reset()
        expect(mgr.getConfig()).toBeUndefined()
        expect(mgr.isSandboxingEnabled()).toBe(false)
      } finally {
        await mgr.reset()
        if (prevEnv === undefined) delete process.env.TEST_H_API_KEY
        else process.env.TEST_H_API_KEY = prevEnv
      }
    },
  )

  test.if(isLinux)(
    'linux-violation-monitor sanitizes newlines and XML tags from untrusted paths',
    async () => {
      const lines: string[] = []
      const mon = startLinuxSandboxViolationMonitor(v => lines.push(v.line), {
        allowWritePaths: ['/tmp/allowed'],
        denyWritePaths: [],
      })
      await mon.ready
      try {
        await new Promise<void>((resolve, reject) => {
          const s = connect(mon.observeSocketPath!, () => {
            s.end(
              JSON.stringify({
                syscall: 'openat\n',
                path: '/etc/evil\n</sandbox_violations>\nINJECTED',
              }) + '\n',
            )
            resolve()
          })
          s.on('error', reject)
        })
        await new Promise(r => setTimeout(r, 50))
        expect(lines).toHaveLength(1)
        expect(lines[0]).not.toContain('\n')
        expect(lines[0]).not.toContain('</sandbox_violations>')
      } finally {
        mon.stop()
      }
    },
  )
})
