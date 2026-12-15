import { describe, it, expect } from 'bun:test'
import { rejects } from 'node:assert/strict'
import { createServer } from 'node:http'
import type { Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import {
  generateProxyEnvVars,
  CA_TRUST_VARS,
} from '../../src/sandbox/sandbox-utils.js'
import { SandboxManager } from '../../src/sandbox/sandbox-manager.js'
import type { SandboxRuntimeConfig } from '../../src/sandbox/sandbox-config.js'
import { spawnAsync } from '../helpers/spawn.js'
import { isLinux, isMacOS } from '../helpers/platform.js'

describe('proxy lifecycle', () => {
  it.if(isLinux || isMacOS)(
    'rejects commands after reset instead of silently omitting the proxy',
    async () => {
      const config: SandboxRuntimeConfig = {
        network: { allowedDomains: ['example.com'], deniedDomains: [] },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      }
      try {
        await SandboxManager.initialize(config)
        expect(SandboxManager.getSocksProxyPort()).toBeDefined()
        expect(await SandboxManager.wrapWithSandbox('true')).toContain(
          'GIT_SSH_COMMAND',
        )
        await SandboxManager.reset()
        await rejects(
          SandboxManager.wrapWithSandbox('true'),
          /Sandbox network proxy is not initialized/,
        )
      } finally {
        await SandboxManager.reset()
      }
    },
  )
})

describe('generateProxyEnvVars', () => {
  it('sets CLOUDSDK_PROXY_TYPE to http (gcloud rejects "https")', () => {
    // gcloud's proxy/type only accepts http, http_no_tunnel, socks4, socks5.
    // Our local proxy is an HTTP CONNECT proxy regardless of the traffic it
    // tunnels, so the value must be "http" — see issue #151.
    const env = generateProxyEnvVars(3128, 1080)

    expect(env).toContain('CLOUDSDK_PROXY_TYPE=http')
    expect(env).toContain('CLOUDSDK_PROXY_ADDRESS=localhost')
    expect(env).toContain('CLOUDSDK_PROXY_PORT=3128')
    expect(env).not.toContain('CLOUDSDK_PROXY_TYPE=https')
  })

  it('omits CLOUDSDK_PROXY_* when no HTTP proxy port is configured', () => {
    const env = generateProxyEnvVars(undefined, 1080)

    expect(env.some(v => v.startsWith('CLOUDSDK_PROXY_'))).toBe(false)
  })

  describe('caCertPath', () => {
    it('sets all trust env vars to the CA path when provided', () => {
      const env = generateProxyEnvVars(3128, 1080, '/etc/srt/ca.crt')
      for (const v of CA_TRUST_VARS) {
        expect(env).toContain(`${v}=/etc/srt/ca.crt`)
      }
    })

    it('sets trust env vars even when no proxy ports are configured', () => {
      // tlsTerminate implies network restriction in practice, but the env-var
      // helper should not couple the two.
      const env = generateProxyEnvVars(undefined, undefined, '/etc/srt/ca.crt')
      for (const v of CA_TRUST_VARS) {
        expect(env).toContain(`${v}=/etc/srt/ca.crt`)
      }
    })

    it('omits trust env vars when caCertPath is not provided', () => {
      const env = generateProxyEnvVars(3128, 1080)
      for (const v of CA_TRUST_VARS) {
        expect(env.some(e => e.startsWith(`${v}=`))).toBe(false)
      }
    })
  })

  describe('NO_PROXY', () => {
    it('does not exclude .local hostnames from the proxy', () => {
      // Under network restriction the child has no usable resolver, so a
      // NO_PROXY match on *.local makes clients attempt direct getaddrinfo()
      // and fail before any request is sent. .local must go through the
      // proxy so the parent resolves it (e.g. k8s *.svc.cluster.local).
      const env = generateProxyEnvVars(3128, 1080)
      for (const name of ['NO_PROXY', 'no_proxy']) {
        const entry = env.find(e => e.startsWith(`${name}=`))
        expect(entry).toBeDefined()
        const tokens = entry!.slice(name.length + 1).split(',')
        expect(tokens).not.toContain('.local')
        expect(tokens).not.toContain('*.local')
      }
    })

    it('drops NO_PROXY entries matched by allowedDomains loopback and private-IP rules', () => {
      const noProxyTokens = (allowedDomains?: string[]) => {
        const env = generateProxyEnvVars(
          3128,
          1080,
          undefined,
          undefined,
          undefined,
          {
            allowedDomains,
          },
        )
        const raw = env
          .find(e => e.startsWith('NO_PROXY='))!
          .slice('NO_PROXY='.length)
        return raw ? raw.split(',') : []
      }

      expect(noProxyTokens(['127.0.0.1:11434'])).not.toContain('127.0.0.1')
      expect(noProxyTokens(['127.0.0.1:11434'])).toContain('localhost')

      expect(noProxyTokens(['localhost:11434'])).not.toContain('localhost')
      expect(noProxyTokens(['[::1]:8080'])).not.toContain('::1')
      expect(noProxyTokens(['10.0.0.5:8080'])).not.toContain('10.0.0.0/8')
      expect(noProxyTokens(['10.0.0.5:8080'])).toContain('192.168.0.0/16')

      expect(noProxyTokens(['example.com'])).toEqual(noProxyTokens(undefined))
    })

    it.if(isLinux)(
      'sandboxed curl to a .local hostname reaches the parent proxy',
      async () => {
        let proxy: Server | undefined
        const received: string[] = []
        try {
          proxy = createServer((req, res) => {
            received.push(req.url ?? '')
            res.writeHead(200)
            res.end('ok')
          })
          proxy.on('connect', (req, sock) => {
            received.push(req.url ?? '')
            sock.end('HTTP/1.1 200 OK\r\n\r\n')
          })
          const proxyPort = await new Promise<number>((resolve, reject) => {
            proxy!.on('error', reject)
            proxy!.listen(0, '127.0.0.1', () =>
              resolve((proxy!.address() as AddressInfo).port),
            )
          })

          const config: SandboxRuntimeConfig = {
            network: {
              allowedDomains: ['srt-test.local'],
              deniedDomains: [],
              httpProxyPort: proxyPort,
            },
            filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
          }
          await SandboxManager.initialize(config)
          expect(SandboxManager.getProxyPort()).toBe(proxyPort)

          const wrapped = await SandboxManager.wrapWithSandbox(
            'curl -s --max-time 5 http://srt-test.local:8080/',
          )
          const result = await spawnAsync(wrapped, {
            shell: true,
            encoding: 'utf8',
            timeout: 10000,
          })

          expect(result.status).toBe(0)
          // Plain HTTP via proxy → absolute-form request line.
          expect(received).toContain('http://srt-test.local:8080/')
        } finally {
          await SandboxManager.reset()
          if (proxy) {
            await new Promise<void>(r => proxy!.close(() => r()))
          }
        }
      },
    )
  })

  describe('proxy auth token', () => {
    const token = 'a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6'
    const cred = `srt:${token}@`

    const varValue = (env: string[], name: string): string | undefined =>
      env.find(e => e.startsWith(`${name}=`))?.slice(name.length + 1)

    it('embeds the credential in local proxy URLs (both proxies local)', () => {
      const env = generateProxyEnvVars(3128, 1080, undefined, token)
      expect(varValue(env, 'HTTP_PROXY')).toBe(`http://${cred}localhost:3128`)
      expect(varValue(env, 'HTTPS_PROXY')).toBe(`http://${cred}localhost:3128`)
      expect(varValue(env, 'ALL_PROXY')).toBe(`http://${cred}localhost:3128`)
      expect(varValue(env, 'FTP_PROXY')).toBe(`socks5h://${cred}localhost:1080`)
      expect(varValue(env, 'GRPC_PROXY')).toBe(
        `socks5h://${cred}localhost:1080`,
      )
      expect(varValue(env, 'DOCKER_HTTP_PROXY')).toBe(
        `http://${cred}localhost:3128`,
      )
      expect(varValue(env, 'CLOUDSDK_PROXY_USERNAME')).toBe('srt')
      expect(varValue(env, 'CLOUDSDK_PROXY_PASSWORD')).toBe(token)
    })

    it('keeps the token off HTTP env vars when the HTTP proxy is external', () => {
      // External HTTP proxy + local SOCKS mux: the mux SOCKS still needs the
      // token, but the token must never ride along to the external endpoint.
      const env = generateProxyEnvVars(
        3128,
        1080,
        undefined,
        token,
        undefined,
        {
          httpProxyExternal: true,
        },
      )
      expect(varValue(env, 'HTTP_PROXY')).toBe('http://localhost:3128')
      expect(varValue(env, 'HTTPS_PROXY')).toBe('http://localhost:3128')
      // ALL_PROXY prefers the HTTP form — must not carry the token either.
      expect(varValue(env, 'ALL_PROXY')).toBe('http://localhost:3128')
      expect(varValue(env, 'DOCKER_HTTP_PROXY')).toBe('http://localhost:3128')
      expect(varValue(env, 'CLOUDSDK_PROXY_USERNAME')).toBeUndefined()
      expect(varValue(env, 'CLOUDSDK_PROXY_PASSWORD')).toBeUndefined()
      // The SOCKS leg is still local — it keeps authenticating.
      expect(varValue(env, 'FTP_PROXY')).toBe(`socks5h://${cred}localhost:1080`)
      expect(varValue(env, 'GRPC_PROXY')).toBe(
        `socks5h://${cred}localhost:1080`,
      )
    })

    it('keeps the token off SOCKS env vars when the SOCKS proxy is external', () => {
      const env = generateProxyEnvVars(
        3128,
        1080,
        undefined,
        token,
        undefined,
        {
          socksProxyExternal: true,
        },
      )
      expect(varValue(env, 'HTTP_PROXY')).toBe(`http://${cred}localhost:3128`)
      expect(varValue(env, 'FTP_PROXY')).toBe('socks5h://localhost:1080')
      expect(varValue(env, 'GRPC_PROXY')).toBe('socks5h://localhost:1080')
      // With an HTTP port present DOCKER speaks HTTP — it keeps the credential.
      expect(varValue(env, 'DOCKER_HTTP_PROXY')).toBe(
        `http://${cred}localhost:3128`,
      )
    })

    it('keeps the token off the SOCKS-fallback DOCKER and ALL_PROXY vars', () => {
      // No HTTP port at all: ALL_PROXY falls back to socks5h:// and DOCKER
      // points at the SOCKS leg — both external here, so no token anywhere.
      const env = generateProxyEnvVars(
        undefined,
        1080,
        undefined,
        token,
        undefined,
        {
          socksProxyExternal: true,
        },
      )
      expect(varValue(env, 'ALL_PROXY')).toBe('socks5h://localhost:1080')
      expect(varValue(env, 'DOCKER_HTTP_PROXY')).toBe('http://localhost:1080')
    })

    it('embeds nothing when no token is configured', () => {
      const env = generateProxyEnvVars(3128, 1080)
      expect(env.some(e => e.includes('srt:'))).toBe(false)
    })

    it('treats omitted opts as byte-identical legacy behavior', () => {
      const withOpts = generateProxyEnvVars(
        3128,
        1080,
        undefined,
        token,
        undefined,
        {},
      )
      const withoutOpts = generateProxyEnvVars(3128, 1080, undefined, token)
      expect(withOpts).toEqual(withoutOpts)
    })
  })
})
