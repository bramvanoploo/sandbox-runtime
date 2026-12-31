import { describe, it, expect, afterEach, beforeEach } from 'vitest'
import { SandboxManager } from '../../src/index.js'
import { connect, type AddressInfo } from 'net'
import { getPlatform } from '../../src/utils/platform.js'
import { spawnAsync } from '../helpers/spawn.js'
import { isLinux } from '../helpers/platform.js'

/**
 * Helper to make a CONNECT request through the proxy using raw TCP
 */
function proxyRequest(
  proxyPort: number,
  targetHost: string,
  withAuth = true,
): Promise<{ allowed: boolean; statusCode?: number; response?: string }> {
  return new Promise((resolve, reject) => {
    const token = withAuth ? SandboxManager.getProxyAuthToken() : undefined
    const auth = token
      ? `Proxy-Authorization: Basic ${Buffer.from(`srt:${token}`).toString('base64')}\r\n`
      : ''
    const socket = connect(proxyPort, '127.0.0.1', () => {
      socket.write(
        `CONNECT ${targetHost}:443 HTTP/1.1\r\nHost: ${targetHost}:443\r\n${auth}\r\n`,
      )
    })

    let data = ''
    let settled = false
    const settle = (result: {
      allowed: boolean
      statusCode?: number
      response?: string
    }): void => {
      if (settled) return
      settled = true
      socket.destroy()
      resolve(result)
    }

    socket.on('data', chunk => {
      data += chunk.toString()
      // Check if we have a complete HTTP response line
      if (data.includes('\r\n')) {
        const statusMatch = data.match(/HTTP\/1\.\d (\d+)/)
        const statusCode = statusMatch ? parseInt(statusMatch[1]) : 0
        settle({
          allowed: statusCode === 200,
          statusCode,
          response: data,
        })
      }
    })

    // Policy denials close the tunnel without any HTTP response.
    socket.on('close', () => settle({ allowed: false, statusCode: 0 }))

    socket.on('error', err => {
      settle({ allowed: false, response: err.message })
    })

    // A hang is a broken proxy, not a silent refusal: fail loudly.
    socket.setTimeout(2000, () => {
      settled = true
      socket.destroy()
      reject(new Error('proxy timeout'))
    })
  })
}

describe('proxy auth + network deny semantics', () => {
  beforeEach(async () => {
    await SandboxManager.reset()
  })
  afterEach(async () => {
    await SandboxManager.reset()
  })

  it('407s a CONNECT without the per-session auth token', async () => {
    await SandboxManager.initialize({
      network: { allowedDomains: ['example.com'], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })
    const port = SandboxManager.getProxyPort()!
    const noAuth = await proxyRequest(port, 'example.com', false)
    expect(noAuth.statusCode).toBe(407)
    const withAuth = await proxyRequest(port, 'example.com', true)
    expect(withAuth.allowed).toBe(true)
  })

  it('deniedDomains "*" denies every host', async () => {
    await SandboxManager.initialize({
      network: { allowedDomains: ['example.com'], deniedDomains: ['*'] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })
    const port = SandboxManager.getProxyPort()!
    expect((await proxyRequest(port, 'example.com')).allowed).toBe(false)
    expect((await proxyRequest(port, 'other.net')).allowed).toBe(false)
  })

  it('re-checks the port gate after an ask resolves, so a tightening updateConfig wins', async () => {
    let resolveAsk: ((v: boolean) => void) | undefined
    let asked = false
    await SandboxManager.initialize(
      {
        network: {
          allowedDomains: ['example.com'],
          deniedDomains: [],
          allowedPorts: [443],
        },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      },
      async () => {
        asked = true
        return new Promise<boolean>(r => (resolveAsk = r))
      },
    )
    const port = SandboxManager.getProxyPort()!
    const pending = proxyRequest(port, 'nope.net')
    for (let i = 0; i < 100 && !asked; i++) {
      await new Promise(r => setTimeout(r, 10))
    }
    expect(asked).toBe(true)
    SandboxManager.updateConfig({
      network: {
        allowedDomains: ['example.com'],
        deniedDomains: [],
        allowedPorts: [80],
      },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })
    resolveAsk!(true)
    expect((await pending).allowed).toBe(false)
  })

  it('strictAllowlist denies off-allowlist hosts without consulting the callback', async () => {
    let asked = false
    await SandboxManager.initialize(
      {
        network: {
          allowedDomains: ['example.com'],
          deniedDomains: [],
          strictAllowlist: true,
        },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      },
      async () => {
        asked = true
        return true
      },
    )
    const port = SandboxManager.getProxyPort()!
    expect((await proxyRequest(port, 'example.com')).allowed).toBe(true)
    expect((await proxyRequest(port, 'nope.net')).allowed).toBe(false)
    expect(asked).toBe(false)
  })
})

describe('SandboxManager.updateConfig', () => {
  beforeEach(async () => {
    await SandboxManager.reset()
  })

  afterEach(async () => {
    await SandboxManager.reset()
  })

  it('should handle updateConfig called before initialize', async () => {
    // updateConfig before initialize - should not throw
    SandboxManager.updateConfig({
      network: { allowedDomains: ['example.com'], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })

    // Config should be set
    expect(SandboxManager.getConfig()).toBeDefined()

    // But network infrastructure not ready
    expect(SandboxManager.getProxyPort()).toBeUndefined()

    // Initialize should still work and respect the pre-set config
    await SandboxManager.initialize({
      network: { allowedDomains: ['other.com'], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })

    // initialize() overwrites config
    const config = SandboxManager.getConfig()
    expect(config?.network.allowedDomains).toContain('other.com')
    expect(config?.network.allowedDomains).not.toContain('example.com')
  })

  it('rejects proxy topology changes via updateConfig', async () => {
    // Topology is fixed at initialize(): env URLs and the external-leg
    // flags come from the initialize-time managerContext, so a half-applied
    // port change could embed the auth token in a URL aimed at an external
    // proxy. The update must throw and leave the live config untouched.
    await SandboxManager.initialize({
      network: { allowedDomains: ['example.com'], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })
    expect(() =>
      SandboxManager.updateConfig({
        network: {
          allowedDomains: ['example.com'],
          deniedDomains: [],
          httpProxyPort: 9999,
        },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      }),
    ).toThrow(/cannot change after initialize/)
    expect(SandboxManager.getConfig()?.network.httpProxyPort).toBeUndefined()
    // Domain policy still swaps live when the topology is unchanged.
    SandboxManager.updateConfig({
      network: { allowedDomains: ['other.com'], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })
    expect(SandboxManager.getConfig()?.network.allowedDomains).toContain(
      'other.com',
    )
  })

  it('should update network restriction config dynamically', async () => {
    // Initialize with no allowed domains
    await SandboxManager.initialize({
      network: { allowedDomains: [], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })

    // Initial state: allowlist configured with zero entries. The getter must
    // preserve the empty array — consumers distinguish "no allowlist
    // configured" (undefined) from "allowlist configured, nothing allowed".
    expect(SandboxManager.getNetworkRestrictionConfig().allowedHosts).toEqual(
      [],
    )

    // Update config to allow example.com
    SandboxManager.updateConfig({
      network: { allowedDomains: ['example.com'], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })

    // Config should now reflect the update
    const config = SandboxManager.getNetworkRestrictionConfig()
    expect(config.allowedHosts).toContain('example.com')
  })

  it('should handle moving domain from allowlist to denylist', async () => {
    // Initialize with example.com allowed
    await SandboxManager.initialize({
      network: { allowedDomains: ['example.com'], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })

    let config = SandboxManager.getNetworkRestrictionConfig()
    expect(config.allowedHosts).toContain('example.com')
    expect(config.deniedHosts).toBeUndefined()

    // Move to denylist
    SandboxManager.updateConfig({
      network: { allowedDomains: [], deniedDomains: ['example.com'] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })

    config = SandboxManager.getNetworkRestrictionConfig()
    expect(config.allowedHosts).toEqual([])
    expect(config.deniedHosts).toContain('example.com')

    // Move back to allowlist
    SandboxManager.updateConfig({
      network: { allowedDomains: ['example.com'], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })

    config = SandboxManager.getNetworkRestrictionConfig()
    expect(config.allowedHosts).toContain('example.com')
    expect(config.deniedHosts).toBeUndefined()
  })

  it('should handle updating to empty allowlist', async () => {
    // Initialize with example.com allowed
    await SandboxManager.initialize({
      network: { allowedDomains: ['example.com'], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })

    expect(SandboxManager.getNetworkRestrictionConfig().allowedHosts).toContain(
      'example.com',
    )

    // Update to empty allowlist (should block all)
    SandboxManager.updateConfig({
      network: { allowedDomains: [], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })

    // The getter preserves the explicitly-empty allowlist so consumers can
    // tell a configured block-all apart from no restriction at all
    expect(SandboxManager.getNetworkRestrictionConfig().allowedHosts).toEqual(
      [],
    )

    // Verify the actual config still exists
    const fullConfig = SandboxManager.getConfig()
    expect(fullConfig).toBeDefined()
    expect(fullConfig?.network.allowedDomains).toEqual([])
  })

  it('preserves filterRequest across updateConfig (structuredClone cannot clone functions)', () => {
    const filterRequest = async () => ({ action: 'allow' as const })
    // Must not throw: structuredClone(fn) throws DataCloneError; the
    // function is pulled out, the rest is cloned, then the reference is
    // restored.
    SandboxManager.updateConfig({
      network: { allowedDomains: [], deniedDomains: [], filterRequest },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })
    expect(SandboxManager.getConfig()?.network.filterRequest).toBe(
      filterRequest,
    )
  })

  it('rejects parentProxy combined with deniedResolvedAddresses', async () => {
    const base = {
      network: {
        allowedDomains: ['example.com'],
        deniedDomains: [],
        parentProxy: { http: 'http://127.0.0.1:3128' },
        deniedResolvedAddresses: ['10.0.0.0/8'],
      },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    }
    await expect(SandboxManager.initialize(base)).rejects.toThrow(
      /deniedResolvedAddresses cannot be combined with network\.parentProxy/,
    )
    await SandboxManager.reset()
    await SandboxManager.initialize({
      network: { allowedDomains: ['example.com'], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })
    expect(() => SandboxManager.updateConfig(base)).toThrow(
      /deniedResolvedAddresses cannot be combined with network\.parentProxy/,
    )
  })

  it('rejects an env-derived parent proxy combined with deniedResolvedAddresses', async () => {
    const proxyVars = ['HTTP_PROXY', 'http_proxy', 'HTTPS_PROXY', 'https_proxy']
    const saved: Record<string, string | undefined> = {}
    for (const v of proxyVars) {
      saved[v] = process.env[v]
      delete process.env[v]
    }
    process.env.HTTP_PROXY = 'http://127.0.0.1:3128'
    try {
      const base = {
        network: {
          allowedDomains: ['example.com'],
          deniedDomains: [],
          deniedResolvedAddresses: ['10.0.0.0/8'],
        },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      }
      await expect(SandboxManager.initialize(base)).rejects.toThrow(
        /deniedResolvedAddresses cannot be combined with network\.parentProxy/,
      )
      await SandboxManager.reset()
      // network.disabled never routes through a parent proxy, so the guard
      // must not fire there even with the env var set.
      await SandboxManager.initialize({
        network: { ...base.network, disabled: true },
        filesystem: base.filesystem,
      })
      await SandboxManager.reset()
    } finally {
      for (const v of proxyVars) {
        if (saved[v] === undefined) delete process.env[v]
        else process.env[v] = saved[v]
      }
    }
  })
})

describe('SandboxManager.updateConfig proxy filtering', () => {
  afterEach(async () => {
    await SandboxManager.reset()
  })

  it('should allow then block domain after config update', async () => {
    // Initialize with example.com allowed
    await SandboxManager.initialize({
      network: { allowedDomains: ['example.com'], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })

    const proxyPort = SandboxManager.getProxyPort()
    expect(proxyPort).toBeDefined()

    // Should be allowed initially
    const result1 = await proxyRequest(proxyPort!, 'example.com')
    expect(result1.allowed).toBe(true)

    // Update to block example.com (empty allowlist)
    SandboxManager.updateConfig({
      network: { allowedDomains: [], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })

    // Should now be blocked
    const result2 = await proxyRequest(proxyPort!, 'example.com')
    expect(result2.allowed).toBe(false)
  })

  it('should block then allow domain after config update', async () => {
    // Initialize with empty allowlist (blocks all)
    await SandboxManager.initialize({
      network: { allowedDomains: [], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })

    const proxyPort = SandboxManager.getProxyPort()
    expect(proxyPort).toBeDefined()

    // Should be blocked initially
    const result1 = await proxyRequest(proxyPort!, 'example.com')
    expect(result1.allowed).toBe(false)

    // Update to allow example.com
    SandboxManager.updateConfig({
      network: { allowedDomains: ['example.com'], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })

    // Should now be allowed
    const result2 = await proxyRequest(proxyPort!, 'example.com')
    expect(result2.allowed).toBe(true)
  })

  it('should handle moving domain between allow and deny lists', async () => {
    // Initialize with example.com allowed
    await SandboxManager.initialize({
      network: { allowedDomains: ['example.com'], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })

    const proxyPort = SandboxManager.getProxyPort()
    expect(proxyPort).toBeDefined()

    // Should be allowed initially
    const result1 = await proxyRequest(proxyPort!, 'example.com')
    expect(result1.allowed).toBe(true)

    // Move to denylist
    SandboxManager.updateConfig({
      network: { allowedDomains: [], deniedDomains: ['example.com'] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })

    // Should now be blocked
    const result2 = await proxyRequest(proxyPort!, 'example.com')
    expect(result2.allowed).toBe(false)

    // Move back to allowlist
    SandboxManager.updateConfig({
      network: { allowedDomains: ['example.com'], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })

    // Should be allowed again
    const result3 = await proxyRequest(proxyPort!, 'example.com')
    expect(result3.allowed).toBe(true)
  })

  it('should handle rapid config updates', async () => {
    await SandboxManager.initialize({
      network: { allowedDomains: ['example.com'], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })

    const proxyPort = SandboxManager.getProxyPort()
    expect(proxyPort).toBeDefined()

    // Rapid updates
    for (let i = 0; i < 5; i++) {
      SandboxManager.updateConfig({
        network: { allowedDomains: [], deniedDomains: [] },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      })

      SandboxManager.updateConfig({
        network: { allowedDomains: ['example.com'], deniedDomains: [] },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      })
    }

    // Final state should allow example.com
    const result = await proxyRequest(proxyPort!, 'example.com')
    expect(result.allowed).toBe(true)
  })
})

/**
 * Integration tests using wrapWithSandbox() to verify sandbox wrapper generation
 * and actual network behavior with sandboxed curl commands.
 */
describe('SandboxManager.updateConfig integration (wrapWithSandbox)', () => {
  afterEach(async () => {
    await SandboxManager.reset()
  })

  it.if(isLinux)(
    'should block then allow domain after updateConfig with sandboxed curl',
    async () => {
      // Initialize with empty allowlist (blocks all)
      await SandboxManager.initialize({
        network: { allowedDomains: [], deniedDomains: [] },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      })

      // First request should be blocked
      const cmd1 = await SandboxManager.wrapWithSandbox(
        'curl -s --max-time 3 http://example.com 2>&1',
      )
      const result1 = await spawnAsync(cmd1, {
        shell: true,
        encoding: 'utf8',
        timeout: 5000,
      })
      const output1 = (result1.stdout + result1.stderr).toLowerCase()
      // With empty allowlist, network is completely blocked (no proxy)
      expect(output1).not.toContain('example domain')

      // Update config to allow example.com
      SandboxManager.updateConfig({
        network: { allowedDomains: ['example.com'], deniedDomains: [] },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      })

      // Second request should succeed
      // Note: wrapWithSandbox() generates new command with updated config
      const cmd2 = await SandboxManager.wrapWithSandbox(
        'curl -s --max-time 5 http://example.com 2>&1',
      )
      const result2 = await spawnAsync(cmd2, {
        shell: true,
        encoding: 'utf8',
        timeout: 10000,
      })

      expect(result2.status).toBe(0)
      expect(result2.stdout).toContain('Example Domain')
    },
    20000,
  )

  it.if(isLinux)(
    'should allow then block domain after updateConfig with sandboxed curl',
    async () => {
      // Initialize with example.com allowed
      await SandboxManager.initialize({
        network: { allowedDomains: ['example.com'], deniedDomains: [] },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      })

      // First request should succeed
      const cmd1 = await SandboxManager.wrapWithSandbox(
        'curl -s --max-time 5 http://example.com 2>&1',
      )
      const result1 = await spawnAsync(cmd1, {
        shell: true,
        encoding: 'utf8',
        timeout: 10000,
      })
      expect(result1.status).toBe(0)
      expect(result1.stdout).toContain('Example Domain')

      // Update config to block all
      SandboxManager.updateConfig({
        network: { allowedDomains: [], deniedDomains: [] },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      })

      // Second request should be blocked
      const cmd2 = await SandboxManager.wrapWithSandbox(
        'curl -s --max-time 3 http://example.com 2>&1',
      )
      const result2 = await spawnAsync(cmd2, {
        shell: true,
        encoding: 'utf8',
        timeout: 5000,
      })
      const output2 = (result2.stdout + result2.stderr).toLowerCase()
      expect(output2).not.toContain('example domain')
    },
    20000,
  )

  it.if(isLinux)(
    'should allow network via curl after updateConfig when started with empty allowlist',
    async () => {
      // Initialize with EMPTY allowlist
      await SandboxManager.initialize({
        network: { allowedDomains: [], deniedDomains: [] },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      })

      // Update config to allow example.com
      SandboxManager.updateConfig({
        network: { allowedDomains: ['example.com'], deniedDomains: [] },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      })

      // Full integration: sandboxed curl should work
      const cmd = await SandboxManager.wrapWithSandbox(
        'curl -s --max-time 5 http://example.com 2>&1',
      )
      const result = await spawnAsync(cmd, {
        shell: true,
        encoding: 'utf8',
        timeout: 10000,
      })

      expect(result.status).toBe(0)
      expect(result.stdout).toContain('Example Domain')
    },
    20000,
  )

  /**
   * This test verifies the exact user scenario:
   * 1. Start sandbox with allowedDomains: [], deniedDomains: ["example.com"]
   * 2. Generate wrapper (should include proxy config even with empty allowlist)
   * 3. Update config to allow example.com
   * 4. Proxy should now allow requests (tested via raw TCP)
   *
   * The fix: even with empty allowlist, wrapper includes proxy config so
   * updateConfig() can enable network access for sandboxed processes.
   */
  it('should allow network after updateConfig when started with empty allowlist and denylist', async () => {
    // Initialize with empty allowlist, example.com in denylist (user's exact scenario)
    await SandboxManager.initialize({
      network: { allowedDomains: [], deniedDomains: ['example.com'] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })

    // Wrapper should include proxy config even with empty allowlist
    const cmd = await SandboxManager.wrapWithSandbox('echo test')
    const platform = getPlatform()
    if (platform === 'macos') {
      expect(cmd).toContain('HTTP_PROXY')
    } else if (platform === 'linux') {
      expect(cmd).toMatch(/HTTP_PROXY|\.sock/)
    }

    // Proxy should be running
    const proxyPort = SandboxManager.getProxyPort()
    expect(proxyPort).toBeDefined()

    // Initially, example.com should be blocked (empty allowlist = block all)
    const blockedResult = await proxyRequest(proxyPort!, 'example.com')
    expect(blockedResult.allowed).toBe(false)

    // Update config to allow example.com
    SandboxManager.updateConfig({
      network: { allowedDomains: ['example.com'], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })

    // Now example.com should be allowed
    const allowedResult = await proxyRequest(proxyPort!, 'example.com')
    expect(allowedResult.allowed).toBe(true)
  })

  /**
   * This test verifies the core fix: sandbox wrapper should include proxy config
   * even with empty allowlist, enabling dynamic updates.
   */
  it('should include proxy in sandbox wrapper even with empty allowlist', async () => {
    // Initialize with EMPTY allowlist - this is the bug scenario
    await SandboxManager.initialize({
      network: { allowedDomains: [], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    })

    // Get the sandbox wrapper command
    const wrapper = await SandboxManager.wrapWithSandbox('echo test')

    // The wrapper should include proxy configuration
    // On macOS: HTTP_PROXY and HTTPS_PROXY env vars
    // On Linux: socket paths
    const platform = getPlatform()
    if (platform === 'macos') {
      expect(wrapper).toContain('HTTP_PROXY')
      expect(wrapper).toContain('HTTPS_PROXY')
    } else if (platform === 'linux') {
      // Linux uses unix sockets, check for socket paths or proxy env vars
      expect(wrapper).toMatch(/HTTP_PROXY|http_proxy|\.sock/)
    }
  })

  it('should dynamically update filterRequest callback via updateConfig()', async () => {
    const http = await import('node:http')
    const up = http.createServer((_req, res) => {
      res.writeHead(200)
      res.end('upstream-ok')
    })
    await new Promise<void>(r => up.listen(0, '127.0.0.1', () => r()))
    const upPort = (up.address() as AddressInfo).port

    try {
      await SandboxManager.initialize({
        network: {
          allowedDomains: ['localhost'],
          deniedDomains: [],
          filterRequest: () => ({ action: 'deny', reason: 'initial-deny' }),
        },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      })

      const proxyPort = SandboxManager.getProxyPort()!
      const token = SandboxManager.getProxyAuthToken()!
      const sendGet = async () =>
        spawnAsync(
          'curl',
          [
            '-s',
            '-o',
            '-',
            '-w',
            ' %{http_code}',
            // Dev machines (and CI shards) may export no_proxy=127.0.0.1,localhost,
            // which would make curl bypass the proxy under test entirely.
            '--noproxy',
            '',
            '--proxy',
            `http://srt:${token}@127.0.0.1:${proxyPort}`,
            `http://localhost:${upPort}/test`,
          ],
          { encoding: 'utf8', timeout: 5000 },
        )

      const first = await sendGet()
      expect(first.stdout).toContain('403')

      SandboxManager.updateConfig({
        network: {
          allowedDomains: ['localhost'],
          deniedDomains: [],
          filterRequest: () => ({ action: 'allow' }),
        },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      })

      const second = await sendGet()
      expect(second.stdout).toContain('upstream-ok 200')
    } finally {
      await new Promise<void>(r => up.close(() => r()))
    }
  })
})

describe('SandboxManager.initialize lifecycle', () => {
  beforeEach(async () => {
    await SandboxManager.reset()
  })
  afterEach(async () => {
    await SandboxManager.reset()
  })

  const config = {
    network: { allowedDomains: ['example.com'], deniedDomains: [] },
    filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
  }

  it('rejects a second initialize() until reset() lets it run again', async () => {
    await SandboxManager.initialize(config)
    expect(SandboxManager.getProxyPort()).toBeDefined()

    // A silent no-op second initialize() would leave the sandbox running on
    // the first config while the caller believes the new one applied.
    await expect(SandboxManager.initialize(config)).rejects.toThrow(
      /already initialized/i,
    )

    await SandboxManager.reset()
    await SandboxManager.initialize(config)
    expect(SandboxManager.getProxyPort()).toBeDefined()
  })

  it('dedupes concurrent initialize() calls instead of throwing', async () => {
    await Promise.all([
      SandboxManager.initialize(config),
      SandboxManager.initialize(config),
    ])
    expect(SandboxManager.getProxyPort()).toBeDefined()
  })

  it('rejects changing telemetry.filesystem after initialize() and allows unchanged effective values', async () => {
    await SandboxManager.initialize(config)
    expect(() =>
      SandboxManager.updateConfig({
        ...config,
        telemetry: { filesystem: false },
      }),
    ).toThrow(/telemetry\.filesystem cannot change after initialize/i)

    // Equivalent default values (undefined / {} / { filesystem: true }) pass.
    SandboxManager.updateConfig({ ...config, telemetry: {} })
    SandboxManager.updateConfig({
      ...config,
      telemetry: { filesystem: true },
    })

    await SandboxManager.reset()
    await SandboxManager.initialize({
      ...config,
      telemetry: { filesystem: false },
    })
    expect(() =>
      SandboxManager.updateConfig({
        ...config,
        telemetry: { filesystem: true },
      }),
    ).toThrow(/telemetry\.filesystem cannot change after initialize/i)
    expect(() => SandboxManager.updateConfig(config)).toThrow(
      /telemetry\.filesystem cannot change after initialize/i,
    )
    SandboxManager.updateConfig({
      ...config,
      telemetry: { filesystem: false },
    })
  })
})
