import { describe, test, expect, beforeAll, afterAll } from 'bun:test'
import { randomBytes } from 'node:crypto'
import {
  createServer as createHttpServer,
  request as httpRequest,
  type Server as HttpServer,
} from 'node:http'
import { connect, type AddressInfo } from 'node:net'
import {
  decodeProxyUser,
  encodeProxyUser,
  verifyProxyToken,
} from '../../src/sandbox/proxy-auth.js'
import { createSandboxManager } from '../../src/sandbox/sandbox-manager.js'
import { isLinux, isSupportedPlatform } from '../helpers/platform.js'
import { spawnAsync } from '../helpers/spawn.js'

function proxyGet(
  proxyPort: number,
  targetUrl: string,
  proxyUser: string,
  token: string,
): Promise<{ status: number | undefined; body: string }> {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        host: '127.0.0.1',
        port: proxyPort,
        path: targetUrl,
        headers: {
          'Proxy-Authorization': `Basic ${Buffer.from(`${proxyUser}:${token}`).toString('base64')}`,
        },
      },
      res => {
        const chunks: Buffer[] = []
        res.on('data', d => chunks.push(d))
        res.on('end', () =>
          resolve({
            status: res.statusCode,
            body: Buffer.concat(chunks).toString('utf8'),
          }),
        )
      },
    )
    req.on('error', reject)
    req.end()
  })
}

describe('proxy-auth commandId username encoding', () => {
  test('accepts "srt" and "srt.<base64url>", rejects arbitrary usernames', () => {
    const token = 'secret-session-token'
    const id = randomBytes(16).toString('base64url')
    const encodedUser = encodeProxyUser(id)

    expect(encodedUser.startsWith('srt.')).toBe(true)
    expect(decodeProxyUser(encodedUser)).toBe(id)
    expect(decodeProxyUser('srt')).toBeUndefined()

    expect(verifyProxyToken('srt', token, token)).toBe(true)
    expect(verifyProxyToken(encodedUser, token, token)).toBe(true)
    expect(verifyProxyToken('alice', token, token)).toBe(false)
    expect(verifyProxyToken('srt.', token, token)).toBe(false)
    expect(verifyProxyToken('srt.bad!char', token, token)).toBe(false)
    expect(verifyProxyToken(encodedUser, 'wrong', token)).toBe(false)
  })
})

describe.if(isSupportedPlatform)(
  'per-command network allowlists, deniedDomainReasons & askCallbackDenyReason',
  () => {
    let origin: HttpServer
    let originPort: number

    beforeAll(async () => {
      origin = createHttpServer((_req, res) => {
        res.writeHead(200)
        res.end('reached')
      })
      await new Promise<void>(r => origin.listen(0, '127.0.0.1', r))
      originPort = (origin.address() as AddressInfo).port
    })

    afterAll(async () => {
      await new Promise<void>(r => origin.close(() => r()))
    })

    test('registerCommandNetworkLists validates commandId length and rules', () => {
      const mgr = createSandboxManager()
      expect(() =>
        mgr.registerCommandNetworkLists('too-short', {
          allowedDomains: ['example.com'],
        }),
      ).toThrow(/22 characters/)

      const validId = randomBytes(16).toString('base64url')
      expect(() =>
        mgr.registerCommandNetworkLists(validId, { allowedDomains: ['*'] }),
      ).toThrow(/invalid allowedDomains rule/)
    })

    test('commandId is never truncated: long ids round-trip, over-long ids are rejected', async () => {
      const longId = randomBytes(60).toString('base64url')
      expect(decodeProxyUser(encodeProxyUser(longId))).toBe(longId)

      const overLong = 'a'.repeat(181)
      const mgr = createSandboxManager()
      expect(() =>
        mgr.registerCommandNetworkLists(overLong, {
          allowedDomains: ['example.com'],
        }),
      ).toThrow(/180 UTF-8 bytes/)

      await mgr.initialize({
        network: { allowedDomains: [], deniedDomains: [] },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      })
      try {
        let caught: unknown
        try {
          await mgr.wrapWithSandbox('true', undefined, undefined, undefined, {
            commandId: overLong,
          })
        } catch (err) {
          caught = err
        }
        expect((caught as Error).message).toMatch(/180 UTF-8 bytes/)
      } finally {
        await mgr.reset()
      }
    })

    test('per-command allowlist allows only matching commandId, respects deniedDomains and strictAllowlist', async () => {
      const mgr = createSandboxManager()
      const cmdIdA = randomBytes(16).toString('base64url')
      const cmdIdB = randomBytes(16).toString('base64url')

      await mgr.initialize({
        network: { allowedDomains: [], deniedDomains: [] },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      })
      try {
        const proxyPort = mgr.getProxyPort()!
        const token = mgr.getProxyAuthToken()!
        const url = `http://127.0.0.1:${originPort}/`

        // Without registration, cmdIdA is blocked
        expect(
          (await proxyGet(proxyPort, url, encodeProxyUser(cmdIdA), token))
            .status,
        ).toBe(403)

        // Register per-command host:port allowlist for cmdIdA
        mgr.registerCommandNetworkLists(cmdIdA, {
          allowedDomains: [`127.0.0.1:${originPort}`],
        })
        expect(
          (await proxyGet(proxyPort, url, encodeProxyUser(cmdIdA), token))
            .status,
        ).toBe(200)
        // cmdIdB and plain "srt" stay blocked
        expect(
          (await proxyGet(proxyPort, url, encodeProxyUser(cmdIdB), token))
            .status,
        ).toBe(403)
        expect((await proxyGet(proxyPort, url, 'srt', token)).status).toBe(403)

        // strictAllowlist ignores per-command allowlists
        mgr.updateConfig({
          network: {
            allowedDomains: [],
            deniedDomains: [],
            strictAllowlist: true,
          },
          filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
        })
        expect(
          (await proxyGet(proxyPort, url, encodeProxyUser(cmdIdA), token))
            .status,
        ).toBe(403)

        // deniedDomains overrides per-command allowlists
        mgr.updateConfig({
          network: {
            allowedDomains: [],
            deniedDomains: [`127.0.0.1:${originPort}`],
          },
          filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
        })
        expect(
          (await proxyGet(proxyPort, url, encodeProxyUser(cmdIdA), token))
            .status,
        ).toBe(403)

        // Unregister removes the grant
        mgr.updateConfig({
          network: { allowedDomains: [], deniedDomains: [] },
          filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
        })
        mgr.unregisterCommandNetworkLists(cmdIdA)
        expect(
          (await proxyGet(proxyPort, url, encodeProxyUser(cmdIdA), token))
            .status,
        ).toBe(403)
      } finally {
        await mgr.reset()
      }
    })

    test('wrapWithSandbox embeds commandId into proxy env URLs', async () => {
      const mgr = createSandboxManager()
      const cmdId = randomBytes(16).toString('base64url')
      await mgr.initialize({
        network: { allowedDomains: [], deniedDomains: [] },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      })
      try {
        const wrapped = await mgr.wrapWithSandbox(
          'true',
          undefined,
          undefined,
          undefined,
          { commandId: cmdId, commandText: 'my-user-command' },
        )
        expect(wrapped).toContain(encodeProxyUser(cmdId))
      } finally {
        await mgr.reset()
      }
    })

    test('deniedDomainReasons and askCallbackDenyReason surface custom messages in 403 and violation store', async () => {
      const mgr = createSandboxManager()
      expect(mgr.askCallbackDenyReason).toBe(true)
      const cmdId = randomBytes(16).toString('base64url')

      await mgr.initialize(
        {
          network: {
            allowedDomains: [],
            deniedDomains: ['127.0.0.1'],
            deniedDomainReasons: {
              '127.0.0.1': 'Localhost egress disabled by corp policy',
            },
          },
          filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
        },
        async () => ({
          allow: false,
          reason: 'Blocked by interactive reviewer',
        }),
      )
      try {
        const proxyPort = mgr.getProxyPort()!
        const token = mgr.getProxyAuthToken()!

        const deniedRes = await proxyGet(
          proxyPort,
          `http://127.0.0.1:${originPort}/`,
          encodeProxyUser(cmdId),
          token,
        )
        expect(deniedRes.status).toBe(403)
        expect(deniedRes.body).toContain(
          'Localhost egress disabled by corp policy',
        )

        // Now remove from deniedDomains so ask callback decides with a reason
        mgr.updateConfig({
          network: { allowedDomains: [], deniedDomains: [] },
          filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
        })
        const askRes = await proxyGet(
          proxyPort,
          `http://127.0.0.1:${originPort}/`,
          encodeProxyUser(cmdId),
          token,
        )
        expect(askRes.status).toBe(403)
        expect(askRes.body).toContain('Blocked by interactive reviewer')

        const violations = mgr
          .getSandboxViolationStore()
          .getViolationsForCommand(cmdId)
        expect(
          violations.some(v =>
            v.line.includes('Localhost egress disabled by corp policy'),
          ),
        ).toBe(true)
        expect(
          violations.some(v =>
            v.line.includes('Blocked by interactive reviewer'),
          ),
        ).toBe(true)
      } finally {
        await mgr.reset()
      }
    })

    test('SOCKS5 enforces per-command network allowlists by commandId username', async () => {
      const mgr = createSandboxManager()
      const cmdId = randomBytes(16).toString('base64url')
      const otherId = randomBytes(16).toString('base64url')

      const socksConnect = (
        proxyPort: number,
        user: string,
        pass: string,
        targetPort: number,
      ): Promise<number> =>
        new Promise((resolve, reject) => {
          const s = connect(proxyPort, '127.0.0.1', () => {
            s.write(Buffer.from([0x05, 0x01, 0x02]))
          })
          let step = 0
          s.on('data', chunk => {
            const b = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
            if (step === 0) {
              step = 1
              const u = Buffer.from(user)
              const p = Buffer.from(pass)
              s.write(
                Buffer.concat([
                  Buffer.from([0x01, u.length]),
                  u,
                  Buffer.from([p.length]),
                  p,
                ]),
              )
            } else if (step === 1) {
              step = 2
              const req = Buffer.alloc(10)
              req[0] = 0x05
              req[1] = 0x01
              req[2] = 0x00
              req[3] = 0x01
              req[4] = 127
              req[5] = 0
              req[6] = 0
              req[7] = 1
              req.writeUInt16BE(targetPort, 8)
              s.write(req)
            } else {
              s.destroy()
              resolve(b[1] ?? -1)
            }
          })
          s.on('error', reject)
        })

      await mgr.initialize({
        network: { allowedDomains: [], deniedDomains: [] },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      })
      try {
        const proxyPort = mgr.getProxyPort()!
        const token = mgr.getProxyAuthToken()!
        mgr.registerCommandNetworkLists(cmdId, {
          allowedDomains: [`127.0.0.1:${originPort}`],
        })
        expect(
          await socksConnect(
            proxyPort,
            encodeProxyUser(cmdId),
            token,
            originPort,
          ),
        ).toBe(0x00)
        expect(
          await socksConnect(
            proxyPort,
            encodeProxyUser(otherId),
            token,
            originPort,
          ),
        ).not.toBe(0x00)
      } finally {
        await mgr.reset()
      }
    })

    test.if(isLinux)(
      'Linux bwrap E2E: sandboxed curl succeeds for registered commandId and is denied without registration (and after reset)',
      async () => {
        const mgr = createSandboxManager()
        const cmdId = randomBytes(16).toString('base64url')
        const otherId = randomBytes(16).toString('base64url')

        await mgr.initialize({
          network: { allowedDomains: [], deniedDomains: [] },
          filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
        })
        try {
          mgr.registerCommandNetworkLists(cmdId, {
            allowedDomains: [`127.0.0.1:${originPort}`],
          })

          // Per-command allowedDomains merges into NO_PROXY computation, so
          // standard curl succeeds WITHOUT needing --noproxy ''
          const allowedCmd = await mgr.wrapWithSandbox(
            `curl -sS http://127.0.0.1:${originPort}/`,
            undefined,
            undefined,
            undefined,
            { commandId: cmdId },
          )
          // CLOUDSDK_PROXY_USERNAME must also carry the commandId proxy user
          expect(allowedCmd).toContain(
            `CLOUDSDK_PROXY_USERNAME ${encodeProxyUser(cmdId)}`,
          )
          const r1 = await spawnAsync(allowedCmd, {
            shell: true,
            encoding: 'utf8',
            timeout: 10000,
          })
          expect(r1.status).toBe(0)
          expect(r1.stdout).toBe('reached')

          const blockedCmd = await mgr.wrapWithSandbox(
            `curl -sS --noproxy '' -w '\\n%{http_code}' http://127.0.0.1:${originPort}/`,
            undefined,
            undefined,
            undefined,
            { commandId: otherId },
          )
          const r2 = await spawnAsync(blockedCmd, {
            shell: true,
            encoding: 'utf8',
            timeout: 10000,
          })
          expect(r2.stdout).toContain('403')
        } finally {
          await mgr.reset()
        }
      },
    )

    test.if(isLinux)(
      'Linux violation monitor maps commandId back to commandText for reporting and ignoreViolations',
      async () => {
        const mgr = createSandboxManager()
        const cmdId = randomBytes(16).toString('base64url')
        const ignoredId = randomBytes(16).toString('base64url')

        await mgr.initialize(
          {
            network: { allowedDomains: [], deniedDomains: [] },
            filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
            ignoreViolations: {
              'ignored-tool': ['/etc/srt-ignored-probe'],
            },
          },
          undefined,
          true,
        )
        try {
          const cmd1 = await mgr.wrapWithSandbox(
            'touch /etc/srt-report-probe 2>/dev/null || true',
            undefined,
            undefined,
            undefined,
            { commandId: cmdId, commandText: 'my-human-readable-tool' },
          )
          await spawnAsync(cmd1, {
            shell: true,
            encoding: 'utf8',
            timeout: 10000,
          })

          const cmd2 = await mgr.wrapWithSandbox(
            'touch /etc/srt-ignored-probe 2>/dev/null || true',
            undefined,
            undefined,
            undefined,
            { commandId: ignoredId, commandText: 'ignored-tool --flag' },
          )
          await spawnAsync(cmd2, {
            shell: true,
            encoding: 'utf8',
            timeout: 10000,
          })

          // Give the async observe socket a brief moment to flush
          await new Promise(r => setTimeout(r, 150))
          const violations = mgr.getSandboxViolationStore().getViolations()
          const reported = violations.find(v =>
            v.line.includes('/etc/srt-report-probe'),
          )
          expect(reported?.command).toBe('my-human-readable-tool')
          expect(
            violations.some(v => v.line.includes('/etc/srt-ignored-probe')),
          ).toBe(false)
        } finally {
          await mgr.reset()
        }
      },
    )
  },
)
