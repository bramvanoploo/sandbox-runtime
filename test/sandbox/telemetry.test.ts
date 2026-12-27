import { describe, expect, spyOn, test } from 'bun:test'
import * as http from 'node:http'
import type { AddressInfo } from 'node:net'
import * as macosSandboxUtils from '../../src/sandbox/macos-sandbox-utils.js'
import type { SandboxRuntimeConfig } from '../../src/sandbox/sandbox-config.js'
import {
  createSandboxManager,
  type NetworkAllowedEvent,
} from '../../src/sandbox/sandbox-manager.js'
import * as platformUtils from '../../src/utils/platform.js'
import { isLinux, isSupportedPlatform } from '../helpers/platform.js'
import { spawnAsync } from '../helpers/spawn.js'

const writeCmd = `node -e "const f=require('fs'); f.closeSync(f.openSync('/dev/zero','r+'))"`
const defaultFilesystem = {
  denyRead: [],
  allowWrite: ['/tmp'],
  denyWrite: [],
}

const waitFor = async (
  predicate: () => boolean,
  timeoutMs = 1000,
): Promise<boolean> => {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (predicate()) return true
    await new Promise(r => setTimeout(r, 25))
  }
  return predicate()
}

const sendProxyGet = (
  proxyPort: number,
  token: string,
  targetUrl: string,
  hostHeader: string,
): Promise<number> =>
  new Promise<number>((resolve, reject) => {
    const req = http.request(
      {
        host: '127.0.0.1',
        port: proxyPort,
        method: 'GET',
        path: targetUrl,
        headers: {
          host: hostHeader,
          'proxy-authorization': `Basic ${Buffer.from(`srt:${token}`).toString('base64')}`,
        },
      },
      resp => {
        resp.resume()
        resolve(resp.statusCode ?? 0)
      },
    )
    req.on('error', reject)
    req.end()
  })

async function runLinuxFilesystemProbe(
  config: SandboxRuntimeConfig,
  options: {
    expectAllowUnix?: boolean
    expectObserveSock: boolean
    overrideTelemetry?: boolean
    waitForFs?: (v: { kind?: string; path?: string }) => boolean
  },
) {
  const mgr = createSandboxManager()
  await mgr.initialize(config, undefined, true)
  try {
    const wrapped = await mgr.wrapWithSandbox(writeCmd)
    if (options.expectAllowUnix !== undefined) {
      if (options.expectAllowUnix) {
        expect(wrapped).toContain('SRT_ALLOW_UNIX')
      } else {
        expect(wrapped).not.toContain('SRT_ALLOW_UNIX')
      }
    }
    if (options.expectObserveSock) {
      expect(wrapped).toContain('SRT_OBSERVE_SOCK')
    } else {
      expect(wrapped).not.toContain('SRT_OBSERVE_SOCK')
    }

    if (options.overrideTelemetry !== undefined) {
      const overridden = await mgr.wrapWithSandbox(writeCmd, undefined, {
        telemetry: { filesystem: options.overrideTelemetry },
      })
      if (options.expectObserveSock) {
        expect(overridden).toContain('SRT_OBSERVE_SOCK')
      } else {
        expect(overridden).not.toContain('SRT_OBSERVE_SOCK')
      }
    }

    const res = await spawnAsync(wrapped, {
      shell: true,
      encoding: 'utf8',
      timeout: 10_000,
    })
    expect(res.status).toBe(0)

    if (options.waitForFs) {
      await waitFor(() =>
        mgr.getSandboxViolationStore().getViolations().some(options.waitForFs!),
      )
    }

    return mgr.getSandboxViolationStore().getViolations()
  } finally {
    await mgr.reset()
  }
}

describe('telemetry.filesystem', () => {
  test.if(isLinux)(
    'suppresses file events when false, emits them by default, and ignores customConfig.telemetry',
    async () => {
      const onViolations = await runLinuxFilesystemProbe(
        {
          network: { allowedDomains: [], deniedDomains: [] },
          filesystem: defaultFilesystem,
        },
        {
          expectObserveSock: true,
          overrideTelemetry: false,
          waitForFs: v => v.kind === 'filesystem',
        },
      )
      expect(
        onViolations.filter(v => v.kind === 'filesystem').length,
      ).toBeGreaterThan(0)

      const offViolations = await runLinuxFilesystemProbe(
        {
          network: { allowedDomains: [], deniedDomains: [] },
          filesystem: defaultFilesystem,
          telemetry: { filesystem: false },
        },
        {
          expectObserveSock: false,
          overrideTelemetry: true,
        },
      )
      expect(offViolations.filter(v => v.kind === 'filesystem')).toEqual([])
    },
  )

  test.if(isLinux)(
    'allowAllUnixSockets: true retains apply-seccomp observer and records filesystem violations',
    async () => {
      const violations = await runLinuxFilesystemProbe(
        {
          network: {
            allowedDomains: [],
            deniedDomains: [],
            allowAllUnixSockets: true,
          },
          filesystem: defaultFilesystem,
        },
        {
          expectAllowUnix: true,
          expectObserveSock: true,
          waitForFs: v => v.kind === 'filesystem' && v.path === '/dev/zero',
        },
      )
      expect(
        violations.filter(
          v => v.kind === 'filesystem' && v.path === '/dev/zero',
        ).length,
      ).toBeGreaterThan(0)
    },
  )

  test('macOS initialize() forwards telemetry.filesystem to startMacOSSandboxLogMonitor', async () => {
    const platformSpy = spyOn(platformUtils, 'getPlatform').mockReturnValue(
      'macos',
    )
    const monitorSpy = spyOn(
      macosSandboxUtils,
      'startMacOSSandboxLogMonitor',
    ).mockReturnValue(() => {})
    const mgr = createSandboxManager()
    try {
      await mgr.initialize(
        {
          network: { disabled: true, allowedDomains: [], deniedDomains: [] },
          filesystem: defaultFilesystem,
        },
        undefined,
        true,
      )
      expect(monitorSpy).toHaveBeenCalledTimes(1)
      expect(monitorSpy.mock.calls[0]?.[4]).toEqual({ includeFilesystem: true })

      await mgr.reset()
      monitorSpy.mockClear()

      await mgr.initialize(
        {
          network: { disabled: true, allowedDomains: [], deniedDomains: [] },
          filesystem: defaultFilesystem,
          telemetry: { filesystem: false },
        },
        undefined,
        true,
      )
      expect(monitorSpy).toHaveBeenCalledTimes(1)
      expect(monitorSpy.mock.calls[0]?.[4]).toEqual({
        includeFilesystem: false,
      })
    } finally {
      await mgr.reset()
      monitorSpy.mockRestore()
      platformSpy.mockRestore()
    }
  })

  test.if(isSupportedPlatform)(
    'preserves network violations and onNetworkAllowed events when telemetry.filesystem is false',
    async () => {
      const origin = http.createServer((_req, res) => {
        res.writeHead(200)
        res.end('ok')
      })
      await new Promise<void>(resolve => origin.listen(0, '127.0.0.1', resolve))
      const originPort = (origin.address() as AddressInfo).port
      const mgr = createSandboxManager()
      const allowedEvents: NetworkAllowedEvent[] = []
      const unsub = mgr.onNetworkAllowed(ev => allowedEvents.push(ev))
      try {
        await mgr.initialize(
          {
            network: {
              allowedDomains: [`127.0.0.1:${originPort}`],
              deniedDomains: ['blocked.example'],
            },
            filesystem: defaultFilesystem,
            telemetry: { filesystem: false },
          },
          undefined,
          true,
        )
        const proxyPort = mgr.getProxyPort()!
        const token = mgr.getProxyAuthToken()!

        const okStatus = await sendProxyGet(
          proxyPort,
          token,
          `http://127.0.0.1:${originPort}/`,
          `127.0.0.1:${originPort}`,
        )
        expect(okStatus).toBe(200)

        const deniedStatus = await sendProxyGet(
          proxyPort,
          token,
          'http://blocked.example:80/',
          'blocked.example',
        )
        expect(deniedStatus).toBe(403)

        await waitFor(() => allowedEvents.length > 0)
        expect(
          allowedEvents.some(
            ev => ev.host === '127.0.0.1' && ev.port === originPort,
          ),
        ).toBe(true)

        const violations = mgr.getSandboxViolationStore().getViolations()
        expect(violations.filter(v => v.kind === 'filesystem')).toEqual([])
        expect(
          violations.some(
            v => v.kind === 'network' && v.host === 'blocked.example',
          ),
        ).toBe(true)
      } finally {
        unsub()
        await mgr.reset()
        await new Promise<void>(resolve => origin.close(() => resolve()))
      }
    },
  )
})
