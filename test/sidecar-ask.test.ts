import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
} from 'bun:test'
import { spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import {
  createServer as createHttpServer,
  type Server as HttpServer,
} from 'node:http'
import type { AddressInfo } from 'node:net'
import * as os from 'node:os'
import * as path from 'node:path'
import { isLinux, isMacOS } from './helpers/platform.js'
import {
  CLI_PATH,
  runSidecar,
  settleExtraFdTeardown,
  writeSettings,
} from './helpers/sidecar.js'

describe('Sidecar --ask-network interactive prompts', () => {
  let tmpDir: string
  let origin: HttpServer
  let originPort: number

  beforeAll(async () => {
    origin = createHttpServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/plain' })
      res.end('hello-origin')
    })
    await new Promise<void>(r => origin.listen(0, '127.0.0.1', r))
    originPort = (origin.address() as AddressInfo).port
  })

  afterAll(async () => {
    origin.closeAllConnections?.()
    await new Promise<void>(r => origin.close(() => r()))
  })

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'srt-sidecar-ask-test-'))
  })

  afterEach(async () => {
    fs.rmSync(tmpDir, { recursive: true, force: true })
    await settleExtraFdTeardown()
  })

  it('fails closed at startup when --ask-network is missing --events-fd or --control-fd', () => {
    const neither = spawnSync(
      'node',
      [CLI_PATH, '--ask-network', '--', 'true'],
      { encoding: 'utf8', env: { ...process.env, HOME: tmpDir } },
    )
    expect(neither.status).toBe(1)
    expect(neither.stderr).toContain(
      '--ask-network requires both --events-fd and --control-fd',
    )

    const onlyEvents = spawnSync(
      'node',
      [CLI_PATH, '--ask-network', '--events-fd', '3', '--', 'true'],
      { encoding: 'utf8', env: { ...process.env, HOME: tmpDir } },
    )
    expect(onlyEvents.status).toBe(1)
    expect(onlyEvents.stderr).toContain(
      '--ask-network requires both --events-fd and --control-fd',
    )

    const onlyControl = spawnSync(
      'node',
      [CLI_PATH, '--ask-network', '--control-fd', '3', '--', 'true'],
      { encoding: 'utf8', env: { ...process.env, HOME: tmpDir } },
    )
    expect(onlyControl.status).toBe(1)
    expect(onlyControl.stderr).toContain(
      '--ask-network requires both --events-fd and --control-fd',
    )
  })

  it('fails closed at startup when --ask-timeout-ms is invalid or out of range', () => {
    for (const bad of ['abc', '0', '999', '300001', '-100', '12.5']) {
      const res = spawnSync(
        'node',
        [CLI_PATH, '--ask-timeout-ms', bad, '--', 'true'],
        { encoding: 'utf8', env: { ...process.env, HOME: tmpDir } },
      )
      expect(res.status).toBe(1)
    }
  })

  it.if(isLinux || isMacOS)(
    'allow-once via ask_response permits a single request, emits network_allowed (ask-callback), and prompts again on a second request',
    async () => {
      const settingsPath = writeSettings(tmpDir, {
        allowedDomains: [],
        deniedDomains: [],
      })

      const seenRequestIds: string[] = []
      const res = await runSidecar({
        askNetwork: true,
        settingsPath,
        command: [
          `r1=$(curl -sS --noproxy '' -w '|%{http_code}' --max-time 5 http://127.0.0.1:${originPort}/)`,
          `r2=$(curl -sS --noproxy '' -w '|%{http_code}' --max-time 5 http://127.0.0.1:${originPort}/)`,
          `echo "R1=$r1"`,
          `echo "R2=$r2"`,
        ].join(' && '),
        onEvent(ev, control) {
          if (ev.type === 'ask_network' && ev.requestId) {
            seenRequestIds.push(ev.requestId)
            control.write(
              JSON.stringify({
                type: 'ask_response',
                requestId: ev.requestId,
                allow: true,
              }) + '\n',
            )
          }
        },
      })

      expect(res.exitCode).toBe(0)
      expect(res.stdout).toContain('R1=hello-origin|200')
      expect(res.stdout).toContain('R2=hello-origin|200')

      const askEvents = res.events.filter(e => e.type === 'ask_network')
      expect(askEvents).toHaveLength(2)
      expect(seenRequestIds[0]).not.toBe(seenRequestIds[1])
      for (const ask of askEvents) {
        expect(ask.host).toBe('127.0.0.1')
        expect(ask.port).toBe(originPort)
        expect(typeof ask.requestId).toBe('string')
        expect(typeof ask.timestamp).toBe('string')
        expect(Number.isNaN(Date.parse(ask.timestamp!))).toBe(false)
      }

      const allowedEvents = res.events.filter(e => e.type === 'network_allowed')
      expect(allowedEvents).toHaveLength(2)
      for (const allowed of allowedEvents) {
        expect(allowed.host).toBe('127.0.0.1')
        expect(allowed.port).toBe(originPort)
        expect(allowed.source).toBe('ask-callback')
        expect(allowed.rule).toBeUndefined()
      }
      // On macOS the strict seatbelt profile denies curl's system-proxy
      // configd mach-lookup (unrelated to the tested request; the product
      // offers enableWeakerNetworkIsolation for exactly this noise). Only
      // real request violations matter here.
      const requestViolations = res.events.filter(
        e =>
          e.type === 'violation' &&
          !e.line?.includes('com.apple.SystemConfiguration.configd'),
      )
      expect(requestViolations).toHaveLength(0)
    },
  )

  it.if(isLinux || isMacOS)(
    'deny via ask_response blocks the request with custom reason, emits violation, and does not emit network_allowed',
    async () => {
      const settingsPath = writeSettings(tmpDir, {
        allowedDomains: [],
        deniedDomains: [],
      })

      const res = await runSidecar({
        askNetwork: true,
        settingsPath,
        command: `code=$(curl -s --noproxy '' -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1:${originPort}/); echo "CODE=$code"`,
        onEvent(ev, control) {
          if (ev.type === 'ask_network' && ev.requestId) {
            control.write(
              JSON.stringify({
                type: 'ask_response',
                requestId: ev.requestId,
                allow: false,
                reason: 'user-denied',
              }) + '\n',
            )
          }
        },
      })

      expect(res.exitCode).toBe(0)
      expect(res.stdout).toContain('CODE=403')

      const violation = res.events.find(
        e => e.type === 'violation' && e.kind === 'network',
      )
      expect(violation).toBeDefined()
      expect(violation?.host).toBe('127.0.0.1')
      expect(violation?.port).toBe(originPort)
      expect(violation?.reason).toBe('allowlist')
      expect(violation?.line).toContain('user-denied')
      expect(res.events.some(e => e.type === 'network_allowed')).toBe(false)
    },
  )

  it.if(isLinux || isMacOS)(
    'times out and fails closed without hanging when no ask_response arrives',
    async () => {
      const settingsPath = writeSettings(tmpDir, {
        allowedDomains: [],
        deniedDomains: [],
      })

      const start = Date.now()
      const res = await runSidecar({
        askNetwork: true,
        settingsPath,
        extraArgs: ['--ask-timeout-ms', '1000'],
        command: `code=$(curl -s --noproxy '' -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1:${originPort}/); echo "CODE=$code"`,
      })
      const elapsedMs = Date.now() - start

      expect(res.exitCode).toBe(0)
      expect(res.stdout).toContain('CODE=403')
      expect(elapsedMs).toBeGreaterThanOrEqual(900)
      expect(elapsedMs).toBeLessThan(8_000)

      expect(res.events.some(e => e.type === 'ask_network')).toBe(true)
      const violation = res.events.find(
        e => e.type === 'violation' && e.kind === 'network',
      )
      expect(violation).toBeDefined()
      expect(violation?.line).toContain('ask-timeout')
      expect(res.events.some(e => e.type === 'network_allowed')).toBe(false)
    },
  )

  it.if(isLinux || isMacOS)(
    'control-fd EOF while an ask is pending immediately fails closed',
    async () => {
      const settingsPath = writeSettings(tmpDir, {
        allowedDomains: [],
        deniedDomains: [],
      })

      const start = Date.now()
      const res = await runSidecar({
        askNetwork: true,
        settingsPath,
        extraArgs: ['--ask-timeout-ms', '30000'],
        command: `code=$(curl -s --noproxy '' -o /dev/null -w '%{http_code}' --max-time 10 http://127.0.0.1:${originPort}/); echo "CODE=$code"`,
        onEvent(ev, control) {
          if (ev.type === 'ask_network') {
            control.end()
          }
        },
      })
      const elapsedMs = Date.now() - start

      expect(res.exitCode).toBe(0)
      expect(res.stdout).toContain('CODE=403')
      // Must fail closed right after EOF rather than waiting for the 30s timeout
      expect(elapsedMs).toBeLessThan(8_000)

      const violation = res.events.find(
        e => e.type === 'violation' && e.kind === 'network',
      )
      expect(violation).toBeDefined()
      expect(violation?.line).toContain('ask-channel-closed')
      expect(res.events.some(e => e.type === 'network_allowed')).toBe(false)
    },
  )

  it.if(isLinux || isMacOS)(
    'supports config hot-swap alongside ask_response (allow-this-session workflow)',
    async () => {
      const settingsPath = writeSettings(tmpDir, {
        allowedDomains: [],
        deniedDomains: [],
      })

      const allowRule = `127.0.0.1:${originPort}`
      const res = await runSidecar({
        askNetwork: true,
        settingsPath,
        command: [
          `r1=$(curl -sS --noproxy '' -w '|%{http_code}' --max-time 5 http://127.0.0.1:${originPort}/)`,
          `r2=$(curl -sS --noproxy '' -w '|%{http_code}' --max-time 5 http://127.0.0.1:${originPort}/)`,
          `echo "R1=$r1"`,
          `echo "R2=$r2"`,
        ].join(' && '),
        onEvent(ev, control) {
          if (ev.type === 'ask_network' && ev.requestId) {
            // Allow this session: push updated config AND allow the in-flight prompt
            control.write(
              JSON.stringify({
                network: { allowedDomains: [allowRule], deniedDomains: [] },
                filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
              }) + '\n',
            )
            control.write(
              JSON.stringify({
                type: 'ask_response',
                requestId: ev.requestId,
                allow: true,
              }) + '\n',
            )
          }
        },
      })

      expect(res.exitCode).toBe(0)
      expect(res.stdout).toContain('R1=hello-origin|200')
      expect(res.stdout).toContain('R2=hello-origin|200')

      // Only the first request should have prompted; the second hits the updated allowlist
      const askEvents = res.events.filter(e => e.type === 'ask_network')
      expect(askEvents).toHaveLength(1)
      expect(res.events.some(e => e.type === 'config_updated')).toBe(true)

      const allowedEvents = res.events.filter(e => e.type === 'network_allowed')
      expect(allowedEvents).toHaveLength(2)
      expect(allowedEvents[0]?.source).toBe('ask-callback')
      expect(allowedEvents[1]?.source).toBe('allowlist')
      expect(allowedEvents[1]?.rule).toBe(allowRule)
    },
  )

  it.if(isLinux || isMacOS)(
    'emits config_error on malformed ask_response and silently ignores unknown or already-settled requestIds',
    async () => {
      const settingsPath = writeSettings(tmpDir, {
        allowedDomains: [],
        deniedDomains: [],
      })

      const res = await runSidecar({
        askNetwork: true,
        settingsPath,
        command: `code=$(curl -s --noproxy '' -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1:${originPort}/); sleep 0.1; echo "CODE=$code"`,
        onEvent(ev, control) {
          if (ev.type === 'ask_network' && ev.requestId) {
            // Malformed ask_response payloads (3 errors)
            control.write(
              JSON.stringify({ type: 'ask_response', allow: true }) + '\n',
            )
            control.write(
              JSON.stringify({
                type: 'ask_response',
                requestId: ev.requestId,
                allow: 'yes',
              }) + '\n',
            )
            control.write(
              JSON.stringify({
                type: 'ask_response',
                requestId: ev.requestId,
                allow: false,
                reason: 42,
              }) + '\n',
            )
            // Unknown requestId (must NOT emit config_error)
            control.write(
              JSON.stringify({
                type: 'ask_response',
                requestId: '00000000-0000-0000-0000-000000000000',
                allow: true,
              }) + '\n',
            )
            // Valid response for the live prompt
            control.write(
              JSON.stringify({
                type: 'ask_response',
                requestId: ev.requestId,
                allow: true,
              }) + '\n',
            )
            // Duplicate / late response for the same requestId (must NOT emit config_error)
            control.write(
              JSON.stringify({
                type: 'ask_response',
                requestId: ev.requestId,
                allow: false,
              }) + '\n',
            )
          }
        },
      })

      expect(res.exitCode).toBe(0)
      expect(res.stdout).toContain('CODE=200')

      const configErrors = res.events.filter(e => e.type === 'config_error')
      expect(configErrors).toHaveLength(3)
      for (const err of configErrors) {
        expect(err.message).toContain('Invalid ask_response')
      }
      expect(
        res.events.filter(
          e => e.type === 'network_allowed' && e.source === 'ask-callback',
        ),
      ).toHaveLength(1)
    },
  )

  it.if(isLinux || isMacOS)(
    'does not emit network_allowed when an ask-approved hostname is blocked by the resolved-address guard',
    async () => {
      const settingsPath = writeSettings(tmpDir, {
        allowedDomains: [],
        deniedDomains: ['127.0.0.1', '::1'],
      })

      const res = await runSidecar({
        askNetwork: true,
        settingsPath,
        command: `code=$(curl -s --noproxy '' -o /dev/null -w '%{http_code}' --max-time 5 http://localhost:${originPort}/); echo "CODE=$code"`,
        onEvent(ev, control) {
          if (ev.type === 'ask_network' && ev.requestId) {
            control.write(
              JSON.stringify({
                type: 'ask_response',
                requestId: ev.requestId,
                allow: true,
              }) + '\n',
            )
          }
        },
      })

      expect(res.exitCode).toBe(0)
      expect(res.stdout).toContain('CODE=403')
      expect(
        res.events.some(
          e => e.type === 'ask_network' && e.host === 'localhost',
        ),
      ).toBe(true)
      expect(
        res.events.some(
          e =>
            e.type === 'violation' &&
            e.kind === 'network' &&
            e.host === 'localhost' &&
            e.reason === 'dns-rebinding',
        ),
      ).toBe(true)
      expect(res.events.some(e => e.type === 'network_allowed')).toBe(false)
    },
  )

  it.if(isLinux || isMacOS)(
    'SIGINT while an ask is pending settles pending prompts and exits cleanly without hanging',
    async () => {
      const settingsPath = writeSettings(tmpDir, {
        allowedDomains: [],
        deniedDomains: [],
      })

      const start = Date.now()
      const res = await runSidecar({
        askNetwork: true,
        settingsPath,
        extraArgs: ['--ask-timeout-ms', '30000'],
        command: `curl -s --noproxy '' -o /dev/null --max-time 25 http://127.0.0.1:${originPort}/ || true`,
        onEvent(ev, _control, child) {
          if (ev.type === 'ask_network') {
            child.kill('SIGINT')
          }
        },
      })
      const elapsedMs = Date.now() - start

      expect(res.exitCode).toBe(0)
      expect(elapsedMs).toBeLessThan(8_000)
      expect(res.events.some(e => e.type === 'ask_network')).toBe(true)
      expect(res.events.some(e => e.type === 'network_allowed')).toBe(false)
      expect(res.events.some(e => e.type === 'exit')).toBe(true)
    },
  )
})
