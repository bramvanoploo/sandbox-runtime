import { afterEach, beforeEach, describe, expect, it } from 'bun:test'
import { spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import { createServer as createHttpServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import * as os from 'node:os'
import * as path from 'node:path'
import { isLinux, isMacOS } from './helpers/platform.js'
import { CLI_PATH, runSidecar, writeSettings } from './helpers/sidecar.js'

describe('Sidecar & Live Event Readiness', () => {
  let tmpDir: string

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'srt-sidecar-test-'))
  })

  afterEach(async () => {
    fs.rmSync(tmpDir, { recursive: true, force: true })
    // Match control-fd.test.ts: allow Bun extra-fd socket teardown to settle.
    await new Promise(r => setTimeout(r, 50))
  })

  it('--check-env prints JSON diagnostics and resolved capability warnings', () => {
    const res = spawnSync('node', [CLI_PATH, '--check-env'], {
      encoding: 'utf8',
      env: { ...process.env, HOME: tmpDir },
    })
    expect(res.status).toBe(0)
    const parsed = JSON.parse(res.stdout) as {
      version: string
      dependencies: { errors: string[]; warnings: string[] }
      hostEnvironment: { platform: string }
    }
    expect(typeof parsed.version).toBe('string')
    expect(Array.isArray(parsed.dependencies.errors)).toBe(true)
    expect(Array.isArray(parsed.dependencies.warnings)).toBe(true)
    expect(parsed.hostEnvironment.platform).toBeTruthy()

    const settingsPath = path.join(tmpDir, 'settings.json')
    fs.writeFileSync(
      settingsPath,
      JSON.stringify({
        network: { allowedDomains: [], deniedDomains: [] },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
        capabilities: { display: true },
      }),
    )
    const withSettings = spawnSync(
      'node',
      [CLI_PATH, '--check-env', '--settings', settingsPath],
      { encoding: 'utf8' },
    )
    expect(withSettings.status).toBe(0)
    const withSettingsJson = JSON.parse(withSettings.stdout) as {
      resolvedCapabilities?: {
        warnings: unknown[]
        envPassthrough: string[]
      }
    }
    expect(withSettingsJson.resolvedCapabilities).toBeDefined()
    expect(Array.isArray(withSettingsJson.resolvedCapabilities?.warnings)).toBe(
      true,
    )
  })

  it.if(isLinux || isMacOS)(
    '--events-fd streams ready, network violation, and exit NDJSON events',
    async () => {
      const settingsPath = writeSettings(tmpDir, {
        allowedDomains: ['allowed.example:443'],
        deniedDomains: ['blocked.example'],
      })

      const res = await runSidecar({
        settingsPath,
        command:
          'curl -s -o /dev/null --max-time 2 http://blocked.example:8080 || true',
        timeoutMs: 10_000,
        label: 'srt --events-fd',
      })

      expect(res.exitCode).toBe(0)
      const events = res.events
      const ready = events.find(e => e.type === 'ready')
      expect(ready).toBeDefined()
      expect(typeof ready?.pid).toBe('number')

      const violation = events.find(
        e => e.type === 'violation' && e.kind === 'network',
      )
      expect(violation).toBeDefined()
      expect(violation?.host).toBe('blocked.example')
      expect(violation?.port).toBe(8080)
      expect(violation?.reason).toBe('denied')
      expect(
        events.some(
          e => e.type === 'network_allowed' && e.host === 'blocked.example',
        ),
      ).toBe(false)

      const exitEv = events.find(e => e.type === 'exit')
      expect(exitEv).toBeDefined()
      expect(exitEv?.code).toBe(0)
    },
  )

  it.if(isLinux || isMacOS)(
    '--events-fd streams network_allowed for allowed requests and only violation for denied requests',
    async () => {
      const origin = createHttpServer((_req, res) => {
        res.writeHead(200)
        res.end('ok')
      })
      await new Promise<void>(r => origin.listen(0, '127.0.0.1', r))
      const originPort = (origin.address() as AddressInfo).port

      try {
        const allowRule = `127.0.0.1:${originPort}`
        const settingsPath = writeSettings(tmpDir, {
          allowedDomains: [allowRule],
          deniedDomains: ['blocked.example'],
        })

        const res = await runSidecar({
          settingsPath,
          command: `curl -s -o /dev/null --max-time 2 http://127.0.0.1:${originPort}/ && (curl -s -o /dev/null --max-time 2 http://blocked.example:8080/ || true)`,
          timeoutMs: 10_000,
          label: 'srt --events-fd network_allowed',
        })

        expect(res.exitCode).toBe(0)
        const events = res.events

        const allowed = events.find(e => e.type === 'network_allowed')
        expect(allowed).toBeDefined()
        expect(allowed?.host).toBe('127.0.0.1')
        expect(allowed?.port).toBe(originPort)
        expect(allowed?.source).toBe('allowlist')
        expect(allowed?.rule).toBe(allowRule)
        expect(typeof allowed?.timestamp).toBe('string')
        expect(Number.isNaN(Date.parse(allowed!.timestamp!))).toBe(false)

        expect(
          events.some(
            e => e.type === 'network_allowed' && e.host === 'blocked.example',
          ),
        ).toBe(false)
        expect(
          events.some(
            e =>
              e.type === 'violation' &&
              e.kind === 'network' &&
              e.host === 'blocked.example',
          ),
        ).toBe(true)
      } finally {
        origin.closeAllConnections?.()
        await new Promise<void>(r => origin.close(() => r()))
      }
    },
  )

  it('rejects missing --settings on --check-env and non-integer --events-fd', () => {
    const missingSettings = spawnSync(
      'node',
      [CLI_PATH, '--check-env', '--settings', path.join(tmpDir, 'nope.json')],
      { encoding: 'utf8' },
    )
    expect(missingSettings.status).toBe(1)

    const badFd = spawnSync(
      'node',
      [CLI_PATH, '--events-fd', 'abc', '--', 'echo', 'hi'],
      { encoding: 'utf8' },
    )
    expect(badFd.status).toBe(1)
  })

  it('rejects reserved fds 0, 1, 2 for --events-fd and --control-fd', () => {
    for (const fd of ['0', '1', '2']) {
      const res = spawnSync(
        'node',
        [CLI_PATH, '--events-fd', fd, '--', 'true'],
        { encoding: 'utf8' },
      )
      expect(res.status).toBe(1)
    }
    const ctrl = spawnSync(
      'node',
      [CLI_PATH, '--control-fd', '1', '--', 'true'],
      { encoding: 'utf8' },
    )
    expect(ctrl.status).toBe(1)
  })

  it.if(isLinux || isMacOS)(
    'oversized control-fd line is rejected and the stream resyncs',
    async () => {
      const settingsPath = writeSettings(tmpDir, {
        allowedDomains: [],
        deniedDomains: [],
      })

      const res = await runSidecar({
        settingsPath,
        controlFd: true,
        timeoutMs: 15_000,
        command: 'sleep 1',
        label: 'oversized-line',
        onSpawn(control) {
          // 2 MiB oversized line, then a valid config line that must still apply.
          control?.write('x'.repeat(2 * 1024 * 1024) + '\n')
          control?.write(
            JSON.stringify({
              network: {
                allowedDomains: ['example.com:443'],
                deniedDomains: [],
              },
              filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
            }) + '\n',
          )
          control?.end()
        },
      })

      expect(res.exitCode).toBe(0)
      const events = res.events

      const overflow = events.find(
        e => e.type === 'config_error' && /exceeds/.test(e.message ?? ''),
      )
      expect(overflow).toBeDefined()
      expect(events.some(e => e.type === 'config_updated')).toBe(true)
    },
    15_000,
  )

  it.if(isLinux || isMacOS)(
    'unterminated control-fd line at EOF is reported as config_error',
    async () => {
      const settingsPath = writeSettings(tmpDir, {
        allowedDomains: [],
        deniedDomains: [],
      })

      const res = await runSidecar({
        settingsPath,
        controlFd: true,
        timeoutMs: 10_000,
        command: 'sleep 0.3',
        label: 'EOF-line',
        onSpawn(control) {
          control?.write('{invalid json without newline')
          control?.end()
        },
      })

      expect(res.exitCode).toBe(0)
      expect(res.events.some(e => e.type === 'config_error')).toBe(true)
    },
  )

  it.if(isLinux)(
    '--events-fd streams config_updated, config_error, and Linux filesystem violations',
    async () => {
      const settingsPath = writeSettings(
        tmpDir,
        { allowedDomains: [], deniedDomains: [] },
        { denyRead: [], allowWrite: ['/tmp'], denyWrite: [] },
      )

      const res = await runSidecar({
        settingsPath,
        controlFd: true,
        timeoutMs: 10_000,
        command: 'sleep 0.25; touch /etc/srt-denied-probe 2>/dev/null || true',
        label: 'combined fd',
        onSpawn(control) {
          setTimeout(() => {
            control?.write(
              JSON.stringify({
                network: {
                  allowedDomains: ['example.com:443'],
                  deniedDomains: [],
                },
                filesystem: {
                  denyRead: [],
                  allowWrite: ['/tmp'],
                  denyWrite: [],
                },
              }) + '\n',
            )
            control?.write('{invalid json\n')
            control?.end()
          }, 120)
        },
      })

      expect(res.exitCode).toBe(0)
      const events = res.events

      expect(events.some(e => e.type === 'config_updated')).toBe(true)
      expect(events.some(e => e.type === 'config_error')).toBe(true)
      expect(
        events.some(
          e =>
            e.type === 'violation' &&
            e.kind === 'filesystem' &&
            e.path === '/etc/srt-denied-probe',
        ),
      ).toBe(true)
    },
  )

  it.if(isLinux)(
    'bun build --compile resolves sibling apply-seccomp and runs --check-env and commands',
    () => {
      const arch =
        process.arch === 'x64'
          ? 'x64'
          : process.arch === 'arm64'
            ? 'arm64'
            : null
      if (!arch) return

      const outBin = path.join(tmpDir, 'srt-sidecar')
      const compile = spawnSync(
        'bun',
        ['build', '--compile', 'src/cli.ts', '--outfile', outBin],
        { encoding: 'utf8', timeout: 60_000 },
      )
      expect(compile.status).toBe(0)

      const srcSeccomp = path.join(
        process.cwd(),
        'vendor',
        'seccomp',
        arch,
        'apply-seccomp',
      )
      fs.copyFileSync(srcSeccomp, path.join(tmpDir, 'apply-seccomp'))
      fs.chmodSync(path.join(tmpDir, 'apply-seccomp'), 0o755)

      const checkEnv = spawnSync(outBin, ['--check-env'], {
        cwd: tmpDir,
        encoding: 'utf8',
        env: { ...process.env, HOME: tmpDir },
      })
      expect(checkEnv.status).toBe(0)
      const checkJson = JSON.parse(checkEnv.stdout) as {
        dependencies: { errors: string[]; warnings: string[] }
        hostEnvironment: { platform: string }
      }
      expect(checkJson.dependencies.errors).toEqual([])
      expect(checkJson.dependencies.warnings).not.toContain(
        'seccomp not available - unix socket access not restricted',
      )
      expect(checkJson.hostEnvironment.platform).toBe('linux')

      const runCmd = spawnSync(outBin, ['--', 'echo', 'compiled-ok'], {
        cwd: tmpDir,
        encoding: 'utf8',
        env: { ...process.env, HOME: tmpDir },
        timeout: 10_000,
      })
      expect(runCmd.status).toBe(0)
      expect(runCmd.stdout.trim()).toBe('compiled-ok')
    },
  )
})
