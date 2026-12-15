import { afterEach, beforeEach, describe, expect, it } from 'bun:test'
import { spawn, spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { isLinux, isMacOS } from './helpers/platform.js'

const CLI_PATH = path.join(process.cwd(), 'dist', 'cli.js')

interface CliEvent {
  type: string
  kind?: string
  host?: string
  port?: number
  reason?: string
  pid?: number | null
  code?: number | null
  warnings?: Array<{ code: string; message: string }>
}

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
      const settingsPath = path.join(tmpDir, 'settings.json')
      fs.writeFileSync(
        settingsPath,
        JSON.stringify({
          network: {
            allowedDomains: ['allowed.example:443'],
            deniedDomains: ['blocked.example'],
          },
          filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
        }),
      )

      const eventLines: string[] = []
      const child = spawn(
        'node',
        [
          CLI_PATH,
          '--settings',
          settingsPath,
          '--events-fd',
          '3',
          '-c',
          'curl -s -o /dev/null --max-time 2 http://blocked.example:8080 || true',
        ],
        {
          stdio: ['inherit', 'pipe', 'pipe', 'pipe'],
        },
      )

      let eventsBuf = ''
      const fd3 = child.stdio[3]
      if (fd3 && 'on' in fd3) {
        fd3.on('data', (chunk: Buffer) => {
          eventsBuf += chunk.toString('utf8')
        })
      }

      const exitCode = await new Promise<number | null>((resolve, reject) => {
        const timer = setTimeout(() => {
          child.kill('SIGKILL')
          reject(new Error('Timed out waiting for srt --events-fd child'))
        }, 10_000)
        child.on('error', err => {
          clearTimeout(timer)
          reject(err)
        })
        child.on('exit', code => {
          clearTimeout(timer)
          resolve(code)
        })
      })

      expect(exitCode).toBe(0)
      for (const line of eventsBuf.split('\n')) {
        if (line.trim()) eventLines.push(line)
      }

      const events = eventLines.map(line => JSON.parse(line) as CliEvent)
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

      const exitEv = events.find(e => e.type === 'exit')
      expect(exitEv).toBeDefined()
      expect(exitEv?.code).toBe(0)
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
      const settingsPath = path.join(tmpDir, 'settings.json')
      fs.writeFileSync(
        settingsPath,
        JSON.stringify({
          network: { allowedDomains: [], deniedDomains: [] },
          filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
        }),
      )

      const child = spawn(
        'node',
        [
          CLI_PATH,
          '--settings',
          settingsPath,
          '--events-fd',
          '3',
          '--control-fd',
          '4',
          '-c',
          'sleep 1',
        ],
        { stdio: ['inherit', 'pipe', 'pipe', 'pipe', 'pipe'] },
      )

      let eventsBuf = ''
      const fd3 = child.stdio[3]
      if (fd3 && 'on' in fd3) {
        fd3.on('data', (chunk: Buffer) => {
          eventsBuf += chunk.toString('utf8')
        })
      }

      const fd4 = child.stdio[4] as NodeJS.WritableStream | null
      // 2 MiB oversized line, then a valid config line that must still apply.
      if (fd4) {
        fd4.write('x'.repeat(2 * 1024 * 1024) + '\n')
        fd4.write(
          JSON.stringify({
            network: { allowedDomains: ['example.com:443'], deniedDomains: [] },
            filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
          }) + '\n',
        )
        fd4.end()
      }

      const exitCode = await new Promise<number | null>((resolve, reject) => {
        const timer = setTimeout(() => {
          child.kill('SIGKILL')
          reject(new Error('Timed out waiting for oversized-line child'))
        }, 15_000)
        child.on('error', err => {
          clearTimeout(timer)
          reject(err)
        })
        child.on('exit', code => {
          clearTimeout(timer)
          resolve(code)
        })
      })

      expect(exitCode).toBe(0)
      const events = eventsBuf
        .split('\n')
        .filter(l => l.trim())
        .map(l => JSON.parse(l) as CliEvent & { message?: string })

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
      const settingsPath = path.join(tmpDir, 'settings.json')
      fs.writeFileSync(
        settingsPath,
        JSON.stringify({
          network: { allowedDomains: [], deniedDomains: [] },
          filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
        }),
      )

      const child = spawn(
        'node',
        [
          CLI_PATH,
          '--settings',
          settingsPath,
          '--events-fd',
          '3',
          '--control-fd',
          '4',
          '-c',
          'sleep 0.3',
        ],
        { stdio: ['inherit', 'pipe', 'pipe', 'pipe', 'pipe'] },
      )

      let eventsBuf = ''
      const fd3 = child.stdio[3]
      if (fd3 && 'on' in fd3) {
        fd3.on('data', (chunk: Buffer) => {
          eventsBuf += chunk.toString('utf8')
        })
      }

      const fd4 = child.stdio[4] as NodeJS.WritableStream | null
      if (fd4) {
        fd4.write('{invalid json without newline')
        fd4.end()
      }

      const exitCode = await new Promise<number | null>((resolve, reject) => {
        const timer = setTimeout(() => {
          child.kill('SIGKILL')
          reject(new Error('Timed out waiting for EOF-line child'))
        }, 10_000)
        child.on('error', err => {
          clearTimeout(timer)
          reject(err)
        })
        child.on('exit', code => {
          clearTimeout(timer)
          resolve(code)
        })
      })

      expect(exitCode).toBe(0)
      const events = eventsBuf
        .split('\n')
        .filter(l => l.trim())
        .map(l => JSON.parse(l) as CliEvent)
      expect(events.some(e => e.type === 'config_error')).toBe(true)
    },
  )

  it.if(isLinux)(
    '--events-fd streams config_updated, config_error, and Linux filesystem violations',
    async () => {
      const settingsPath = path.join(tmpDir, 'settings.json')
      fs.writeFileSync(
        settingsPath,
        JSON.stringify({
          network: { allowedDomains: [], deniedDomains: [] },
          filesystem: {
            denyRead: [],
            allowWrite: ['/tmp'],
            denyWrite: [],
          },
        }),
      )

      const child = spawn(
        'node',
        [
          CLI_PATH,
          '--settings',
          settingsPath,
          '--events-fd',
          '3',
          '--control-fd',
          '4',
          '-c',
          'sleep 0.25; touch /etc/srt-denied-probe 2>/dev/null || true',
        ],
        {
          stdio: ['inherit', 'pipe', 'pipe', 'pipe', 'pipe'],
        },
      )

      let eventsBuf = ''
      const fd3 = child.stdio[3]
      if (fd3 && 'on' in fd3) {
        fd3.on('data', (chunk: Buffer) => {
          eventsBuf += chunk.toString('utf8')
        })
      }

      const fd4 = child.stdio[4] as NodeJS.WritableStream | null
      await new Promise(r => setTimeout(r, 120))
      if (fd4) {
        fd4.write(
          JSON.stringify({
            network: { allowedDomains: ['example.com:443'], deniedDomains: [] },
            filesystem: { denyRead: [], allowWrite: ['/tmp'], denyWrite: [] },
          }) + '\n',
        )
        fd4.write('{invalid json\n')
        fd4.end()
      }

      const exitCode = await new Promise<number | null>((resolve, reject) => {
        const timer = setTimeout(() => {
          child.kill('SIGKILL')
          reject(new Error('Timed out waiting for combined fd child'))
        }, 10_000)
        child.on('error', err => {
          clearTimeout(timer)
          reject(err)
        })
        child.on('exit', code => {
          clearTimeout(timer)
          resolve(code)
        })
      })

      expect(exitCode).toBe(0)
      const events = eventsBuf
        .split('\n')
        .filter(l => l.trim())
        .map(
          l => JSON.parse(l) as CliEvent & { path?: string; message?: string },
        )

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
