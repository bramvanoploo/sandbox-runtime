import { afterEach, beforeEach, describe, expect, it } from 'bun:test'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import {
  runSidecar,
  settleExtraFdTeardown,
  writeSettings,
} from './helpers/sidecar.js'

/**
 * Exit-code contract for the sidecar CLI (src/cli.ts child 'exit' handler):
 * a signal the CLI forwarded after its own SIGINT/SIGTERM is a graceful
 * shutdown (0); a signal the child died from on its own uses the conventional
 * 128+signum codes (130/143).
 */
describe('CLI exit codes', () => {
  let tmpDir: string

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'srt-exitcode-test-'))
  })

  afterEach(async () => {
    fs.rmSync(tmpDir, { recursive: true, force: true })
    await settleExtraFdTeardown()
  })

  const settings = () =>
    writeSettings(tmpDir, { allowedDomains: [], deniedDomains: [] })

  it('exits 143 when the child dies from SIGTERM on its own', async () => {
    let signalled = false
    const res = await runSidecar({
      settingsPath: settings(),
      command: 'sleep 5',
      controlFd: true,
      onEvent(ev, _control, _child) {
        // Signal the sandboxed child directly: the CLI never saw a signal
        // itself, so this must not look like a graceful shutdown.
        if (ev.type === 'ready' && !signalled && ev.pid) {
          signalled = true
          process.kill(ev.pid, 'SIGTERM')
        }
      },
    })
    expect(signalled).toBe(true)
    expect(res.exitCode).toBe(143)
  }, 15_000)

  it('exits 130 when the child dies from SIGINT on its own', async () => {
    let signalled = false
    const res = await runSidecar({
      settingsPath: settings(),
      command: 'sleep 5',
      controlFd: true,
      onEvent(ev, _control, _child) {
        if (ev.type === 'ready' && !signalled && ev.pid) {
          signalled = true
          process.kill(ev.pid, 'SIGINT')
        }
      },
    })
    expect(signalled).toBe(true)
    expect(res.exitCode).toBe(130)
  }, 15_000)

  it('exits 0 when the CLI forwards its own SIGTERM to the child', async () => {
    let signalled = false
    const res = await runSidecar({
      settingsPath: settings(),
      command: 'sleep 5',
      controlFd: true,
      onEvent(_ev, _control, child) {
        if (!signalled) {
          signalled = true
          // Signal the CLI itself: it forwards to the child, which is the
          // graceful path and must exit 0.
          child.kill('SIGTERM')
        }
      },
    })
    expect(signalled).toBe(true)
    expect(res.exitCode).toBe(0)
  }, 15_000)
})
