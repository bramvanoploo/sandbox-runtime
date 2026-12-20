import { afterEach, beforeEach, describe, expect, it } from 'bun:test'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { isLinux } from './helpers/platform.js'
import {
  runSidecar,
  settleExtraFdTeardown,
  writeSettings,
} from './helpers/sidecar.js'

describe('Sidecar shutdown escalation', () => {
  let tmpDir: string

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'srt-shutdown-test-'))
  })

  afterEach(async () => {
    fs.rmSync(tmpDir, { recursive: true, force: true })
    await settleExtraFdTeardown()
  })

  // Linux-only: SIGSTOP makes the child queue the SIGTERM on Linux, but
  // macOS kills stopped processes outright, so escalation never triggers.
  it.if(isLinux)(
    'SIGTERM escalates to SIGKILL when the child cannot take it, exiting 0 promptly',
    async () => {
      const settingsPath = writeSettings(tmpDir, {
        allowedDomains: [],
        deniedDomains: [],
      })
      const start = Date.now()
      let signalled = false
      const res = await runSidecar({
        settingsPath,
        command: 'sleep 8',
        controlFd: true,
        onEvent(ev, _control, child) {
          // A stopped child queues SIGTERM instead of acting on it, so the
          // CLI must escalate to SIGKILL instead of waiting forever.
          if (ev.type === 'ready' && !signalled) {
            signalled = true
            if (ev.pid) process.kill(ev.pid, 'SIGSTOP')
            setTimeout(() => child.kill('SIGTERM'), 200)
          }
        },
      })
      expect(res.exitCode).toBe(0)
      expect(Date.now() - start).toBeLessThan(5_000)
      // Exactly one terminal exit event, carrying the escalation payload.
      expect(res.events.filter(e => e.type === 'exit')).toEqual([
        expect.objectContaining({ code: null, signal: 'SIGKILL' }),
      ])
    },
    15_000,
  )
})
