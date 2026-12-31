import { describe, expect, it } from 'bun:test'
import { mapChildExitToProcessExit } from '../src/utils/exit-code.js'

describe('mapChildExitToProcessExit', () => {
  it('passes through normal exit codes', () => {
    expect(mapChildExitToProcessExit(0, null, null)).toBe(0)
    expect(mapChildExitToProcessExit(42, null, null)).toBe(42)
    expect(mapChildExitToProcessExit(null, null, null)).toBe(0)
  })

  it('uses 128+signum when the child dies from a signal on its own', () => {
    expect(mapChildExitToProcessExit(null, 'SIGINT', null)).toBe(130)
    expect(mapChildExitToProcessExit(null, 'SIGTERM', null)).toBe(143)
  })

  it('maps other signals to 1', () => {
    expect(mapChildExitToProcessExit(null, 'SIGKILL', null)).toBe(1)
    expect(mapChildExitToProcessExit(null, 'SIGHUP', null)).toBe(1)
    expect(mapChildExitToProcessExit(null, 'SIGSEGV', null)).toBe(1)
  })

  it('exits 0 when the child dies from the signal the CLI forwarded', () => {
    expect(mapChildExitToProcessExit(null, 'SIGINT', 'SIGINT')).toBe(0)
    expect(mapChildExitToProcessExit(null, 'SIGTERM', 'SIGTERM')).toBe(0)
  })

  it('does not treat a different signal after a forwarded one as graceful', () => {
    expect(mapChildExitToProcessExit(null, 'SIGTERM', 'SIGINT')).toBe(143)
    expect(mapChildExitToProcessExit(null, 'SIGINT', 'SIGTERM')).toBe(130)
  })

  it('treats a SIGKILL arriving after a forwarded signal as a failure', () => {
    // The force-kill escalation path owns its own exit(0) once it takes
    // over; a SIGKILL reported through the normal exit handler is not the
    // forwarded signal, so it must not look like success.
    expect(mapChildExitToProcessExit(null, 'SIGKILL', 'SIGINT')).toBe(1)
    expect(mapChildExitToProcessExit(null, 'SIGKILL', 'SIGTERM')).toBe(1)
  })
})
