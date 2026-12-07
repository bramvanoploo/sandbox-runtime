import { describe, test, expect } from 'bun:test'
import { SandboxViolationStore } from '../../src/sandbox/sandbox-violation-store.js'
import { encodeSandboxedCommand } from '../../src/sandbox/sandbox-utils.js'

describe('SandboxViolationStore — command filtering', () => {
  test('getViolationsForCommand matches by encoded command', () => {
    const store = new SandboxViolationStore()
    store.addViolation({
      line: 'first violation',
      encodedCommand: encodeSandboxedCommand('cat /secret'),
      timestamp: new Date(),
    })
    store.addViolation({
      line: 'second violation',
      encodedCommand: encodeSandboxedCommand('rm -rf /tmp/x'),
      timestamp: new Date(),
    })

    const matches = store.getViolationsForCommand('cat /secret')
    expect(matches).toHaveLength(1)
    expect(matches[0]?.line).toBe('first violation')
    expect(matches[0]?.encodedCommand).toBe(
      encodeSandboxedCommand('cat /secret'),
    )

    expect(store.getViolationsForCommand('never-seen command')).toHaveLength(0)
    // Filtering does not disturb the overall counts.
    expect(store.getCount()).toBe(2)
    expect(store.getTotalCount()).toBe(2)
  })
})
