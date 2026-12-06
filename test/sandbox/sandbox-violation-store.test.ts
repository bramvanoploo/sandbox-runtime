import { describe, test, expect } from 'bun:test'
import { SandboxViolationStore } from '../../src/sandbox/sandbox-violation-store.js'

describe('SandboxViolationStore', () => {
  test('stores violations, enforces maxSize cap, and respects limit <= 0', () => {
    const store = new SandboxViolationStore()
    const seen: number[] = []
    const unsubscribe = store.subscribe(items => seen.push(items.length))

    store.addViolation({
      line: 'deny file-read /secret',
      command: 'cat /secret',
      timestamp: new Date(1000),
    })
    store.addViolation({
      line: 'deny file-write /etc/hosts',
      command: 'tee /etc/hosts',
      timestamp: new Date(2000),
    })

    expect(store.getCount()).toBe(2)
    expect(store.getTotalCount()).toBe(2)
    expect(store.getViolations()).toHaveLength(2)
    expect(store.getViolations(1).map(v => v.line)).toEqual([
      'deny file-write /etc/hosts',
    ])
    expect(store.getViolations(0)).toEqual([])
    expect(store.getViolations(-1)).toEqual([])

    for (let i = 0; i < 105; i++) {
      store.addViolation({
        line: `deny ${i}`,
        command: 'cmd',
        timestamp: new Date(3000 + i),
      })
    }
    expect(store.getCount()).toBe(100)
    expect(store.getTotalCount()).toBe(107)

    unsubscribe()
    const notifyCountBeforeClear = seen.length
    store.clear()
    expect(store.getCount()).toBe(0)
    expect(seen.length).toBe(notifyCountBeforeClear)
  })
})
