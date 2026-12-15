import { describe, test, expect } from 'bun:test'
import { SandboxViolationStore } from '../../src/sandbox/sandbox-violation-store.js'
import {
  classifyMacOSViolationKind,
  extractMacOSViolationPath,
} from '../../src/sandbox/macos-sandbox-utils.js'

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

  test('onViolation streams only newly added structured events and isolates throwing listeners', () => {
    const store = new SandboxViolationStore()
    store.addViolation({
      line: 'historical event',
      timestamp: new Date(1000),
    })

    const received: Array<{
      kind?: string
      host?: string
      port?: number
      reason?: string
    }> = []

    const unsubBroken = store.onViolation(() => {
      throw new Error('broken listener')
    })
    const unsub = store.onViolation(v => {
      received.push({
        kind: v.kind,
        host: v.host,
        port: v.port,
        reason: v.reason,
      })
    })

    // Historical violation must NOT be replayed
    expect(received).toEqual([])

    store.addViolation({
      line: 'deny network api.evil.com:443 (denied)',
      timestamp: new Date(2000),
      kind: 'network',
      host: 'api.evil.com',
      port: 443,
      reason: 'denied',
    })

    expect(received).toEqual([
      {
        kind: 'network',
        host: 'api.evil.com',
        port: 443,
        reason: 'denied',
      },
    ])

    unsub()
    unsubBroken()

    store.addViolation({
      line: 'after unsubscribe',
      timestamp: new Date(3000),
      kind: 'network',
      host: 'other.com',
      port: 80,
      reason: 'allowlist',
    })
    expect(received).toHaveLength(1)
  })
})

describe('classifyMacOSViolationKind', () => {
  test('maps file-* to filesystem, network-*/system-socket to network, and others to undefined', () => {
    expect(
      classifyMacOSViolationKind(
        'cat(123) deny(1) file-read-data /Users/x/.ssh',
      ),
    ).toBe('filesystem')
    expect(
      classifyMacOSViolationKind(
        'touch(45) deny(1) file-write-create /etc/foo',
      ),
    ).toBe('filesystem')
    expect(
      classifyMacOSViolationKind(
        'curl(77) deny(1) network-outbound 1.2.3.4:443',
      ),
    ).toBe('network')
    expect(classifyMacOSViolationKind('nc(88) deny network-bind *:8080')).toBe(
      'network',
    )
    expect(classifyMacOSViolationKind('py(99) deny(1) system-socket')).toBe(
      'network',
    )
    expect(
      classifyMacOSViolationKind('app(12) deny(1) mach-lookup com.apple.foo'),
    ).toBeUndefined()
    expect(
      classifyMacOSViolationKind(
        'app(12) deny(1) iokit-open AGXDeviceUserClient',
      ),
    ).toBeUndefined()
  })

  test('extractMacOSViolationPath extracts file-* paths and strips CMD64 suffix', () => {
    expect(
      extractMacOSViolationPath(
        'cat(123) deny(1) file-read-data /Users/alice/.ssh/id_rsa',
      ),
    ).toBe('/Users/alice/.ssh/id_rsa')
    expect(
      extractMacOSViolationPath(
        'cat(123) deny(1) file-write-create /Users/alice/My File.txt CMD64_Y2F0_END_abc_SBX',
      ),
    ).toBe('/Users/alice/My File.txt')
    expect(
      extractMacOSViolationPath(
        'curl(77) deny(1) network-outbound 1.2.3.4:443',
      ),
    ).toBeUndefined()
    expect(
      extractMacOSViolationPath('stat(11) deny(1) file-read-metadata'),
    ).toBeUndefined()
  })
})
