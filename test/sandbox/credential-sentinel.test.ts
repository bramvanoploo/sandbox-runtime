import { describe, test, expect, spyOn } from 'bun:test'
import {
  SentinelRegistry,
  type CredentialTarget,
  MAX_SENTINELS_PER_SESSION,
} from '../../src/sandbox/credential-sentinel.js'
import { mintFakeJwt } from '../../src/sandbox/credential-decode.js'

/**
 * Unit tests for the registry helpers that the proxy layer does not exercise
 * in its own tests: namesInjectableAt (diagnostic listing) and prune
 * (session-teardown entry dropping, including the fast-path flag recompute).
 */

const eq = (target: CredentialTarget, p: string) => target.host === p
const REAL_JWT =
  'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.' +
  'eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.' +
  'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c'

describe('SentinelRegistry.namesInjectableAt', () => {
  test('lists names whose injectHosts cover the destination host', () => {
    const reg = new SentinelRegistry()
    reg.register('a', 'real-a', ['api.x.com'])
    reg.register('b', 'real-b', ['other.com', 'api.x.com'])
    reg.register('c', 'real-c', ['evil.com'])

    expect(reg.namesInjectableAt({ host: 'api.x.com' }, eq)).toEqual(['a', 'b'])
    expect(reg.namesInjectableAt({ host: 'evil.com' }, eq)).toEqual(['c'])
    expect(reg.namesInjectableAt({ host: 'nobody.com' }, eq)).toEqual([])
  })
})

describe('SentinelRegistry.prune', () => {
  test('no-op when every entry is kept', () => {
    const reg = new SentinelRegistry()
    const s1 = reg.register('a', 'real-a', [])
    const s2 = reg.register('b', 'real-b', [])

    reg.prune(() => true)

    expect(reg.size).toBe(2)
    expect(reg.lookupReal(s1)).toBe('real-a')
    expect(reg.lookupReal(s2)).toBe('real-b')
  })

  test('drops non-kept entries from both maps', () => {
    const reg = new SentinelRegistry()
    const keep = reg.register('keep', 'real-keep', ['api.x.com'])
    const drop = reg.register('drop', 'real-drop', ['api.x.com'])

    reg.prune(name => name === 'keep')

    expect(reg.size).toBe(1)
    expect(reg.lookupReal(keep)).toBe('real-keep')
    expect(reg.lookupReal(drop)).toBeUndefined()
    expect(reg.namesInjectableAt({ host: 'api.x.com' }, eq)).toEqual(['keep'])
  })

  test('recomputes the fast-path flag when only a JWT sentinel remains', () => {
    const reg = new SentinelRegistry()
    reg.register('plain', 'real-plain', ['api.x.com'])
    const jwt = mintFakeJwt('u')
    reg.registerWithSentinel('jwtcred', jwt, REAL_JWT, ['api.x.com'])

    // Prune away the prefixed entry: only the non-prefixed JWT sentinel is
    // left, so the recompute must walk the remaining sentinels, find the
    // unprefixed one and keep allSentinelsPrefixed false…
    reg.prune(name => name === 'jwtcred')
    expect(reg.size).toBe(1)

    // …and the slow per-entry path still substitutes it correctly.
    const headers = { authorization: `Bearer ${jwt}` }
    reg.substituteInHeaders(headers, { host: 'api.x.com' }, eq)
    expect(headers.authorization).toBe(`Bearer ${REAL_JWT}`)
  })

  test('recompute keeps the fast path when only prefixed sentinels remain', () => {
    const reg = new SentinelRegistry()
    const jwt = mintFakeJwt('u')
    reg.registerWithSentinel('jwtcred', jwt, REAL_JWT, ['api.x.com'])
    const plain = reg.register('plain', 'real-plain', ['api.x.com'])

    // Prune away the unprefixed entry: the recompute walks the remaining
    // sentinels, finds none unprefixed, and the fast path stays enabled.
    reg.prune(name => name === 'plain')
    expect(reg.size).toBe(1)

    const headers = { authorization: `Bearer ${plain}` }
    reg.substituteInHeaders(headers, { host: 'api.x.com' }, eq)
    expect(headers.authorization).toBe('Bearer real-plain')
  })
})

describe('SentinelRegistry session cap', () => {
  test('refuses to grow past MAX_SENTINELS_PER_SESSION', () => {
    const reg = new SentinelRegistry()
    for (let i = 0; i < MAX_SENTINELS_PER_SESSION; i++) {
      reg.register(`cred-${i}`, `real-${i}`, [])
    }
    expect(reg.size).toBe(MAX_SENTINELS_PER_SESSION)
    expect(() => reg.register('one-too-many', 'real', [])).toThrow(
      /session sentinel cap/,
    )
    // Idempotent re-register of an existing name still works at the cap:
    // the early return runs before the cap check, so no entry is added.
    expect(reg.size).toBe(MAX_SENTINELS_PER_SESSION)
    expect(reg.lookupReal(reg.register('cred-0', 'real-0', []))).toBe('real-0')
  })
})

describe('SentinelRegistry header-unsafe warning', () => {
  // Run with a known SRT_DEBUG state and restore it afterwards so the
  // registry warning (which logs via logForDebugging) is deterministic.
  function withCleanEnv(fn: () => void): void {
    const saved = process.env.SRT_DEBUG
    delete process.env.SRT_DEBUG
    try {
      fn()
    } finally {
      if (saved === undefined) delete process.env.SRT_DEBUG
      else process.env.SRT_DEBUG = saved
    }
  }

  test('warns by name (never the value) when the value is header-unsafe', () => {
    withCleanEnv(() => {
      process.env.SRT_DEBUG = '1'
      const warnSpy = spyOn(console, 'warn').mockImplementation(() => {})
      try {
        const reg = new SentinelRegistry()
        reg.register('bad', 'pw\x01with-control', ['api.x.com'])
        expect(warnSpy).toHaveBeenCalledTimes(1)
        const msg = warnSpy.mock.calls[0]![0] as string
        expect(msg).toContain('bad')
        expect(msg).not.toContain('with-control')
      } finally {
        warnSpy.mockRestore()
      }
    })
  })

  test('warns again when a re-register makes the value header-unsafe', () => {
    withCleanEnv(() => {
      process.env.SRT_DEBUG = '1'
      const warnSpy = spyOn(console, 'warn').mockImplementation(() => {})
      try {
        const reg = new SentinelRegistry()
        reg.register('cred', 'plain-value', ['api.x.com'])
        expect(warnSpy).not.toHaveBeenCalled()
        reg.register('cred', 'pw\nnewline', ['api.x.com'])
        expect(warnSpy).toHaveBeenCalledTimes(1)
      } finally {
        warnSpy.mockRestore()
      }
    })
  })

  test('stays silent when SRT_DEBUG is unset', () => {
    withCleanEnv(() => {
      const warnSpy = spyOn(console, 'warn').mockImplementation(() => {})
      try {
        const reg = new SentinelRegistry()
        reg.register('bad', 'pw\x01with-control', ['api.x.com'])
        expect(warnSpy).not.toHaveBeenCalled()
      } finally {
        warnSpy.mockRestore()
      }
    })
  })
})
