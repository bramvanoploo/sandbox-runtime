import { describe, test, expect, afterEach, spyOn } from 'bun:test'
import { logForDebugging, redactSecrets } from '../../src/utils/debug.js'

describe('logForDebugging', () => {
  const savedDebug = process.env.SRT_DEBUG

  afterEach(() => {
    if (savedDebug === undefined) {
      delete process.env.SRT_DEBUG
    } else {
      process.env.SRT_DEBUG = savedDebug
    }
  })

  test('is silent when SRT_DEBUG is unset', () => {
    delete process.env.SRT_DEBUG
    const errSpy = spyOn(console, 'error').mockImplementation(() => {})
    const warnSpy = spyOn(console, 'warn').mockImplementation(() => {})
    try {
      logForDebugging('quiet message')
      logForDebugging('quiet warning', { level: 'warn' })
      logForDebugging('quiet error', { level: 'error' })
      expect(errSpy).not.toHaveBeenCalled()
      expect(warnSpy).not.toHaveBeenCalled()
    } finally {
      errSpy.mockRestore()
      warnSpy.mockRestore()
    }
  })

  test('defaults to stderr with the [SandboxDebug] prefix', () => {
    process.env.SRT_DEBUG = '1'
    const errSpy = spyOn(console, 'error').mockImplementation(() => {})
    try {
      logForDebugging('hello')
      expect(errSpy).toHaveBeenCalledTimes(1)
      expect(errSpy.mock.calls[0]![0]).toBe('[SandboxDebug] hello')
    } finally {
      errSpy.mockRestore()
    }
  })

  test('level "info" takes the default (console.error) branch', () => {
    process.env.SRT_DEBUG = '1'
    const errSpy = spyOn(console, 'error').mockImplementation(() => {})
    try {
      logForDebugging('fyi', { level: 'info' })
      expect(errSpy).toHaveBeenCalledTimes(1)
      expect(errSpy.mock.calls[0]![0]).toBe('[SandboxDebug] fyi')
    } finally {
      errSpy.mockRestore()
    }
  })

  test('level "warn" goes to console.warn', () => {
    process.env.SRT_DEBUG = '1'
    const warnSpy = spyOn(console, 'warn').mockImplementation(() => {})
    const errSpy = spyOn(console, 'error').mockImplementation(() => {})
    try {
      logForDebugging('careful', { level: 'warn' })
      expect(warnSpy).toHaveBeenCalledTimes(1)
      expect(warnSpy.mock.calls[0]![0]).toBe('[SandboxDebug] careful')
      expect(errSpy).not.toHaveBeenCalled()
    } finally {
      warnSpy.mockRestore()
      errSpy.mockRestore()
    }
  })

  test('level "error" goes to console.error', () => {
    process.env.SRT_DEBUG = '1'
    const errSpy = spyOn(console, 'error').mockImplementation(() => {})
    try {
      logForDebugging('boom', { level: 'error' })
      expect(errSpy).toHaveBeenCalledTimes(1)
      expect(errSpy.mock.calls[0]![0]).toBe('[SandboxDebug] boom')
    } finally {
      errSpy.mockRestore()
    }
  })
})

describe('redactSecrets', () => {
  test('masks values under token/secret/password keys at any depth', () => {
    const out = redactSecrets({
      network: { parentProxy: { http: 'http://u:p@proxy:3128' } },
      apiToken: 'sk-live',
      nested: { clientSecret: 's3cr3t', keep: 'ok' },
      list: [{ password: 'hunter2' }, 'plain'],
    }) as Record<string, unknown>
    expect(out).toEqual({
      network: { parentProxy: { http: 'http://u:p@proxy:3128' } },
      apiToken: '***',
      nested: { clientSecret: '***', keep: 'ok' },
      list: [{ password: '***' }, 'plain'],
    })
  })

  test('masks whole values, not substrings, even when nested objects', () => {
    const out = redactSecrets({ token: { inner: 'x' } }) as Record<
      string,
      unknown
    >
    expect(out).toEqual({ token: '***' })
  })

  test('leaves non-secret keys and primitives untouched', () => {
    expect(redactSecrets({ a: 1, b: true, c: null, d: 'plain' })).toEqual({
      a: 1,
      b: true,
      c: null,
      d: 'plain',
    })
  })
})
