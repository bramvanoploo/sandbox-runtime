import { describe, test, expect, beforeEach, afterEach, spyOn } from 'bun:test'
import * as which from '../../src/utils/which.js'
import * as seccomp from '../../src/sandbox/generate-seccomp-filter.js'
import { checkLinuxDependencies } from '../../src/sandbox/linux-sandbox-utils.js'

// Spies set up in beforeEach, torn down in afterEach. Each test overrides
// just the piece it's exercising. spyOn patches the export binding, so
// linux-sandbox-utils' own imports see the replacement.
let whichSpy: ReturnType<typeof spyOn>
let applySpy: ReturnType<typeof spyOn>

beforeEach(() => {
  whichSpy = spyOn(which, 'whichSync').mockImplementation(
    (bin: string) => `/usr/bin/${bin}`,
  )
  applySpy = spyOn(seccomp, 'getApplySeccompBinaryPath').mockReturnValue(
    '/path/to/apply-seccomp',
  )
})

afterEach(() => {
  whichSpy.mockRestore()
  applySpy.mockRestore()
})

describe('checkLinuxDependencies', () => {
  test('returns no errors or warnings when all dependencies present', () => {
    const result = checkLinuxDependencies()

    expect(result.errors).toEqual([])
    expect(result.warnings).toEqual([])
  })

  test('returns error when bwrap missing', () => {
    whichSpy.mockImplementation((bin: string) =>
      bin === 'bwrap' ? null : `/usr/bin/${bin}`,
    )

    const result = checkLinuxDependencies()

    expect(result.errors).toContain('bubblewrap (bwrap) not installed')
    expect(result.errors.length).toBe(1)
  })

  test('returns error when socat missing', () => {
    whichSpy.mockImplementation((bin: string) =>
      bin === 'socat' ? null : `/usr/bin/${bin}`,
    )

    const result = checkLinuxDependencies()

    expect(result.errors).toContain('socat not installed')
    expect(result.errors.length).toBe(1)
  })

  test('returns multiple errors when both bwrap and socat missing', () => {
    whichSpy.mockReturnValue(null)

    const result = checkLinuxDependencies()

    expect(result.errors).toContain('bubblewrap (bwrap) not installed')
    expect(result.errors).toContain('socat not installed')
    expect(result.errors.length).toBe(2)
  })

  test('returns warning when apply-seccomp missing in weaker mode', () => {
    applySpy.mockReturnValue(null)

    const result = checkLinuxDependencies({ enableWeakerNestedSandbox: true })

    expect(result.warnings).toContain(
      'seccomp not available - unix socket access not restricted',
    )
    expect(result.errors).toEqual([])
  })

  test('returns error when apply-seccomp missing in secure mode', () => {
    applySpy.mockReturnValue(null)

    const result = checkLinuxDependencies()

    expect(result.errors).toContain(
      'apply-seccomp binary not found - unix socket access cannot be restricted. Build it with `npm run build:seccomp`, install the published package (which bundles it), or set "enableWeakerNestedSandbox": true to run without it.',
    )
  })

  test('fails closed when explicit applyPath is missing or not executable without falling back', () => {
    const missing = checkLinuxDependencies({
      seccompConfig: { applyPath: '/no/such/apply-seccomp' },
    })

    expect(applySpy).not.toHaveBeenCalled()
    expect(missing.errors).toContain(
      'apply-seccomp binary not executable at /no/such/apply-seccomp',
    )

    const valid = checkLinuxDependencies({
      seccompConfig: { applyPath: '/bin/sh' },
    })

    expect(applySpy).not.toHaveBeenCalled()
    expect(valid.errors).toEqual([])
  })

  test('argv0 mode: no seccomp warning even when binary lookup would fail', () => {
    applySpy.mockReturnValue(null)

    const result = checkLinuxDependencies({
      seccompConfig: {
        argv0: 'apply-seccomp',
        applyPath: '/proc/self/fd/3',
      },
    })

    expect(result.warnings).toEqual([])
    expect(applySpy).not.toHaveBeenCalled()
  })

  test('explicit bwrapPath: skips PATH lookup, errors when not executable', () => {
    const result = checkLinuxDependencies({ bwrapPath: '/no/such/bwrap' })

    expect(result.errors).toContain(
      'bubblewrap (bwrap) not executable at /no/such/bwrap',
    )
    // socat still falls back to PATH
    expect(result.errors.length).toBe(1)
    expect(whichSpy).not.toHaveBeenCalledWith('bwrap')
  })

  test('explicit socatPath: skips PATH lookup, errors when not executable', () => {
    const result = checkLinuxDependencies({ socatPath: '/no/such/socat' })

    expect(result.errors).toContain('socat not executable at /no/such/socat')
    expect(whichSpy).not.toHaveBeenCalledWith('socat')
  })

  test('explicit bwrapPath: ok when path is executable', () => {
    // /bin/sh exists and is executable on every Linux system
    const result = checkLinuxDependencies({ bwrapPath: '/bin/sh' })

    expect(result.errors).toEqual([])
    expect(whichSpy).not.toHaveBeenCalledWith('bwrap')
  })
})
