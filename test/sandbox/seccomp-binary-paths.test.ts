import { describe, test, expect, afterEach, spyOn } from 'bun:test'
import * as fs from 'node:fs'
import * as cp from 'node:child_process'
import {
  mkdtempSync,
  rmSync,
  writeFileSync,
  chmodSync,
  mkdirSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { getApplySeccompBinaryPath } from '../../src/sandbox/generate-seccomp-filter.js'
import { isLinux } from '../helpers/platform.js'

/**
 * Path-resolution tests for getApplySeccompBinaryPath.
 *
 * These exercise the module's internal caches (applySeccompPathCache,
 * cachedGlobalNpmPaths) which are process-global and computed once, so:
 *  - every test passes a UNIQUE nonexistent explicit path to dodge
 *    applySeccompPathCache (keyed by the explicit arg, or '' for default);
 *  - the global-npm SUCCESS test must run before the not-found test,
 *    because cachedGlobalNpmPaths is computed on first use and never again.
 */

const scratchDirs: string[] = []
function scratch(): string {
  const dir = mkdtempSync(join(tmpdir(), 'srt-seccomp-test-'))
  scratchDirs.push(dir)
  return dir
}

let uniqueSeq = 0
/** A path that does not exist and is never reused, so each call misses the path cache. */
function unusedExplicitPath(): string {
  return join(scratch(), `apply-seccomp-never-created-${uniqueSeq++}`)
}

afterEach(() => {
  for (const dir of scratchDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true })
  }
})

describe.if(isLinux)(
  'getApplySeccompBinaryPath — explicit path handling',
  () => {
    test('returns an explicit executable path and caches it (no re-stat on second call)', () => {
      const dir = scratch()
      const bin = join(dir, 'apply-seccomp-fake')
      writeFileSync(bin, '#!/bin/sh\nexit 0\n')
      chmodSync(bin, 0o755)

      expect(getApplySeccompBinaryPath(bin)).toBe(bin)
      // Delete the binary: the cached hit must still return the path.
      rmSync(bin)
      expect(getApplySeccompBinaryPath(bin)).toBe(bin)
    })

    test('an explicit non-executable file falls through to the default search', () => {
      const dir = scratch()
      const plain = join(dir, 'not-executable')
      writeFileSync(plain, 'just data\n')
      chmodSync(plain, 0o644) // stat OK, access X_OK throws

      const result = getApplySeccompBinaryPath(plain)
      // Must not be the non-executable file itself; may be the real vendor
      // binary (if present) or null — either way, not `plain`.
      expect(result).not.toBe(plain)
    })
  },
)

describe.if(isLinux)('getApplySeccompBinaryPath — architecture gate', () => {
  const realArch = process.arch
  afterEach(() => {
    Object.defineProperty(process, 'arch', {
      value: realArch,
      configurable: true,
    })
  })

  test('ia32 is rejected (socketcall bypass risk)', () => {
    Object.defineProperty(process, 'arch', {
      value: 'ia32',
      configurable: true,
    })
    expect(getApplySeccompBinaryPath(unusedExplicitPath())).toBeNull()
  })

  test('an unknown architecture is rejected', () => {
    Object.defineProperty(process, 'arch', {
      value: 'ppc64',
      configurable: true,
    })
    expect(getApplySeccompBinaryPath(unusedExplicitPath())).toBeNull()
  })
})

describe.if(isLinux)('getApplySeccompBinaryPath — global npm fallback', () => {
  // These two tests share the module-level cachedGlobalNpmPaths cache.
  // The SUCCESS test must run first so the cache is populated with our
  // fake npm root; the not-found test then sees an empty root.

  test('finds the binary in a fake global npm install (success)', () => {
    const npmRoot = scratch()
    const arch =
      process.arch === 'arm64' || process.arch === 'aarch64' ? 'arm64' : 'x64'
    const fakeBinary = join(
      npmRoot,
      '@bramvanoploo',
      'sandbox-runtime',
      'vendor',
      'seccomp',
      arch,
      'apply-seccomp',
    )
    mkdirSync(
      join(
        npmRoot,
        '@bramvanoploo',
        'sandbox-runtime',
        'vendor',
        'seccomp',
        arch,
      ),
      {
        recursive: true,
      },
    )
    writeFileSync(fakeBinary, '#!/bin/sh\nexit 0\n')
    chmodSync(fakeBinary, 0o755)

    // Mock execSync('npm root -g') to return our fake root.
    const execSpy = spyOn(cp, 'execSync').mockImplementation(((cmd: string) => {
      if (cmd === 'npm root -g') return npmRoot
      throw new Error(`unexpected execSync: ${cmd}`)
    }) as never)
    // Path-aware fs mocks: only the fake binary is a real executable; every
    // other candidate (local vendor paths, other global roots) fails stat so
    // the search is forced through the global-npm branch down to fakeBinary.
    const statSpy = spyOn(fs, 'statSync').mockImplementation(((p: unknown) => {
      if (p === fakeBinary) return { isFile: () => true }
      throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
    }) as never)
    const accessSpy = spyOn(fs, 'accessSync').mockImplementation(((
      p: unknown,
    ) => {
      if (p === fakeBinary) return
      throw Object.assign(new Error('EACCES'), { code: 'EACCES' })
    }) as never)

    try {
      const result = getApplySeccompBinaryPath(unusedExplicitPath())
      expect(result).toBe(fakeBinary)
    } finally {
      execSpy.mockRestore()
      statSpy.mockRestore()
      accessSpy.mockRestore()
    }
  })

  test('returns null when no candidate location has an executable binary', () => {
    // statSync/accessSync throw for everything → no candidate is executable.
    const statSpy = spyOn(fs, 'statSync').mockImplementation((() => {
      throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
    }) as never)
    const accessSpy = spyOn(fs, 'accessSync').mockImplementation((() => {
      throw Object.assign(new Error('EACCES'), { code: 'EACCES' })
    }) as never)

    try {
      expect(getApplySeccompBinaryPath(unusedExplicitPath())).toBeNull()
    } finally {
      statSpy.mockRestore()
      accessSpy.mockRestore()
    }
  })

  test('survives a failing `npm root -g` and still checks the fallback locations', async () => {
    // The catch around execSync only runs while cachedGlobalNpmPaths is
    // cold — the success test above populates it — so this uses a fresh
    // module instance: bun treats a query-string import as a separate module.
    const fresh = await import(
      '../../src/sandbox/generate-seccomp-filter.js?npm-root-fails=1'
    )
    const execSpy = spyOn(cp, 'execSync').mockImplementation((() => {
      throw new Error('npm: command not found')
    }) as never)
    const statSpy = spyOn(fs, 'statSync').mockImplementation((() => {
      throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' })
    }) as never)
    const accessSpy = spyOn(fs, 'accessSync').mockImplementation((() => {
      throw Object.assign(new Error('EACCES'), { code: 'EACCES' })
    }) as never)

    try {
      expect(fresh.getApplySeccompBinaryPath(unusedExplicitPath())).toBeNull()
    } finally {
      execSpy.mockRestore()
      statSpy.mockRestore()
      accessSpy.mockRestore()
    }
  })
})

describe.if(isLinux)('getApplySeccompBinaryPath — arm64 mapping', () => {
  const realArch = process.arch
  afterEach(() => {
    Object.defineProperty(process, 'arch', {
      value: realArch,
      configurable: true,
    })
  })

  for (const arch of ['arm64', 'aarch64']) {
    test(`${arch} resolves to the vendor 'arm64' directory`, () => {
      Object.defineProperty(process, 'arch', {
        value: arch,
        configurable: true,
      })
      const result = getApplySeccompBinaryPath(unusedExplicitPath())
      // On x64 hosts no arm64 vendor binary exists anywhere → null. On arm64
      // CI the vendor build is present and gets found. Either way the arch
      // mapping ran; what matters is it never resolves to another arch's dir.
      expect(
        result === null ||
          result.endsWith(join('seccomp', 'arm64', 'apply-seccomp')),
      ).toBe(true)
    })
  }
})
