import { afterEach, describe, expect, it } from 'bun:test'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { ensureSandboxTempDirectory } from '../../src/sandbox/sandbox-temp-dir.js'

const directories: string[] = []

function tempDirectory(): string {
  const directory = mkdtempSync(join(tmpdir(), 'srt-temp-dir-'))
  directories.push(directory)
  return directory
}

afterEach(() => {
  for (const directory of directories.splice(0)) {
    rmSync(directory, { recursive: true, force: true })
  }
})

describe.skipIf(process.platform === 'win32')(
  'ensureSandboxTempDirectory',
  () => {
    it('creates a private directory and accepts it on subsequent calls', () => {
      const directory = join(tempDirectory(), 'agents')
      ensureSandboxTempDirectory(directory)
      ensureSandboxTempDirectory(directory)

      const stat = lstatSync(directory)
      expect(stat.isDirectory()).toBe(true)
      expect(stat.mode & 0o777).toBe(0o700)
      writeFileSync(join(directory, 'temp-file'), 'ok')
    })

    it('rejects a symlink without changing its target', () => {
      const parent = tempDirectory()
      const target = join(parent, 'target')
      ensureSandboxTempDirectory(target)
      const link = join(parent, 'agents')
      symlinkSync(target, link)

      expect(() => ensureSandboxTempDirectory(link)).toThrow('real directory')
      expect(lstatSync(target).mode & 0o777).toBe(0o700)
    })

    it('rejects a path occupied by a file', () => {
      const file = join(tempDirectory(), 'agents')
      writeFileSync(file, 'existing')

      expect(() => ensureSandboxTempDirectory(file)).toThrow()
    })

    it('rejects directories writable by other users without changing permissions', () => {
      const directory = join(tempDirectory(), 'agents')
      ensureSandboxTempDirectory(directory)
      chmodSync(directory, 0o777)

      expect(() => ensureSandboxTempDirectory(directory)).toThrow(
        'writable by other users',
      )
      expect(lstatSync(directory).mode & 0o777).toBe(0o777)
    })

    it('rejects directories that are readable or executable by other users', () => {
      // 0o755 has no group/other WRITE bit (passes the 0o022 check) but does
      // have group/other READ+EXECUTE bits, tripping the 0o055 check.
      const directory = join(tempDirectory(), 'agents')
      ensureSandboxTempDirectory(directory)
      chmodSync(directory, 0o755)

      expect(() => ensureSandboxTempDirectory(directory)).toThrow(
        'not be accessible by other users',
      )
    })

    it('rejects a path whose parent directory is a symlink', () => {
      const parent = tempDirectory()
      const realDir = join(parent, 'real')
      mkdirSync(realDir, { mode: 0o700 })
      const link = join(parent, 'link')
      symlinkSync(realDir, link)

      expect(() => ensureSandboxTempDirectory(join(link, 'child'))).toThrow(
        'symlinked parent',
      )
    })

    it('creates nested directories when intermediate parents are missing', () => {
      // The symlink walk hits ENOENT for each missing intermediate and keeps
      // climbing, then mkdirSync(recursive) builds the whole chain.
      const directory = join(tempDirectory(), 'missing', 'nested', 'agents')
      ensureSandboxTempDirectory(directory)

      expect(lstatSync(directory).isDirectory()).toBe(true)
      expect(lstatSync(directory).mode & 0o777).toBe(0o700)
    })

    it('rethrows non-ENOENT errors raised while walking parents', () => {
      // `<file>/sub` cannot be lstat'd because a path component is a regular
      // file: that is ENOTDIR (not ENOENT), so the walk rethrows instead of
      // skipping upward.
      const file = join(tempDirectory(), 'afile')
      writeFileSync(file, 'x')

      expect(() =>
        ensureSandboxTempDirectory(join(file, 'sub', 'child')),
      ).toThrow()
    })
  },
)

describe.skipIf(process.platform === 'win32')(
  'createPrivateUnixSocketPath exit cleanup',
  () => {
    it('removes the private socket directory when the process exits', () => {
      // The process.once('exit') handler cannot fire in-process, so this
      // spawns a child that allocates a socket path and exits; exit handlers
      // run synchronously before the process dies, so by the time spawnSync
      // returns the cleanup must have removed the private directory.
      const repoRoot = join(import.meta.dir, '..', '..')
      const script = [
        "const m = await import('./src/sandbox/sandbox-temp-dir.ts');",
        "process.stdout.write(m.createPrivateUnixSocketPath('probe'));",
      ].join('\n')
      const res = spawnSync(process.execPath, ['-e', script], {
        cwd: repoRoot,
        encoding: 'utf8',
        timeout: 15000,
      })

      expect(res.status).toBe(0)
      const sockPath = (res.stdout ?? '').trim().split('\n').pop() ?? ''
      expect(sockPath).toContain('srt-sock-')
      expect(sockPath).toContain('probe-')
      expect(sockPath.endsWith('.sock')).toBe(true)
      expect(existsSync(dirname(sockPath))).toBe(false)
    })
  },
)
