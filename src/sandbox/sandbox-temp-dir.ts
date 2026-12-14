import { lstatSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, isAbsolute, join } from 'node:path'

export const DEFAULT_SANDBOX_TMPDIR = '/tmp/agents'

let privateSocketDir: string | undefined
let privateSocketSeq = 0
let privateSocketExitRegistered = false

/**
 * Allocate a short Unix-socket path inside a process-owned `0o700` directory
 * so other local users cannot connect to or pre-create internal proxy sockets.
 */
export function createPrivateUnixSocketPath(prefix: string): string {
  if (!privateSocketDir) {
    privateSocketDir = mkdtempSync(join(tmpdir(), 'srt-sock-'))
    if (!privateSocketExitRegistered) {
      privateSocketExitRegistered = true
      process.once('exit', () => {
        if (privateSocketDir) {
          try {
            rmSync(privateSocketDir, { recursive: true, force: true })
          } catch {
            // Best effort
          }
          privateSocketDir = undefined
        }
      })
    }
  }
  return join(
    privateSocketDir,
    `${prefix}-${(privateSocketSeq++).toString(36)}.sock`,
  )
}

export function resolveSandboxTmpdir(): string {
  return (
    process.env.CLAUDE_CODE_TMPDIR ||
    process.env.CLAUDE_TMPDIR ||
    DEFAULT_SANDBOX_TMPDIR
  )
}

function assertNoSymlinkedParents(directory: string): void {
  let cur = dirname(directory)
  while (cur && cur !== '/' && cur !== dirname(cur)) {
    // macOS /tmp and /var are system symlinks to /private/tmp and /private/var
    if (process.platform === 'darwin' && (cur === '/tmp' || cur === '/var')) {
      break
    }
    try {
      if (lstatSync(cur).isSymbolicLink()) {
        throw new Error(
          `Sandbox temporary path must not traverse a symlinked parent: ${cur}`,
        )
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
        cur = dirname(cur)
        continue
      }
      throw err
    }
    cur = dirname(cur)
  }
}

export function ensureSandboxTempDirectory(directory: string): void {
  if (!isAbsolute(directory)) {
    throw new Error(
      `Sandbox temporary path must be an absolute path: ${directory}`,
    )
  }
  const segments = directory.split('/')
  if (segments.includes('..')) {
    throw new Error(
      `Sandbox temporary path must not contain '..' segments: ${directory}`,
    )
  }
  // Strip trailing slashes (except root '/') so POSIX lstatSync() and
  // dirname() cannot dereference a symlink at the target path itself.
  const cleaned = directory.replace(/\/+$/, '') || '/'
  assertNoSymlinkedParents(cleaned)
  mkdirSync(cleaned, { recursive: true, mode: 0o700 })
  const stat = lstatSync(cleaned)

  if (
    stat.isSymbolicLink() ||
    !stat.isDirectory() ||
    stat.uid !== process.getuid?.()
  ) {
    throw new Error(
      `Sandbox temporary path must be a real directory owned by the current user: ${directory}`,
    )
  }

  if ((stat.mode & 0o022) !== 0) {
    throw new Error(
      `Sandbox temporary directory must not be writable by other users: ${directory}`,
    )
  }

  if ((stat.mode & 0o055) !== 0) {
    throw new Error(
      `Sandbox temporary directory must not be accessible by other users: ${directory}`,
    )
  }
}
