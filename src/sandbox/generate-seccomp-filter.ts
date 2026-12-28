import { join, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'
import * as fs from 'node:fs'
import { execSync } from 'node:child_process'
import { homedir } from 'node:os'
import { logForDebugging } from '../utils/debug.js'

// Cache for path lookups (key: explicit path or empty string, value: resolved path or null)
const applySeccompPathCache = new Map<string, string | null>()

// Cache for global npm paths (cached on success only; failures retry)
let cachedGlobalNpmPaths: string[] | null = null

/**
 * Get paths to check for globally installed @bramvanoploo/sandbox-runtime package.
 * This is used as a fallback when the binaries aren't bundled (e.g., native builds).
 */
function getStaticGlobalNpmPaths(): string[] {
  const home = homedir()
  return [
    join('/usr', 'lib', 'node_modules', '@bramvanoploo', 'sandbox-runtime'),
    join(
      '/usr',
      'local',
      'lib',
      'node_modules',
      '@bramvanoploo',
      'sandbox-runtime',
    ),
    join(
      home,
      '.npm',
      'lib',
      'node_modules',
      '@bramvanoploo',
      'sandbox-runtime',
    ),
    join(
      home,
      '.npm-global',
      'lib',
      'node_modules',
      '@bramvanoploo',
      'sandbox-runtime',
    ),
  ]
}

function getDynamicNpmGlobalPath(): string | null {
  if (cachedGlobalNpmPaths) return cachedGlobalNpmPaths[0] ?? null
  try {
    const npmRoot = execSync('npm root -g', {
      encoding: 'utf8',
      timeout: 5000,
      stdio: ['pipe', 'pipe', 'ignore'],
    }).trim()
    if (npmRoot) {
      const resolved = join(npmRoot, '@bramvanoploo', 'sandbox-runtime')
      cachedGlobalNpmPaths = [resolved]
      return resolved
    }
  } catch {
    // npm not available or failed
  }
  // Don't cache the failure: npm can appear later in the process (PATH
  // changes), and getApplySeccompBinaryPath already caches the resolved path.
  return null
}

/**
 * Get paths to check for globally installed @bramvanoploo/sandbox-runtime package.
 * Checks fast static locations before invoking `npm root -g`.
 */
function getGlobalNpmPaths(): string[] {
  const staticPaths = getStaticGlobalNpmPaths()
  const dynamicPath = getDynamicNpmGlobalPath()
  return dynamicPath ? [...staticPaths, dynamicPath] : staticPaths
}

/**
 * Map Node.js process.arch to our vendor directory architecture names
 * Returns null for unsupported architectures
 */
function getVendorArchitecture(): string | null {
  const arch = process.arch as string
  switch (arch) {
    case 'x64':
    case 'x86_64':
      return 'x64'
    case 'arm64':
    case 'aarch64':
      return 'arm64'
    case 'ia32':
    case 'x86':
      // TODO: Add support for 32-bit x86 (ia32)
      // Currently blocked because the seccomp filter does not block the socketcall() syscall,
      // which is used on 32-bit x86 for all socket operations (socket, socketpair, bind, connect, etc.).
      // On 32-bit x86, the direct socket() syscall doesn't exist - instead, all socket operations
      // are multiplexed through socketcall(SYS_SOCKET, ...), socketcall(SYS_SOCKETPAIR, ...), etc.
      //
      // To properly support 32-bit x86, we need to:
      // 1. Build a separate i386 BPF filter (BPF bytecode is architecture-specific)
      // 2. Modify vendor/seccomp-src/seccomp-unix-block.c to conditionally add rules that block:
      //    - socketcall(SYS_SOCKET, [AF_UNIX, ...])
      //    - socketcall(SYS_SOCKETPAIR, [AF_UNIX, ...])
      // 3. This requires complex BPF logic to inspect socketcall's sub-function argument
      //
      // Until then, 32-bit x86 is not supported to avoid a security bypass.
      logForDebugging(
        `[SeccompFilter] 32-bit x86 (ia32) is not currently supported due to missing socketcall() syscall blocking. ` +
          `The current seccomp filter only blocks socket(AF_UNIX, ...), but on 32-bit x86, socketcall() can be used to bypass this.`,
        { level: 'error' },
      )
      return null
    default:
      logForDebugging(
        `[SeccompFilter] Unsupported architecture: ${arch}. Only x64 and arm64 are supported.`,
      )
      return null
  }
}

/**
 * Get local paths to check for seccomp files (bundled or package installs).
 */
function getLocalSeccompPaths(filename: string): string[] {
  const arch = getVendorArchitecture()
  if (!arch) return []

  const relativePath = join('vendor', 'seccomp', arch, filename)
  const candidates: string[] = []

  try {
    const baseDir = dirname(fileURLToPath(import.meta.url))
    candidates.push(
      join(baseDir, relativePath), // bundled: same directory as bundle (e.g., when bundled into claude-cli)
      join(baseDir, '..', '..', relativePath), // package root: vendor/seccomp/...
      join(baseDir, '..', relativePath), // dist: dist/vendor/seccomp/...
    )
  } catch {
    // Non-file:// or virtual bundler import.meta.url — fall back to execPath
  }

  try {
    const execDir = dirname(process.execPath)
    candidates.push(
      join(execDir, relativePath), // compiled sidecar with sibling vendor/seccomp/<arch>/
      join(execDir, filename), // compiled sidecar with sibling apply-seccomp
    )
  } catch {
    // Ignore if process.execPath is unavailable
  }

  return [...new Set(candidates)]
}

/**
 * Get the path to the apply-seccomp binary from the vendor directory
 * Returns the path if it exists, null otherwise
 *
 * Pre-built apply-seccomp binaries are organized by architecture:
 * - vendor/seccomp/{x64,arm64}/apply-seccomp
 *
 * Tries multiple paths for resilience:
 * 0. Explicit path provided via parameter (checked first if provided)
 * 1. vendor/seccomp/{arch}/apply-seccomp (bundled - when bundled into consuming packages)
 * 2. ../../vendor/seccomp/{arch}/apply-seccomp (package root - standard npm installs)
 * 3. ../vendor/seccomp/{arch}/apply-seccomp (dist/vendor - for bundlers)
 * 4. <dirname(process.execPath)>/vendor/seccomp/{arch}/apply-seccomp (compiled sidecar with sibling vendor/seccomp/)
 * 5. <dirname(process.execPath)>/apply-seccomp (compiled sidecar with sibling apply-seccomp)
 * 6. Global npm install (if seccompBinaryPath not provided) - for native builds
 *
 * If none resolve, `checkLinuxDependencies` reports "seccomp not available -
 * unix socket access not restricted" so the degradation stays visible.
 *
 * @param seccompBinaryPath - Optional explicit path to the apply-seccomp binary. If provided
 *   and exists, it will be used. If not provided, falls back to searching local paths and
 *   then global npm install (for native builds where vendor directory isn't bundled).
 */
export function getApplySeccompBinaryPath(
  seccompBinaryPath?: string,
): string | null {
  const cacheKey = seccompBinaryPath ?? ''
  if (applySeccompPathCache.has(cacheKey)) {
    return applySeccompPathCache.get(cacheKey)!
  }

  const result = findApplySeccompPath(seccompBinaryPath)
  // Cache only hits: a miss may become a hit once the vendor binaries are
  // built or the package is installed later in the process.
  if (result !== null) {
    applySeccompPathCache.set(cacheKey, result)
  }
  return result
}

function isExecutableFile(p: string): boolean {
  try {
    if (!fs.statSync(p).isFile()) return false
    fs.accessSync(p, fs.constants.X_OK)
    return true
  } catch {
    return false
  }
}

function findApplySeccompPath(seccompBinaryPath?: string): string | null {
  // Check explicit path first (highest priority)
  if (seccompBinaryPath) {
    if (isExecutableFile(seccompBinaryPath)) {
      logForDebugging(
        `[SeccompFilter] Using apply-seccomp binary from explicit path: ${seccompBinaryPath}`,
      )
      return seccompBinaryPath
    }
    logForDebugging(
      `[SeccompFilter] Explicit path provided but not an executable file: ${seccompBinaryPath}`,
    )
  }

  const arch = getVendorArchitecture()
  if (!arch) {
    logForDebugging(
      `[SeccompFilter] Cannot find apply-seccomp binary: unsupported architecture ${process.arch}`,
    )
    return null
  }

  logForDebugging(
    `[SeccompFilter] Looking for apply-seccomp binary for architecture: ${arch}`,
  )

  // Check local paths first (bundled or package install)
  for (const binaryPath of getLocalSeccompPaths('apply-seccomp')) {
    if (isExecutableFile(binaryPath)) {
      logForDebugging(
        `[SeccompFilter] Found apply-seccomp binary: ${binaryPath} (${arch})`,
      )
      return binaryPath
    }
  }

  // Fallback: check global npm install (for native builds without bundled vendor)
  for (const globalBase of getGlobalNpmPaths()) {
    const binaryPath = join(
      globalBase,
      'vendor',
      'seccomp',
      arch,
      'apply-seccomp',
    )
    if (isExecutableFile(binaryPath)) {
      logForDebugging(
        `[SeccompFilter] Found apply-seccomp binary in global install: ${binaryPath} (${arch})`,
      )
      return binaryPath
    }
  }

  logForDebugging(
    `[SeccompFilter] apply-seccomp binary not found in any expected location (${arch})`,
  )
  return null
}
