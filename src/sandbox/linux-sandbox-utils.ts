import { quote } from '../utils/shell-quote.js'
import { logForDebugging } from '../utils/debug.js'
import { whichSync } from '../utils/which.js'
import { randomBytes } from 'node:crypto'
import * as fs from 'fs'
import { spawn, spawnSync } from 'node:child_process'
import type { ChildProcess } from 'node:child_process'
import { tmpdir } from 'node:os'
import path, { join } from 'node:path'
import {
  gitSafeDirEnv,
  containsGlobChars,
  encodeSandboxedCommand,
  expandGlobPattern,
  generateProxyEnvVars,
  isAtOrUnder,
  isStrictlyUnder,
  isSymlinkOutsideBoundary,
  normalizePathForSandbox,
} from './sandbox-utils.js'
import { readNamesOf, writeNamesOf } from './path-entries.js'
import type {
  FsReadRestrictionConfig,
  FsWriteRestrictionConfig,
} from './sandbox-schemas.js'
import { getApplySeccompBinaryPath } from './generate-seccomp-filter.js'
import type { SeccompConfig } from './sandbox-config.js'

export interface LinuxNetworkBridgeContext {
  bridgeDir?: string
  httpSocketPath: string
  socksSocketPath: string
  httpBridgeProcess: ChildProcess
  socksBridgeProcess: ChildProcess
  httpProxyPort: number
  socksProxyPort: number
  /** Host loopback listeners relayed into the sandbox netns (macOS loopback parity). */
  loopbackRelays: LoopbackRelay[]
}

export interface LoopbackRelaySpec {
  port: number
  socketPath: string
}

export interface LoopbackRelay extends LoopbackRelaySpec {
  process: ChildProcess
}

/** A host loopback TCP listener, deduped by port. `v6Only` when no IPv4
 * listener shares the port, so the relay dials a target family that binds. */
export interface LoopbackListener {
  port: number
  v6Only: boolean
}

const LOOPBACK_V4_ADDR = '0100007F'
const LOOPBACK_V6_ADDRS = new Set([
  // ::1, and the ::ffff:127.0.0.1 form AF_INET6 runtimes produce for "localhost".
  '00000000000000000000000001000000',
  '0000000000000000ffff00000100007f',
])

export function enumerateLoopbackListeners(
  procRoot = '/proc',
  excludePorts: ReadonlyArray<number> = [],
): LoopbackListener[] {
  // TCP only, by design: a UDP relay would need a datagram unix socket
  // between the in-sandbox listener and the host relay, and socat's
  // stream-oriented UNIX-CONNECT does not preserve datagram boundaries
  // reliably. UDP loopback services therefore do not get macOS parity;
  // TCP loopback (the common case for local dev servers) does.
  const v4 = new Set<number>()
  const v6 = new Set<number>()
  for (const table of ['tcp', 'tcp6']) {
    let text: string
    try {
      text = fs.readFileSync(join(procRoot, 'net', table), 'utf8')
    } catch {
      continue
    }
    for (const line of text.split('\n').slice(1)) {
      const f = line.trim().split(/\s+/)
      if (f.length < 10 || f[3] !== '0A') continue
      const [addr, portHex] = f[1].split(':')
      const loopback =
        table === 'tcp'
          ? addr === LOOPBACK_V4_ADDR
          : LOOPBACK_V6_ADDRS.has(addr)
      if (!loopback) continue
      const port = parseInt(portHex, 16)
      if (Number.isNaN(port) || excludePorts.includes(port)) continue
      if (table === 'tcp') v4.add(port)
      else v6.add(port)
    }
  }
  return [...new Set([...v4, ...v6])]
    .sort((a, b) => a - b)
    .map(port => ({ port, v6Only: !v4.has(port) }))
}

export interface LinuxSandboxParams {
  command: string
  needsNetworkRestriction: boolean
  httpSocketPath?: string
  socksSocketPath?: string
  httpProxyPort?: number
  socksProxyPort?: number
  /** Host loopback listeners relayed into the sandbox on the same port numbers. */
  loopbackSockets?: ReadonlyArray<LoopbackRelaySpec>
  /** Per-session proxy auth token; embedded in proxy env URLs. */
  proxyAuthToken?: string
  /** Proxy username for local proxy auth (default: "srt"; may carry encoded commandId). */
  proxyUser?: string
  /** Optional per-invocation correlation key used for violation tagging (defaults to command). */
  commandId?: string
  /** Allow writes to `.git/config` (default: false; `.git/hooks` is always protected). */
  allowGitConfig?: boolean
  /** Maximum depth below cwd to scan for nested `.git` directories (default: 3). */
  mandatoryDenySearchDepth?: number
  /** Paths to mark as `safe.directory` for Git via `GIT_CONFIG_*` env vars. */
  gitSafeDirectories?: readonly string[]
  /** httpProxyPort points at an external proxy, not the local mux — the
   * auth token must not be embedded in HTTP proxy env URLs. */
  httpProxyExternal?: boolean
  /** socksProxyPort points at an external proxy, not the local mux — the
   * auth token must not be embedded in SOCKS proxy env URLs. */
  socksProxyExternal?: boolean
  /** Allowed domain/IP rules passed to proxy env var generation for NO_PROXY filtering. */
  allowedDomains?: readonly string[]
  /** Path to the TLS-termination CA cert; injected as trust env vars. */
  caCertPath?: string
  readConfig?: FsReadRestrictionConfig
  writeConfig?: FsWriteRestrictionConfig
  /** Environment variable names to unset inside the sandbox (bwrap --unsetenv) */
  unsetEnvVars?: string[]
  /** Environment variables to set inside the sandbox (bwrap --setenv NAME VALUE) */
  setEnvVars?: Record<string, string>
  /**
   * Whole-file credential masks: bind fakePath (sentinel content) over
   * realPath read-only so the sandbox reads the sentinel.
   */
  maskedFileBinds?: Array<{ realPath: string; fakePath: string }>
  /**
   * Host directory holding the fake files. Ro-bound over itself so the
   * sandbox cannot write the bind sources even if allowWrite covers it.
   */
  maskedFileStoreDir?: string
  /** Optional `/dev/...` device paths or globs to expose via `bwrap --dev-bind`. */
  allowDevices?: string[]
  enableWeakerNestedSandbox?: boolean
  allowAllUnixSockets?: boolean
  binShell?: string
  /** Custom seccomp binary paths */
  seccompConfig?: SeccompConfig
  /** Absolute path to the bwrap binary (default: resolve "bwrap" via PATH) */
  bwrapPath?: string
  /** Absolute path to the socat binary (default: resolve "socat" via PATH) */
  socatPath?: string
  /** Filesystem unix socket bound by the Linux violation monitor. When set,
   *  the socket is bind-mounted into the sandbox and apply-seccomp is told
   *  (via SRT_OBSERVE_SOCK) to install a USER_NOTIF observation filter and
   *  stream observed write-intent paths over that socket as newline JSON. */
  observeSocketPath?: string
}

function expandTmpfsAliases(
  tmpfsAliases: Map<string, string[]>,
  dir: string,
  paths: string[],
): string[] {
  const aliases = tmpfsAliases.get(dir) ?? []
  const translated = aliases.flatMap(alias =>
    paths
      .filter(p => isAtOrUnder(p, alias))
      .map(p => dir + p.slice(alias.length)),
  )
  return translated.length ? [...new Set([...paths, ...translated])] : paths
}

/**
 * Find if any component of the path is a symlink within the allowed write paths.
 * Returns the symlink path if found, or null if no symlinks.
 *
 * This is used to detect and block symlink replacement attacks where an attacker
 * could delete a symlink and create a real directory with malicious content.
 */
function findSymlinkInPath(
  targetPath: string,
  allowedWritePaths: string[],
): string | null {
  const parts = targetPath.split(path.sep)
  let currentPath = ''

  for (const part of parts) {
    if (!part) continue // Skip empty parts (leading /)
    const nextPath = currentPath + path.sep + part

    try {
      const stats = fs.lstatSync(nextPath)
      if (stats.isSymbolicLink()) {
        // Check if this symlink is within an allowed write path
        const isWithinAllowedPath = allowedWritePaths.some(allowedPath =>
          isAtOrUnder(nextPath, allowedPath),
        )
        if (isWithinAllowedPath) {
          return nextPath
        }
      }
    } catch {
      // Path doesn't exist - no symlink issue here
      break
    }
    currentPath = nextPath
  }

  return null
}

/** Bounded depth for chasing dangling symlink chains (kernel ELOOP limit). */
const MAX_SYMLINK_RESOLUTION_DEPTH = 40

/**
 * Canonicalize a deny path through symlinks before any mask or bind is
 * computed (resolve-before-mask). Deny paths regularly contain symlinked
 * ancestors — the common dotfiles setup symlinks .claude (or the parent of
 * .mcp.json) to a real directory — and masking the raw symlink with
 * `--ro-bind /dev/null <symlink>` makes bwrap abort at startup: "Is a
 * directory" for relative link targets, ENOENT for absolute ones.
 *
 * Resolution: realpath when the full path exists; otherwise canonicalize the
 * deepest existing ancestor and re-join the missing components. A dangling
 * symlink along the way is chain-walked (bounded) so the deny lands where a
 * write through the link would actually create the file. Returns null when
 * the path cannot be canonicalized (e.g. a symlink cycle); callers should
 * skip such paths rather than emit a mask bwrap will reject.
 *
 * Unlike normalizePathForSandbox, this intentionally applies no
 * isSymlinkOutsideBoundary check: that check exists so allow paths can't
 * silently widen write access through a symlink, but a deny path only ever
 * removes access, and the mask must land on the inode that writes through
 * the symlink actually reach.
 */
function resolveSymlinkedDenyPath(targetPath: string): string | null {
  let current = targetPath
  for (let i = 0; i < MAX_SYMLINK_RESOLUTION_DEPTH; i++) {
    try {
      return fs.realpathSync(current)
    } catch {
      // Some component is missing or dangling — canonicalize manually below.
    }

    // Find the deepest ancestor that fully resolves, collecting the missing
    // suffix components (leaf first, so unshift keeps them in path order).
    let ancestor = current
    const remainder: string[] = []
    let resolvedAncestor: string | null = null
    while (resolvedAncestor === null) {
      const parent = path.dirname(ancestor)
      if (parent === ancestor) {
        return null // reached the root without resolving anything
      }
      remainder.unshift(path.basename(ancestor))
      ancestor = parent
      try {
        resolvedAncestor = fs.realpathSync(ancestor)
      } catch {
        // Keep walking up.
      }
    }

    // The first missing component may be a dangling symlink (lstat succeeds,
    // realpath fails). Follow it and loop to re-canonicalize; otherwise the
    // remainder is genuinely non-existent and the re-joined path is final.
    const firstMissing = path.join(resolvedAncestor, remainder[0])
    let linkTarget: string | null = null
    try {
      linkTarget = fs.readlinkSync(firstMissing)
    } catch {
      // Not a symlink — nothing left to resolve.
    }
    if (linkTarget === null) {
      return path.join(resolvedAncestor, ...remainder)
    }
    current = path.join(
      path.resolve(path.dirname(firstMissing), linkTarget),
      ...remainder.slice(1),
    )
  }
  return null // symlink chain too long or cyclic
}

/**
 * Find the first existing component in `targetPath` that is not a directory
 * (e.g. a regular `.git` file in a git worktree when denying `.git/hooks`),
 * or null if all existing ancestors are directories.
 *
 * Returning the file path lets callers bind-mount that ancestor file read-only
 * so a sandboxed process cannot overwrite or unlink-and-mkdir over it.
 */
function findFileAncestor(targetPath: string): string | null {
  const parts = targetPath.split(path.sep)
  let currentPath = ''

  for (const part of parts) {
    if (!part) continue // Skip empty parts (leading /)
    const nextPath = currentPath + path.sep + part
    try {
      const stat = fs.statSync(nextPath)
      if (!stat.isDirectory()) {
        return nextPath
      }
    } catch {
      // Path doesn't exist — stop checking
      break
    }
    currentPath = nextPath
  }

  return null
}

/**
 * Find the first non-existent path component.
 * E.g., for "/existing/parent/nonexistent/child/file.txt" where /existing/parent exists,
 * returns "/existing/parent/nonexistent"
 *
 * This is used to block creation of non-existent deny paths by mounting /dev/null
 * at the first missing component, preventing mkdir from creating the parent directories.
 */
function findFirstNonExistentComponent(targetPath: string): string {
  const parts = targetPath.split(path.sep)
  let currentPath = ''

  for (const part of parts) {
    if (!part) continue // Skip empty parts (leading /)
    const nextPath = currentPath + path.sep + part
    if (!fs.existsSync(nextPath)) {
      return nextPath
    }
    currentPath = nextPath
  }

  return targetPath // Shouldn't reach here if called correctly
}

// Track mount points created by bwrap for non-existent deny paths.
// When bwrap does --ro-bind /dev/null /nonexistent/path, it creates an empty
// file on the host as a mount point. These persist after bwrap exits and must
// be cleaned up explicitly.
const bwrapMountPoints: Set<string> = new Set()

// Shared empty read-only directory used as source for non-existent intermediate
// denyWrite mount points. Reused across wraps and removed on teardown when
// activeSandboxCount reaches zero (or on process exit).
let emptyReadOnlyDir: string | undefined

function getEmptyReadOnlyDir(): string {
  if (emptyReadOnlyDir && fs.existsSync(emptyReadOnlyDir)) {
    return emptyReadOnlyDir
  }
  const dir = fs.mkdtempSync(path.join(tmpdir(), 'claude-empty-'))
  fs.chmodSync(dir, 0o500)
  emptyReadOnlyDir = dir
  registerExitCleanupHandler()
  return dir
}

// Number of wrapped commands that have been generated but whose cleanup has
// not yet run. cleanupBwrapMountPoints() defers file deletion while this is
// positive, because deleting a mount point file on the host while another
// bwrap instance is still running detaches that instance's bind mount and
// the deny rule stops applying inside it.
let activeSandboxCount = 0

// Monotonic count of forced cleanups. A forced cleanup zeroes
// activeSandboxCount even under a wrap still in flight; from then on that
// wrap has nothing in it to give back, so the generation check in
// cleanupBwrapMountPoints() detects it.
let forcedCleanupCount = 0

let exitHandlerRegistered = false

/**
 * Register cleanup handler for bwrap mount points
 */
function registerExitCleanupHandler(): void {
  if (exitHandlerRegistered) {
    return
  }

  process.on('exit', () => {
    cleanupBwrapMountPoints({ force: true })
  })

  exitHandlerRegistered = true
}

/**
 * Clean up mount point files created by bwrap for non-existent deny paths.
 *
 * When protecting non-existent deny paths, bwrap creates empty files on the
 * host filesystem as mount points for --ro-bind. These files persist after
 * bwrap exits. This function removes them.
 *
 * This should be called after each sandboxed command completes to prevent
 * ghost dotfiles (e.g. .bashrc, .gitconfig) from appearing in the working
 * directory. It is also called automatically on process exit as a safety net.
 *
 * Each command-completion call decrements the active-sandbox counter incremented by
 * wrapCommandWithSandboxLinux(). File deletion is deferred until the counter
 * reaches zero. Deleting a mount point file on the host while another bwrap
 * instance is still running detaches that instance's bind mount (the dentry
 * is unhashed, so path lookup no longer finds the mount) and the deny rule
 * stops applying inside that sandbox.
 *
 * Pass `{ completed: false }` during manager teardown to leave other commands'
 * counts untouched. `{ force: true }` is reserved for process exit.
 */
export function cleanupBwrapMountPoints(opts?: {
  force?: boolean
  completed?: boolean
}): void {
  if (!opts?.force) {
    if (opts?.completed !== false && activeSandboxCount > 0) {
      activeSandboxCount--
    }
    if (activeSandboxCount > 0) {
      logForDebugging(
        `[Sandbox Linux] Deferring mount point cleanup — ${activeSandboxCount} sandbox(es) still active`,
      )
      return
    }
  } else {
    activeSandboxCount = 0
    forcedCleanupCount++
  }

  // Deepest first: a sandbox wrapped while another's directory mount point is
  // there gets its own inside it, and a directory goes only when it is empty.
  const deepestFirst = [...bwrapMountPoints].sort((a, b) => b.length - a.length)
  for (const mountPoint of deepestFirst) {
    try {
      // Only remove if it's still the empty file/directory bwrap created.
      // Use lstatSync so symlinks are never followed.
      const stat = fs.lstatSync(mountPoint)
      if (stat.isFile() && stat.size === 0) {
        fs.unlinkSync(mountPoint)
        logForDebugging(
          `[Sandbox Linux] Cleaned up bwrap mount point (file): ${mountPoint}`,
        )
      } else if (stat.isDirectory()) {
        // Empty directory mount points are created for intermediate
        // components (Fix 2). Only remove if still empty.
        const entries = fs.readdirSync(mountPoint)
        if (entries.length === 0) {
          fs.rmdirSync(mountPoint)
          logForDebugging(
            `[Sandbox Linux] Cleaned up bwrap mount point (dir): ${mountPoint}`,
          )
        }
      }
    } catch {
      // Ignore cleanup errors — the file may have already been removed
    }
  }
  bwrapMountPoints.clear()
  if (emptyReadOnlyDir) {
    try {
      fs.rmSync(emptyReadOnlyDir, { recursive: true, force: true })
    } catch {
      // Best effort
    }
    emptyReadOnlyDir = undefined
  }
}

/**
 * Detailed status of Linux sandbox dependencies
 */
export type SandboxDependencyCheck = {
  warnings: string[]
  errors: string[]
}

/**
 * Options for Linux dependency checks. Explicit binary paths, when set,
 * are checked directly instead of resolving via PATH.
 */
export type LinuxDependencyOptions = {
  seccompConfig?: SeccompConfig
  bwrapPath?: string
  socatPath?: string
  /**
   * When true (`network.disabled: true`), no Linux network bridge is started
   * and `socat` is not required.
   */
  networkDisabled?: boolean
  /**
   * When false (the default secure mode), dependency checks probe whether
   * bwrap can mount a private /proc. This fails in unprivileged containers
   * (e.g. Docker's default), where the fix is to enable the weaker nested
   * sandbox. Skip the probe when the weaker mode is already requested.
   */
  enableWeakerNestedSandbox?: boolean
}

// Probing spawns bwrap, so cache the result per resolved binary for the
// lifetime of the process.
const procMountProbeCache = new Map<string, boolean>()

/**
 * Probe whether bwrap can mount a private /proc with the same namespace flags
 * the secure path uses (`--unshare-user --cap-drop ALL --unshare-pid --proc
 * /proc`). Returns true when the mount succeeds. In unprivileged containers
 * this fails with "Can't mount proc on /newroot/proc: Operation not
 * permitted", which otherwise surfaces cryptically on every command.
 */
function canMountPrivateProc(bwrapPath?: string): boolean {
  const bwrap = bwrapPath ?? 'bwrap'
  const cached = procMountProbeCache.get(bwrap)
  if (cached !== undefined) return cached

  const trueBin = whichSync('true') ?? '/bin/true'
  const result = spawnSync(
    bwrap,
    [
      '--ro-bind',
      '/',
      '/',
      '--unshare-user',
      '--cap-drop',
      'ALL',
      '--unshare-pid',
      '--proc',
      '/proc',
      '--',
      trueBin,
    ],
    { stdio: ['ignore', 'ignore', 'pipe'], timeout: 5000, encoding: 'utf8' },
  )

  // On spawn failure (e.g. bwrap missing) don't claim a proc-mount problem;
  // the missing-binary check reports that separately.
  const ok =
    result.error !== undefined
      ? true
      : result.status === 0 ||
        !/Operation not permitted|Can't mount proc/i.test(result.stderr ?? '')

  procMountProbeCache.set(bwrap, ok)
  return ok
}

function isExecutable(p: string): boolean {
  try {
    if (!fs.statSync(p).isFile()) return false
    fs.accessSync(p, fs.constants.X_OK)
    return true
  } catch {
    return false
  }
}

/**
 * Message for a missing `apply-seccomp` binary in secure mode. Shared by
 * checkLinuxDependencies and the wrap guard so the two gates cannot drift.
 * `allowAllUnixSockets` is deliberately not an opt-out here: it only swaps
 * in the vsock-only filter when the binary is present; without the binary
 * there is no filtering at all. Only `enableWeakerNestedSandbox` permits
 * running unfiltered.
 */
const MISSING_APPLY_SECCOMP_MESSAGE =
  'apply-seccomp binary not found - unix socket access cannot be ' +
  'restricted. Build it with `npm run build:seccomp`, install the ' +
  'published package (which bundles it), or set ' +
  '"enableWeakerNestedSandbox": true to run without it.'

/**
 * Check sandbox dependencies and return structured result
 */
export function checkLinuxDependencies(
  opts?: LinuxDependencyOptions,
): SandboxDependencyCheck {
  const { seccompConfig, bwrapPath, socatPath, networkDisabled } = opts ?? {}
  const errors: string[] = []
  const warnings: string[] = []

  // An explicit override is a directive, not a hint — if it doesn't exist,
  // surface that rather than silently falling back to PATH.
  if (bwrapPath) {
    if (!isExecutable(bwrapPath))
      errors.push(`bubblewrap (bwrap) not executable at ${bwrapPath}`)
  } else if (whichSync('bwrap') === null) {
    errors.push('bubblewrap (bwrap) not installed')
  }

  if (!networkDisabled) {
    if (socatPath) {
      if (!isExecutable(socatPath))
        errors.push(`socat not executable at ${socatPath}`)
    } else if (whichSync('socat') === null) {
      errors.push('socat not installed')
    }
  }

  if (!seccompConfig?.argv0) {
    if (seccompConfig?.applyPath) {
      if (!isExecutable(seccompConfig.applyPath)) {
        errors.push(
          `apply-seccomp binary not executable at ${seccompConfig.applyPath}`,
        )
      }
    } else if (getApplySeccompBinaryPath() === null) {
      // Fail closed in secure mode: silently running without the AF_UNIX
      // block would let a workload that believes it is sandboxed escape
      // via Unix sockets. The weaker-nested-sandbox opt-in is the explicit
      // way to run without the seccomp filter.
      if (opts?.enableWeakerNestedSandbox) {
        warnings.push(
          'seccomp not available - unix socket access not restricted',
        )
      } else {
        errors.push(MISSING_APPLY_SECCOMP_MESSAGE)
      }
    }
  }

  // Secure mode mounts a private /proc (--proc /proc). In unprivileged
  // containers that EPERMs, and every sandboxed command then fails with an
  // opaque "bwrap: Can't mount proc on /newroot/proc". Probe once and point
  // at the fix instead. Only when bwrap is actually present.
  if (
    !opts?.enableWeakerNestedSandbox &&
    errors.length === 0 &&
    !canMountPrivateProc(bwrapPath)
  ) {
    errors.push(
      'bubblewrap cannot mount a private /proc, which is expected in ' +
        "unprivileged containers (e.g. Docker's default). Set " +
        '"enableWeakerNestedSandbox": true in the sandbox config to run here ' +
        '(note: this weakens isolation), or grant the container the required ' +
        'namespace privileges.',
    )
  }

  return { warnings, errors }
}

/**
 * Initialize the Linux network bridge for sandbox networking
 *
 * ARCHITECTURE NOTE:
 * Linux network sandboxing uses bwrap --unshare-net which creates a completely isolated
 * network namespace with NO network access. To enable network access, we:
 *
 * 1. Host side: Run socat bridges that listen on Unix sockets and forward to host proxy servers
 *    - HTTP bridge: Unix socket -> host HTTP proxy (for HTTP/HTTPS traffic)
 *    - SOCKS bridge: Unix socket -> host SOCKS5 proxy (for SSH/git traffic)
 *
 * 2. Sandbox side: Bind the Unix sockets into the isolated namespace and run socat listeners
 *    - HTTP listener on port 3128 -> HTTP Unix socket -> host HTTP proxy
 *    - SOCKS listener on port 1080 -> SOCKS Unix socket -> host SOCKS5 proxy
 *
 * 3. Configure environment:
 *    - HTTP_PROXY=http://localhost:3128 for HTTP/HTTPS tools
 *    - GIT_SSH_COMMAND with socat for SSH through SOCKS5
 *
 * LIMITATION: Unlike macOS sandbox which can enforce domain-based allowlists at the kernel level,
 * Linux's --unshare-net provides only all-or-nothing network isolation. Domain filtering happens
 * at the host proxy level, not the sandbox boundary. This means network restrictions on Linux
 * depend on the proxy's filtering capabilities.
 *
 * DEPENDENCIES: Requires bwrap (bubblewrap) and socat
 */
function escapeSocatAddr(addr: string): string {
  return addr.replace(/([\\,:])/g, '\\$1')
}

function cleanupFailedBridge(
  procs: Array<ChildProcess | undefined>,
  paths: string[],
  bridgeDir?: string,
): void {
  for (const proc of procs) {
    if (proc?.pid && proc.exitCode === null && proc.signalCode === null) {
      try {
        process.kill(proc.pid, 'SIGTERM')
      } catch {
        // Ignore
      }
    }
  }
  if (bridgeDir) {
    try {
      fs.rmSync(bridgeDir, { recursive: true, force: true })
    } catch {
      // Ignore
    }
    return
  }
  for (const p of paths) {
    try {
      fs.rmSync(p, { force: true })
    } catch {
      // Ignore
    }
  }
}

export async function initializeLinuxNetworkBridge(
  httpProxyPort: number,
  socksProxyPort: number,
  socatPath?: string,
  relays: readonly LoopbackListener[] = [],
): Promise<LinuxNetworkBridgeContext> {
  const socat = socatPath ?? 'socat'
  const socketId = randomBytes(8).toString('hex')
  // Create bridge sockets inside a private 0700 directory with perm=0600 so
  // other local users on multi-user systems cannot connect to the host proxy.
  const bridgeDir = fs.mkdtempSync(join(tmpdir(), 'claude-bridge-'))
  const httpSocketPath = join(bridgeDir, `claude-http-${socketId}.sock`)
  // Only allocated when ports differ; in the mux case the SOCKS side
  // reuses httpSocketPath.
  const socksSocketPath = join(bridgeDir, `claude-socks-${socketId}.sock`)

  // Start HTTP bridge
  const httpSocatArgs = [
    `UNIX-LISTEN:${escapeSocatAddr(httpSocketPath)},fork,reuseaddr,perm=0600`,
    `TCP:localhost:${httpProxyPort},nodelay,keepalive,keepidle=10,keepintvl=5,keepcnt=3`,
  ]

  logForDebugging(`Starting HTTP bridge: ${socat} ${httpSocatArgs.join(' ')}`)

  const httpBridgeProcess = spawn(socat, httpSocatArgs, {
    stdio: 'ignore',
  })

  // Add error and exit handlers to monitor bridge health. These must be
  // registered before the !pid check: when spawn fails (e.g. socat is
  // missing or not executable), the ChildProcess emits an asynchronous
  // 'error' event, and throwing first would leave that event without a
  // listener — surfacing as an uncaughtException instead of the rejection
  // below.
  httpBridgeProcess.on('error', err => {
    logForDebugging(`HTTP bridge process error: ${err}`, { level: 'error' })
  })
  httpBridgeProcess.on('exit', (code, signal) => {
    logForDebugging(
      `HTTP bridge process exited with code ${code}, signal ${signal}`,
      { level: code === 0 ? 'info' : 'error' },
    )
  })

  if (!httpBridgeProcess.pid) {
    cleanupFailedBridge([httpBridgeProcess], [httpSocketPath], bridgeDir)
    throw new Error('Failed to start HTTP bridge process')
  }

  // SOCKS bridge: when the host serves both protocols on one port (the mux),
  // a second socat to the same TCP target is redundant — reuse the HTTP
  // bridge's process and socket path. Downstream consumers
  // (LinuxNetworkBridgeContext, in-sandbox socat, cleanup) treat duplicate
  // refs idempotently. A separate bridge is only spawned when the ports
  // differ (external proxy override).
  let socksBridgeProcess: ChildProcess
  let socksSockPath: string
  if (socksProxyPort === httpProxyPort) {
    socksBridgeProcess = httpBridgeProcess
    socksSockPath = httpSocketPath
  } else {
    socksSockPath = socksSocketPath
    const socksSocatArgs = [
      `UNIX-LISTEN:${escapeSocatAddr(socksSocketPath)},fork,reuseaddr,perm=0600`,
      `TCP:localhost:${socksProxyPort},nodelay,keepalive,keepidle=10,keepintvl=5,keepcnt=3`,
    ]

    logForDebugging(
      `Starting SOCKS bridge: ${socat} ${socksSocatArgs.join(' ')}`,
    )

    socksBridgeProcess = spawn(socat, socksSocatArgs, {
      stdio: 'ignore',
    })

    // Add error and exit handlers to monitor bridge health — registered
    // before the !pid check for the same reason as the HTTP bridge above.
    socksBridgeProcess.on('error', err => {
      logForDebugging(`SOCKS bridge process error: ${err}`, { level: 'error' })
    })
    socksBridgeProcess.on('exit', (code, signal) => {
      logForDebugging(
        `SOCKS bridge process exited with code ${code}, signal ${signal}`,
        { level: code === 0 ? 'info' : 'error' },
      )
    })

    if (!socksBridgeProcess.pid) {
      cleanupFailedBridge(
        [httpBridgeProcess, socksBridgeProcess],
        [httpSocketPath, socksSockPath],
        bridgeDir,
      )
      throw new Error('Failed to start SOCKS bridge process')
    }
  }

  // Loopback relays: hand the sandbox netns the host's loopback listeners on
  // the same port numbers, so apps that dial localhost reach their backends.
  const loopbackRelays: LoopbackRelay[] = []
  for (const relay of relays) {
    const socketPath = join(bridgeDir, `loop-${relay.port}-${socketId}.sock`)
    const target = relay.v6Only
      ? `TCP:[::1]:${relay.port}`
      : `TCP:127.0.0.1:${relay.port}`
    const args = [
      `UNIX-LISTEN:${escapeSocatAddr(socketPath)},fork,reuseaddr,perm=0600`,
      `${target},nodelay`,
    ]
    logForDebugging(
      `Starting loopback relay ${relay.port}: ${socat} ${args.join(' ')}`,
    )
    const proc = spawn(socat, args, { stdio: 'ignore' })
    proc.on('error', err => {
      logForDebugging(`Loopback relay ${relay.port} error: ${err}`, {
        level: 'error',
      })
    })
    if (!proc.pid) {
      cleanupFailedBridge(
        [
          httpBridgeProcess,
          socksBridgeProcess,
          ...loopbackRelays.map(r => r.process),
        ],
        [httpSocketPath, socksSockPath],
        bridgeDir,
      )
      throw new Error(`Failed to start loopback relay for port ${relay.port}`)
    }
    loopbackRelays.push({ port: relay.port, socketPath, process: proc })
  }

  // Wait for both sockets and all loopback relays to be ready
  const maxAttempts = 5
  const isProcDead = (p: ChildProcess): boolean =>
    !p.pid || p.exitCode !== null || p.signalCode !== null
  for (let i = 0; i < maxAttempts; i++) {
    const httpDead = isProcDead(httpBridgeProcess)
    const socksDead = isProcDead(socksBridgeProcess)
    const relayDead = loopbackRelays.some(relay => isProcDead(relay.process))
    if (httpDead || socksDead || relayDead) {
      cleanupFailedBridge(
        [
          httpBridgeProcess,
          socksBridgeProcess,
          ...loopbackRelays.map(r => r.process),
        ],
        [
          httpSocketPath,
          socksSockPath,
          ...loopbackRelays.map(r => r.socketPath),
        ],
        bridgeDir,
      )
      throw new Error('Linux bridge process died unexpectedly')
    }

    try {
      // fs already imported
      if (
        fs.existsSync(httpSocketPath) &&
        fs.existsSync(socksSockPath) &&
        loopbackRelays.every(relay => fs.existsSync(relay.socketPath))
      ) {
        logForDebugging(`Linux bridges ready after ${i + 1} attempts`)
        break
      }
    } catch (err) {
      logForDebugging(`Error checking sockets (attempt ${i + 1}): ${err}`, {
        level: 'error',
      })
    }

    if (i === maxAttempts - 1) {
      cleanupFailedBridge(
        [
          httpBridgeProcess,
          socksBridgeProcess,
          ...loopbackRelays.map(r => r.process),
        ],
        [
          httpSocketPath,
          socksSockPath,
          ...loopbackRelays.map(r => r.socketPath),
        ],
        bridgeDir,
      )
      throw new Error(
        `Failed to create bridge sockets after ${maxAttempts} attempts`,
      )
    }

    await new Promise(resolve => setTimeout(resolve, (i + 1) * 100))
  }

  return {
    bridgeDir,
    httpSocketPath,
    socksSocketPath: socksSockPath,
    httpBridgeProcess,
    socksBridgeProcess,
    httpProxyPort,
    socksProxyPort,
    loopbackRelays,
  }
}

/**
 * Resolve how to invoke apply-seccomp: either a standalone binary path, or a
 * multicall-binary prefix that dispatches on the ARGV0 env var.
 *
 * Returns a shell-ready string ending in a trailing space — callers append
 * quote([shell, '-c', cmd]). Returns undefined when seccomp is
 * unavailable (no argv0, no binary found).
 *
 * When argv0 is set, applyPath is used verbatim (no existence check); the
 * caller is responsible for ensuring it resolves inside the bwrap namespace.
 */
function resolveApplySeccompPrefix(
  applyPath: string | undefined,
  argv0: string | undefined,
): { prefix: string; binaryPath?: string } | undefined {
  if (argv0) {
    if (!applyPath) {
      throw new Error('seccompConfig.argv0 requires seccompConfig.applyPath')
    }
    return {
      prefix: `ARGV0=${quote([argv0])} ${quote([applyPath])} `,
      binaryPath: fs.existsSync(applyPath) ? applyPath : undefined,
    }
  }
  if (applyPath) {
    // Explicit override must fail closed rather than falling back to
    // user-writable global npm paths or disabling seccomp silently.
    if (!isExecutable(applyPath)) {
      throw new Error(
        `seccompConfig.applyPath is not an executable file: ${applyPath}`,
      )
    }
    return { prefix: `${quote([applyPath])} `, binaryPath: applyPath }
  }
  const binary = getApplySeccompBinaryPath()
  return binary
    ? { prefix: `${quote([binary])} `, binaryPath: binary }
    : undefined
}

/**
 * Build the command that runs inside the sandbox.
 * Sets up HTTP proxy on port 3128 and SOCKS proxy on port 1080
 */
function buildSandboxCommand(
  httpSocketPath: string,
  socksSocketPath: string,
  userCommand: string,
  applySeccompPrefix: string | undefined,
  shell?: string,
  socatPath?: string,
  loopbackSockets: ReadonlyArray<LoopbackRelaySpec> = [],
): string {
  const shellPath = shell || 'bash'
  const quotedShell = quote([shellPath])
  // Host filesystem is bind-mounted into the sandbox, so an explicit
  // socatPath resolves to the same binary inside bwrap.
  const socat = quote([socatPath ?? 'socat'])
  const httpConnectArg = quote([
    `UNIX-CONNECT:${escapeSocatAddr(httpSocketPath)}`,
  ])
  const socksConnectArg = quote([
    `UNIX-CONNECT:${escapeSocatAddr(socksSocketPath)}`,
  ])
  const socatCommands = [
    `${socat} TCP-LISTEN:3128,fork,reuseaddr,nodelay ${httpConnectArg} >/dev/null 2>&1 & _srt_p1=$!`,
    `${socat} TCP-LISTEN:1080,fork,reuseaddr,nodelay ${socksConnectArg} >/dev/null 2>&1 & _srt_p2=$!`,
  ]
  // Loopback relays take the next pid slots so the EXIT trap kills them too.
  const relayPids = loopbackSockets.map((relay, index) => {
    const pidVar = `_srt_p${index + 3}`
    socatCommands.push(
      `${socat} TCP-LISTEN:${relay.port},fork,reuseaddr,nodelay ${quote([`UNIX-CONNECT:${escapeSocatAddr(relay.socketPath)}`])} >/dev/null 2>&1 & ${pidVar}=$!`,
    )
    return `$${pidVar}`
  })
  // Capture PIDs instead of non-portable job specs (%1/%2 fails in POSIX sh/dash).
  // Save and re-exit with the command's status so zsh EXIT traps preserve exit codes.
  socatCommands.push(
    `trap 'rc=$?; kill ${['$_srt_p1', '$_srt_p2', ...relayPids].join(' ')} 2>/dev/null; exit $rc' EXIT`,
  )

  // apply-seccomp runs after socat so socat can still create Unix sockets.
  // Returned directly as the script for the outer `shell -c` (no extra shell).
  if (applySeccompPrefix) {
    const applySeccompCmd =
      applySeccompPrefix + quote([shellPath, '-c', userCommand])
    return [...socatCommands, applySeccompCmd].join('\n')
  }
  // Run userCommand in a child shell rather than `eval` so `trap - EXIT` in
  // the workload cannot clobber socat cleanup.
  return [...socatCommands, `${quotedShell} -c ${quote([userCommand])}`].join(
    '\n',
  )
}

/**
 * bwrap cannot create a file bind mount point over a destination that is
 * itself a symlink — `--ro-bind /dev/null <symlink>` fails with "Can't create
 * file at <path>" and the whole command refuses to start. File read-deny
 * binds therefore target the symlink's resolved target instead: reads
 * through the symlink resolve to that target inside the mount namespace, so
 * the denied content stays covered. This matters for credential dotfiles
 * (~/.netrc, ~/.npmrc, …) that are commonly symlinks into a dotfile
 * manager's directory. Directory denies (`--tmpfs`) are left on the original
 * path: bwrap accepts those, and rewriting them would break allowRead
 * carve-outs expressed against the symlink path (e.g. /bin on usr-merged
 * systems).
 */
function isSymlink(p: string): boolean {
  try {
    return fs.lstatSync(p).isSymbolicLink()
  } catch {
    return false
  }
}

function resolveDenyDest(normalizedPath: string): string {
  return resolveSymlinkedDenyPath(normalizedPath) ?? normalizedPath
}

/**
 * Mount a tmpfs over a read-denied directory, then restore the allowRead
 * paths and the allowed write paths the tmpfs just wiped. Used by the
 * denyRead loop in generateFilesystemArgs and again when a late denyWrite
 * ro-bind re-exposes a read-denied directory and the tmpfs must be
 * re-applied on top.
 *
 * Order matters: bwrap applies binds in order, so the write re-binds are
 * emitted AFTER the allowRead re-binds. An allowRead path can be an
 * ancestor of an allowed-write path (e.g. allowRead: [~/src],
 * allowWrite: [~/src/repo]); emitting the ancestor's ro-bind last would
 * silently cover the descendant's rw bind and leave the write path —
 * often the cwd — read-only again.
 */
function pushReadDenyDirMounts(
  args: string[],
  normalizedPath: string,
  allowedWritePaths: string[],
  readAllowPaths: string[],
): void {
  const denySep = normalizedPath === '/' ? '/' : normalizedPath + '/'
  args.push('--tmpfs', normalizedPath)

  // Re-allow specific paths within the denied directory (allowRead overrides denyRead).
  // After mounting tmpfs over the denied dir, bind back the allowed subdirectories
  // so they are readable again.
  for (const allowPath of readAllowPaths) {
    if (allowPath.startsWith(denySep) || allowPath === normalizedPath) {
      if (!fs.existsSync(allowPath)) {
        logForDebugging(
          `[Sandbox Linux] Skipping non-existent read allow path: ${allowPath}`,
        )
        continue
      }
      // Skip only if a write path below will be re-bound AND covers
      // allowPath. A write path that's an ancestor of the deny dir isn't
      // re-bound (it wasn't wiped), so allowPath under it still needs
      // its own ro-bind here.
      if (
        allowedWritePaths.some(
          w => w.startsWith(denySep) && isAtOrUnder(allowPath, w),
        )
      ) {
        continue
      }
      // Bind the allowed path back over the tmpfs so it's readable
      args.push('--ro-bind', allowPath, allowPath)
      logForDebugging(
        `[Sandbox Linux] Re-allowed read access within denied region: ${allowPath}`,
      )
    }
  }

  // tmpfs wiped any earlier write binds strictly under this path — restore them.
  // Exact-match writePath === normalizedPath is intentionally NOT restored,
  // because denyRead must win over allowWrite on the same directory.
  for (const writePath of allowedWritePaths) {
    if (writePath.startsWith(denySep)) {
      args.push('--bind', writePath, writePath)
      logForDebugging(
        `[Sandbox Linux] Re-bound write path wiped by denyRead tmpfs: ${writePath}`,
      )
    }
  }
}

/**
 * Mutable state shared by the three phases of generateFilesystemArgs:
 * collectWriteAndDenyWriteArgs -> applyReadDenyAndMaskArgs ->
 * layerDenyWriteAndRestackArgs. Each phase reads what the earlier phases
 * produced and appends to args in emission order.
 */
interface FilesystemArgsState {
  /** bwrap filesystem arguments, in emission order. */
  args: string[]
  /** Normalized allowOnly paths that got an rw bind. */
  allowedWritePaths: string[]
  /** Normalized allowWithinDeny paths (read-allowed inside denyRead). */
  readAllowPaths: string[]
  /**
   * denyWithinAllow binds as [--ro-bind, source, dest] triples. Buffered and
   * emitted after denyRead processing so that a denyRead tmpfs over an
   * ancestor directory doesn't wipe them out.
   */
  denyWriteArgs: string[]
  /**
   * denyWrite dest -> the pre-resolution deny path it came from. denyWrite
   * dests are canonicalized through symlinks but the denyRead tmpfs dirs and
   * the write binds they are later compared against are not, so a dest
   * reached via a symlink no longer matches them by string prefix. Both
   * spellings name the same inode once bwrap resolves them, so the
   * comparisons test both.
   */
  denyWriteRawDests: Map<string, string>
  /**
   * Map of dest -> source (/dev/null for read-deny, the sentinel fake for
   * credential mask). Used to filter denyWriteArgs so that --ro-bind <host>
   * <host> doesn't undo the mask, and to re-apply the correct source if a
   * denyWrite ancestor bind re-exposes the dest.
   */
  maskedFiles: Map<string, string>
  /**
   * Directories masked by --tmpfs, in emission (shallow-first) order. Used
   * to filter denyWriteArgs the same way: a dir in both deny lists must not
   * get its host contents re-bound on top of its own tmpfs.
   */
  tmpfsDirs: string[]
  /** Symlink alias map built during applyReadDenyAndMaskArgs for restacking. */
  tmpfsAliases: Map<string, string[]>
  /** True when getEmptyReadOnlyDir() was used, so we --ro-bind it over itself. */
  usedEmptyReadOnlyDir: boolean
}

/** Default directory traversal depth when scanning below cwd for `.git` directories. */
const DEFAULT_MANDATORY_DENY_SEARCH_DEPTH = 3

/** Directories skipped during nested `.git` scans for performance. */
const GIT_SCAN_SKIP_DIRS = new Set([
  'node_modules',
  '.cache',
  '.venv',
  'venv',
  '__pycache__',
  'target',
])

const GIT_SKIP_SCAN_ROOTS = new Set(['/', '/tmp', '/var/tmp', '/private/tmp'])

function readGitPointerDir(dotGitFile: string): string | undefined {
  try {
    const content = fs.readFileSync(dotGitFile, 'utf8')
    const m = /^gitdir:\s*(.+)$/m.exec(content)
    const raw = m?.[1]?.trim()
    if (!raw) return undefined
    return path.resolve(path.dirname(dotGitFile), raw)
  } catch {
    return undefined
  }
}

/**
 * Built-in Linux mandatory write-deny paths for `.git/hooks`, `.git/config`,
 * worktree/submodule `.git` pointer files (plus their resolved `gitdir:` and
 * `commondir` targets), and `.git/modules/**` / `.git/worktrees/**`.
 *
 * Scans downward from `cwd` and user `extraRoots` up to `maxDepth`, and also
 * walks upward from each root to protect enclosing parent (monorepo) `.git`
 * directories. Leaves absent `.git` directories unmounted so `git init` works.
 */
export function linuxGetGitMandatoryDenyPaths(
  allowGitConfig = false,
  maxDepth = DEFAULT_MANDATORY_DENY_SEARCH_DEPTH,
  cwd = process.cwd(),
  extraRoots: readonly string[] = [],
): string[] {
  const denyPaths: string[] = []
  const seen = new Set<string>()
  const visitedGitDirs = new Set<string>()
  const addPath = (p: string): void => {
    if (!seen.has(p)) {
      seen.add(p)
      denyPaths.push(p)
    }
  }
  const addGitDir = (dotGitPath: string): void => {
    const resolved = path.resolve(dotGitPath)
    if (visitedGitDirs.has(resolved)) return
    visitedGitDirs.add(resolved)

    addPath(path.join(resolved, 'hooks'))
    if (!allowGitConfig) {
      addPath(path.join(resolved, 'config'))
      addPath(path.join(resolved, 'config.worktree'))
    }

    // Protect worktree gitdirs under `.git/worktrees/*`
    const worktreesDir = path.join(resolved, 'worktrees')
    try {
      for (const entry of fs.readdirSync(worktreesDir, {
        withFileTypes: true,
      })) {
        if (!entry.isDirectory() || entry.isSymbolicLink()) continue
        const wtDir = path.join(worktreesDir, entry.name)
        addPath(path.join(wtDir, 'hooks'))
        if (!allowGitConfig) {
          addPath(path.join(wtDir, 'config'))
          addPath(path.join(wtDir, 'config.worktree'))
        }
      }
    } catch {
      // No worktrees dir
    }

    // Protect submodule gitdirs under `.git/modules/**`
    const modulesDir = path.join(resolved, 'modules')
    if (fs.existsSync(modulesDir)) {
      const modStack: Array<{ dir: string; depth: number }> = [
        { dir: modulesDir, depth: 0 },
      ]
      const modMaxDepth = maxDepth + 2
      while (modStack.length > 0) {
        const cur = modStack.pop()!
        if (
          fs.existsSync(path.join(cur.dir, 'HEAD')) ||
          fs.existsSync(path.join(cur.dir, 'hooks')) ||
          fs.existsSync(path.join(cur.dir, 'config'))
        ) {
          addPath(path.join(cur.dir, 'hooks'))
          if (!allowGitConfig) addPath(path.join(cur.dir, 'config'))
        }
        if (cur.depth >= modMaxDepth) continue
        try {
          for (const entry of fs.readdirSync(cur.dir, {
            withFileTypes: true,
          })) {
            if (!entry.isDirectory() || entry.isSymbolicLink()) continue
            if (
              entry.name === 'objects' ||
              entry.name === 'logs' ||
              entry.name === 'refs'
            ) {
              continue
            }
            modStack.push({
              dir: path.join(cur.dir, entry.name),
              depth: cur.depth + 1,
            })
          }
        } catch {
          // Unreadable dir
        }
      }
    }
  }

  const inspectDotGit = (dir: string): void => {
    const dotGit = path.join(dir, '.git')
    let st: fs.Stats
    try {
      st = fs.lstatSync(dotGit)
    } catch {
      return
    }
    if (st.isDirectory()) {
      addGitDir(dotGit)
    } else if (st.isFile()) {
      // Protect the worktree/submodule `.git` pointer file itself read-only so
      // the sandbox cannot redirect `gitdir:` to an attacker-controlled dir.
      addPath(dotGit)
      const gitDir = readGitPointerDir(dotGit)
      if (gitDir) {
        addGitDir(gitDir)
        try {
          const commonRaw = fs
            .readFileSync(path.join(gitDir, 'commondir'), 'utf8')
            .trim()
          if (commonRaw) {
            addGitDir(path.resolve(gitDir, commonRaw))
          }
        } catch {
          // No commondir
        }
      }
    } else if (st.isSymbolicLink()) {
      // Symlinked `.git`: protect the symlink itself and follow it to protect
      // the target gitdir (or gitdir pointer target + commondir).
      addPath(dotGit)
      try {
        const realTarget = fs.realpathSync(dotGit)
        const targetSt = fs.statSync(realTarget)
        if (targetSt.isDirectory()) {
          addGitDir(realTarget)
        } else if (targetSt.isFile()) {
          const gitDir = readGitPointerDir(realTarget)
          if (gitDir) {
            addGitDir(gitDir)
            try {
              const commonRaw = fs
                .readFileSync(path.join(gitDir, 'commondir'), 'utf8')
                .trim()
              if (commonRaw) {
                addGitDir(path.resolve(gitDir, commonRaw))
              }
            } catch {
              // No commondir
            }
          }
        }
      } catch {
        // Broken symlink: symlink path itself is already protected above.
      }
    }
  }

  // Walk upward from cwd and each extraRoot to protect enclosing parent repos
  // (e.g. monorepos where cwd is a subdirectory under an allowed write root).
  const checkedParents = new Set<string>()
  for (const startRoot of [cwd, ...extraRoots]) {
    let cur = path.resolve(startRoot)
    while (cur && !checkedParents.has(cur)) {
      checkedParents.add(cur)
      inspectDotGit(cur)
      const parent = path.dirname(cur)
      if (parent === cur) break
      cur = parent
    }
  }

  // Walk downward from cwd and non-system extraRoots up to maxDepth.
  const scannedDirs = new Set<string>()
  const stack: Array<{ dir: string; depth: number }> = [
    { dir: path.resolve(cwd), depth: 0 },
  ]
  for (const root of extraRoots) {
    const resolved = path.resolve(root)
    if (
      resolved === path.resolve(cwd) ||
      GIT_SKIP_SCAN_ROOTS.has(resolved) ||
      resolved.startsWith('/dev/')
    ) {
      continue
    }
    try {
      if (fs.statSync(resolved).isDirectory()) {
        stack.push({ dir: resolved, depth: 0 })
      }
    } catch {
      // Skip non-existent or non-directory root
    }
  }

  while (stack.length > 0) {
    const { dir, depth } = stack.pop()!
    if (scannedDirs.has(dir)) continue
    scannedDirs.add(dir)
    inspectDotGit(dir)
    if (depth >= maxDepth) continue

    let entries: fs.Dirent[]
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true })
    } catch {
      continue
    }
    for (const entry of entries) {
      if (!entry.isDirectory() || entry.isSymbolicLink()) continue
      if (entry.name === '.git' || GIT_SCAN_SKIP_DIRS.has(entry.name)) continue
      stack.push({ dir: path.join(dir, entry.name), depth: depth + 1 })
    }
  }

  return denyPaths
}

function collectWriteAndDenyWriteArgs(
  writeConfig: FsWriteRestrictionConfig | undefined,
  state: FilesystemArgsState,
  allowGitConfig = false,
  mandatoryDenySearchDepth = DEFAULT_MANDATORY_DENY_SEARCH_DEPTH,
): void {
  const { args, allowedWritePaths, denyWriteArgs, denyWriteRawDests } = state

  if (!writeConfig) {
    args.push('--bind', '/', '/')
    return
  }

  args.push('--ro-bind', '/', '/')

  for (const pathPattern of writeConfig.allowOnly || []) {
    const normalizedPath = normalizePathForSandbox(pathPattern, {
      literal: true,
    })
    logForDebugging(
      `[Sandbox Linux] Processing write path: ${pathPattern} -> ${normalizedPath}`,
    )

    if (normalizedPath.startsWith('/dev/')) {
      logForDebugging(`[Sandbox Linux] Skipping /dev path: ${normalizedPath}`)
      continue
    }

    if (!fs.existsSync(normalizedPath)) {
      logForDebugging(
        `[Sandbox Linux] Skipping non-existent write path: ${normalizedPath}`,
      )
      continue
    }

    try {
      const resolvedPath = fs.realpathSync(normalizedPath)
      const normalizedForComparison = normalizedPath.replace(/\/+$/, '')
      if (
        resolvedPath !== normalizedForComparison &&
        isSymlinkOutsideBoundary(normalizedPath, resolvedPath)
      ) {
        logForDebugging(
          `[Sandbox Linux] Skipping symlink write path pointing outside expected location: ${pathPattern} -> ${resolvedPath}`,
        )
        continue
      }
    } catch {
      logForDebugging(
        `[Sandbox Linux] Skipping write path that could not be resolved: ${normalizedPath}`,
      )
      continue
    }

    args.push('--bind', normalizedPath, normalizedPath)
    allowedWritePaths.push(normalizedPath)
  }

  // Two dedup sets, deliberately NOT merged into one:
  // - processedDenyPaths: deny paths already handled (dedup at the top of
  //   the loop) plus symlinks already masked.
  // - mountedDenyDests: mount destinations already emitted, including
  //   firstNonExistent ancestors mounted for OTHER deny paths that never
  //   entered processedDenyPaths.
  // A single set would break the firstNonExistent === normalizedPath case
  // below: the deny path itself is added to processedDenyPaths before that
  // check, so a merged set would skip its own /dev/null mount and leave the
  // deny path unprotected.
  const processedDenyPaths = new Set<string>()
  const mountedDenyDests = new Set<string>()

  // Mask a symlink by mounting /dev/null over it, preventing the symlink
  // replacement attack. No-op when the path was already processed or already
  // mounted as a destination for another deny path.
  const mountDevNullAtSymlink = (symlink: string, rawPath: string): void => {
    if (processedDenyPaths.has(symlink) || mountedDenyDests.has(symlink)) {
      return
    }
    processedDenyPaths.add(symlink)
    mountedDenyDests.add(symlink)
    denyWriteArgs.push('--ro-bind', '/dev/null', symlink)
    denyWriteRawDests.set(symlink, rawPath)
  }

  const allDenyPaths = [
    ...(writeConfig.denyWithinAllow || []),
    ...linuxGetGitMandatoryDenyPaths(
      allowGitConfig,
      mandatoryDenySearchDepth,
      process.cwd(),
      allowedWritePaths,
    ),
  ]

  const protectSymlinkParent = (symlinkPath: string, rawPath: string): void => {
    const parentDir = path.dirname(symlinkPath)
    const parentDeeperThanAllow = allowedWritePaths
      .filter(ap => isAtOrUnder(symlinkPath, ap))
      .every(ap => isStrictlyUnder(parentDir, ap))
    if (parentDeeperThanAllow && !mountedDenyDests.has(parentDir)) {
      mountedDenyDests.add(parentDir)
      denyWriteArgs.push('--ro-bind', parentDir, parentDir)
      denyWriteRawDests.set(parentDir, rawPath)
      logForDebugging(
        `[Sandbox Linux] Mounted symlink parent ${parentDir} read-only to prevent symlink replacement at ${symlinkPath}`,
      )
    } else if (!parentDeeperThanAllow) {
      mountDevNullAtSymlink(symlinkPath, rawPath)
    }
  }

  for (const pathPattern of allDenyPaths) {
    const rawPath = normalizePathForSandbox(pathPattern, { literal: true })
    if (rawPath.startsWith('/dev/')) continue

    // Detect symlinks inside allowedWritePaths BEFORE resolveSymlinkedDenyPath
    // canonicalizes them away.
    const symlinkInRaw = findSymlinkInPath(rawPath, allowedWritePaths)

    const normalizedPath = resolveSymlinkedDenyPath(rawPath)
    if (normalizedPath === null) {
      if (symlinkInRaw) {
        mountDevNullAtSymlink(symlinkInRaw, rawPath)
      }
      logForDebugging(
        `[Sandbox Linux] Deny path could not be resolved through symlinks, failing closed: ${rawPath}`,
      )
      continue
    }
    if (normalizedPath !== rawPath) {
      logForDebugging(
        `[Sandbox Linux] Resolved symlinked deny path: ${rawPath} -> ${normalizedPath}`,
      )
    }
    if (normalizedPath.startsWith('/dev/')) continue

    if (processedDenyPaths.has(normalizedPath)) continue
    processedDenyPaths.add(normalizedPath)

    if (!fs.existsSync(normalizedPath)) {
      const fileAncestor = findFileAncestor(normalizedPath)
      if (fileAncestor !== null) {
        // Protect the existing non-directory ancestor (e.g. a git worktree's
        // `.git` file for `.git/hooks`) read-only so the sandbox cannot
        // overwrite it or unlink-and-mkdir over it.
        if (
          allowedWritePaths.some(ap => isAtOrUnder(fileAncestor, ap)) &&
          !mountedDenyDests.has(fileAncestor)
        ) {
          mountedDenyDests.add(fileAncestor)
          denyWriteArgs.push('--ro-bind', fileAncestor, fileAncestor)
          denyWriteRawDests.set(fileAncestor, rawPath)
          logForDebugging(
            `[Sandbox Linux] Mounted file ancestor read-only to protect ${normalizedPath}: ${fileAncestor}`,
          )
        } else {
          logForDebugging(
            `[Sandbox Linux] Skipping deny path with file ancestor outside allowed paths: ${normalizedPath}`,
          )
        }
        continue
      }

      let ancestorPath = path.dirname(normalizedPath)
      while (ancestorPath !== '/' && !fs.existsSync(ancestorPath)) {
        ancestorPath = path.dirname(ancestorPath)
      }

      const ancestorIsWithinAllowedPath = allowedWritePaths.some(
        allowedPath =>
          isAtOrUnder(ancestorPath, allowedPath) ||
          isStrictlyUnder(normalizedPath, allowedPath),
      )

      if (ancestorIsWithinAllowedPath) {
        const firstNonExistent = findFirstNonExistentComponent(normalizedPath)
        if (!mountedDenyDests.has(firstNonExistent)) {
          mountedDenyDests.add(firstNonExistent)

          if (firstNonExistent !== normalizedPath) {
            state.usedEmptyReadOnlyDir = true
            denyWriteArgs.push(
              '--ro-bind',
              getEmptyReadOnlyDir(),
              firstNonExistent,
            )
            denyWriteRawDests.set(firstNonExistent, rawPath)
            bwrapMountPoints.add(firstNonExistent)
            registerExitCleanupHandler()
            logForDebugging(
              `[Sandbox Linux] Mounted empty dir at ${firstNonExistent} to block creation of ${normalizedPath}`,
            )
          } else {
            denyWriteArgs.push('--ro-bind', '/dev/null', firstNonExistent)
            denyWriteRawDests.set(firstNonExistent, rawPath)
            bwrapMountPoints.add(firstNonExistent)
            registerExitCleanupHandler()
            logForDebugging(
              `[Sandbox Linux] Mounted /dev/null at ${firstNonExistent} to block creation of ${normalizedPath}`,
            )
          }
        }
      }
      if (!ancestorIsWithinAllowedPath && symlinkInRaw) {
        // Symlink target outside allowedWritePaths: protect the parent against
        // unlink-and-recreate. Inside the allow area the resolved target is
        // masked above and the parent stays writable (protecting it would
        // abort bwrap or read-only the whole area).
        protectSymlinkParent(symlinkInRaw, rawPath)
      }
      if (!ancestorIsWithinAllowedPath && !symlinkInRaw) {
        logForDebugging(
          `[Sandbox Linux] Skipping non-existent deny path not within allowed paths: ${normalizedPath}`,
        )
      }
      continue
    }

    const isWithinAllowedPath = allowedWritePaths.some(allowedPath =>
      isAtOrUnder(normalizedPath, allowedPath),
    )

    if (isWithinAllowedPath) {
      if (!mountedDenyDests.has(normalizedPath)) {
        mountedDenyDests.add(normalizedPath)
        denyWriteArgs.push('--ro-bind', normalizedPath, normalizedPath)
        denyWriteRawDests.set(normalizedPath, rawPath)
      }
    }
    if (!isWithinAllowedPath && symlinkInRaw) {
      // Symlink resolving outside allowedWritePaths: prevent unlink-and-recreate
      // bypass at rawPath.
      protectSymlinkParent(symlinkInRaw, rawPath)
    }
    if (!isWithinAllowedPath && !symlinkInRaw) {
      logForDebugging(
        `[Sandbox Linux] Skipping deny path not within allowed paths: ${normalizedPath}`,
      )
    }
  }
}

function applyReadDenyAndMaskArgs(
  readConfig: FsReadRestrictionConfig | undefined,
  maskedFileBinds: Array<{ realPath: string; fakePath: string }> | undefined,
  state: FilesystemArgsState,
): void {
  const {
    args,
    allowedWritePaths,
    readAllowPaths,
    maskedFiles,
    tmpfsDirs,
    tmpfsAliases,
  } = state
  const readDenyPaths: string[] = []

  // --tmpfs / would wipe all prior mounts (ro-bind /, write binds, deny binds).
  // Expand a root deny into its direct children so the existing per-dir tmpfs
  // + re-bind logic applies. Skip /proc and /dev: they're remounted by the
  // caller after this function returns. Skip /sys: kernel interface, tmpfs
  // over it breaks tooling and the host /sys is already read-only via ro-bind.
  const rootSkip = new Set(['proc', 'dev', 'sys'])
  // Track usr-merged root symlinks (e.g. /bin -> /usr/bin) so allowRead: ['/bin']
  // translates to /usr/bin when /usr is masked by tmpfs.
  const rootSymlinks: Array<{ link: string; target: string }> = []
  for (const p of readConfig?.denyOnly || []) {
    if (normalizePathForSandbox(p, { literal: true }) === '/') {
      for (const child of fs.readdirSync('/')) {
        if (rootSkip.has(child)) continue
        const childPath = '/' + child
        if (isSymlink(childPath)) {
          const target = resolveDenyDest(childPath)
          if (target !== childPath && target !== '/') {
            rootSymlinks.push({ link: childPath, target })
          }
          continue
        }
        readDenyPaths.push(childPath)
      }
    } else {
      readDenyPaths.push(p)
    }
  }

  // Augment readAllowPaths with resolved targets of top-level root symlinks
  // (e.g. allowRead: ['/bin'] -> also allow '/usr/bin' on usr-merged systems).
  if (rootSymlinks.length > 0 && readAllowPaths.length > 0) {
    const extraAllow: string[] = []
    for (const allowPath of readAllowPaths) {
      for (const { link, target } of rootSymlinks) {
        if (isAtOrUnder(allowPath, link)) {
          extraAllow.push(target + allowPath.slice(link.length))
        }
      }
    }
    for (const extra of extraAllow) {
      if (!readAllowPaths.includes(extra)) {
        readAllowPaths.push(extra)
      }
    }
  }

  if (readConfig && fs.existsSync('/etc/ssh/ssh_config.d')) {
    readDenyPaths.push('/etc/ssh/ssh_config.d')
  }

  // Precompute resolveDenyDest once per path instead of O(N log N) inside sort.
  const normalizedRaw = readDenyPaths.map(p =>
    normalizePathForSandbox(p, { literal: true }),
  )
  const resolvedDestMap = new Map<string, string>()
  const getResolvedDest = (p: string): string => {
    let dest = resolvedDestMap.get(p)
    if (dest === undefined) {
      dest = resolveDenyDest(p)
      resolvedDestMap.set(p, dest)
    }
    return dest
  }
  const normalizedDenyPaths = normalizedRaw.sort(
    (a, b) =>
      getResolvedDest(a).split('/').length -
      getResolvedDest(b).split('/').length,
  )

  for (const denyPath of normalizedDenyPaths) {
    const target = getResolvedDest(denyPath)
    if (target === denyPath || target === '/') continue
    tmpfsAliases.set(target, [...(tmpfsAliases.get(target) ?? []), denyPath])
  }
  const throughAliases = (dir: string, paths: string[]): string[] =>
    expandTmpfsAliases(tmpfsAliases, dir, paths)

  for (const normalizedPath of normalizedDenyPaths) {
    if (!fs.existsSync(normalizedPath)) {
      logForDebugging(
        `[Sandbox Linux] Skipping non-existent read deny path: ${normalizedPath}`,
      )
      continue
    }

    const readDenyStat = fs.statSync(normalizedPath)
    if (readDenyStat.isDirectory()) {
      const resolvedDir = getResolvedDest(normalizedPath)
      const denyDir = resolvedDir === '/' ? normalizedPath : resolvedDir
      if (tmpfsDirs.includes(denyDir)) {
        logForDebugging(
          `[Sandbox Linux] Skipping read deny already masked at ${denyDir}: ${normalizedPath}`,
        )
        continue
      }
      tmpfsDirs.push(denyDir)
      pushReadDenyDirMounts(
        args,
        denyDir,
        throughAliases(denyDir, allowedWritePaths),
        throughAliases(denyDir, readAllowPaths),
      )
    } else {
      if (readAllowPaths.includes(normalizedPath)) {
        logForDebugging(
          `[Sandbox Linux] Skipping read deny for re-allowed path: ${normalizedPath}`,
        )
        continue
      }
      const denyDest = getResolvedDest(normalizedPath)
      args.push('--ro-bind', '/dev/null', denyDest)
      maskedFiles.set(denyDest, '/dev/null')
      maskedFiles.set(normalizedPath, '/dev/null')
    }
  }

  for (const { realPath, fakePath } of maskedFileBinds ?? []) {
    const dest = getResolvedDest(realPath)
    args.push('--ro-bind', fakePath, dest)
    maskedFiles.set(dest, fakePath)
    maskedFiles.set(realPath, fakePath)
  }
}

function layerDenyWriteAndRestackArgs(state: FilesystemArgsState): void {
  const {
    args,
    allowedWritePaths,
    readAllowPaths,
    denyWriteArgs,
    denyWriteRawDests,
    maskedFiles,
    tmpfsDirs,
    tmpfsAliases,
  } = state

  const throughAliases = (dir: string, paths: string[]): string[] =>
    expandTmpfsAliases(tmpfsAliases, dir, paths)

  const isHiddenByTmpfs = (dest: string): boolean =>
    tmpfsDirs.some(tmpfsDir => {
      if (!isAtOrUnder(dest, tmpfsDir)) return false
      const reExposedByWriteBind = allowedWritePaths.some(
        writePath =>
          isAtOrUnder(writePath, tmpfsDir) && isAtOrUnder(dest, writePath),
      )
      return !reExposedByWriteBind
    })

  const emittedDenyWriteDests: string[] = []
  for (let i = 0; i < denyWriteArgs.length; i += 3) {
    const dest = denyWriteArgs[i + 2]!
    const rawDest = denyWriteRawDests.get(dest) ?? dest
    if (maskedFiles.has(dest) || maskedFiles.has(rawDest)) continue
    if (isHiddenByTmpfs(dest) || isHiddenByTmpfs(rawDest)) {
      logForDebugging(
        `[Sandbox Linux] Skipping denyWrite bind already hidden by denyRead tmpfs: ${dest}`,
      )
      continue
    }
    args.push(denyWriteArgs[i]!, denyWriteArgs[i + 1]!, dest)
    emittedDenyWriteDests.push(dest)
    if (rawDest !== dest) emittedDenyWriteDests.push(rawDest)
  }

  for (const tmpfsDir of tmpfsDirs) {
    if (emittedDenyWriteDests.some(dest => isStrictlyUnder(tmpfsDir, dest))) {
      logForDebugging(
        `[Sandbox Linux] Re-applying denyRead tmpfs re-exposed by denyWrite bind: ${tmpfsDir}`,
      )
      // Do not re-emit write binds underneath a write-denied ancestor.
      pushReadDenyDirMounts(
        args,
        tmpfsDir,
        [],
        throughAliases(tmpfsDir, readAllowPaths),
      )
    }
  }
  for (const [maskedFile, source] of maskedFiles) {
    if (emittedDenyWriteDests.some(dest => isStrictlyUnder(maskedFile, dest))) {
      if (resolveDenyDest(maskedFile) !== maskedFile) continue
      // Skip files already hidden inside a read-denied tmpfs (unless
      // re-exposed by an allowRead entry) so we don't leak ghost filenames.
      const hiddenByReadDeny = tmpfsDirs.some(
        tmpfsDir =>
          isAtOrUnder(maskedFile, tmpfsDir) &&
          !throughAliases(tmpfsDir, readAllowPaths).some(a =>
            isAtOrUnder(maskedFile, a),
          ),
      )
      if (hiddenByReadDeny) continue
      logForDebugging(
        `[Sandbox Linux] Re-applying file mask re-exposed by denyWrite bind: ${maskedFile}`,
      )
      args.push('--ro-bind', source, maskedFile)
    }
  }
}

/**
 * Generate filesystem bind mount arguments for bwrap
 */
function generateFilesystemArgs(
  readConfigIn: FsReadRestrictionConfig | undefined,
  writeConfigIn: FsWriteRestrictionConfig | undefined,
  maskedFileBinds: Array<{ realPath: string; fakePath: string }> | undefined,
  maskedFileStoreDir: string | undefined,
  allowGitConfig = false,
  mandatoryDenySearchDepth = DEFAULT_MANDATORY_DENY_SEARCH_DEPTH,
): string[] {
  const readConfig = readNamesOf(readConfigIn)
  const writeConfig = writeNamesOf(writeConfigIn)
  const state: FilesystemArgsState = {
    args: [],
    allowedWritePaths: [],
    readAllowPaths: (readConfig?.allowWithinDeny || []).map(p =>
      normalizePathForSandbox(p, { literal: true }),
    ),
    denyWriteArgs: [],
    denyWriteRawDests: new Map(),
    maskedFiles: new Map(),
    tmpfsDirs: [],
    tmpfsAliases: new Map(),
    usedEmptyReadOnlyDir: false,
  }

  collectWriteAndDenyWriteArgs(
    writeConfig,
    state,
    allowGitConfig,
    mandatoryDenySearchDepth,
  )
  applyReadDenyAndMaskArgs(readConfig, maskedFileBinds, state)
  layerDenyWriteAndRestackArgs(state)

  // INVARIANT: the fake-file store directory and shared empty read-only dir
  // must never be writable from inside the sandbox. Emit last so they overlay
  // any earlier --bind covering them (e.g. allowWrite: ['/tmp']).
  if (maskedFileStoreDir !== undefined) {
    state.args.push('--ro-bind', maskedFileStoreDir, maskedFileStoreDir)
  }
  if (state.usedEmptyReadOnlyDir && emptyReadOnlyDir !== undefined) {
    state.args.push('--ro-bind', emptyReadOnlyDir, emptyReadOnlyDir)
  }

  return state.args
}

/**
 * Resolve explicit `/dev/...` device paths and globs into deduplicated,
 * normalized, existing `/dev/...` device paths. Rejects `..` traversal and
 * non-`/dev/...` targets even if called directly outside schema validation.
 */
export function resolveAllowedDevicePaths(
  allowDevices?: readonly string[],
): string[] {
  if (!allowDevices || allowDevices.length === 0) return []
  const resolved: string[] = []
  const seen = new Set<string>()

  const pushDevice = (devicePath: string) => {
    if (devicePath.split('/').includes('..')) {
      logForDebugging(
        `[Sandbox Linux] Ignoring unsafe device path with traversal: ${devicePath}`,
      )
      return
    }
    const clean = path.posix.normalize(devicePath).replace(/\/+$/, '')
    if (!clean.startsWith('/dev/') || clean === '/dev') return
    if (seen.has(clean)) return
    seen.add(clean)
    resolved.push(clean)
  }

  for (const pattern of allowDevices) {
    if (pattern.split('/').includes('..')) {
      logForDebugging(
        `[Sandbox Linux] Ignoring unsafe device pattern with traversal: ${pattern}`,
      )
      continue
    }
    if (containsGlobChars(pattern)) {
      const matches = expandGlobPattern(pattern)
      if (matches.length === 0) {
        logForDebugging(
          `[Sandbox Linux] No /dev devices matched pattern: ${pattern}`,
        )
        continue
      }
      for (const match of matches) {
        pushDevice(match)
      }
    } else {
      const clean = path.posix.normalize(pattern).replace(/\/+$/, '')
      if (!clean.startsWith('/dev/') || clean === '/dev') continue
      if (!fs.existsSync(clean)) {
        logForDebugging(
          `[Sandbox Linux] Skipping non-existent device path: ${clean}`,
        )
        continue
      }
      pushDevice(clean)
    }
  }

  return resolved
}

/**
 * Expand explicit `/dev/...` device paths and globs into `bwrap --dev-bind` args.
 * Missing devices or unmatched globs are skipped with a debug log so optional
 * hardware (e.g. an unplugged webcam) never prevents the sandbox from starting.
 */
export function generateDevBindArgs(
  allowDevices?: readonly string[],
): string[] {
  return resolveAllowedDevicePaths(allowDevices).flatMap(clean => [
    '--dev-bind',
    clean,
    clean,
  ])
}

/** Turn "KEY=value" env strings into bwrap --setenv argument triples. */
function toSetenvArgs(envVars: readonly string[]): string[] {
  return envVars.flatMap(envVar => {
    const firstEq = envVar.indexOf('=')
    return ['--setenv', envVar.slice(0, firstEq), envVar.slice(firstEq + 1)]
  })
}

/**
 * Wrap a command with sandbox restrictions on Linux
 *
 * UNIX SOCKET BLOCKING (APPLY-SECCOMP):
 * This implementation uses a custom apply-seccomp binary to block Unix domain socket
 * creation for user commands while allowing network infrastructure:
 *
 * Stage 1: Outer bwrap - Network and filesystem isolation (NO seccomp)
 *   - Bubblewrap starts with isolated network namespace (--unshare-net)
 *   - Bubblewrap applies PID namespace isolation (--unshare-pid and --proc)
 *   - Filesystem restrictions are applied (read-only mounts, bind mounts, etc.)
 *   - Socat processes start and connect to Unix socket bridges (can use socket(AF_UNIX, ...))
 *
 * Stage 2: apply-seccomp - Nested PID namespace + seccomp filter
 *   - apply-seccomp creates a nested user+PID+mount namespace and remounts /proc
 *   - Inside, apply-seccomp becomes PID 1 (non-dumpable init/reaper)
 *   - Forks, sets PR_SET_NO_NEW_PRIVS, applies seccomp via prctl(PR_SET_SECCOMP)
 *   - Execs user command with seccomp active (cannot create new Unix sockets)
 *   - User command cannot see or ptrace bwrap/bash/socat (separate PID namespace)
 *
 * This solves the conflict between:
 * - Security: Blocking arbitrary Unix socket creation in user commands
 * - Functionality: Network sandboxing requires socat to call socket(AF_UNIX, ...) for bridge connections
 *
 * The seccomp-bpf filter blocks socket(AF_UNIX, ...) syscalls, preventing:
 * - Creating new Unix domain socket file descriptors
 *
 * It also blocks socket(AF_VSOCK, ...): the network namespace does not fence
 * VM sockets, so one would reach out of the sandbox past the proxies.
 *
 * Security limitations:
 * - Does NOT block operations (bind, connect, sendto, etc.) on inherited Unix socket FDs
 * - Does NOT prevent passing Unix socket FDs via SCM_RIGHTS
 * - For most sandboxing use cases, blocking socket creation is sufficient
 *
 * The filter allows:
 * - All TCP/UDP sockets (AF_INET, AF_INET6) for normal network operations
 * - All other syscalls
 *
 * PLATFORM NOTE:
 * The allowUnixSockets configuration is not path-based on Linux (unlike macOS)
 * because seccomp-bpf cannot inspect user-space memory to read socket paths.
 *
 * Requirements for seccomp filtering:
 * - Pre-built apply-seccomp binaries are included for x64 and ARM64
 * - Pre-generated BPF filters are included for x64 and ARM64
 * - Other architectures are not currently supported (no apply-seccomp binary available)
 * - To use sandboxing without Unix socket blocking on unsupported architectures,
 *   set allowAllUnixSockets: true in your configuration
 * Dependencies are checked by checkLinuxDependencies() before enabling the sandbox.
 */
export async function wrapCommandWithSandboxLinux(
  params: LinuxSandboxParams,
): Promise<string> {
  const {
    command,
    needsNetworkRestriction,
    httpSocketPath,
    socksSocketPath,
    loopbackSockets,
    httpProxyPort,
    socksProxyPort,
    proxyAuthToken,
    proxyUser,
    commandId,
    allowGitConfig = false,
    mandatoryDenySearchDepth = DEFAULT_MANDATORY_DENY_SEARCH_DEPTH,
    gitSafeDirectories,
    httpProxyExternal,
    socksProxyExternal,
    allowedDomains,
    caCertPath,
    readConfig,
    writeConfig,
    unsetEnvVars,
    setEnvVars,
    maskedFileBinds,
    maskedFileStoreDir,
    allowDevices,
    enableWeakerNestedSandbox,
    allowAllUnixSockets,
    binShell,
    seccompConfig,
    bwrapPath,
    socatPath,
    observeSocketPath,
  } = params

  const mergedSetEnvVars = gitSafeDirEnv(
    gitSafeDirectories,
    setEnvVars,
    unsetEnvVars,
  )

  // Determine if we have restrictions to apply
  // Read: denyOnly pattern - empty array means no restrictions
  // Write: allowOnly pattern - undefined means no restrictions, any config means restrictions
  const hasReadRestrictions =
    (readConfig &&
      (readConfig.denyOnly.length > 0 ||
        (readConfig.literalDenyOnly?.length ?? 0) > 0)) ||
    (maskedFileBinds !== undefined && maskedFileBinds.length > 0)
  const hasWriteRestrictions = writeConfig !== undefined
  const hasEnvRestrictions =
    (unsetEnvVars !== undefined && unsetEnvVars.length > 0) ||
    (mergedSetEnvVars !== undefined && Object.keys(mergedSetEnvVars).length > 0)

  // Check if we need any sandboxing
  if (
    !needsNetworkRestriction &&
    !hasReadRestrictions &&
    !hasWriteRestrictions &&
    !hasEnvRestrictions
  ) {
    return command
  }

  // Mark this sandbox invocation as active. cleanupBwrapMountPoints() will
  // defer file deletion until this (and every other concurrent) invocation
  // has been cleaned up. The matching decrement happens in
  // cleanupBwrapMountPoints(), which the caller must invoke after the
  // spawned command exits. If wrapping fails below, the catch block
  // decrements so the count does not leak.
  activeSandboxCount++
  const countedAfter = forcedCleanupCount

  const bwrapArgs: string[] = [
    '--new-session',
    '--die-with-parent',
    '--unshare-ipc',
  ]
  let applySeccompPrefix: string | undefined
  let applySeccompBinaryPath: string | undefined

  try {
    // ========== SECCOMP FILTER (Unix / VSOCK / io_uring Blocking) ==========
    // Always run apply-seccomp when available so AF_VSOCK and io_uring stay
    // blocked, nested PID isolation hides socat, and violation monitoring stays
    // active. When allowAllUnixSockets is true, pass SRT_ALLOW_UNIX=1 so the
    // binary installs the vsock-only BPF filter instead of blocking AF_UNIX.
    const resolvedSeccomp = resolveApplySeccompPrefix(
      seccompConfig?.applyPath,
      seccompConfig?.argv0,
    )
    applySeccompPrefix = resolvedSeccomp?.prefix
    applySeccompBinaryPath = resolvedSeccomp?.binaryPath

    if (!applySeccompPrefix) {
      // Fail closed in secure mode (mirrors checkLinuxDependencies): running
      // without the filter silently re-opens AF_UNIX. Only
      // enableWeakerNestedSandbox is an opt-out — allowAllUnixSockets merely
      // selects the vsock-only filter when the binary is present.
      if (!enableWeakerNestedSandbox) {
        throw new Error(MISSING_APPLY_SECCOMP_MESSAGE)
      }
      logForDebugging(
        '[Sandbox Linux] apply-seccomp binary not available - seccomp filtering disabled. ' +
          'Install @bramvanoploo/sandbox-runtime globally for full protection.',
        { level: 'warn' },
      )
    } else if (allowAllUnixSockets) {
      bwrapArgs.push('--setenv', 'SRT_ALLOW_UNIX', '1')
      logForDebugging(
        '[Sandbox Linux] Applying seccomp filter in allow-unix mode (AF_VSOCK and io_uring remain blocked)',
      )
    } else {
      logForDebugging(
        '[Sandbox Linux] Applying seccomp filter for Unix socket blocking',
      )
    }

    // ========== VIOLATION OBSERVATION (best-effort) ==========
    // Only meaningful when apply-seccomp will run — it is the binary that
    // installs the USER_NOTIF filter and ships the listener fd. The --bind
    // mount is emitted AFTER fsArgs so denyRead: ['/'] or ['/tmp'] does not
    // wipe it with a tmpfs.
    let observeBindPath: string | undefined
    if (observeSocketPath && applySeccompPrefix) {
      if (fs.existsSync(observeSocketPath)) {
        observeBindPath = observeSocketPath
        bwrapArgs.push('--setenv', 'SRT_OBSERVE_SOCK', observeSocketPath)
        // Tag events with the encoded command so the violation store can
        // associate them with this invocation (parity with macOS log tag).
        bwrapArgs.push(
          '--setenv',
          'SRT_ENCODED_CMD',
          encodeSandboxedCommand(commandId ?? command),
        )
      } else {
        logForDebugging(
          '[Sandbox Linux] observe socket missing — supervisor not running; ' +
            'continuing without violation monitoring',
        )
      }
    }

    // ========== ENV RESTRICTIONS ==========
    // Drop denied credential env vars from the inherited environment. Emitted
    // before the proxy --setenv flags below: bwrap applies env operations in
    // argument order, so SRT's own proxy plumbing vars survive even if a
    // caller lists one of them as a denied credential.
    if (hasEnvRestrictions) {
      for (const name of unsetEnvVars ?? []) {
        bwrapArgs.push('--unsetenv', name)
      }
      // Masked credentials override the inherited real value with a
      // sentinel; bwrap --setenv replaces any inherited value of NAME.
      for (const [name, value] of Object.entries(mergedSetEnvVars ?? {})) {
        bwrapArgs.push('--setenv', name, value)
      }
    }

    // ========== NETWORK RESTRICTIONS ==========
    let bindNetworkSockets = false
    if (needsNetworkRestriction) {
      // Always unshare network namespace to isolate network access
      // This removes all network interfaces, effectively blocking all network
      bwrapArgs.push('--unshare-net')

      // If proxy sockets are provided, verify they exist now and bind them
      // AFTER fsArgs so denyRead: ['/'] or ['/tmp'] does not wipe them.
      if (httpSocketPath && socksSocketPath) {
        // Verify socket files still exist before trying to bind them
        if (!fs.existsSync(httpSocketPath)) {
          throw new Error(
            `Linux HTTP bridge socket does not exist: ${httpSocketPath}. ` +
              'The bridge process may have died. Try reinitializing the sandbox.',
          )
        }
        if (!fs.existsSync(socksSocketPath)) {
          throw new Error(
            `Linux SOCKS bridge socket does not exist: ${socksSocketPath}. ` +
              'The bridge process may have died. Try reinitializing the sandbox.',
          )
        }
        bindNetworkSockets = true

        // Add proxy environment variables
        // HTTP_PROXY points to the socat listener inside the sandbox (port 3128)
        // which forwards to the Unix socket that bridges to the host's proxy server
        const proxyEnv = generateProxyEnvVars(
          3128, // Internal HTTP listener port
          1080, // Internal SOCKS listener port
          caCertPath,
          proxyAuthToken,
          writeConfig === undefined,
          // The socat bridges forward to the host endpoint, which may be
          // an external proxy — the token must not ride along to it.
          {
            httpProxyExternal,
            socksProxyExternal,
            allowedDomains,
            proxyUser,
          },
        )
        bwrapArgs.push(...toSetenvArgs(proxyEnv))

        // Add host proxy port environment variables for debugging/transparency
        // These show which host ports the Unix socket bridges connect to
        if (httpProxyPort !== undefined) {
          bwrapArgs.push(
            '--setenv',
            'CLAUDE_CODE_HOST_HTTP_PROXY_PORT',
            String(httpProxyPort),
          )
        }
        if (socksProxyPort !== undefined) {
          bwrapArgs.push(
            '--setenv',
            'CLAUDE_CODE_HOST_SOCKS_PROXY_PORT',
            String(socksProxyPort),
          )
        }
      }
      // If no sockets provided, network is completely blocked (--unshare-net without proxy)
    }

    if (!bindNetworkSockets) {
      // Still set SANDBOX_RUNTIME=1 and (when FS restrictions are active)
      // TMPDIR so temp-file writers land in the default writable sandbox temp
      // directory, matching macOS behavior when no proxy is configured.
      const baseEnv = generateProxyEnvVars(
        undefined,
        undefined,
        undefined,
        undefined,
        writeConfig === undefined,
      )
      bwrapArgs.push(...toSetenvArgs(baseEnv))
    }

    // ========== FILESYSTEM RESTRICTIONS ==========
    const fsArgs = generateFilesystemArgs(
      readConfig,
      writeConfig,
      maskedFileBinds,
      maskedFileStoreDir,
      allowGitConfig,
      mandatoryDenySearchDepth,
    )
    bwrapArgs.push(...fsArgs)

    // Bind apply-seccomp binary read-only AFTER fsArgs so it cannot be
    // overwritten when allowWrite covers its directory (e.g. local node_modules)
    // and remains accessible under denyRead: ['/'] / ['~'].
    if (applySeccompBinaryPath) {
      bwrapArgs.push(
        '--ro-bind',
        applySeccompBinaryPath,
        applySeccompBinaryPath,
      )
    }

    // Bind observe & network bridge sockets AFTER fsArgs so denyRead: ['/']
    // or ['/tmp'] tmpfs mounts do not wipe them out.
    if (observeBindPath) {
      bwrapArgs.push('--bind', observeBindPath, observeBindPath)
    }
    if (bindNetworkSockets && httpSocketPath && socksSocketPath) {
      bwrapArgs.push('--bind', httpSocketPath, httpSocketPath)
      if (socksSocketPath !== httpSocketPath) {
        bwrapArgs.push('--bind', socksSocketPath, socksSocketPath)
      }
      // Relay sockets need the same per-file bind: denyRead on /tmp hides the
      // bridge dir, and the in-sandbox listeners dial those paths.
      for (const relay of loopbackSockets ?? []) {
        bwrapArgs.push('--bind', relay.socketPath, relay.socketPath)
      }
    }

    // Always bind /dev, followed by any explicitly allowed --dev-bind devices
    bwrapArgs.push('--dev', '/dev')
    bwrapArgs.push(...generateDevBindArgs(allowDevices))

    // ========== PID NAMESPACE ISOLATION ==========
    // IMPORTANT: These must come AFTER filesystem binds for nested bwrap to work
    // By default, always unshare PID namespace and mount fresh /proc.
    // If we don't have --unshare-pid, it is possible to escape the sandbox.
    // If we don't have --proc, it is possible to read host /proc and leak information about code running
    // outside the sandbox. But, --proc is not available when running in unprivileged docker containers
    // so we support running without it if explicitly requested.
    bwrapArgs.push('--unshare-pid')
    if (!enableWeakerNestedSandbox) {
      // Mount fresh /proc if PID namespace is isolated (secure mode).
      // --unshare-user + --cap-drop ALL: bwrap only auto-creates a userns
      // when EUID != 0, so a root parent would otherwise leave the sandboxed
      // command with full caps in the initial userns (CAP_SYS_ADMIN → remount
      // rw over --ro-bind / /). Force the userns and explicitly drop caps so
      // the sandboxed process cannot remount regardless of parent EUID.
      // apply-seccomp needs no caps for its nested-userns trick — except on
      // gated kernels (see the weaker-mode comment below): there its nested
      // setgroups/uid_map writes fail unless the unsharing task held
      // CAP_SETFCAP effective at unshare time, which is exactly what the
      // weaker-mode path already passes. Pass the cap through whenever
      // apply-seccomp runs; it drops every cap and sets PR_SET_NO_NEW_PRIVS
      // before exec, so the sandboxed command still runs cap-free. The add
      // is conditional because without the prefix the command itself runs
      // directly under bwrap and would keep the cap — a real capability
      // grant, which this path must never make.
      bwrapArgs.push('--unshare-user', '--cap-drop', 'ALL', '--proc', '/proc')
      if (applySeccompPrefix) {
        bwrapArgs.push('--cap-add', 'CAP_SETFCAP')
      }
    } else {
      // --unshare-user: bwrap only auto-adds this when EUID != 0. In an
      // unprivileged container (Docker's default: EUID=0 without
      // CAP_SYS_ADMIN), bwrap assumes it has caps, tries direct clone,
      // and EPERMs. Force the userns path so bwrap starts at all.
      //
      // --bind /proc /proc: apply-seccomp's nested-userns path writes
      // /proc/self/uid_map. Without --proc above, the
      // --ro-bind / / leaves /proc read-only and those writes EROFS.
      //
      // --cap-add CAP_SETFCAP: kernels with the verify_root_map gate reject
      // a uid_map containing parent-ns uid 0 unless the unsharing task held
      // CAP_SETFCAP effective at unshare time. Root-in-container maps "0 0 1"
      // and hits the gate; --cap-drop ALL would otherwise zero it. apply-seccomp
      // drops every cap (bounding + effective) before exec'ing the worker and
      // sets PR_SET_NO_NEW_PRIVS, so the sandboxed command still runs cap-free.
      bwrapArgs.push('--unshare-user', '--cap-drop', 'ALL')
      if (applySeccompPrefix) {
        bwrapArgs.push('--cap-add', 'CAP_SETFCAP', '--bind', '/proc', '/proc')
      }
    }

    // apply-seccomp obtains CAP_SYS_ADMIN for its nested PID+mount unshare
    // by creating a nested user namespace. This requires the host to permit
    // capability-bearing unprivileged user namespaces (the same requirement
    // bwrap itself has when not installed setuid). See README for the
    // Ubuntu 24.04 sysctl if AppArmor restricts this.

    // ========== COMMAND ==========
    // Use the user's shell (zsh, bash, etc.) to ensure aliases/snapshots work
    // Resolve the full path to the shell binary since bwrap doesn't use $PATH
    const shellName = binShell || 'bash'
    const shell = whichSync(shellName)
    if (!shell) {
      throw new Error(`Shell '${shellName}' not found in PATH`)
    }
    bwrapArgs.push('--', shell, '-c')

    // With network restrictions, route the command through buildSandboxCommand
    // so socat starts before seccomp is applied. Otherwise invoke apply-seccomp
    // directly if we have a binary.
    if (needsNetworkRestriction && httpSocketPath && socksSocketPath) {
      const sandboxCommand = buildSandboxCommand(
        httpSocketPath,
        socksSocketPath,
        command,
        applySeccompPrefix,
        shell,
        socatPath,
        loopbackSockets ?? [],
      )
      bwrapArgs.push(sandboxCommand)
    } else if (applySeccompPrefix) {
      const applySeccompCmd = applySeccompPrefix + quote([shell, '-c', command])
      bwrapArgs.push(applySeccompCmd)
    } else {
      bwrapArgs.push(command)
    }

    const wrappedCommand = quote([bwrapPath ?? 'bwrap', ...bwrapArgs])

    const restrictions = []
    if (needsNetworkRestriction) restrictions.push('network')
    if (hasReadRestrictions || hasWriteRestrictions)
      restrictions.push('filesystem')
    if (hasEnvRestrictions) restrictions.push('env')
    if (applySeccompPrefix) {
      restrictions.push(
        allowAllUnixSockets ? 'seccomp(vsock-block)' : 'seccomp(unix-block)',
      )
    }

    logForDebugging(
      `[Sandbox Linux] Wrapped command with bwrap (${restrictions.join(', ')} restrictions)`,
    )

    // INVARIANT: a wrap that hands out a command is in the count when it does,
    // whatever a forced cleanup did meanwhile: its caller gives one back.
    if (forcedCleanupCount !== countedAfter) activeSandboxCount++
    return wrappedCommand
  } catch (error) {
    // Undo the activeSandboxCount increment — the caller won't call
    // cleanupBwrapMountPoints() for a wrap that threw. A command that ended
    // meanwhile deferred its removal to this wrap, so it runs here. After a
    // forced cleanup the count is of other sandboxes only: one taken from it
    // has their mount points removed while they run.
    if (forcedCleanupCount === countedAfter) cleanupBwrapMountPoints()
    throw error
  }
}
