import { quote } from '../utils/shell-quote.js'
import { spawn } from 'child_process'
import { randomBytes } from 'node:crypto'
import * as path from 'path'
import { createInterface } from 'node:readline'
import { logForDebugging } from '../utils/debug.js'
import { whichSync } from '../utils/which.js'
import {
  normalizePathForSandbox,
  generateProxyEnvVars,
  encodeSandboxedCommand,
  decodeSandboxedCommand,
  containsGlobChars,
  globToRegex,
  globBaseDir,
} from './sandbox-utils.js'
import type {
  SandboxViolationCallback,
  SandboxViolationKind,
} from './sandbox-violation-store.js'

import type {
  FsReadRestrictionConfig,
  FsWriteRestrictionConfig,
} from './sandbox-schemas.js'
import type { IgnoreViolationsConfig } from './sandbox-config.js'

export interface MacOSSandboxParams {
  command: string
  needsNetworkRestriction: boolean
  httpProxyPort?: number
  socksProxyPort?: number
  /** Per-session proxy auth token; embedded in proxy env URLs. */
  proxyAuthToken?: string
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
  allowUnixSockets?: string[]
  allowAllUnixSockets?: boolean
  allowLocalBinding?: boolean
  allowMachLookup?: string[]
  readConfig: FsReadRestrictionConfig | undefined
  writeConfig: FsWriteRestrictionConfig | undefined
  /** Environment variable names to unset for the sandboxed child (env -u) */
  unsetEnvVars?: string[]
  /** Environment variables to set for the sandboxed child (env NAME=VALUE) */
  setEnvVars?: Record<string, string>
  /**
   * Whole-file credential masks. SBPL cannot redirect reads, so on macOS
   * these degrade to read-deny on realPath until the DYLD interposer
   * lands. fakePath is unused here.
   */
  maskedFileBinds?: Array<{ realPath: string; fakePath: string }>
  ignoreViolations?: IgnoreViolationsConfig | undefined
  allowPty?: boolean
  allowAudioCapture?: boolean
  allowVideoCapture?: boolean
  allowGpu?: boolean
  allowBrowserProcess?: boolean
  allowProcessSignals?: boolean
  enableWeakerNetworkIsolation?: boolean
  allowAppleEvents?: boolean
  binShell?: string
  /** Optional per-session log suffix so multiple managers do not cross-talk. */
  sessionSuffix?: string
}

const defaultSessionSuffix = `_${randomBytes(6).toString('hex')}_SBX`
const SESSION_SUFFIX_RE = /^[A-Za-z0-9_-]+$/

function validateSessionSuffix(sessionSuffix: string): string {
  if (!SESSION_SUFFIX_RE.test(sessionSuffix)) {
    throw new Error(
      `Invalid macOS sandbox sessionSuffix: ${JSON.stringify(sessionSuffix)}`,
    )
  }
  return sessionSuffix
}

/**
 * Generate a unique log tag for sandbox monitoring
 * @param command - The command being executed (will be base64 encoded)
 */
function generateLogTag(
  command: string,
  sessionSuffix = defaultSessionSuffix,
): string {
  const safeSuffix = validateSessionSuffix(sessionSuffix)
  const encodedCommand = encodeSandboxedCommand(command)
  return `CMD64_${encodedCommand}_END_${safeSuffix}`
}

/**
 * Compile a normalized glob pattern into a Seatbelt subpath-equivalent regex
 * matching BOTH the matched path itself and any descendant under it
 * (matching literal `(subpath ...)` semantics so e.g. `/Users/*\/.ssh` also
 * blocks `/Users/alice/.ssh/id_rsa`).
 */
function globToSubpathRegex(normalizedGlob: string): string {
  const stripped = normalizedGlob.replace(/\/\*\*$/, '')
  const re = globToRegex(stripped)
  return re.endsWith('$') ? `${re.slice(0, -1)}(/.*)?$` : re
}

/**
 * Return intermediate wildcard directory prefixes strictly between `baseDir`
 * and the full pattern (e.g. `/tmp/ws/*\/.ssh` -> `['/tmp/ws/*']`) so
 * move-blocking also prevents renaming a wildcard parent directory to escape
 * a glob deny rule.
 */
function getIntermediateGlobPrefixes(normalizedGlob: string): string[] {
  const stripped = normalizedGlob.replace(/\/\*\*$/, '')
  const parts = stripped.split('/').filter(Boolean)
  const out: string[] = []
  let acc = ''
  for (let i = 0; i < parts.length - 1; i++) {
    if (parts[i] === '**') break
    acc += '/' + parts[i]!
    if (containsGlobChars(acc)) {
      out.push(acc)
    }
  }
  return out
}

function isAtOrUnder(p: string, prefix: string): boolean {
  return p === prefix || p.startsWith(prefix === '/' ? '/' : prefix + '/')
}

function isStrictlyUnder(p: string, prefix: string): boolean {
  return p !== prefix && p.startsWith(prefix === '/' ? '/' : prefix + '/')
}

/**
 * Get all ancestor directories for a path, up to (but not including) root
 * Example: /private/tmp/test/file.txt -> ["/private/tmp/test", "/private/tmp", "/private"]
 */
function getAncestorDirectories(pathStr: string): string[] {
  const ancestors: string[] = []
  let currentPath = path.dirname(pathStr)

  // Walk up the directory tree until we reach root
  while (currentPath !== '/' && currentPath !== '.') {
    ancestors.push(currentPath)
    const parentPath = path.dirname(currentPath)
    // Break if we've reached the top (path.dirname returns the same path for root)
    if (parentPath === currentPath) {
      break
    }
    currentPath = parentPath
  }

  return ancestors
}

/**
 * Generate deny rules for file movement (file-write-unlink) and creation
 * (file-write-create) to protect paths. This prevents bypassing read or write
 * restrictions by moving files/directories, and prevents replacing a
 * not-yet-existing protected path (or one of its ancestors) with an
 * attacker-controlled symlink.
 *
 * @param pathPatterns - Array of path patterns to protect (can include globs)
 * @param logTag - Log tag for sandbox violations
 * @returns Array of sandbox profile rule lines
 */
function generateMoveBlockingRules(
  normalizedPaths: string[],
  logTag: string,
): string[] {
  const rules: string[] = []
  const ops = ['file-write-unlink', 'file-write-create'] as const
  const seenLiterals = new Set<string>()
  const seenSubpaths = new Set<string>()
  const seenRegexes = new Set<string>()

  const pushRegex = (regexPattern: string) => {
    if (seenRegexes.has(regexPattern)) return
    seenRegexes.add(regexPattern)
    for (const op of ops) {
      rules.push(
        `(deny ${op}`,
        `  (regex ${escapePath(regexPattern)})`,
        `  (with message "${logTag}"))`,
      )
    }
  }
  const pushLiteral = (literalPath: string) => {
    if (seenLiterals.has(literalPath)) return
    seenLiterals.add(literalPath)
    for (const op of ops) {
      rules.push(
        `(deny ${op}`,
        `  (literal ${escapePath(literalPath)})`,
        `  (with message "${logTag}"))`,
      )
    }
  }
  const pushSubpath = (subpath: string) => {
    if (seenSubpaths.has(subpath)) return
    seenSubpaths.add(subpath)
    for (const op of ops) {
      rules.push(
        `(deny ${op}`,
        `  (subpath ${escapePath(subpath)})`,
        `  (with message "${logTag}"))`,
      )
    }
  }

  for (const normalizedPath of normalizedPaths) {
    if (containsGlobChars(normalizedPath)) {
      // Block moving/renaming files/dirs matching this pattern AND descendants
      pushRegex(globToSubpathRegex(normalizedPath))

      // Block moving/renaming intermediate wildcard parent directories so an
      // attacker cannot rename `/ws/app` to `/ws/nested/app` to escape a depth
      // match like `/ws/*/.ssh`.
      for (const prefix of getIntermediateGlobPrefixes(normalizedPath)) {
        pushRegex(globToRegex(prefix))
      }

      // Extract the static prefix and block ancestor moves (deduped)
      const baseDir = globBaseDir(normalizedPath)
      if (baseDir) {
        pushLiteral(baseDir)
        for (const ancestorDir of getAncestorDirectories(baseDir)) {
          pushLiteral(ancestorDir)
        }
      }
    } else {
      pushSubpath(normalizedPath)
      for (const ancestorDir of getAncestorDirectories(normalizedPath)) {
        pushLiteral(ancestorDir)
      }
    }
  }

  return rules
}

/**
 * Generate filesystem read rules for sandbox profile
 *
 * Supports two layers:
 * 1. denyOnly: deny reads from these paths (broad regions like /Users)
 * 2. allowWithinDeny: re-allow reads within denied regions (like CWD)
 *    allowWithinDeny takes precedence over denyOnly.
 *
 * In Seatbelt profiles, later rules take precedence, so we emit:
 *   (allow file-read*)        ← default: allow everything
 *   (deny file-read* ...)     ← deny broad regions
 *   (allow file-read* ...)    ← re-allow specific paths within denied regions
 */
function generateReadRules(
  config: FsReadRestrictionConfig | undefined,
  logTag: string,
  writeAllowPaths?: string[],
  maskedFilePaths?: string[],
): string[] {
  if (!config) {
    return [`(allow file-read*)`]
  }

  const rules: string[] = []
  let deniesRoot = false

  // Pre-normalize once to avoid 3-5x redundant realpathSync calls per path.
  const normalizedDenies = (config.denyOnly || []).map(p =>
    normalizePathForSandbox(p),
  )
  const normalizedAllows = (config.allowWithinDeny || []).map(p =>
    normalizePathForSandbox(p),
  )
  const normalizedMasked = (maskedFilePaths ?? []).map(p =>
    normalizePathForSandbox(p),
  )

  // Start by allowing everything
  rules.push(`(allow file-read*)`)

  // Then deny specific paths
  for (const normalizedPath of normalizedDenies) {
    if (normalizedPath === '/') deniesRoot = true

    if (containsGlobChars(normalizedPath)) {
      const regexPattern = globToSubpathRegex(normalizedPath)
      rules.push(
        `(deny file-read*`,
        `  (regex ${escapePath(regexPattern)})`,
        `  (with message "${logTag}"))`,
      )
    } else {
      rules.push(
        `(deny file-read*`,
        `  (subpath ${escapePath(normalizedPath)})`,
        `  (with message "${logTag}"))`,
      )
    }
  }

  // (subpath "/") denies the root inode itself; allowWithinDeny subpaths don't
  // cover "/", so dyld aborts before exec. Re-allow the literal root so path
  // traversal works. This exposes `ls /` dirent names but no subtree contents.
  if (deniesRoot) {
    rules.push(`(allow file-read* (literal "/"))`)
  }

  // Re-allow specific paths within denied regions (allowWithinDeny takes precedence)
  const allowedSubpaths: string[] = []
  const allowedGlobRegexes: RegExp[] = []
  for (const normalizedPath of normalizedAllows) {
    if (containsGlobChars(normalizedPath)) {
      const regexPattern = globToRegex(normalizedPath)
      allowedGlobRegexes.push(new RegExp(regexPattern))
      rules.push(
        `(allow file-read*`,
        `  (regex ${escapePath(regexPattern)})`,
        `  (with message "${logTag}"))`,
      )
    } else {
      allowedSubpaths.push(normalizedPath)
      rules.push(
        `(allow file-read*`,
        `  (subpath ${escapePath(normalizedPath)})`,
        `  (with message "${logTag}"))`,
      )
    }
  }
  // A denyOnly path nested inside an allowWithinDeny path would
  // otherwise be re-allowed (last-match-wins). Re-emit it so the
  // more-specific deny lands last. For glob denies whose baseDir is an
  // ancestor of an allowed subpath (or undefined, e.g. `/**/.env`), also
  // re-emit unless the glob itself is a catch-all matching the allowed dir
  // directly (e.g. `/work/**` over `/work/public`).
  for (const normalized of normalizedDenies) {
    if (containsGlobChars(normalized)) {
      const baseDir = globBaseDir(normalized)
      const subpathReStr = globToSubpathRegex(normalized)
      const exactRe = new RegExp(globToRegex(normalized))
      const shouldReemit =
        (baseDir !== undefined &&
          (allowedSubpaths.some(a => isAtOrUnder(baseDir, a)) ||
            allowedGlobRegexes.some(re => re.test(baseDir)))) ||
        allowedSubpaths.some(
          a =>
            (baseDir === undefined || isStrictlyUnder(a, baseDir)) &&
            !exactRe.test(a),
        )
      if (shouldReemit) {
        rules.push(
          `(deny file-read*`,
          `  (regex ${escapePath(subpathReStr)})`,
          `  (with message "${logTag}"))`,
        )
      }
      continue
    }
    if (
      allowedSubpaths.some(a => isStrictlyUnder(normalized, a)) ||
      allowedGlobRegexes.some(re => re.test(normalized))
    ) {
      rules.push(
        `(deny file-read*`,
        `  (subpath ${escapePath(normalized)})`,
        `  (with message "${logTag}"))`,
      )
    }
  }

  // Masked credential files degraded to deny on macOS must ALWAYS win over
  // allowWithinDeny (even exact-match allowRead on the same path).
  for (const maskedPath of normalizedMasked) {
    rules.push(
      `(deny file-read*`,
      `  (subpath ${escapePath(maskedPath)})`,
      `  (with message "${logTag}"))`,
    )
  }

  // Allow stat/lstat on all directories so that realpath() can traverse
  // path components within denied regions.
  if (normalizedDenies.length > 0 || normalizedMasked.length > 0) {
    rules.push(`(allow file-read-metadata`, `  (vnode-type DIRECTORY))`)
  }

  // Block file movement to prevent bypass via mv/rename
  rules.push(
    ...generateMoveBlockingRules(
      [...normalizedDenies, ...normalizedMasked],
      logTag,
    ),
  )

  if (writeAllowPaths && writeAllowPaths.length > 0) {
    const normalizedWriteAllows = writeAllowPaths.map(p =>
      normalizePathForSandbox(p),
    )
    for (const normalizedPath of normalizedWriteAllows) {
      for (const op of ['file-write-unlink', 'file-write-create'] as const) {
        if (containsGlobChars(normalizedPath)) {
          const regexPattern = globToRegex(normalizedPath)
          rules.push(
            `(allow ${op}`,
            `  (regex ${escapePath(regexPattern)})`,
            `  (with message "${logTag}"))`,
          )
        } else {
          rules.push(
            `(allow ${op}`,
            `  (subpath ${escapePath(normalizedPath)})`,
            `  (with message "${logTag}"))`,
          )
        }
      }
    }

    // Re-emit move-blocking rules for any denyOnly / masked path overlapping
    // an allowWrite path (including ancestor-baseDir selective globs like
    // `/Users/alice/**/.env` when `/Users/alice/project` is writable).
    const denyUnderWrite = normalizedDenies.filter(nd => {
      if (containsGlobChars(nd)) {
        const baseDir = globBaseDir(nd)
        const exactRe = new RegExp(globToRegex(nd))
        return normalizedWriteAllows.some(w => {
          if (containsGlobChars(w)) return true
          if (baseDir && isAtOrUnder(baseDir, w)) return true
          return (
            (baseDir === undefined || isStrictlyUnder(w, baseDir)) &&
            !exactRe.test(w)
          )
        })
      }
      return normalizedWriteAllows.some(w => {
        if (containsGlobChars(w)) return true
        return isAtOrUnder(nd, w)
      })
    })
    const toReblock = [...denyUnderWrite, ...normalizedMasked]
    if (toReblock.length > 0) {
      rules.push(...generateMoveBlockingRules(toReblock, logTag))
    }
  }

  return rules
}

/**
 * Generate filesystem write rules for sandbox profile
 */
function generateWriteRules(
  config: FsWriteRestrictionConfig | undefined,
  logTag: string,
  maskedFilePaths?: string[],
): string[] {
  if (!config) {
    return [`(allow file-write*)`]
  }

  const rules: string[] = []
  const normalizedAllows = (config.allowOnly || []).map(p =>
    normalizePathForSandbox(p),
  )
  const normalizedDenies = [
    ...(config.denyWithinAllow || []),
    ...(maskedFilePaths ?? []),
  ].map(p => normalizePathForSandbox(p))

  // Generate allow rules
  for (const normalizedPath of normalizedAllows) {
    if (containsGlobChars(normalizedPath)) {
      const regexPattern = globToRegex(normalizedPath)
      rules.push(
        `(allow file-write*`,
        `  (regex ${escapePath(regexPattern)})`,
        `  (with message "${logTag}"))`,
      )
    } else {
      rules.push(
        `(allow file-write*`,
        `  (subpath ${escapePath(normalizedPath)})`,
        `  (with message "${logTag}"))`,
      )
    }
  }

  for (const normalizedPath of normalizedDenies) {
    if (containsGlobChars(normalizedPath)) {
      const regexPattern = globToSubpathRegex(normalizedPath)
      rules.push(
        `(deny file-write*`,
        `  (regex ${escapePath(regexPattern)})`,
        `  (with message "${logTag}"))`,
      )
    } else {
      rules.push(
        `(deny file-write*`,
        `  (subpath ${escapePath(normalizedPath)})`,
        `  (with message "${logTag}"))`,
      )
    }
  }

  // Block file movement to prevent bypass via mv/rename
  rules.push(...generateMoveBlockingRules(normalizedDenies, logTag))

  return rules
}

/**
 * Generate complete sandbox profile
 */
function generateSandboxProfile({
  readConfig,
  writeConfig,
  maskedFilePaths,
  httpProxyPort,
  socksProxyPort,
  needsNetworkRestriction,
  allowUnixSockets,
  allowAllUnixSockets,
  allowLocalBinding,
  allowMachLookup,
  allowPty,
  allowAudioCapture = false,
  allowVideoCapture = false,
  allowGpu = false,
  allowBrowserProcess = false,
  allowProcessSignals = false,
  enableWeakerNetworkIsolation = false,
  allowAppleEvents = false,
  logTag,
}: {
  readConfig: FsReadRestrictionConfig | undefined
  writeConfig: FsWriteRestrictionConfig | undefined
  maskedFilePaths?: string[]
  httpProxyPort?: number
  socksProxyPort?: number
  needsNetworkRestriction: boolean
  allowUnixSockets?: string[]
  allowAllUnixSockets?: boolean
  allowLocalBinding?: boolean
  allowMachLookup?: string[]
  allowPty?: boolean
  allowAudioCapture?: boolean
  allowVideoCapture?: boolean
  allowGpu?: boolean
  allowBrowserProcess?: boolean
  allowProcessSignals?: boolean
  enableWeakerNetworkIsolation?: boolean
  allowAppleEvents?: boolean
  logTag: string
}): string {
  const profile: string[] = [
    '(version 1)',
    `(deny default (with message "${logTag}"))`,
    '',
    `; LogTag: ${logTag}`,
    '',
    '; Essential permissions - based on Chrome sandbox policy',
    '; Process permissions',
    '(allow process-exec)',
    '(allow process-fork)',
    '(allow process-info* (target same-sandbox))',
    allowProcessSignals
      ? '(allow signal)'
      : '(allow signal (target same-sandbox))',
    '(allow mach-priv-task-port (target same-sandbox))',
    '',
    '; User preferences',
    '(allow user-preference-read)',
    '',
    '; Mach IPC - specific services only (no wildcard)',
    '(allow mach-lookup',
    '  (global-name "com.apple.audio.systemsoundserver")',
    '  (global-name "com.apple.distributed_notifications@Uv3")',
    '  (global-name "com.apple.FontObjectsServer")',
    '  (global-name "com.apple.fonts")',
    '  (global-name "com.apple.logd")',
    '  (global-name "com.apple.lsd.mapdb")',
    '  (global-name "com.apple.PowerManagement.control")',
    '  (global-name "com.apple.system.logger")',
    '  (global-name "com.apple.system.notification_center")',
    '  (global-name "com.apple.system.opendirectoryd.libinfo")',
    '  (global-name "com.apple.system.opendirectoryd.membership")',
    '  (global-name "com.apple.bsd.dirhelper")',
    '  (global-name "com.apple.securityd.xpc")',
    '  (global-name "com.apple.coreservices.launchservicesd")',
    ')',
    '',
    ...(enableWeakerNetworkIsolation
      ? [
          '; trustd.agent - needed for Go TLS certificate verification (weaker network isolation)',
          '(allow mach-lookup (global-name "com.apple.trustd.agent"))',
          '; configd - needed for Rust/Go programs that query system proxy/network config (uv, cargo)',
          '(allow mach-lookup (global-name "com.apple.SystemConfiguration.configd"))',
        ]
      : []),
    ...(allowAppleEvents
      ? [
          '; Apple Events - opt-in; needed for open/osascript to talk to other apps (appleeventsd)',
          '(allow appleevent-send)',
          '(allow mach-lookup (global-name "com.apple.coreservices.appleevents"))',
          '; Launch Services open requests need the lsopen operation plus, on',
          '; macOS 14/15, coreservicesd and the quarantine resolver - without',
          '; these open fails with -10822 kLSServerCommunicationErr or -54',
          '(allow lsopen)',
          '(allow mach-lookup (global-name "com.apple.CoreServices.coreservicesd"))',
          '(allow mach-lookup (global-name "com.apple.coreservices.quarantine-resolver"))',
        ]
      : []),
    ...(allowMachLookup && allowMachLookup.length > 0
      ? [
          '; User-specified XPC/Mach services',
          ...allowMachLookup.map(name =>
            name.endsWith('*')
              ? `(allow mach-lookup (global-name-prefix ${escapePath(name.slice(0, -1))}))`
              : `(allow mach-lookup (global-name ${escapePath(name)}))`,
          ),
        ]
      : []),
    '',
    '; POSIX IPC - shared memory',
    '(allow ipc-posix-shm)',
    '',
    '; POSIX IPC - semaphores for Python multiprocessing',
    '(allow ipc-posix-sem)',
    '',
    '; IOKit - specific operations only',
    '(allow iokit-open',
    '  (iokit-registry-entry-class "IOSurfaceRootUserClient")',
    '  (iokit-registry-entry-class "RootDomainUserClient")',
    '  (iokit-user-client-class "IOSurfaceSendRight")',
    ')',
    '',
    '; IOKit properties',
    '(allow iokit-get-properties)',
    '',
    "; Specific safe system-sockets, doesn't allow network access",
    '(allow system-socket (require-all (socket-domain AF_SYSTEM) (socket-protocol 2)))',
    '',
    '; sysctl - specific sysctls only',
    '(allow sysctl-read',
    '  (sysctl-name "hw.activecpu")',
    '  (sysctl-name "hw.busfrequency_compat")',
    '  (sysctl-name "hw.byteorder")',
    '  (sysctl-name "hw.cacheconfig")',
    '  (sysctl-name "hw.cachelinesize_compat")',
    '  (sysctl-name "hw.cpufamily")',
    '  (sysctl-name "hw.cpufrequency")',
    '  (sysctl-name "hw.cpufrequency_compat")',
    '  (sysctl-name "hw.cputype")',
    '  (sysctl-name "hw.l1dcachesize_compat")',
    '  (sysctl-name "hw.l1icachesize_compat")',
    '  (sysctl-name "hw.l2cachesize_compat")',
    '  (sysctl-name "hw.l3cachesize_compat")',
    '  (sysctl-name "hw.logicalcpu")',
    '  (sysctl-name "hw.logicalcpu_max")',
    '  (sysctl-name "hw.machine")',
    '  (sysctl-name "hw.memsize")',
    '  (sysctl-name "hw.ncpu")',
    '  (sysctl-name "hw.nperflevels")',
    '  (sysctl-name "hw.packages")',
    '  (sysctl-name "hw.pagesize_compat")',
    '  (sysctl-name "hw.pagesize")',
    '  (sysctl-name "hw.physicalcpu")',
    '  (sysctl-name "hw.physicalcpu_max")',
    '  (sysctl-name "hw.tbfrequency_compat")',
    '  (sysctl-name "hw.vectorunit")',
    '  (sysctl-name "kern.argmax")',
    '  (sysctl-name "kern.bootargs")',
    '  (sysctl-name "kern.hostname")',
    '  (sysctl-name "kern.maxfiles")',
    '  (sysctl-name "kern.maxfilesperproc")',
    '  (sysctl-name "kern.maxproc")',
    '  (sysctl-name "kern.ngroups")',
    '  (sysctl-name "kern.osproductversion")',
    '  (sysctl-name "kern.osrelease")',
    '  (sysctl-name "kern.ostype")',
    '  (sysctl-name "kern.osvariant_status")',
    '  (sysctl-name "kern.osversion")',
    '  (sysctl-name "kern.secure_kernel")',
    '  (sysctl-name "kern.tcsm_available")',
    '  (sysctl-name "kern.tcsm_enable")',
    '  (sysctl-name "kern.usrstack64")',
    '  (sysctl-name "kern.version")',
    '  (sysctl-name "kern.willshutdown")',
    '  (sysctl-name "machdep.ptrauth_enabled")',
    '  (sysctl-name "security.mac.lockdown_mode_state")',
    '  (sysctl-name "sysctl.proc_cputype")',
    '  (sysctl-name "vm.loadavg")',
    '  (sysctl-name-prefix "hw.optional.arm")',
    '  (sysctl-name-prefix "hw.optional.armv8_")',
    '  (sysctl-name-prefix "hw.perflevel")',
    '  (sysctl-name-prefix "kern.proc.all")',
    '  (sysctl-name-prefix "kern.proc.pgrp.")',
    '  (sysctl-name-prefix "kern.proc.pid.")',
    '  (sysctl-name-prefix "machdep.cpu.")',
    '  (sysctl-name-prefix "net.routetable.")',
    ')',
    '',
    '; V8 thread calculations',
    '(allow sysctl-write',
    '  (sysctl-name "kern.tcsm_enable")',
    ')',
    '',
    '; Distributed notifications',
    '(allow distributed-notification-post)',
    '',
    '; Specific mach-lookup permissions for security operations',
    '(allow mach-lookup (global-name "com.apple.SecurityServer"))',
    '',
    '; File I/O on device files',
    '(allow file-ioctl (literal "/dev/null"))',
    '(allow file-ioctl (literal "/dev/zero"))',
    '(allow file-ioctl (literal "/dev/random"))',
    '(allow file-ioctl (literal "/dev/urandom"))',
    '(allow file-ioctl (literal "/dev/dtracehelper"))',
    '(allow file-ioctl (literal "/dev/tty"))',
    '',
    '(allow file-ioctl file-read-data file-write-data',
    '  (require-all',
    '    (literal "/dev/null")',
    '    (vnode-type CHARACTER-DEVICE)',
    '  )',
    ')',
    '',
  ]

  // Network rules
  profile.push('; Network')
  if (!needsNetworkRestriction) {
    profile.push('(allow network*)')
  } else {
    // Allow local binding if requested.
    //
    // bind/inbound use (local ip "*:*") instead of "localhost:*" because modern
    // runtimes (Java, etc.) create IPv6 dual-stack sockets by default; binding
    // such a socket to 127.0.0.1 is represented in the kernel as
    // ::ffff:127.0.0.1, which Seatbelt's "localhost" filter does not match.
    // Seatbelt only accepts "localhost" or "*" as the host token, so "*:*" is
    // the only way to admit the IPv4-mapped form. bind/inbound are local
    // operations (no remote endpoint), so wildcarding them does not grant
    // egress.
    //
    // outbound uses (remote ip "localhost:*") so the egress allowlist remains
    // enforced when allowLocalBinding is set (#225, #88). A (local ip ...)
    // filter on network-outbound is evaluated against the source address,
    // which for an unbound socket is INADDR_ANY (0.0.0.0 / ::) at connect()
    // time — Seatbelt's "localhost" matches the any-address, so any
    // (local ip ...) host value admits every outbound connection. (remote ip
    // "localhost:*") matches connect() to 127.0.0.1 and ::1 but not
    // ::ffff:127.0.0.1; runtimes that connect to loopback via dual-stack
    // sockets need to use AF_INET (see JAVA_TOOL_OPTIONS injection below).
    if (allowLocalBinding) {
      profile.push('(allow network-bind (local ip "*:*"))')
      profile.push('(allow network-inbound (local ip "*:*"))')
      profile.push('(allow network-outbound (remote ip "localhost:*"))')
    }
    // Unix domain sockets for local IPC (SSH agent, Docker, Gradle, etc.)
    // Three separate operations must be allowed:
    // 1. system-socket: socket(AF_UNIX, ...) syscall — creates the socket fd (no path context)
    // 2. network-bind: bind() to a local Unix socket path
    // 3. network-outbound: connect() to a remote Unix socket path
    // Note: (subpath ...) and (path-regex ...) are path-based filters that can only match
    // bind/connect operations — socket() creation has no path, so it requires system-socket.
    if (allowAllUnixSockets) {
      // Allow creating AF_UNIX sockets and all Unix socket paths
      profile.push('(allow system-socket (socket-domain AF_UNIX))')
      profile.push(
        '(allow network-bind (local unix-socket (path-regex #"^/")))',
      )
      profile.push(
        '(allow network-outbound (remote unix-socket (path-regex #"^/")))',
      )
    } else if (allowUnixSockets && allowUnixSockets.length > 0) {
      // Allow creating AF_UNIX sockets (required for any Unix socket use)
      profile.push('(allow system-socket (socket-domain AF_UNIX))')
      // Allow specific Unix socket paths
      for (const socketPath of allowUnixSockets) {
        const normalizedPath = normalizePathForSandbox(socketPath)
        profile.push(
          `(allow network-bind (local unix-socket (subpath ${escapePath(normalizedPath)})))`,
        )
        profile.push(
          `(allow network-outbound (remote unix-socket (subpath ${escapePath(normalizedPath)})))`,
        )
      }
    }
    // If both allowAllUnixSockets and allowUnixSockets are false/undefined/empty, Unix sockets are blocked by default

    // Allow outbound localhost TCP to the HTTP proxy only — never grant
    // network-bind / network-inbound on the proxy port (the child is a client;
    // allowing bind would let it squat [::1]:<port> and intercept traffic).
    if (httpProxyPort !== undefined) {
      profile.push(
        `(allow network-outbound (remote ip "localhost:${httpProxyPort}"))`,
      )
    }

    // Allow outbound localhost TCP to the SOCKS proxy. Skip when it's the
    // same port as the HTTP proxy (the mux serves both on one port).
    if (socksProxyPort !== undefined && socksProxyPort !== httpProxyPort) {
      profile.push(
        `(allow network-outbound (remote ip "localhost:${socksProxyPort}"))`,
      )
    }
  }
  profile.push('')

  // Read rules
  // Pass write-allowed paths so that move-blocking deny rules in the read section
  // can be overridden for paths where file deletion should be permitted.
  const writeAllowPaths = writeConfig?.allowOnly
  profile.push('; File read')
  profile.push(
    ...generateReadRules(readConfig, logTag, writeAllowPaths, maskedFilePaths),
  )
  profile.push('')

  // Write rules
  profile.push('; File write')
  profile.push(...generateWriteRules(writeConfig, logTag, maskedFilePaths))

  // Pseudo-terminal (pty) support
  if (allowPty) {
    profile.push('')
    profile.push('; Pseudo-terminal (pty) support')
    profile.push('(allow pseudo-tty)')
    profile.push('(allow file-ioctl')
    profile.push('  (literal "/dev/ptmx")')
    profile.push('  (regex #"^/dev/ttys[0-9]+$")')
    profile.push(')')
    profile.push('(allow file-read* file-write*')
    profile.push('  (literal "/dev/ptmx")')
    profile.push('  (regex #"^/dev/ttys[0-9]+$")')
    profile.push(')')
  }

  if (allowAudioCapture) {
    profile.push('')
    profile.push('; Audio capture (microphone)')
    profile.push('(allow device-microphone)')
  }

  if (allowVideoCapture) {
    profile.push('')
    profile.push('; Video capture (camera)')
    profile.push('(allow device-camera)')
  }

  if (allowGpu) {
    profile.push('')
    profile.push('; Hardware GPU / Metal acceleration')
    profile.push('(allow iokit-open')
    profile.push('  (iokit-user-client-class "IOAccelerator")')
    profile.push('  (iokit-user-client-class "AGXDeviceUserClient")')
    profile.push('  (iokit-registry-entry-class "AGXAccelerator")')
    profile.push('  (iokit-registry-entry-class "IOGraphicsAccelerator2")')
    profile.push(')')
  }

  // Browser process support (Chrome/Chromium)
  //
  // Chromium-based browsers need significantly broader OS permissions than
  // typical CLI tools. The default Seatbelt profile is designed for commands
  // like git, node, and npm — Chrome's multi-process architecture requires
  // Mach IPC for inter-process communication, window server access, GPU
  // drivers, crash reporting (Crashpad), and more. These services vary by
  // macOS version and hardware, making an exhaustive allowlist impractical.
  //
  // This option grants:
  //   - All Mach operations (mach*): IPC, bootstrap registration, service
  //     lookups, task ports, cross-domain lookups. Needed for Crashpad,
  //     window server (CoreGraphics/SkyLight), CoreDisplay, GPU process, etc.
  //   - Unrestricted process-info: Chrome manages renderer, GPU, utility,
  //     and crashpad child processes outside the same sandbox boundary.
  //   - Broad IOKit access: GPU process and display management.
  //   - Unrestricted IPC shared memory: renderer ↔ GPU communication.
  //
  // Security note: this significantly widens the Mach IPC and process
  // inspection surface. Filesystem and network restrictions remain fully
  // enforced. Only enable when browser automation (e.g. agent-browser) is
  // needed.
  if (allowBrowserProcess) {
    profile.push('')
    profile.push('; Browser process support (Chrome/Chromium)')
    profile.push(
      '; All Mach operations — Chrome requires bootstrap registration',
    )
    profile.push(
      '; (Crashpad), service lookups (window server, CoreDisplay, GPU),',
    )
    profile.push(
      '; task ports, and cross-domain lookups that vary by OS version',
    )
    profile.push('(allow mach*)')
    profile.push('')
    profile.push(
      '; Process info for all processes — Chrome manages renderer, GPU,',
    )
    profile.push(
      '; utility, and crashpad child processes outside the same sandbox',
    )
    profile.push('(allow process-info*)')
    profile.push('')
    profile.push(
      '; Broader IOKit access — needed for GPU process and display management',
    )
    profile.push('(allow iokit-open)')
    profile.push('')
    profile.push(
      '; Shared memory with non-sandboxed processes (e.g. renderer ↔ GPU)',
    )
    profile.push('(allow ipc-posix-shm*)')
  }

  return profile.join('\n')
}

/**
 * Escape path for sandbox profile using JSON.stringify, rejecting control
 * bytes that TinyScheme SBPL does not understand (`\uXXXX` / `\b` / `\f`).
 */
function escapePath(pathStr: string): string {
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1f\x7f]/.test(pathStr)) {
    throw new Error(
      `Invalid control character in macOS sandbox path: ${JSON.stringify(pathStr)}`,
    )
  }
  return JSON.stringify(pathStr)
}

/**
 * Wrap command with macOS sandbox
 */
export function wrapCommandWithSandboxMacOS(
  params: MacOSSandboxParams,
): string {
  const {
    command,
    needsNetworkRestriction,
    httpProxyPort,
    socksProxyPort,
    proxyAuthToken,
    httpProxyExternal,
    socksProxyExternal,
    allowedDomains,
    caCertPath,
    allowUnixSockets,
    allowAllUnixSockets,
    allowLocalBinding,
    allowMachLookup,
    readConfig: readConfigIn,
    writeConfig,
    unsetEnvVars,
    setEnvVars,
    maskedFileBinds,
    allowPty,
    allowAudioCapture = false,
    allowVideoCapture = false,
    allowGpu = false,
    allowBrowserProcess = false,
    allowProcessSignals = false,
    enableWeakerNetworkIsolation = false,
    allowAppleEvents = false,
    binShell,
    sessionSuffix,
  } = params

  // SBPL cannot redirect a read to different bytes, so whole-file masking
  // degrades to read+write deny on macOS. Keep maskedFilePaths separate so
  // generateReadRules emits their deny AFTER allowWithinDeny (winning even on
  // exact-match allowRead) and generateWriteRules also blocks overwrites.
  const maskedFilePaths = (maskedFileBinds ?? []).map(b => b.realPath)
  let readConfig = readConfigIn
  if (maskedFilePaths.length > 0) {
    logForDebugging(
      '[Sandbox macOS] file mask degrades to deny on macOS until the ' +
        'interposer lands',
    )
    readConfig = {
      denyOnly: readConfigIn?.denyOnly ?? [],
      allowWithinDeny: readConfigIn?.allowWithinDeny,
    }
  }

  // Determine if we have restrictions to apply
  const hasReadRestrictions =
    (readConfig !== undefined && readConfig.denyOnly.length > 0) ||
    maskedFilePaths.length > 0
  const hasWriteRestrictions = writeConfig !== undefined
  const hasEnvRestrictions =
    (unsetEnvVars !== undefined && unsetEnvVars.length > 0) ||
    (setEnvVars !== undefined && Object.keys(setEnvVars).length > 0)

  // No sandboxing needed
  if (
    !needsNetworkRestriction &&
    !hasReadRestrictions &&
    !hasWriteRestrictions &&
    !hasEnvRestrictions
  ) {
    return command
  }

  const logTag = generateLogTag(command, sessionSuffix)

  const profile = generateSandboxProfile({
    readConfig,
    writeConfig,
    maskedFilePaths,
    httpProxyPort,
    socksProxyPort,
    needsNetworkRestriction,
    allowUnixSockets,
    allowAllUnixSockets,
    allowLocalBinding,
    allowMachLookup,
    allowPty,
    allowAudioCapture,
    allowVideoCapture,
    allowGpu,
    allowBrowserProcess,
    allowProcessSignals,
    enableWeakerNetworkIsolation,
    allowAppleEvents,
    logTag,
  })

  // Generate proxy environment variables using shared utility
  const proxyEnvArgs = generateProxyEnvVars(
    httpProxyPort,
    socksProxyPort,
    caCertPath,
    proxyAuthToken,
    writeConfig === undefined,
    { httpProxyExternal, socksProxyExternal, allowedDomains },
  )

  // Seatbelt's (remote ip "localhost:*") filter — used for the
  // allowLocalBinding outbound rule above — matches 127.0.0.1 and ::1 but not
  // the IPv4-mapped IPv6 form ::ffff:127.0.0.1. Modern Java defaults to
  // AF_INET6 dual-stack sockets, so a Java client connecting to 127.0.0.1
  // reaches the kernel as ::ffff:127.0.0.1 and is denied. Forcing the IPv4
  // stack makes Java open AF_INET sockets so loopback connect matches the
  // Seatbelt filter. The flag is appended after any inherited
  // JAVA_TOOL_OPTIONS unless that var is on the credential-deny list, in
  // which case the inherited value is dropped so the deny holds.
  if (allowLocalBinding && needsNetworkRestriction) {
    const flag = '-Djava.net.preferIPv4Stack=true'
    const denied = (unsetEnvVars ?? []).includes('JAVA_TOOL_OPTIONS')
    const hasMasked =
      setEnvVars !== undefined &&
      Object.prototype.hasOwnProperty.call(setEnvVars, 'JAVA_TOOL_OPTIONS')
    // Never overwrite a masked JAVA_TOOL_OPTIONS sentinel with the real
    // process.env value: merge onto the masked sentinel instead.
    const inherited = denied
      ? ''
      : hasMasked
        ? (setEnvVars.JAVA_TOOL_OPTIONS ?? '')
        : (process.env.JAVA_TOOL_OPTIONS ?? '')
    const value = inherited.includes(flag)
      ? inherited
      : [inherited, flag].filter(Boolean).join(' ')
    proxyEnvArgs.push(`JAVA_TOOL_OPTIONS=${value}`)
  }

  // Use the user's shell (zsh, bash, etc.) to ensure aliases/snapshots work
  // Resolve the full path to the shell binary
  const shellName = binShell || 'bash'
  const shell = whichSync(shellName)
  if (!shell) {
    throw new Error(`Shell '${shellName}' not found in PATH`)
  }

  // Drop denied credential env vars from the inherited environment. The -u
  // flags must precede the VAR=VALUE assignments so SRT's own proxy plumbing
  // vars survive even if a caller lists one of them as a denied credential.
  const unsetEnvArgs = (unsetEnvVars ?? []).flatMap(name => ['-u', name])
  // Masked credentials override the inherited real value with a sentinel.
  // Placed before the proxy plumbing assignments for the same precedence
  // reason as the -u flags.
  const setEnvArgs = Object.entries(setEnvVars ?? {}).map(
    ([name, value]) => `${name}=${value}`,
  )

  // Use SIP-protected `/usr/bin/env` rather than bare `env` so a writable
  // PATH entry cannot hijack execution outside Seatbelt.
  const wrappedCommand = quote([
    '/usr/bin/env',
    ...unsetEnvArgs,
    ...setEnvArgs,
    ...proxyEnvArgs,
    '/usr/bin/sandbox-exec',
    '-p',
    profile,
    shell,
    '-c',
    command,
  ])

  logForDebugging(
    `[Sandbox macOS] Applied restrictions - network: ${!!(httpProxyPort || socksProxyPort)}, read: ${
      readConfig ? 'denyAllExcept' : 'none'
    }, write: ${writeConfig ? 'denyAllExcept' : 'none'}`,
  )

  return wrappedCommand
}

/**
 * Infer a structured `SandboxViolationKind` from a macOS Seatbelt log detail
 * line (e.g. `bash(123) deny(1) network-outbound ...` -> `'network'`).
 * Returns `undefined` for non-filesystem/network operations (`mach-lookup`,
 * `iokit-open`, etc.) so callers do not mislabel them.
 */
export function classifyMacOSViolationKind(
  violationDetails: string,
): SandboxViolationKind | undefined {
  const m = /\bdeny(?:\(\d+\))?\s+([a-z0-9*-]+)/i.exec(violationDetails)
  if (!m) return undefined
  const op = m[1]!.toLowerCase()
  if (op.startsWith('file-')) return 'filesystem'
  if (op.startsWith('network-') || op === 'system-socket') return 'network'
  return undefined
}

/**
 * Extract the denied filesystem path from a macOS Seatbelt `file-*` log line,
 * stripping any inline `CMD64_...` log-tag suffix.
 */
export function extractMacOSViolationPath(
  violationDetails: string,
): string | undefined {
  const m = /\bdeny(?:\(\d+\))?\s+file-[a-z0-9*-]+\s+(\/[^\r\n]*)/i.exec(
    violationDetails,
  )
  if (!m?.[1]) return undefined
  return m[1].replace(/\s+CMD64_\S+$/, '').trim() || undefined
}

/**
 * Start monitoring macOS system logs for sandbox violations
 * Look for sandbox-related kernel deny events ending in {logTag}
 */
export function startMacOSSandboxLogMonitor(
  callback: SandboxViolationCallback,
  ignoreViolations?: IgnoreViolationsConfig,
  sessionSuffix = defaultSessionSuffix,
): () => void {
  const safeSuffix = validateSessionSuffix(sessionSuffix)
  // Pre-compile regex patterns for better performance
  const cmdExtractRegex = /CMD64_(.+?)_END/
  const sandboxExtractRegex = /Sandbox:\s+(.+)$/

  // Pre-process ignore patterns for faster lookup
  const wildcardPaths = ignoreViolations?.['*'] || []
  const commandPatterns = ignoreViolations
    ? Object.entries(ignoreViolations).filter(([pattern]) => pattern !== '*')
    : []

  // Stream and filter kernel logs for all sandbox violations
  // Use SIP-protected /usr/bin/log and ignore unused stdin.
  const logProcess = spawn(
    '/usr/bin/log',
    [
      'stream',
      '--predicate',
      `(eventMessage ENDSWITH "${safeSuffix}")`,
      '--style',
      'compact',
    ],
    { stdio: ['ignore', 'pipe', 'pipe'] },
  )

  const emitViolation = (violationLine: string, commandLine?: string): void => {
    const sandboxMatch = violationLine.match(sandboxExtractRegex)
    if (!sandboxMatch?.[1]) return
    const violationDetails = sandboxMatch[1]

    let command: string | undefined
    const cmdSource = commandLine ?? violationLine
    const cmdMatch = cmdSource.match(cmdExtractRegex)
    const encodedCommand = cmdMatch?.[1]
    if (encodedCommand) {
      try {
        command = decodeSandboxedCommand(encodedCommand)
      } catch {
        // Failed to decode, continue without command
      }
    }

    // Always filter out noisy violations
    if (
      violationDetails.includes('mDNSResponder') ||
      violationDetails.includes('mach-lookup com.apple.diagnosticd') ||
      violationDetails.includes('mach-lookup com.apple.analyticsd')
    ) {
      return
    }

    // Wildcard ignores apply regardless of whether command was decoded
    if (
      wildcardPaths.length > 0 &&
      wildcardPaths.some(p => violationDetails.includes(p))
    ) {
      return
    }

    if (command) {
      for (const [pattern, paths] of commandPatterns) {
        if (
          command.includes(pattern) &&
          paths.some(p => violationDetails.includes(p))
        ) {
          return
        }
      }
    }

    const kind = classifyMacOSViolationKind(violationDetails)
    const violationPath =
      kind === 'filesystem'
        ? extractMacOSViolationPath(violationDetails)
        : undefined
    callback({
      line: violationDetails,
      command,
      encodedCommand,
      timestamp: new Date(),
      ...(kind ? { kind } : {}),
      ...(violationPath ? { path: violationPath } : {}),
    })
  }

  let pendingViolation: string | undefined
  let flushTimer: ReturnType<typeof setTimeout> | undefined
  const flushPending = (commandLine?: string): void => {
    if (flushTimer) {
      clearTimeout(flushTimer)
      flushTimer = undefined
    }
    if (!pendingViolation) return
    const v = pendingViolation
    pendingViolation = undefined
    emitViolation(v, commandLine)
  }

  const rl = logProcess.stdout
    ? createInterface({ input: logProcess.stdout })
    : undefined
  rl?.on('line', line => {
    if (line.includes('Sandbox:') && line.includes('deny')) {
      flushPending()
      if (cmdExtractRegex.test(line)) {
        emitViolation(line)
      } else {
        pendingViolation = line
        flushTimer = setTimeout(() => flushPending(), 20)
        flushTimer.unref?.()
      }
      return
    }
    if (pendingViolation && line.startsWith('CMD64_')) {
      flushPending(line)
      return
    }
    flushPending()
  })
  rl?.on('close', () => flushPending())

  logProcess.stderr?.on('data', (data: Buffer) => {
    logForDebugging(`[Sandbox Monitor] Log stream stderr: ${data.toString()}`)
  })

  logProcess.on('error', (error: Error) => {
    logForDebugging(
      `[Sandbox Monitor] Failed to start log stream: ${error.message}`,
    )
  })

  logProcess.on('exit', (code: number | null) => {
    logForDebugging(`[Sandbox Monitor] Log stream exited with code: ${code}`)
  })

  return () => {
    logForDebugging('[Sandbox Monitor] Stopping log monitor')
    rl?.close()
    flushPending()
    logProcess.kill('SIGTERM')
  }
}
