import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type Server, type Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'

import { logForDebugging } from '../utils/debug.js'
import type {
  SandboxViolationCallback,
  SandboxViolationEvent,
} from './sandbox-violation-store.js'
import type { IgnoreViolationsConfig } from './sandbox-config.js'
import {
  decodeSandboxedCommand,
  isAtOrUnder,
  normalizePathForSandbox,
  removeTrailingGlobSuffix,
} from './sandbox-utils.js'

export interface LinuxViolationMonitorPolicy {
  allowWritePaths: string[]
  denyWritePaths: string[]
  /** Literal write paths (not glob patterns; trailing `/**` is preserved). */
  literalAllowWritePaths?: string[]
  literalDenyWritePaths?: string[]
  ignoreViolations?: IgnoreViolationsConfig
  /** When true, filesystem isolation is disabled so writes are not violations. */
  disabled?: boolean
}

export interface LinuxViolationMonitorOptions {
  /**
   * Paths bwrap mounts read-write. apply-seccomp's USER_NOTIF observer
   * reports every write-intent syscall (allowed or not, since the BPF filter
   * cannot see the mount table); a path is treated as a violation only when
   * it is *not* under any of these prefixes, or when it falls under
   * {@link denyWritePaths}.
   */
  allowWritePaths: string[]
  /** Paths bwrap re-mounts read-only inside an allowWrite region. */
  denyWritePaths: string[]
  /** Literal write paths (not glob patterns; trailing `/**` is preserved). */
  literalAllowWritePaths?: string[]
  literalDenyWritePaths?: string[]
  ignoreViolations?: IgnoreViolationsConfig
  /** Map a decoded commandId back to human-readable commandText before ignore/emit. */
  resolveCommandText?: (command: string) => string
  /**
   * Optional dynamic policy getter (e.g. from SandboxManager so live
   * `updateConfig()` changes take effect immediately). Falls back to the
   * static fields above when omitted.
   */
  getPolicy?: () => LinuxViolationMonitorPolicy
}

export interface LinuxViolationMonitor {
  /** Filesystem unix-socket path the listener is bound to. Bind-mount this
   *  into each bwrap sandbox and pass it to apply-seccomp via
   *  SRT_OBSERVE_SOCK. `undefined` if listen() failed (the caller should
   *  proceed without observation). */
  observeSocketPath: string | undefined
  /** Resolves once the listener is bound, or on listen failure. */
  ready: Promise<void>
  stop: () => void
}

interface ObserveEvent {
  nr?: number
  syscall?: string
  pid?: number
  path?: string
  encodedCommand?: string
  observe_init_error?: string
}

/**
 * Linux equivalent of {@link startMacOSSandboxLogMonitor}. Creates a single
 * filesystem unix-socket listener; each `apply-seccomp` instance's outer stub
 * connects to it and writes one JSON line per observed write-intent syscall.
 * The supervise loop lives inside `apply-seccomp` itself (the parent that
 * already waitpid()s the workload), so there is no separate supervisor binary.
 *
 * Unlike Seatbelt's `log stream`, the kernel reports *attempts* here, not
 * denials, so this function intersects each path against the configured
 * allow/deny set before forwarding it as a violation.
 *
 * The reported path is read out of the (untrusted) sandboxed process's memory
 * with process_vm_readv and is therefore ATTACKER-CONTROLLED and racy. bwrap's
 * mount table is the only enforcement boundary; the violation events emitted
 * here are diagnostic hints and must never gate a policy decision.
 *
 * The transport is a *filesystem* unix socket because bwrap runs with
 * `--unshare-net` (abstract sockets are net-namespace-scoped) and bwrap closes
 * inherited fds. Filesystem sockets survive across net + user + mount
 * namespaces as long as the path is bind-mounted into the sandbox.
 */
const MAX_OBSERVE_CONNECTIONS = 64
const OBSERVE_SOCKET_IDLE_MS = 30_000
const MAX_EVENTS_PER_SEC = 5000
const MAX_VIOLATION_LINE_LEN = 1024

/** Strip control chars and angle brackets so attacker-controlled syscall/path
 *  strings cannot break out of `<sandbox_violations>` tags or inject newlines. */
function sanitizeObserveField(s: string): string {
  // eslint-disable-next-line no-control-regex
  return s.replace(/[\x00-\x1f\x7f<>]/g, '?')
}

export function startLinuxSandboxViolationMonitor(
  callback: SandboxViolationCallback,
  opts: LinuxViolationMonitorOptions,
): LinuxViolationMonitor {
  // Memoize normalization: currentPolicy() runs per kernel event (up to
  // 5000/s), and the same prefixes recur constantly. Pure function of the
  // raw string, so a cache cannot go stale.
  const normalizeCache = new Map<string, string>()
  const normalizeCached = (p: string, literal: boolean): string => {
    const key = `${literal ? 'L' : 'G'}:${p}`
    const cached = normalizeCache.get(key)
    if (cached !== undefined) return cached
    const norm = normalizePathForSandbox(
      literal ? p : removeTrailingGlobSuffix(p),
      { literal },
    ).replace(/\/+$/, '')
    const result = norm || '/'
    normalizeCache.set(key, result)
    return result
  }
  const normalizePrefix = (p: string): string => normalizeCached(p, false)
  const normalizeLiteralPrefix = (p: string): string => normalizeCached(p, true)
  const staticAllow = [
    ...opts.allowWritePaths.map(normalizePrefix),
    ...(opts.literalAllowWritePaths ?? []).map(normalizeLiteralPrefix),
  ]
  const staticDeny = [
    ...opts.denyWritePaths.map(normalizePrefix),
    ...(opts.literalDenyWritePaths ?? []).map(normalizeLiteralPrefix),
  ]

  // sun_path is 108 bytes; mkdtemp under tmpdir() keeps us well under.
  const sockDir = mkdtempSync(join(tmpdir(), 'srt-obs-'))
  const sockPath = join(sockDir, `s${randomBytes(4).toString('hex')}.sock`)

  const currentPolicy = () => {
    if (!opts.getPolicy) {
      return {
        allowWritePaths: staticAllow,
        denyWritePaths: staticDeny,
        ignoreViolations: opts.ignoreViolations,
        disabled: false,
      }
    }
    const p = opts.getPolicy()
    return {
      allowWritePaths: [
        ...p.allowWritePaths.map(normalizePrefix),
        ...(p.literalAllowWritePaths ?? []).map(normalizeLiteralPrefix),
      ],
      denyWritePaths: [
        ...p.denyWritePaths.map(normalizePrefix),
        ...(p.literalDenyWritePaths ?? []).map(normalizeLiteralPrefix),
      ],
      ignoreViolations: p.ignoreViolations,
      disabled: Boolean(p.disabled),
    }
  }

  /** A write attempt is a violation iff bwrap would refuse it: outside every
   *  allowWrite prefix, or back inside a denyWrite carve-out. */
  const isDenied = (
    normPath: string,
    allowWritePaths: string[],
    denyWritePaths: string[],
  ): boolean => {
    if (denyWritePaths.some(d => isAtOrUnder(normPath, d))) return true
    return !allowWritePaths.some(a => isAtOrUnder(normPath, a))
  }

  const shouldIgnore = (
    normPath: string,
    command: string | undefined,
    ignoreViolations: IgnoreViolationsConfig | undefined,
  ): boolean => {
    const wildcardPaths = ignoreViolations?.['*'] ?? []
    if (wildcardPaths.some(w => normPath.includes(w))) return true
    if (command && ignoreViolations) {
      for (const [pattern, paths] of Object.entries(ignoreViolations)) {
        if (pattern === '*') continue
        if (
          command.includes(pattern) &&
          paths.some(w => normPath.includes(w))
        ) {
          return true
        }
      }
    }
    return false
  }

  const handleEvent = (
    ev: ObserveEvent,
    encodedCommand: string | undefined,
  ): void => {
    if (typeof ev.observe_init_error === 'string' && ev.observe_init_error) {
      logForDebugging(
        `[Sandbox Linux Monitor] observe filter not installed: ${sanitizeObserveField(ev.observe_init_error)}`,
      )
      return
    }
    if (typeof ev.path !== 'string') return
    // Only resolved absolute paths are classifiable. Anything else means
    // resolution failed upstream (or an old producer): this channel is
    // best-effort telemetry, so drop rather than guess.
    if (!ev.path.startsWith('/')) return
    const policy = currentPolicy()
    if (policy.disabled) return

    const normPath = posix.normalize(ev.path)
    if (!isDenied(normPath, policy.allowWritePaths, policy.denyWritePaths)) {
      return
    }

    let command: string | undefined
    if (encodedCommand) {
      try {
        const decoded = decodeSandboxedCommand(encodedCommand)
        command = opts.resolveCommandText
          ? opts.resolveCommandText(decoded)
          : decoded
      } catch {
        /* ignore */
      }
    }
    if (shouldIgnore(normPath, command, policy.ignoreViolations)) return

    const safeSyscall =
      typeof ev.syscall === 'string' && ev.syscall
        ? sanitizeObserveField(ev.syscall).slice(0, 64)
        : 'syscall'
    // Report the path as spelled (after sanitizing control chars/tags) while
    // evaluating policy and ignore rules against posix.normalize(ev.path).
    const safePath = sanitizeObserveField(ev.path)
    const line = `deny ${safeSyscall} ${safePath}`.slice(
      0,
      MAX_VIOLATION_LINE_LEN,
    )
    const violation: SandboxViolationEvent = {
      line,
      command,
      encodedCommand,
      timestamp: new Date(),
      kind: 'filesystem',
      path: safePath,
    }
    callback(violation)
  }

  let resolveReady: () => void
  const ready = new Promise<void>(res => {
    resolveReady = res
  })

  let observeSocketPath: string | undefined = sockPath
  let eventWindowStart = Date.now()
  let eventsInWindow = 0

  const server: Server = createServer(conn => {
    conn.setTimeout(OBSERVE_SOCKET_IDLE_MS, () => conn.destroy())
    let encodedCommand: string | undefined
    // The observe socket is bind-mounted into the sandbox, so the peer is
    // attacker-controlled: bound our own buffering. A newline-free stream
    // would otherwise grow the host process without bound (readline keeps
    // everything until a line completes), and checking only completed lines
    // would kill legitimate bursts of events packed into one chunk. Decode
    // complete lines from a capped Buffer — a multi-byte UTF-8 character
    // can split across chunks, so never decode partial data.
    const MAX_LINE_BYTES = 65536
    let pending: Buffer = Buffer.alloc(0)
    conn.on('data', (chunk: Buffer) => {
      pending = pending.length ? Buffer.concat([pending, chunk]) : chunk
      let start = 0
      let nl: number
      while ((nl = pending.indexOf(0x0a, start)) !== -1) {
        const lineLen = nl - start
        if (lineLen > MAX_LINE_BYTES) {
          logForDebugging(
            '[Sandbox Linux Monitor] observe line exceeded ' +
              `${MAX_LINE_BYTES} bytes — dropping connection`,
            { level: 'warn' },
          )
          conn.destroy()
          return
        }
        const raw = pending.subarray(start, nl).toString('utf8')
        start = nl + 1
        if (!raw) continue

        // Global event rate cap so a noisy/hostile sandbox cannot spin the
        // host event loop with JSON parsing.
        const now = Date.now()
        if (now - eventWindowStart >= 1000) {
          eventWindowStart = now
          eventsInWindow = 0
        }
        if (++eventsInWindow > MAX_EVENTS_PER_SEC) {
          continue
        }

        let ev: ObserveEvent
        try {
          const parsed: unknown = JSON.parse(raw)
          if (typeof parsed !== 'object' || parsed === null) continue
          ev = parsed as ObserveEvent
        } catch {
          continue
        }
        // First line from each apply-seccomp instance is the encodedCommand
        // header; subsequent lines may also carry it but the header is
        // authoritative for this connection.
        const evCmd =
          typeof ev.encodedCommand === 'string' && ev.encodedCommand
            ? ev.encodedCommand
            : undefined
        if (evCmd && encodedCommand === undefined) {
          encodedCommand = evCmd
        }
        handleEvent(ev, encodedCommand ?? evCmd)
      }
      if (pending.length - start > MAX_LINE_BYTES) {
        logForDebugging(
          '[Sandbox Linux Monitor] observe stream exceeded ' +
            `${MAX_LINE_BYTES} bytes without a newline — dropping connection`,
          { level: 'warn' },
        )
        conn.destroy()
        return
      }
      if (start > 0) {
        // Copy remaining tail so the old multi-KB slab can be GC'd.
        pending =
          start === pending.length
            ? Buffer.alloc(0)
            : Buffer.from(pending.subarray(start))
      }
    })
    conn.on('error', () => {})
  })
  server.maxConnections = MAX_OBSERVE_CONNECTIONS

  server.on('error', err => {
    logForDebugging(
      `[Sandbox Linux Monitor] listen failed: ${err.message} - violation monitoring disabled`,
      { level: 'warn' },
    )
    observeSocketPath = undefined
    try {
      rmSync(sockDir, { recursive: true, force: true })
    } catch {
      /* best effort */
    }
    resolveReady()
  })
  server.listen(sockPath, () => resolveReady())
  server.unref()

  const sockets = new Set<Socket>()
  server.on('connection', s => {
    sockets.add(s)
    s.on('close', () => sockets.delete(s))
  })

  const stop = (): void => {
    logForDebugging('[Sandbox Linux Monitor] stopping')
    for (const s of sockets) s.destroy()
    server.close()
    try {
      rmSync(sockDir, { recursive: true, force: true })
    } catch {
      /* best effort */
    }
  }

  return {
    get observeSocketPath() {
      return observeSocketPath
    },
    ready,
    stop,
  }
}
