import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer, type Server, type Socket } from 'node:net'
import { tmpdir } from 'node:os'
import { join, posix } from 'node:path'

import { logForDebugging } from '../utils/debug.js'
import type {
  SandboxViolationCallback,
  SandboxViolationEvent,
} from './macos-sandbox-utils.js'
import type { IgnoreViolationsConfig } from './sandbox-config.js'
import {
  decodeSandboxedCommand,
  normalizePathForSandbox,
  removeTrailingGlobSuffix,
} from './sandbox-utils.js'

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
  ignoreViolations?: IgnoreViolationsConfig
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
export function startLinuxSandboxViolationMonitor(
  callback: SandboxViolationCallback,
  opts: LinuxViolationMonitorOptions,
): LinuxViolationMonitor {
  const normalizePrefix = (p: string): string => {
    const norm = normalizePathForSandbox(removeTrailingGlobSuffix(p)).replace(
      /\/+$/,
      '',
    )
    return norm || '/'
  }
  const allowWritePaths = opts.allowWritePaths.map(normalizePrefix)
  const denyWritePaths = opts.denyWritePaths.map(normalizePrefix)
  const { ignoreViolations } = opts

  // sun_path is 108 bytes; mkdtemp under tmpdir() keeps us well under.
  const sockDir = mkdtempSync(join(tmpdir(), 'srt-obs-'))
  const sockPath = join(sockDir, `s${randomBytes(4).toString('hex')}.sock`)

  const wildcardPaths = ignoreViolations?.['*'] ?? []
  const commandPatterns = ignoreViolations
    ? Object.entries(ignoreViolations).filter(([k]) => k !== '*')
    : []

  const underPrefix = (p: string, prefix: string): boolean =>
    p === prefix || p.startsWith(prefix.endsWith('/') ? prefix : prefix + '/')

  /** A write attempt is a violation iff bwrap would refuse it: outside every
   *  allowWrite prefix, or back inside a denyWrite carve-out. apply-seccomp
   *  resolves relative paths against the tracee's cwd/dirfd before emitting,
   *  so events arrive absolute; the joined form may still contain ./ and
   *  ../ segments, which must be collapsed before prefix comparison. */
  const isDenied = (p: string): boolean => {
    const norm = posix.normalize(p)
    if (denyWritePaths.some(d => underPrefix(norm, d))) return true
    return !allowWritePaths.some(a => underPrefix(norm, a))
  }

  const shouldIgnore = (path: string, command: string | undefined): boolean => {
    if (wildcardPaths.some(w => path.includes(w))) return true
    if (command) {
      for (const [pattern, paths] of commandPatterns) {
        if (command.includes(pattern) && paths.some(w => path.includes(w))) {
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
    if (ev.observe_init_error) {
      logForDebugging(
        `[Sandbox Linux Monitor] observe filter not installed: ${ev.observe_init_error}`,
      )
      return
    }
    if (typeof ev.path !== 'string') return
    // Only resolved absolute paths are classifiable. Anything else means
    // resolution failed upstream (or an old producer): this channel is
    // best-effort telemetry, so drop rather than guess.
    if (!ev.path.startsWith('/')) return
    if (!isDenied(ev.path)) return

    let command: string | undefined
    if (encodedCommand) {
      try {
        command = decodeSandboxedCommand(encodedCommand)
      } catch {
        /* ignore */
      }
    }
    if (shouldIgnore(ev.path, command)) return

    const violation: SandboxViolationEvent = {
      line: `deny ${ev.syscall ?? 'syscall'} ${ev.path}`,
      command,
      encodedCommand,
      timestamp: new Date(),
    }
    callback(violation)
  }

  let resolveReady: () => void
  const ready = new Promise<void>(res => {
    resolveReady = res
  })

  let observeSocketPath: string | undefined = sockPath

  const server: Server = createServer(conn => {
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
        let ev: ObserveEvent
        try {
          ev = JSON.parse(raw) as ObserveEvent
        } catch {
          continue
        }
        // First line from each apply-seccomp instance is the encodedCommand
        // header; subsequent lines may also carry it but the header is
        // authoritative for this connection.
        if (ev.encodedCommand && encodedCommand === undefined) {
          encodedCommand = ev.encodedCommand
        }
        handleEvent(ev, encodedCommand ?? ev.encodedCommand)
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
        pending =
          start === pending.length ? Buffer.alloc(0) : pending.subarray(start)
      }
    })
    conn.on('error', () => {})
  })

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
