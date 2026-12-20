#!/usr/bin/env node
import { randomUUID } from 'node:crypto'
import { createRequire } from 'node:module'
import * as net from 'node:net'
import type { Readable } from 'node:stream'
import { quote } from './utils/shell-quote.js'
import { Command } from 'commander'
import {
  SandboxManager,
  detectHostEnvironment,
  resolveCapabilities,
} from './index.js'
import type { SandboxRuntimeConfig } from './sandbox/sandbox-config.js'
import type {
  SandboxAskCallback,
  SandboxAskDecision,
} from './sandbox/sandbox-schemas.js'
import { spawn } from 'child_process'
import { logForDebugging, redactSecrets } from './utils/debug.js'
import {
  loadConfigFromString,
  loadConfigWithStatus,
} from './utils/config-loader.js'
import { redactUrl } from './sandbox/parent-proxy.js'
import * as fs from 'fs'
import * as path from 'path'
import * as os from 'os'

/**
 * Get default config path
 */
function getDefaultConfigPath(): string {
  return path.join(os.homedir(), '.srt-settings.json')
}

/**
 * Create a minimal default config if no config file exists
 */
function getDefaultConfig(): SandboxRuntimeConfig {
  return {
    network: {
      allowedDomains: [],
      deniedDomains: [],
    },
    filesystem: {
      denyRead: [],
      allowRead: [],
      allowWrite: [],
      denyWrite: [],
    },
  }
}

/**
 * Load config from `settingsPath` (or `~/.srt-settings.json`), failing closed
 * on invalid files or missing explicit `--settings` paths. Returns
 * `undefined` only when the default config file does not exist.
 */
function loadCliConfig(
  settingsPath?: string,
): SandboxRuntimeConfig | undefined {
  const configPath = settingsPath || getDefaultConfigPath()
  const loaded = loadConfigWithStatus(configPath)
  if (loaded.status === 'ok') {
    return loaded.config
  }
  if (loaded.status === 'invalid' || settingsPath) {
    console.error(
      `Error: Could not load settings from ${configPath} (missing, unreadable, or invalid). ` +
        'Refusing to run with the default config.',
    )
    process.exit(1)
  }
  return undefined
}

function parseFd(flagName: string): (val: string) => number {
  return (val: string) => {
    if (!/^\d+$/.test(val)) {
      throw new Error(
        `Invalid ${flagName} value: ${val} (expected a non-negative integer)`,
      )
    }
    const fd = Number.parseInt(val, 10)
    if (fd < 3) {
      // Descriptors 0-2 belong to the parent's stdio; using them corrupts
      // output or reads the wrong end of the channel.
      throw new Error(
        `Invalid ${flagName} value: ${val} (reserved descriptors 0-2)`,
      )
    }
    return fd
  }
}

function openControlStream(fd: number): Readable {
  const isBun = typeof (globalThis as { Bun?: unknown }).Bun !== 'undefined'
  if (!isBun) {
    const stat = fs.fstatSync(fd)
    if (stat.isFIFO() || stat.isSocket()) {
      // On Node.js, fs.createReadStream on a pipe/socket runs blocking
      // uv_fs_read on the libuv threadpool, which hangs process.exit() until
      // the peer closes the fd. net.Socket uses non-blocking I/O instead.
      return new net.Socket({ fd, readable: true, writable: false })
    }
  }
  return fs.createReadStream('', { fd })
}

// A control-fd config update is a small JSON document; cap the pending
// buffer so a flooding writer cannot exhaust sidecar memory.
const MAX_CONTROL_LINE_LENGTH = 1_048_576

const DEFAULT_ASK_TIMEOUT_MS = 30_000
const MIN_ASK_TIMEOUT_MS = 1_000
const MAX_ASK_TIMEOUT_MS = 300_000
const MAX_PENDING_ASKS = 128
/** Wire value hosts match on when a pending prompt is denied without a host answer. */
const ASK_CHANNEL_CLOSED = 'ask-channel-closed'

function parseAskTimeoutMs(val: string): number {
  const ms = /^\d+$/.test(val) ? Number.parseInt(val, 10) : Number.NaN
  if (
    !Number.isSafeInteger(ms) ||
    ms < MIN_ASK_TIMEOUT_MS ||
    ms > MAX_ASK_TIMEOUT_MS
  ) {
    throw new Error(
      `Invalid --ask-timeout-ms value: ${val} (expected an integer between ${MIN_ASK_TIMEOUT_MS} and ${MAX_ASK_TIMEOUT_MS})`,
    )
  }
  return ms
}

type ParsedAskResponse =
  | { ok: true; requestId: string; decision: SandboxAskDecision }
  | { ok: false; message: string }

function parseAskResponse(obj: Record<string, unknown>): ParsedAskResponse {
  if (typeof obj.requestId !== 'string' || obj.requestId.trim().length === 0) {
    return {
      ok: false,
      message: 'Invalid ask_response: requestId must be a non-empty string',
    }
  }
  if (typeof obj.allow !== 'boolean') {
    return {
      ok: false,
      message: 'Invalid ask_response: allow must be a boolean',
    }
  }
  if (obj.reason !== undefined && typeof obj.reason !== 'string') {
    return {
      ok: false,
      message: 'Invalid ask_response: reason must be a string',
    }
  }
  const decision: SandboxAskDecision = obj.allow
    ? true
    : obj.reason !== undefined && obj.reason.length > 0
      ? { allow: false, reason: obj.reason }
      : false
  return { ok: true, requestId: obj.requestId, decision }
}

function redactConfigForDebug(cfg: SandboxRuntimeConfig): string {
  const clone = redactSecrets(cfg) as SandboxRuntimeConfig
  const parentProxy = clone.network.parentProxy
  if (parentProxy) {
    if (parentProxy.http !== undefined) {
      parentProxy.http = safeRedactProxyString(parentProxy.http)
    }
    if (parentProxy.https !== undefined) {
      parentProxy.https = safeRedactProxyString(parentProxy.https)
    }
  }
  return JSON.stringify(clone)
}

function safeRedactProxyString(raw: string): string {
  try {
    const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(raw)
      ? raw
      : `http://${raw}`
    return redactUrl(new URL(withScheme))
  } catch {
    return raw.replace(/\/\/[^@/]*@/, '//***:***@')
  }
}

function getCliVersion(): string {
  if (process.env.SRT_EMBEDDED_VERSION) {
    return process.env.SRT_EMBEDDED_VERSION
  }
  try {
    const require = createRequire(import.meta.url)
    const pkg = require('../package.json') as { version?: string }
    if (pkg.version) return pkg.version
  } catch {
    // Fallback if package.json cannot be resolved
  }
  return process.env.npm_package_version || '0.0.0'
}

async function main(): Promise<void> {
  const program = new Command()

  program
    .name('srt')
    .description(
      'Run commands in a sandbox with network and filesystem restrictions',
    )
    .version(getCliVersion())
    .enablePositionalOptions()
    .passThroughOptions()

  // Default command - run command in sandbox
  program
    .argument('[command...]', 'command to run in the sandbox')
    .option('-d, --debug', 'enable debug logging')
    .option(
      '-s, --settings <path>',
      'path to config file (default: ~/.srt-settings.json)',
    )
    .option(
      '-c <command>',
      'run command string directly (like sh -c), no escaping applied',
    )
    .option(
      '--control-fd <fd>',
      'read config updates from file descriptor (JSON lines protocol)',
      parseFd('--control-fd'),
    )
    .option(
      '--events-fd <fd>',
      'write structured sandbox events as JSON lines to file descriptor',
      parseFd('--events-fd'),
    )
    .option(
      '--ask-network',
      'prompt via --events-fd and await allow/deny responses on --control-fd for unmatched network hosts',
    )
    .option(
      '--ask-timeout-ms <ms>',
      `timeout in ms per --ask-network prompt (default: ${DEFAULT_ASK_TIMEOUT_MS}, range: ${MIN_ASK_TIMEOUT_MS}..${MAX_ASK_TIMEOUT_MS})`,
      parseAskTimeoutMs,
    )
    .option(
      '--check-env',
      'print JSON environment and dependency diagnostics and exit',
    )
    .allowUnknownOption()
    .action(
      async (
        commandArgs: string[],
        options: {
          debug?: boolean
          settings?: string
          c?: string
          controlFd?: number
          eventsFd?: number
          askNetwork?: boolean
          askTimeoutMs?: number
          checkEnv?: boolean
        },
      ) => {
        let sandboxInitialized = false
        let eventsStream: fs.WriteStream | null = null
        let unsubscribeViolations: (() => void) | null = null
        let unsubscribeNetworkAllowed: (() => void) | null = null

        interface PendingAsk {
          resolve: (decision: SandboxAskDecision) => void
          timer: ReturnType<typeof setTimeout>
        }
        const pendingAsks = new Map<string, PendingAsk>()
        let askChannelClosed = false

        const settlePendingAsk = (
          requestId: string,
          decision: SandboxAskDecision,
        ): boolean => {
          const pending = pendingAsks.get(requestId)
          if (!pending) return false
          pendingAsks.delete(requestId)
          clearTimeout(pending.timer)
          pending.resolve(decision)
          return true
        }

        const denyAllPendingAsks = (reason: string) => {
          askChannelClosed = true
          for (const requestId of [...pendingAsks.keys()]) {
            settlePendingAsk(requestId, { allow: false, reason })
          }
        }

        const writeEvent = (event: Record<string, unknown>): boolean => {
          if (
            !eventsStream ||
            eventsStream.destroyed ||
            !eventsStream.writable
          ) {
            return false
          }
          try {
            eventsStream.write(`${JSON.stringify(event)}\n`)
            return true
          } catch {
            // Ignore broken pipe / closed reader
            return false
          }
        }

        const closeEventsStream = async () => {
          unsubscribeViolations?.()
          unsubscribeViolations = null
          unsubscribeNetworkAllowed?.()
          unsubscribeNetworkAllowed = null
          const stream = eventsStream
          eventsStream = null
          if (!stream || stream.destroyed) return
          await new Promise<void>(resolve => {
            const finish = () => {
              clearTimeout(timer)
              if (!stream.destroyed) stream.destroy()
              resolve()
            }
            const timer = setTimeout(finish, 200)
            stream.once('finish', () => {
              clearTimeout(timer)
              resolve()
            })
            stream.once('error', finish)
            stream.end()
          })
        }

        try {
          // Enable debug logging if requested. logForDebugging() reads
          // SRT_DEBUG (not DEBUG, to avoid clashing with the npm `debug`
          // package and other tools) — keep this in sync with utils/debug.ts.
          if (options.debug) {
            process.env.SRT_DEBUG = 'true'
          }

          if (options.checkEnv) {
            const checkConfig = loadCliConfig(options.settings)

            const dependencies = SandboxManager.checkDependencies(checkConfig)
            const hostEnvironment = detectHostEnvironment()
            const hasActiveCaps =
              checkConfig?.capabilities &&
              Object.values(checkConfig.capabilities).some(Boolean)
            const resolvedCapabilities =
              checkConfig && hasActiveCaps
                ? (() => {
                    const resolved = resolveCapabilities(
                      checkConfig,
                      hostEnvironment,
                    )
                    return {
                      warnings: resolved.warnings,
                      envPassthrough: resolved.envPassthrough,
                    }
                  })()
                : undefined

            console.log(
              JSON.stringify({
                version: getCliVersion(),
                dependencies,
                hostEnvironment,
                ...(resolvedCapabilities ? { resolvedCapabilities } : {}),
              }),
            )
            process.exit(0)
          }

          // Fail closed if --ask-network is requested without both IPC channels.
          if (
            options.askNetwork &&
            (options.eventsFd === undefined || options.controlFd === undefined)
          ) {
            console.error(
              'Error: --ask-network requires both --events-fd and --control-fd.',
            )
            process.exit(1)
          }

          // Validate command presence BEFORE initializing proxies/bridges so
          // invalid invocations never spin up resources.
          if (options.c === undefined && commandArgs.length === 0) {
            console.error(
              'Error: No command specified. Use -c <command> or provide command arguments.',
            )
            process.exit(1)
          }

          let preparedCommand: string
          if (options.c !== undefined) {
            preparedCommand = options.c
            logForDebugging(`Command string mode (-c): ${preparedCommand}`)
          } else {
            preparedCommand = quote(commandArgs)
            logForDebugging(`Original command: ${preparedCommand}`)
          }

          // Load config from file. Always fail closed when an existing file
          // is malformed or fails validation, even at the default path.
          let runtimeConfig = loadCliConfig(options.settings)
          if (!runtimeConfig) {
            logForDebugging(
              `No config found at ${getDefaultConfigPath()}, using default config`,
            )
            runtimeConfig = getDefaultConfig()
          }

          // Fail closed if --ask-network is requested while network isolation
          // is disabled: no proxy runs, so interactive host approval would
          // silently never be consulted.
          if (options.askNetwork && runtimeConfig.network.disabled) {
            console.error(
              'Error: --ask-network cannot be used when network.disabled is true.',
            )
            process.exit(1)
          }

          // Open events fd stream if requested
          if (options.eventsFd !== undefined) {
            try {
              // `fd` wins over `path`; the empty string is a required placeholder.
              eventsStream = fs.createWriteStream('', { fd: options.eventsFd })
              eventsStream.on('error', err => {
                logForDebugging(`Events fd error: ${err.message}`)
                denyAllPendingAsks(ASK_CHANNEL_CLOSED)
              })
              eventsStream.on('close', () => {
                denyAllPendingAsks(ASK_CHANNEL_CLOSED)
              })
            } catch (err) {
              const message = err instanceof Error ? err.message : String(err)
              if (options.askNetwork) {
                throw new Error(
                  `Failed to open events fd ${options.eventsFd}: ${message}`,
                )
              }
              logForDebugging(
                `Failed to open events fd ${options.eventsFd}: ${message}`,
              )
            }
          }

          const askTimeoutMs = options.askTimeoutMs ?? DEFAULT_ASK_TIMEOUT_MS
          const sandboxAskCallback: SandboxAskCallback | undefined =
            options.askNetwork
              ? async params => {
                  if (
                    askChannelClosed ||
                    !eventsStream ||
                    eventsStream.destroyed ||
                    !eventsStream.writable
                  ) {
                    return { allow: false, reason: ASK_CHANNEL_CLOSED }
                  }
                  if (pendingAsks.size >= MAX_PENDING_ASKS) {
                    logForDebugging(
                      `Pending ask_network queue full (${pendingAsks.size}/${MAX_PENDING_ASKS}), denying ${params.host}:${params.port}`,
                      { level: 'warn' },
                    )
                    return { allow: false, reason: 'ask-queue-full' }
                  }

                  const requestId = randomUUID()
                  return await new Promise<SandboxAskDecision>(resolve => {
                    const timer = setTimeout(() => {
                      settlePendingAsk(requestId, {
                        allow: false,
                        reason: 'ask-timeout',
                      })
                    }, askTimeoutMs)
                    timer.unref()

                    pendingAsks.set(requestId, { resolve, timer })

                    const wrote = writeEvent({
                      type: 'ask_network',
                      requestId,
                      host: params.host,
                      ...(params.port !== undefined
                        ? { port: params.port }
                        : {}),
                      timestamp: new Date().toISOString(),
                    })
                    if (!wrote) {
                      settlePendingAsk(requestId, {
                        allow: false,
                        reason: ASK_CHANNEL_CLOSED,
                      })
                    }
                  })
                }
              : undefined

          // Initialize sandbox with config
          logForDebugging('Initializing sandbox...')
          await SandboxManager.initialize(
            runtimeConfig,
            sandboxAskCallback,
            options.eventsFd !== undefined,
          )
          sandboxInitialized = true

          if (eventsStream) {
            unsubscribeViolations =
              SandboxManager.getSandboxViolationStore().onViolation(v => {
                writeEvent({
                  type: 'violation',
                  ...(v.kind ? { kind: v.kind } : {}),
                  line: v.line,
                  ...(v.path ? { path: v.path } : {}),
                  ...(v.host !== undefined ? { host: v.host } : {}),
                  ...(v.port !== undefined ? { port: v.port } : {}),
                  ...(v.reason ? { reason: v.reason } : {}),
                  ...(v.command ? { command: v.command } : {}),
                  timestamp: v.timestamp.toISOString(),
                })
              })
            unsubscribeNetworkAllowed = SandboxManager.onNetworkAllowed(e => {
              writeEvent({
                type: 'network_allowed',
                host: e.host,
                port: e.port,
                source: e.source,
                ...(e.rule !== undefined ? { rule: e.rule } : {}),
                ...(e.command !== undefined ? { command: e.command } : {}),
                timestamp: e.timestamp.toISOString(),
              })
            })
          }

          // Set up control fd for dynamic config updates if specified
          let controlStream: Readable | null = null
          if (options.controlFd !== undefined) {
            try {
              controlStream = openControlStream(options.controlFd)
              controlStream.setEncoding('utf8')

              const applyControlLine = (line: string) => {
                if (!line.trim()) {
                  return
                }

                let parsed: unknown
                try {
                  parsed = JSON.parse(line)
                } catch {
                  writeEvent({
                    type: 'config_error',
                    message: 'Invalid config JSON',
                  })
                  // Only log non-empty lines that failed to parse; omit raw
                  // line contents so credentials in malformed JSON aren't logged.
                  logForDebugging(
                    `Invalid config on control fd (ignored, ${line.length} bytes)`,
                  )
                  return
                }

                if (
                  typeof parsed === 'object' &&
                  parsed !== null &&
                  !Array.isArray(parsed) &&
                  (parsed as Record<string, unknown>).type === 'ask_response'
                ) {
                  const res = parseAskResponse(
                    parsed as Record<string, unknown>,
                  )
                  if (!res.ok) {
                    writeEvent({ type: 'config_error', message: res.message })
                    logForDebugging(
                      `Invalid ask_response on control fd (ignored): ${res.message}`,
                      { level: 'warn' },
                    )
                    return
                  }
                  const matched = settlePendingAsk(res.requestId, res.decision)
                  if (matched) {
                    logForDebugging(
                      `Resolved ask_network ${res.requestId}: allow=${res.decision === true}`,
                    )
                  } else {
                    logForDebugging(
                      `Ignoring ask_response for unknown or expired requestId ${res.requestId}`,
                    )
                  }
                  return
                }

                const newConfig = loadConfigFromString(line)
                if (newConfig) {
                  try {
                    SandboxManager.updateConfig(newConfig)
                    writeEvent({ type: 'config_updated' })
                    logForDebugging(
                      `Config updated from control fd: ${redactConfigForDebug(newConfig)}`,
                    )
                  } catch (err) {
                    const message =
                      err instanceof Error ? err.message : String(err)
                    writeEvent({ type: 'config_error', message })
                    logForDebugging(
                      `Failed to apply config from control fd (ignored): ${message}`,
                      { level: 'warn' },
                    )
                  }
                } else {
                  writeEvent({
                    type: 'config_error',
                    message: 'Invalid config JSON',
                  })
                  logForDebugging(
                    `Invalid config on control fd (ignored, ${line.length} bytes)`,
                  )
                }
              }

              // Manual line buffering instead of readline: readline buffers an
              // unbounded line in memory, so a flooding writer can exhaust the
              // sidecar. Cap the pending buffer, report the overflow once, and
              // resync at the next newline so later updates still apply.
              let buffer = ''
              let discarding = false
              controlStream.on('data', (chunk: string) => {
                buffer += chunk
                let nl = buffer.indexOf('\n')
                while (nl !== -1) {
                  const line = buffer.slice(0, nl).replace(/\r$/, '')
                  buffer = buffer.slice(nl + 1)
                  if (!discarding) applyControlLine(line)
                  discarding = false
                  nl = buffer.indexOf('\n')
                }
                if (buffer.length > MAX_CONTROL_LINE_LENGTH) {
                  if (!discarding) {
                    writeEvent({
                      type: 'config_error',
                      message: `control-fd line exceeds ${MAX_CONTROL_LINE_LENGTH} bytes`,
                    })
                    logForDebugging(
                      `Oversized config line on control fd (ignored, ${buffer.length}+ bytes)`,
                      { level: 'warn' },
                    )
                  }
                  discarding = true
                  buffer = ''
                }
              })
              const closeControlStream = () => {
                denyAllPendingAsks(ASK_CHANNEL_CLOSED)
                controlStream?.destroy()
              }
              controlStream.on('end', () => {
                const line = buffer.replace(/\r$/, '')
                if (!discarding && line.trim()) applyControlLine(line)
                closeControlStream()
              })
              controlStream.on('error', err => {
                logForDebugging(`Control fd error: ${err.message}`)
                closeControlStream()
              })
              controlStream.on('close', () => {
                closeControlStream()
              })
              process.on('exit', () => controlStream?.destroy())

              logForDebugging(
                `Listening for config updates on fd ${options.controlFd}`,
              )
            } catch (err) {
              const message = err instanceof Error ? err.message : String(err)
              if (options.askNetwork) {
                throw new Error(
                  `Failed to open control fd ${options.controlFd}: ${message}`,
                )
              }
              logForDebugging(
                `Failed to open control fd ${options.controlFd}: ${message}`,
              )
            }
          }

          logForDebugging(
            JSON.stringify(
              SandboxManager.getNetworkRestrictionConfig(),
              null,
              2,
            ),
          )
          const sandboxedCommand =
            await SandboxManager.wrapWithSandbox(preparedCommand)
          const child = spawn(sandboxedCommand, {
            shell: true,
            stdio: 'inherit',
          })

          if (eventsStream) {
            const warnings =
              runtimeConfig.capabilities &&
              Object.values(runtimeConfig.capabilities).some(Boolean)
                ? resolveCapabilities(runtimeConfig).warnings
                : []
            writeEvent({
              type: 'ready',
              pid: child.pid ?? null,
              warnings,
            })
          }

          let forceExitTimer: ReturnType<typeof setTimeout> | null = null
          // Set when the force timer owns teardown: the child's SIGKILL exit
          // event must not run a second teardown or exit with a different code.
          let escalating = false
          const clearForceExitTimer = () => {
            if (forceExitTimer) {
              clearTimeout(forceExitTimer)
              forceExitTimer = null
            }
          }

          // Handle process exit
          child.on('exit', async (code, signal) => {
            if (escalating) return
            clearForceExitTimer()

            const graceful = signal === 'SIGINT' || signal === 'SIGTERM'
            const exitCode = signal ? (graceful ? 0 : 1) : (code ?? 0)

            const teardownGuard = setTimeout(() => {
              process.exit(exitCode)
            }, 2000)
            teardownGuard.unref()

            try {
              denyAllPendingAsks(ASK_CHANNEL_CLOSED)
              controlStream?.destroy()
              writeEvent({ type: 'exit', code, signal })
              // Clean up bwrap mount point artifacts and await async session
              // teardown (unix sockets, CA temp dirs, masked file store).
              SandboxManager.cleanupAfterCommand()
              await SandboxManager.reset()
              // Close the events stream last so violations raised during
              // teardown still reach the reader before EOF.
              await closeEventsStream()
            } catch (err) {
              const message = err instanceof Error ? err.message : String(err)
              logForDebugging(`Teardown error: ${message}`, { level: 'warn' })
            } finally {
              clearTimeout(teardownGuard)
            }

            if (signal && !graceful) {
              console.error(`Process killed by signal: ${signal}`)
            }
            process.exit(exitCode)
          })

          child.on('error', async error => {
            clearForceExitTimer()
            denyAllPendingAsks(ASK_CHANNEL_CLOSED)
            controlStream?.destroy()
            await closeEventsStream()
            console.error(`Failed to execute command: ${error.message}`)
            if (sandboxInitialized) {
              SandboxManager.cleanupAfterCommand()
              await SandboxManager.reset().catch(() => {})
            }
            process.exit(1)
          })

          const handleShutdownSignal = (sig: 'SIGINT' | 'SIGTERM') => {
            denyAllPendingAsks(ASK_CHANNEL_CLOSED)
            try {
              child.kill(sig)
            } catch {
              // Ignore if already dead
            }
            if (forceExitTimer === null) {
              forceExitTimer = setTimeout(async () => {
                escalating = true
                try {
                  child.kill('SIGKILL')
                } catch {
                  // Ignore if already dead
                }
                controlStream?.destroy()
                // Last resort, but still emit a terminal exit event and
                // best-effort flush it (closeEventsStream caps at 200ms) so
                // the reader does not see bare EOF. reset() is already in
                // flight via SandboxManager's own signal-time cleanup.
                writeEvent({ type: 'exit', code: null, signal: 'SIGKILL' })
                try {
                  SandboxManager.cleanupAfterCommand()
                  await closeEventsStream()
                } finally {
                  process.exit(0)
                }
              }, 3000)
              forceExitTimer.unref()
            }
          }

          // Handle cleanup on interrupt
          process.on('SIGINT', () => handleShutdownSignal('SIGINT'))
          process.on('SIGTERM', () => handleShutdownSignal('SIGTERM'))
        } catch (error) {
          denyAllPendingAsks(ASK_CHANNEL_CLOSED)
          await closeEventsStream()
          console.error(
            `Error: ${error instanceof Error ? error.message : String(error)}`,
          )
          if (sandboxInitialized) {
            SandboxManager.cleanupAfterCommand()
            await SandboxManager.reset().catch(() => {})
          }
          process.exit(1)
        }
      },
    )

  program.parse()
}

main().catch(error => {
  console.error('Fatal error:', error)
  process.exit(1)
})
