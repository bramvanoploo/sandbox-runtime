#!/usr/bin/env node
import { createRequire } from 'node:module'
import { quote } from './utils/shell-quote.js'
import { Command } from 'commander'
import {
  SandboxManager,
  detectHostEnvironment,
  resolveCapabilities,
} from './index.js'
import type { SandboxRuntimeConfig } from './sandbox/sandbox-config.js'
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

// A control-fd config update is a small JSON document; cap the pending
// buffer so a flooding writer cannot exhaust sidecar memory.
const MAX_CONTROL_LINE_LENGTH = 1_048_576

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
          checkEnv?: boolean
        },
      ) => {
        let sandboxInitialized = false
        let eventsStream: fs.WriteStream | null = null
        let unsubscribeViolations: (() => void) | null = null

        const writeEvent = (event: Record<string, unknown>) => {
          if (
            !eventsStream ||
            eventsStream.destroyed ||
            !eventsStream.writable
          ) {
            return
          }
          try {
            eventsStream.write(`${JSON.stringify(event)}\n`)
          } catch {
            // Ignore broken pipe / closed reader
          }
        }

        const closeEventsStream = async () => {
          unsubscribeViolations?.()
          unsubscribeViolations = null
          const stream = eventsStream
          eventsStream = null
          if (!stream || stream.destroyed) return
          await new Promise<void>(resolve => {
            const timer = setTimeout(resolve, 200)
            stream.once('finish', () => {
              clearTimeout(timer)
              resolve()
            })
            stream.once('error', () => {
              clearTimeout(timer)
              resolve()
            })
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

          // Open events fd stream if requested
          if (options.eventsFd !== undefined) {
            try {
              // `fd` wins over `path`; the empty string is a required placeholder.
              eventsStream = fs.createWriteStream('', { fd: options.eventsFd })
              eventsStream.on('error', err => {
                logForDebugging(`Events fd error: ${err.message}`)
              })
            } catch (err) {
              logForDebugging(
                `Failed to open events fd ${options.eventsFd}: ${err instanceof Error ? err.message : String(err)}`,
              )
            }
          }

          // Initialize sandbox with config
          logForDebugging('Initializing sandbox...')
          await SandboxManager.initialize(
            runtimeConfig,
            undefined,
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
          }

          // Set up control fd for dynamic config updates if specified
          if (options.controlFd !== undefined) {
            try {
              // `fd` wins over `path`; the empty string is a required placeholder.
              const controlStream = fs.createReadStream('', {
                fd: options.controlFd,
              })
              controlStream.setEncoding('utf8')

              const applyControlLine = (line: string) => {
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
                } else if (line.trim()) {
                  writeEvent({
                    type: 'config_error',
                    message: 'Invalid config JSON',
                  })
                  // Only log non-empty lines that failed to parse; omit raw
                  // line contents so credentials in malformed JSON aren't logged.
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
              controlStream.on('end', () => {
                const line = buffer.replace(/\r$/, '')
                if (!discarding && line.trim()) applyControlLine(line)
              })
              controlStream.on('error', err => {
                logForDebugging(`Control fd error: ${err.message}`)
              })
              process.on('exit', () => controlStream.destroy())

              logForDebugging(
                `Listening for config updates on fd ${options.controlFd}`,
              )
            } catch (err) {
              logForDebugging(
                `Failed to open control fd ${options.controlFd}: ${err instanceof Error ? err.message : String(err)}`,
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

          // Handle process exit
          child.on('exit', async (code, signal) => {
            writeEvent({ type: 'exit', code, signal })
            // Clean up bwrap mount point artifacts and await async session
            // teardown (unix sockets, CA temp dirs, masked file store).
            SandboxManager.cleanupAfterCommand()
            await SandboxManager.reset()
            // Close the events stream last so violations raised during
            // teardown still reach the reader before EOF.
            await closeEventsStream()

            if (signal) {
              if (signal === 'SIGINT' || signal === 'SIGTERM') {
                process.exit(0)
              } else {
                console.error(`Process killed by signal: ${signal}`)
                process.exit(1)
              }
            }
            process.exit(code ?? 0)
          })

          child.on('error', async error => {
            await closeEventsStream()
            console.error(`Failed to execute command: ${error.message}`)
            if (sandboxInitialized) {
              SandboxManager.cleanupAfterCommand()
              await SandboxManager.reset().catch(() => {})
            }
            process.exit(1)
          })

          // Handle cleanup on interrupt
          process.on('SIGINT', () => {
            child.kill('SIGINT')
          })

          process.on('SIGTERM', () => {
            child.kill('SIGTERM')
          })
        } catch (error) {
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
