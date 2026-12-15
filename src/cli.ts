#!/usr/bin/env node
import { createRequire } from 'node:module'
import { quote } from './utils/shell-quote.js'
import { Command } from 'commander'
import { SandboxManager } from './index.js'
import type { SandboxRuntimeConfig } from './sandbox/sandbox-config.js'
import { spawn } from 'child_process'
import { logForDebugging, redactSecrets } from './utils/debug.js'
import {
  loadConfigFromString,
  loadConfigWithStatus,
} from './utils/config-loader.js'
import { redactUrl } from './sandbox/parent-proxy.js'
import * as readline from 'readline'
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

function parseControlFd(val: string): number {
  if (!/^\d+$/.test(val)) {
    throw new Error(
      `Invalid --control-fd value: ${val} (expected a non-negative integer)`,
    )
  }
  return Number.parseInt(val, 10)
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
      parseControlFd,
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
        },
      ) => {
        let sandboxInitialized = false
        try {
          // Enable debug logging if requested. logForDebugging() reads
          // SRT_DEBUG (not DEBUG, to avoid clashing with the npm `debug`
          // package and other tools) — keep this in sync with utils/debug.ts.
          if (options.debug) {
            process.env.SRT_DEBUG = 'true'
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
          const configPath = options.settings || getDefaultConfigPath()
          const loaded = loadConfigWithStatus(configPath)
          let runtimeConfig: SandboxRuntimeConfig
          if (loaded.status === 'ok') {
            runtimeConfig = loaded.config
          } else if (loaded.status === 'invalid' || options.settings) {
            console.error(
              `Error: Could not load settings from ${configPath} (missing, unreadable, or invalid). ` +
                'Refusing to run with the default config.',
            )
            process.exit(1)
          } else {
            logForDebugging(
              `No config found at ${configPath}, using default config`,
            )
            runtimeConfig = getDefaultConfig()
          }

          // Initialize sandbox with config
          logForDebugging('Initializing sandbox...')
          await SandboxManager.initialize(runtimeConfig)
          sandboxInitialized = true

          // Set up control fd for dynamic config updates if specified
          let controlReader: readline.Interface | null = null
          if (options.controlFd !== undefined) {
            try {
              const controlStream = fs.createReadStream('', {
                fd: options.controlFd,
              })
              controlReader = readline.createInterface({
                input: controlStream,
                crlfDelay: Infinity,
              })

              controlReader.on('line', line => {
                const newConfig = loadConfigFromString(line)
                if (newConfig) {
                  try {
                    SandboxManager.updateConfig(newConfig)
                    logForDebugging(
                      `Config updated from control fd: ${redactConfigForDebug(newConfig)}`,
                    )
                  } catch (err) {
                    logForDebugging(
                      `Failed to apply config from control fd (ignored): ${err instanceof Error ? err.message : String(err)}`,
                      { level: 'warn' },
                    )
                  }
                } else if (line.trim()) {
                  // Only log non-empty lines that failed to parse; omit raw
                  // line contents so credentials in malformed JSON aren't logged.
                  logForDebugging(
                    `Invalid config on control fd (ignored, ${line.length} bytes)`,
                  )
                }
              })

              controlReader.on('error', err => {
                logForDebugging(`Control fd error: ${err.message}`)
              })

              logForDebugging(
                `Listening for config updates on fd ${options.controlFd}`,
              )
            } catch (err) {
              logForDebugging(
                `Failed to open control fd ${options.controlFd}: ${err instanceof Error ? err.message : String(err)}`,
              )
            }
          }

          // Cleanup control reader on exit
          process.on('exit', () => {
            controlReader?.close()
          })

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

          // Handle process exit
          child.on('exit', async (code, signal) => {
            // Clean up bwrap mount point artifacts and await async session
            // teardown (unix sockets, CA temp dirs, masked file store).
            SandboxManager.cleanupAfterCommand()
            await SandboxManager.reset()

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
