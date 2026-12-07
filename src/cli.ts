#!/usr/bin/env node
import { createRequire } from 'node:module'
import { quote } from './utils/shell-quote.js'
import { Command } from 'commander'
import { SandboxManager } from './index.js'
import type { SandboxRuntimeConfig } from './sandbox/sandbox-config.js'
import { spawn } from 'child_process'
import { logForDebugging } from './utils/debug.js'
import {
  loadConfigFromString,
  loadConfigWithStatus,
} from './utils/config-loader.js'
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

  // ── Windows install/uninstall ─────────────────────────────────
  // Self-elevating one-shot install (one UAC prompt). Also
  // available programmatically as installWindowsSandbox().
  program
    .command('windows-install')
    .description(
      'Windows: provision the `srt-sandbox` user account + install WFP ' +
        'filters (one UAC prompt). No logout needed.',
    )
    .option('--sublayer-guid <guid>', 'WFP sublayer GUID')
    .option(
      '--proxy-port-range <lo-hi>',
      'loopback PERMIT port range (e.g. 60080-60089)',
    )
    .option(
      '--sandbox-user <name>',
      'name for the sandbox user account (default: srt-sandbox)',
    )
    .option('--force', 'replace an existing install with different config')
    .action(async (o: Record<string, string | boolean | undefined>) => {
      const { installWindowsSandbox } = await import(
        './sandbox/windows-sandbox-utils.js'
      )
      let range: [number, number] | undefined
      if (typeof o.proxyPortRange === 'string') {
        const match = /^(\d+)-(\d+)$/.exec(o.proxyPortRange.trim())
        if (!match) {
          console.error(
            `Error: Invalid --proxy-port-range ${JSON.stringify(o.proxyPortRange)} (expected "<lo>-<hi>")`,
          )
          process.exit(1)
        }
        range = [Number(match[1]), Number(match[2])]
      }
      try {
        const r = installWindowsSandbox({
          sublayerGuid: o.sublayerGuid as string | undefined,
          proxyPortRange: range,
          sandboxUser: o.sandboxUser as string | undefined,
          force: Boolean(o.force),
        })
        if (r.cancelled) {
          console.error('Install cancelled at the UAC prompt. Nothing changed.')
          process.exit(2)
        }
        console.log(
          `Installed.\n` +
            `  sandbox user: ${r.user.provisioned ? 'provisioned' : 'MISSING'}` +
            (r.user.sid ? ` (${r.user.sid})` : '') +
            `\n` +
            `  WFP:   ${r.wfp.state}, ${r.wfp.filters} filters` +
            (r.wfp.portRange
              ? `, port range ${r.wfp.portRange[0]}-${r.wfp.portRange[1]}`
              : '') +
            `\n\n` +
            `No logout needed — the WFP filter keys on the dedicated ` +
            `\`srt-sandbox\` user's SID, so your network is unaffected.`,
        )
      } catch (e) {
        console.error(`Error: ${(e as Error).message}`)
        process.exit(1)
      }
    })

  program
    .command('windows-uninstall')
    .description(
      'Windows: remove WFP filters + the `srt-sandbox` account (one UAC prompt).',
    )
    .option('--sublayer-guid <guid>', 'WFP sublayer GUID')
    .action(async (o: Record<string, string | undefined>) => {
      const { uninstallWindowsSandbox } = await import(
        './sandbox/windows-sandbox-utils.js'
      )
      try {
        const r = uninstallWindowsSandbox({ sublayerGuid: o.sublayerGuid })
        if (r.cancelled) {
          console.error('Uninstall cancelled at the UAC prompt.')
          process.exit(2)
        }
        console.log('WFP filters and `srt-sandbox` account removed.')
      } catch (e) {
        console.error(`Error: ${(e as Error).message}`)
        process.exit(1)
      }
    })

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
      parseInt,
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
        try {
          // Enable debug logging if requested. logForDebugging() reads
          // SRT_DEBUG (not DEBUG, to avoid clashing with the npm `debug`
          // package and other tools) — keep this in sync with utils/debug.ts.
          if (options.debug) {
            process.env.SRT_DEBUG = 'true'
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
                  logForDebugging(
                    `Config updated from control fd: ${JSON.stringify(newConfig)}`,
                  )
                  SandboxManager.updateConfig(newConfig)
                } else if (line.trim()) {
                  // Only log non-empty lines that failed to parse
                  logForDebugging(
                    `Invalid config on control fd (ignored): ${line}`,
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

          let child
          if (process.platform === 'win32') {
            let winCommand: string
            if (options.c) {
              winCommand = options.c
              logForDebugging(`Command string mode (-c): ${winCommand}`)
            } else if (commandArgs.length > 0) {
              // A literal `"` in an argument cannot survive the trip
              // through cmd.exe /d /s /c and the target's MSVCRT argv
              // parser — both consume it (`""` collapses away), so the
              // command would silently run with corrupted arguments.
              // Reject loudly instead; -c mode lets the caller own the
              // escaping.
              const withQuote = commandArgs.find(arg => arg.includes('"'))
              if (withQuote !== undefined) {
                console.error(
                  'Error: command argument contains a double quote, which ' +
                    `cannot be passed through safely on Windows: ${withQuote}\n` +
                    'Use -c <command> with cmd.exe escaping, or avoid ' +
                    'double quotes in arguments.',
                )
                process.exit(1)
              }
              // On Windows, cmd.exe /d /s /c treats POSIX single quotes as
              // literal characters; quote each argument with double quotes
              // and cmd metacharacter escaping.
              winCommand = commandArgs
                .map(arg =>
                  /[\s"&|<>^()%!]/.test(arg)
                    ? `"${arg.replace(/"/g, '""')}"`
                    : arg,
                )
                .join(' ')
              logForDebugging(`Original command (win32): ${winCommand}`)
            } else {
              console.error(
                'Error: No command specified. Use -c <command> or provide command arguments.',
              )
              process.exit(1)
            }
            // env carries the proxy vars the sandboxed child must inherit.
            const { argv, env } =
              await SandboxManager.wrapWithSandboxArgv(winCommand)
            child = spawn(argv[0], argv.slice(1), {
              shell: false,
              stdio: 'inherit',
              env,
            })
          } else {
            let command: string
            if (options.c) {
              command = options.c
              logForDebugging(`Command string mode (-c): ${command}`)
            } else if (commandArgs.length > 0) {
              command = quote(commandArgs)
              logForDebugging(`Original command: ${command}`)
            } else {
              console.error(
                'Error: No command specified. Use -c <command> or provide command arguments.',
              )
              process.exit(1)
            }
            logForDebugging(
              JSON.stringify(
                SandboxManager.getNetworkRestrictionConfig(),
                null,
                2,
              ),
            )
            const sandboxedCommand =
              await SandboxManager.wrapWithSandbox(command)
            child = spawn(sandboxedCommand, {
              shell: true,
              stdio: 'inherit',
            })
          }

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

          child.on('error', error => {
            console.error(`Failed to execute command: ${error.message}`)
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
