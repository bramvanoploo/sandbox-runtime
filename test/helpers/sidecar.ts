import { spawn } from 'node:child_process'
import * as fs from 'node:fs'
import * as path from 'node:path'

export const CLI_PATH = path.join(process.cwd(), 'dist', 'cli.js')

export interface CliEvent {
  type: string
  requestId?: string
  kind?: string
  host?: string
  port?: number
  line?: string
  path?: string
  reason?: string
  source?: string
  rule?: string
  command?: string
  message?: string
  timestamp?: string
  pid?: number | null
  code?: number | null
  signal?: string | null
  warnings?: Array<{ code: string; message: string }>
}

export interface SidecarRunOptions {
  settingsPath: string
  command: string
  /** Opens control fd 4 for config pushes. */
  controlFd?: boolean
  /** Adds --ask-network (requires controlFd). */
  askNetwork?: boolean
  extraArgs?: string[]
  timeoutMs?: number
  /** Fragment naming the child in timeout errors (defaults to the run mode). */
  label?: string
  /** Fires per parsed event, with fd 4 for responses/config pushes. */
  onEvent?: (
    event: CliEvent,
    control: NodeJS.WritableStream,
    child: ReturnType<typeof spawn>,
  ) => void
  /** Fires once after spawn, for fd 4 writes that need no event first. */
  onSpawn?: (
    control: NodeJS.WritableStream | undefined,
    child: ReturnType<typeof spawn>,
  ) => void
}

/** Spawn the sidecar CLI with events on fd 3 (and control on fd 4 when controlFd/askNetwork), returning parsed NDJSON events. */
export async function runSidecar(opts: SidecarRunOptions): Promise<{
  exitCode: number | null
  stdout: string
  stderr: string
  events: CliEvent[]
}> {
  const useControl = opts.askNetwork || !!opts.controlFd
  const args = ['--settings', opts.settingsPath, '--events-fd', '3']
  if (useControl) args.push('--control-fd', '4')
  if (opts.askNetwork) args.push('--ask-network')
  args.push(...(opts.extraArgs ?? []), '-c', opts.command)
  const child = spawn('node', [CLI_PATH, ...args], {
    stdio: ['inherit', 'pipe', 'pipe', 'pipe', ...(useControl ? ['pipe'] : [])],
  })

  let stdout = ''
  let stderr = ''
  child.stdout?.on('data', (chunk: Buffer) => {
    stdout += chunk.toString('utf8')
  })
  child.stderr?.on('data', (chunk: Buffer) => {
    stderr += chunk.toString('utf8')
  })

  const events: CliEvent[] = []
  let eventsBuf = ''
  const fd3 = child.stdio[3]
  const fd4 = useControl
    ? (child.stdio[4] as NodeJS.WritableStream | undefined)
    : undefined
  fd4?.on('error', () => {})
  opts.onSpawn?.(fd4, child)

  if (fd3 && 'on' in fd3) {
    fd3.on('data', (chunk: Buffer) => {
      eventsBuf += chunk.toString('utf8')
      let nl = eventsBuf.indexOf('\n')
      while (nl !== -1) {
        const line = eventsBuf.slice(0, nl).trim()
        eventsBuf = eventsBuf.slice(nl + 1)
        if (line) {
          const ev = JSON.parse(line) as CliEvent
          events.push(ev)
          if (fd4 && opts.onEvent) opts.onEvent(ev, fd4, child)
        }
        nl = eventsBuf.indexOf('\n')
      }
    })
  }

  const exitCode = await new Promise<number | null>((resolve, reject) => {
    const label =
      opts.label ?? (opts.askNetwork ? 'srt --ask-network' : 'srt sidecar')
    const timer = setTimeout(() => {
      child.kill('SIGKILL')
      reject(
        new Error(
          `Timed out waiting for ${label} child.\nstdout: ${stdout}\nstderr: ${stderr}`,
        ),
      )
    }, opts.timeoutMs ?? 15_000)
    child.on('error', err => {
      clearTimeout(timer)
      reject(err)
    })
    child.on('exit', code => {
      clearTimeout(timer)
      resolve(code)
    })
  })

  if (eventsBuf.trim()) {
    events.push(JSON.parse(eventsBuf.trim()) as CliEvent)
  }

  return { exitCode, stdout, stderr, events }
}

/** Write the standard settings file (empty filesystem rules unless overridden) and return its path. */
export function writeSettings(
  dir: string,
  network: { allowedDomains: string[]; deniedDomains: string[] },
  filesystem = { denyRead: [], allowWrite: [], denyWrite: [] },
): string {
  const settingsPath = path.join(dir, 'settings.json')
  fs.writeFileSync(settingsPath, JSON.stringify({ network, filesystem }))
  return settingsPath
}

/**
 * Let Bun's extra-fd socket teardown settle between sidecar spawns. Bun
 * implements extra stdio 'pipe' entries via unix sockets and tears that
 * socket down asynchronously after the child exits; on a fast runner the
 * next spawn can race it (Bun's #createStdioObject throws `Failed to
 * connect` — observed on linux/arm64).
 */
export async function settleExtraFdTeardown(): Promise<void> {
  await new Promise(r => setTimeout(r, 50))
}
