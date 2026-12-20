import * as fs from 'node:fs'
import * as net from 'node:net'
import type { Readable } from 'node:stream'

// A control-fd config update is a small JSON document; cap the pending
// buffer so a flooding writer cannot exhaust sidecar memory.
export const MAX_CONTROL_LINE_LENGTH = 1_048_576

export const DEFAULT_ASK_TIMEOUT_MS = 30_000
export const MIN_ASK_TIMEOUT_MS = 1_000
export const MAX_ASK_TIMEOUT_MS = 300_000
export const MAX_PENDING_ASKS = 128
/** Wire value hosts match on when a pending prompt is denied without a host answer. */
export const ASK_CHANNEL_CLOSED = 'ask-channel-closed'

export function parseFdFlag(flagName: string): (val: string) => number {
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

export function openControlStream(fd: number): Readable {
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
