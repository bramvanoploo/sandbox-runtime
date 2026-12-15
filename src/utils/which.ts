import * as fs from 'node:fs'
import * as path from 'node:path'

function isExecutableFile(candidate: string): boolean {
  try {
    const stat = fs.statSync(candidate)
    if (!stat.isFile()) return false
    fs.accessSync(candidate, fs.constants.X_OK)
    return true
  } catch {
    return false
  }
}

/**
 * Find the path to an executable, similar to the `which` command.
 * Uses Bun.which when running in Bun, falls back to a pure-JS PATH walk
 * under Node.js (avoiding subprocess spawns and missing `which` binaries).
 *
 * @param bin - The name of the executable to find
 * @returns The full path to the executable, or null if not found
 */
export function whichSync(bin: string): string | null {
  if (!bin || bin.startsWith('-')) {
    return null
  }

  // Check if we're running in Bun
  if (typeof globalThis.Bun !== 'undefined') {
    return globalThis.Bun.which(bin)
  }

  // Explicit path containing a separator — check directly without PATH lookup.
  if (bin.includes('/')) {
    const resolved = path.resolve(bin)
    return isExecutableFile(resolved) ? resolved : null
  }

  const pathEnv = process.env.PATH || ''
  if (!pathEnv) {
    return null
  }

  for (const rawDir of pathEnv.split(path.delimiter)) {
    if (!rawDir) continue
    const candidate = path.join(rawDir, bin)
    if (isExecutableFile(candidate)) {
      return candidate
    }
  }

  return null
}
