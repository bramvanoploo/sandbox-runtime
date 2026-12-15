/**
 * Platform detection utilities
 */

import * as fs from 'fs'

export type Platform = 'macos' | 'linux' | 'unknown'

/**
 * Parse a `/proc/version` string (and optional `WSL_INTEROP` presence) into a
 * WSL major version (`'1'`, `'2'`, ...) or `undefined` on non-WSL kernels.
 */
export function parseWslVersion(
  procVersion: string,
  hasWslInterop = false,
): string | undefined {
  // Check for explicit WSL version markers (e.g., "WSL2", "WSL3", etc.)
  const wslVersionMatch = procVersion.match(/WSL(\d+)/i)
  if (wslVersionMatch && wslVersionMatch[1]) {
    return wslVersionMatch[1]
  }

  if (procVersion.toLowerCase().includes('microsoft')) {
    // Older/custom WSL2 kernels use `-microsoft-standard` without a `WSL2`
    // suffix, and WSL2 interop exposes `WSL_INTEROP`.
    if (/microsoft-standard/i.test(procVersion) || hasWslInterop) {
      return '2'
    }
    // Otherwise assume original WSL1 format: "4.4.0-19041-Microsoft"
    return '1'
  }

  return undefined
}

/**
 * Get the WSL version (1 or 2+) if running in WSL.
 * Returns undefined if not running in WSL.
 */
export function getWslVersion(): string | undefined {
  if (process.platform !== 'linux') {
    return undefined
  }

  try {
    const procVersion = fs.readFileSync('/proc/version', { encoding: 'utf8' })
    return parseWslVersion(procVersion, Boolean(process.env.WSL_INTEROP))
  } catch {
    return undefined
  }
}

/**
 * Detect the current platform.
 * Note: All Linux including WSL returns 'linux'. Use getWslVersion() to detect WSL1 (unsupported).
 */
export function getPlatform(): Platform {
  switch (process.platform) {
    case 'darwin':
      return 'macos'
    case 'linux':
      // WSL2+ is treated as Linux (same sandboxing)
      // WSL1 is also returned as 'linux' but will fail isSupportedPlatform check
      return 'linux'
    case 'android':
      // Android/Termux uses the Linux sandbox backend when bubblewrap is available.
      return 'linux'
    default:
      return 'unknown'
  }
}
