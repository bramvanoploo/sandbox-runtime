/**
 * Simple debug logging for standalone sandbox
 */
export function logForDebugging(
  message: string,
  options?: { level?: 'info' | 'error' | 'warn' },
): void {
  // Only log if SRT_DEBUG environment variable is set to a truthy value
  // Using SRT_DEBUG instead of DEBUG to avoid conflicts with other tools
  // (DEBUG is commonly used by Node.js debug libraries and VS Code)
  const raw = process.env.SRT_DEBUG?.trim().toLowerCase()
  if (!raw || raw === '0' || raw === 'false') {
    return
  }

  const level = options?.level || 'info'
  const prefix = '[SandboxDebug]'

  // Always use stderr to avoid corrupting stdout JSON streams
  switch (level) {
    case 'error':
      console.error(`${prefix} ${message}`)
      break
    case 'warn':
      console.warn(`${prefix} ${message}`)
      break
    default:
      console.error(`${prefix} ${message}`)
  }
}

/**
 * Recursively replace values under secret-bearing keys (token/secret/password,
 * case-insensitive) with `***` so debug logs never print them. Returns a new
 * structure; functions and other non-object values pass through unchanged.
 */
export function redactSecrets(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(redactSecrets)
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const [key, val] of Object.entries(value)) {
      out[key] = /token|secret|password/i.test(key) ? '***' : redactSecrets(val)
    }
    return out
  }
  return value
}
