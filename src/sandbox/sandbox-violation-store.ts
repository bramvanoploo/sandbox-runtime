import { logForDebugging } from '../utils/debug.js'
import { encodeSandboxedCommand } from './sandbox-utils.js'

/** Violation vocabulary shared by every producer (macOS log, Linux seccomp, proxies). */
export type SandboxViolationKind = 'filesystem' | 'network' | 'seccomp'

export type NetworkDenialReason =
  | 'allowlist'
  | 'denied'
  | 'port'
  | 'malformed'
  | 'dns-rebinding'

export interface SandboxViolationEvent {
  line: string
  command?: string
  encodedCommand?: string
  timestamp: Date
  kind?: SandboxViolationKind
  path?: string
  host?: string
  port?: number
  reason?: NetworkDenialReason
}

export type SandboxViolationCallback = (
  violation: SandboxViolationEvent,
) => void

/**
 * In-memory tail for sandbox violations
 */
export class SandboxViolationStore {
  private violations: SandboxViolationEvent[] = []
  private totalCount = 0
  private readonly maxSize = 100
  private listeners: Set<(violations: SandboxViolationEvent[]) => void> =
    new Set()
  private violationListeners: Set<(violation: SandboxViolationEvent) => void> =
    new Set()

  addViolation(violation: SandboxViolationEvent): void {
    this.violations.push(violation)
    this.totalCount++
    if (this.violations.length > this.maxSize) {
      this.violations = this.violations.slice(-this.maxSize)
    }
    this.notifyViolationListeners(violation)
    this.notifyListeners()
  }

  getViolations(limit?: number): SandboxViolationEvent[] {
    if (limit === undefined) {
      return [...this.violations]
    }
    if (limit <= 0) {
      return []
    }
    return this.violations.slice(-limit)
  }

  getCount(): number {
    return this.violations.length
  }

  getTotalCount(): number {
    return this.totalCount
  }

  getViolationsForCommand(command: string): SandboxViolationEvent[] {
    const commandBase64 = encodeSandboxedCommand(command)
    return this.violations.filter(v => v.encodedCommand === commandBase64)
  }

  clear(): void {
    this.violations = []
    // Don't reset totalCount when clearing
    this.notifyListeners()
  }

  subscribe(
    listener: (violations: SandboxViolationEvent[]) => void,
  ): () => void {
    this.listeners.add(listener)
    listener(this.getViolations())
    return () => {
      this.listeners.delete(listener)
    }
  }

  /**
   * Subscribe to newly added violation events only (no historical replay).
   */
  onViolation(
    listener: (violation: SandboxViolationEvent) => void,
  ): () => void {
    this.violationListeners.add(listener)
    return () => {
      this.violationListeners.delete(listener)
    }
  }

  private notifyViolationListeners(violation: SandboxViolationEvent): void {
    this.violationListeners.forEach(listener => {
      try {
        listener(violation)
      } catch (err) {
        logForDebugging(
          `[SandboxViolationStore] violation listener threw: ${err instanceof Error ? err.message : String(err)}`,
          { level: 'error' },
        )
      }
    })
  }

  private notifyListeners(): void {
    // Always notify with all violations so listeners can track the full count.
    // Isolate throwing subscribers so one faulty callback cannot crash the
    // violation monitor or starve other listeners.
    const violations = this.getViolations()
    this.listeners.forEach(listener => {
      try {
        listener(violations)
      } catch (err) {
        logForDebugging(
          `[SandboxViolationStore] listener threw: ${err instanceof Error ? err.message : String(err)}`,
          { level: 'error' },
        )
      }
    })
  }
}
