import { createHttpProxyServer } from './http-proxy.js'
import { type NetworkFilterVerdict } from './filter-verdict.js'
import { createSocksProxyServer } from './socks-proxy.js'
import type { SocksProxyWrapper } from './socks-proxy.js'
import { createMuxProxyServer, type MuxProxyServer } from './mux-proxy.js'
import { SentinelRegistry, type HostMatcher } from './credential-sentinel.js'
import {
  AwsPairRegistry,
  createSigv4Planner,
  registerAwsPairs,
  type PlanSigv4,
} from './credential-aws-pairs.js'
import { syncCredentialsOnUpdateConfig } from './credential-sync.js'
import type { GetBodySubstitutions } from './body-substitution.js'
import {
  MaskedFileStore,
  buildMaskedFileBinds,
} from './credential-mask-files.js'
import { buildMaskedEnvVars } from './credential-mask-env.js'
import { createMitmCA, disposeMitmCASync, type MitmCA } from './mitm-ca.js'
import { logForDebugging } from '../utils/debug.js'
import { getPlatform, getWslVersion } from '../utils/platform.js'
import * as fs from 'fs'
import { randomBytes } from 'node:crypto'
import type { LookupFunction } from 'node:net'
import {
  CapabilitiesConfigSchema,
  CredentialsConfigSchema,
  FilesystemConfigSchema,
  GitConfigSchema,
  IgnoreViolationsConfigSchema,
  NetworkConfigSchema,
  SandboxRuntimeConfigSchema,
  hasMaskedCredentials,
} from './sandbox-config.js'
import type {
  CredentialsConfig,
  FilesystemPathEntry,
  SandboxRuntimeConfig,
  SeccompConfig,
} from './sandbox-config.js'
import type {
  SandboxAskCallback,
  CredentialRestrictionConfig,
  FsReadRestrictionConfig,
  FsWriteRestrictionConfig,
  NetworkRestrictionConfig,
} from './sandbox-schemas.js'
import {
  wrapCommandWithSandboxLinux,
  initializeLinuxNetworkBridge,
  enumerateLoopbackListeners,
  type LinuxNetworkBridgeContext,
  checkLinuxDependencies,
  type SandboxDependencyCheck,
  cleanupBwrapMountPoints,
  linuxGetGitMandatoryDenyPaths,
  resolveAllowedDevicePaths,
} from './linux-sandbox-utils.js'
import {
  wrapCommandWithSandboxMacOS,
  startMacOSSandboxLogMonitor,
} from './macos-sandbox-utils.js'
import {
  SandboxViolationStore,
  sanitizeDenialReason,
  type NetworkDenialReason,
} from './sandbox-violation-store.js'
import {
  startLinuxSandboxViolationMonitor,
  type LinuxViolationMonitor,
} from './linux-violation-monitor.js'
import {
  getDefaultWritePaths,
  containsGlobChars,
  encodeSandboxedCommand,
  removeTrailingGlobSuffix,
  expandGlobPattern,
} from './sandbox-utils.js'
import {
  hasNameReading,
  literalReadLists,
  literalWriteLists,
  spelledOf,
  splitPathEntries,
} from './path-entries.js'
import {
  createResolvedAddressGuard,
  type ResolvedAddressGuard,
  type ResolvedAddressGuardOptions,
} from './resolved-address-guard.js'
import { assertCommandIdEncodable, encodeProxyUser } from './proxy-auth.js'
import {
  ensureSandboxTempDirectory,
  resolveSandboxTmpdir,
} from './sandbox-temp-dir.js'
import type { MutateForwardedHeaders } from './request-filter.js'
import {
  canonicalizeHost,
  isValidHost,
  redactUrl,
  resolveParentProxy,
} from './parent-proxy.js'
import {
  matchesDomainPattern,
  matchesNetworkRule,
  parseNetworkPattern,
} from './domain-pattern.js'
import {
  resolveCapabilities,
  type MacOSDeviceFlags,
} from './resolve-capabilities.js'
import type { ChildProcess } from 'node:child_process'
import type { ResolvedParentProxy } from './parent-proxy.js'
import { EOL } from 'node:os'
import { dirname } from 'node:path'

interface HostNetworkManagerContext {
  httpProxyPort: number
  socksProxyPort: number
  linuxBridge: LinuxNetworkBridgeContext | undefined
}

const cleanupHandlers = new Map<() => Promise<void>, () => void>()
let exitListenerRegistered = false
let sigintListenerRegistered = false
let sigtermListenerRegistered = false

function cleanupManagers(signal?: NodeJS.Signals): void {
  if (signal === 'SIGINT') sigintListenerRegistered = false
  if (signal === 'SIGTERM') sigtermListenerRegistered = false
  const pending = runCleanupHandlers([...cleanupHandlers.keys()])
  if (signal) {
    void Promise.allSettled(pending).then(() => {
      if (process.listenerCount(signal) === 0) {
        process.kill(process.pid, signal)
      }
    })
  }
}

function cleanupManagersOnExit(): void {
  exitListenerRegistered = false
  // Exit handlers run synchronously — Node exits before any awaited promise settles.
  for (const cleanupOnExit of cleanupHandlers.values()) {
    try {
      cleanupOnExit()
    } catch (error) {
      logForDebugging(`Sandbox exit cleanup failed: ${error}`, {
        level: 'error',
      })
    }
  }
}

function runCleanupHandlers(
  handlers: Array<() => Promise<void>>,
): Promise<void>[] {
  return handlers.map(cleanup =>
    cleanup().catch(error => {
      logForDebugging(`Sandbox cleanup failed: ${error}`, { level: 'error' })
    }),
  )
}

function registerCleanup(
  cleanup: () => Promise<void>,
  cleanupOnExit: () => void,
  registerSignalHandlers = true,
): void {
  if (!exitListenerRegistered) {
    process.once('exit', cleanupManagersOnExit)
    exitListenerRegistered = true
  }
  if (registerSignalHandlers) {
    if (!sigintListenerRegistered) {
      process.once('SIGINT', cleanupManagers)
      sigintListenerRegistered = true
    }
    if (!sigtermListenerRegistered) {
      process.once('SIGTERM', cleanupManagers)
      sigtermListenerRegistered = true
    }
  }
  cleanupHandlers.set(cleanup, cleanupOnExit)
}

function unregisterCleanup(cleanup: () => Promise<void>): void {
  cleanupHandlers.delete(cleanup)
  if (cleanupHandlers.size === 0) {
    if (exitListenerRegistered) {
      process.removeListener('exit', cleanupManagersOnExit)
      exitListenerRegistered = false
    }
    if (sigintListenerRegistered) {
      process.removeListener('SIGINT', cleanupManagers)
      sigintListenerRegistered = false
    }
    if (sigtermListenerRegistered) {
      process.removeListener('SIGTERM', cleanupManagers)
      sigtermListenerRegistered = false
    }
  }
}

/**
 * Thrown when a concurrent `initialize()` call arrives while an earlier
 * `initialize()` is still in flight with a different configuration, callback,
 * or monitor flag.
 */
export class SandboxInitializeConflictError extends Error {
  readonly code = 'initialize_conflict'

  constructor() {
    super(
      'SandboxManager.initialize() is already in flight with a different configuration or callbacks.',
    )
    this.name = 'SandboxInitializeConflictError'
  }
}

/**
 * Per-invocation metadata options for `wrapWithSandbox`.
 */
export interface WrapWithSandboxOptions {
  /**
   * Opaque per-invocation correlation key used for violation attribution and
   * per-command network allowlists (`registerCommandNetworkLists`). Must be
   * unguessable (at least 22 characters, e.g. 16 random bytes base64url) when
   * paired with `registerCommandNetworkLists`.
   */
  commandId?: string
  /**
   * User-facing command text represented by this invocation when different
   * from the wrapped shell string. Released only by
   * `unregisterCommandNetworkLists` or `reset()` — pair it with those so a
   * long session does not retain one entry per invocation.
   */
  commandText?: string
}

/** Policy source that permitted a network request. */
export type NetworkAllowedSource =
  | 'allowlist'
  | 'command-allowlist'
  | 'ask-callback'

/**
 * Structured telemetry event emitted when a network connection clears host/port
 * policy and the resolved-address guard.
 */
export interface NetworkAllowedEvent {
  /** Canonicalized destination host. */
  host: string
  /** Destination port. */
  port: number
  /** Timestamp when the request was permitted. */
  timestamp: Date
  /** Policy source that permitted the request. */
  source: NetworkAllowedSource
  /** Matched allowlist rule string (present for `allowlist` and `command-allowlist`). */
  rule?: string
  /** Command text or `commandId` when attributed via proxy auth. */
  command?: string
}

export type NetworkAllowedCallback = (event: NetworkAllowedEvent) => void

const MIN_COMMAND_ID_LEN = 22

function countNonSurrogateChars(s: string): number {
  let count = 0
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i)
    if (code >= 0xd800 && code <= 0xdfff) continue
    count++
  }
  return count
}

const MAX_COMMAND_TEXT_ENTRIES = 1024

function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value)
  }
  if (Array.isArray(value)) {
    return `[${value.map(v => canonicalJson(v)).join(',')}]`
  }
  const obj = value as Record<string, unknown>
  const keys = Object.keys(obj)
    .filter(k => obj[k] !== undefined)
    .sort()
  return `{${keys.map(k => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`
}

function stableConfigKey(cfg: SandboxRuntimeConfig): string {
  const { filterRequest: _fn, ...restNetwork } = cfg.network
  return canonicalJson({ ...cfg, network: restNetwork })
}

function isFilesystemTelemetryEnabled(cfg: SandboxRuntimeConfig): boolean {
  return cfg.telemetry?.filesystem !== false
}

export interface InitializeOptions {
  /**
   * Register process-level SIGINT/SIGTERM handlers that reset this manager
   * immediately on signal. Defaults to `true`. Set to `false` when the caller
   * (e.g. `srt` CLI) wants to forward signals to a child process and call
   * `reset()` only after the child exits.
   */
  registerSignalHandlers?: boolean
}

export interface ISandboxManager {
  initialize(
    runtimeConfig: SandboxRuntimeConfig,
    sandboxAskCallback?: SandboxAskCallback,
    enableLogMonitor?: boolean,
    options?: InitializeOptions,
  ): Promise<void>
  isSupportedPlatform(): boolean
  isSandboxingEnabled(): boolean
  checkDependencies(
    overrideConfig?: SandboxRuntimeConfig,
  ): SandboxDependencyCheck
  getFsReadConfig(): FsReadRestrictionConfig
  getFsWriteConfig(): FsWriteRestrictionConfig
  getNetworkRestrictionConfig(): NetworkRestrictionConfig
  getAllowUnixSockets(): string[] | undefined
  getAllowLocalBinding(): boolean | undefined
  getAllowMachLookup(): string[] | undefined
  getIgnoreViolations(): Record<string, string[]> | undefined
  getEnableWeakerNestedSandbox(): boolean | undefined
  getProxyPort(): number | undefined
  getProxyAuthToken(): string | undefined
  getSocksProxyPort(): number | undefined
  getLinuxHttpSocketPath(): string | undefined
  getLinuxSocksSocketPath(): string | undefined
  waitForNetworkInitialization(): Promise<boolean>
  wrapWithSandbox(
    command: string,
    binShell?: string,
    customConfig?: Partial<SandboxRuntimeConfig>,
    abortSignal?: AbortSignal,
    options?: WrapWithSandboxOptions,
  ): Promise<string>
  registerCommandNetworkLists(
    commandId: string,
    lists: { allowedDomains?: string[] },
  ): void
  unregisterCommandNetworkLists(commandId: string): void
  readonly askCallbackDenyReason: true
  getSandboxViolationStore(): SandboxViolationStore
  /**
   * Subscribe to live `network_allowed` events emitted when outbound network
   * requests are permitted by policy (and clear the resolved-address guard).
   * Returns an unsubscribe function. Listeners are cleared on `reset()`.
   */
  onNetworkAllowed(listener: NetworkAllowedCallback): () => void
  annotateStderrWithSandboxFailures(command: string, stderr: string): string
  getLinuxGlobPatternWarnings(): string[]
  getConfig(): SandboxRuntimeConfig | undefined
  getMitmCA(): MitmCA | undefined
  getSentinelRegistry(): SentinelRegistry
  getAwsPairRegistry(): AwsPairRegistry
  getMaskedFileStore(): MaskedFileStore
  updateConfig(newConfig: SandboxRuntimeConfig): void
  cleanupAfterCommand(): void
  reset(): Promise<void>
}

/** Create an independent macOS/Linux sandbox session with its own policy and proxies. */
export function createSandboxManager(): ISandboxManager {
  // ============================================================================
  // Private Session State
  // ============================================================================

  let config: SandboxRuntimeConfig | undefined
  let httpProxyServer: ReturnType<typeof createHttpProxyServer> | undefined
  let socksProxyServer: SocksProxyWrapper | undefined
  let muxProxyServer: MuxProxyServer | undefined
  let managerContext: HostNetworkManagerContext | undefined
  let initializationPromise: Promise<void> | undefined
  let inFlightInitFingerprint:
    | {
        configKey: string
        filterRequest: unknown
        sandboxAskCallback: unknown
        enableLogMonitor: boolean
      }
    | undefined
  // True once initialize() has completed successfully. Distinguishes
  // "initializing" (concurrent callers dedupe on initializationPromise)
  // from "initialized with THIS config" (a second initialize() must not
  // silently no-op — the proxies/CA/monitors were built from the first
  // config and never see the new one).
  let initialized = false
  let resetPromise: Promise<void> | undefined
  let logMonitorShutdown: (() => void) | undefined
  let linuxMonitor: LinuxViolationMonitor | undefined
  let monitorAllowDevicePaths: string[] = []
  let parentProxy: ResolvedParentProxy | undefined
  let mitmCA: MitmCA | undefined
  let resolvedAddressGuard: ResolvedAddressGuard | undefined
  const commandNetworkLists = new Map<string, string[]>()
  const commandTextByKey = new Map<string, string>()
  const macosSessionSuffix = `_${randomBytes(6).toString('hex')}_SBX`
  // Per-session proxy auth token. Generated at proxy start, exported only into
  // the sandbox child env, checked on every CONNECT/request — so a host process
  // dialing 127.0.0.1:<proxyPort> can't reach the filter callback.
  let proxyAuthToken: string | undefined
  const sandboxViolationStore = new SandboxViolationStore()
  const networkAllowedListeners = new Set<NetworkAllowedCallback>()
  // Per-session sentinel↔real-value map for masked credentials. Lives only in
  // process memory; never written to disk or logged. Cleared on reset().
  const sentinelRegistry = new SentinelRegistry()
  const awsPairRegistry = new AwsPairRegistry()
  // Temp dir holding the sentinel-content fake files for masked credential
  // files. Created lazily on first masked file; removed on reset().
  const maskedFileStore = new MaskedFileStore()

  // ============================================================================
  // Private Helper Functions (not exported)
  // ============================================================================

  function recordNetworkViolation(
    host: string,
    port: number,
    reason: NetworkDenialReason,
    detail?: string,
    commandId?: string,
  ): void {
    const command =
      commandId !== undefined
        ? (commandTextByKey.get(commandId) ?? commandId)
        : undefined
    sandboxViolationStore.addViolation({
      line: detail ?? `deny network ${host}:${port} (${reason})`,
      ...(command !== undefined ? { command } : {}),
      ...(commandId !== undefined
        ? { encodedCommand: encodeSandboxedCommand(commandId) }
        : {}),
      timestamp: new Date(),
      kind: 'network',
      host,
      port,
      reason,
    })
  }

  function resolvedAddressGuardOptions(): ResolvedAddressGuardOptions {
    return {
      allowedDomains: config?.network.allowedDomains,
      deniedDomains: config?.network.deniedDomains,
      deniedResolvedAddresses: config?.network.deniedResolvedAddresses,
      onDenied: (hostname, port, reason) => {
        recordNetworkViolation(
          hostname,
          port,
          'dns-rebinding',
          `Resolved IP(s) for ${hostname}:${port} blocked: ${reason}`,
        )
      },
    }
  }

  function rebuildResolvedAddressGuard(): void {
    if (!config) {
      resolvedAddressGuard = undefined
      return
    }
    resolvedAddressGuard = createResolvedAddressGuard(
      resolvedAddressGuardOptions(),
    )
  }

  function onNetworkAllowed(listener: NetworkAllowedCallback): () => void {
    networkAllowedListeners.add(listener)
    return () => {
      networkAllowedListeners.delete(listener)
    }
  }

  /** The allowed-connection fields carried from filterNetworkRequest to the telemetry event. */
  interface NetworkAllowedInfo {
    host: string
    port: number
    source: NetworkAllowedSource
    rule?: string
    commandId?: string
  }

  function emitNetworkAllowed(info: NetworkAllowedInfo): void {
    if (networkAllowedListeners.size === 0) return
    const command =
      info.commandId !== undefined
        ? (commandTextByKey.get(info.commandId) ?? info.commandId)
        : undefined
    const event: NetworkAllowedEvent = {
      host: info.host,
      port: info.port,
      timestamp: new Date(),
      source: info.source,
      ...(info.rule !== undefined ? { rule: info.rule } : {}),
      ...(command !== undefined ? { command } : {}),
    }
    networkAllowedListeners.forEach(listener => {
      try {
        listener(event)
      } catch (err) {
        logForDebugging(
          `[SandboxManager] network_allowed listener threw: ${err instanceof Error ? err.message : String(err)}`,
          { level: 'error' },
        )
      }
    })
  }

  function allowVerdict(info: NetworkAllowedInfo): {
    allowed: true
    onAllowed?: () => void
  } {
    if (networkAllowedListeners.size === 0) {
      return { allowed: true }
    }
    let emitted = false
    return {
      allowed: true,
      onAllowed: () => {
        if (emitted) return
        emitted = true
        emitNetworkAllowed(info)
      },
    }
  }

  /** The Global Port Gate: an allow-list when set, otherwise the deny-list. */
  function isPortAllowed(
    allowedPorts: number[] | undefined,
    deniedPorts: number[] | undefined,
    port: number,
  ): boolean {
    return allowedPorts
      ? allowedPorts.includes(port)
      : !(deniedPorts ?? []).includes(port)
  }

  async function filterNetworkRequest(
    port: number,
    host: string,
    sandboxAskCallback?: SandboxAskCallback,
    commandId?: string,
  ): Promise<NetworkFilterVerdict> {
    if (!config) {
      logForDebugging('No config available, denying network request')
      return { allowed: false }
    }

    if (!isValidHost(host)) {
      logForDebugging(
        `Denying malformed host: ${JSON.stringify(host)}:${port}`,
        {
          level: 'error',
        },
      )
      recordNetworkViolation(host, port, 'malformed', undefined, commandId)
      return { allowed: false }
    }

    const canonicalHost = canonicalizeHost(host) ?? host

    // Port-gate denial, shared by the initial check and the post-ask
    // re-check so both record the same violation kind and reason.
    const denyPortGate = (): NetworkFilterVerdict => {
      logForDebugging(`Denied by port rule: ${host}:${port}`)
      recordNetworkViolation(canonicalHost, port, 'port', undefined, commandId)
      return { allowed: false, reason: 'port' }
    }

    if (
      !isPortAllowed(
        config.network.allowedPorts,
        config.network.deniedPorts,
        port,
      )
    ) {
      return denyPortGate()
    }

    // Check denied domains first
    for (const deniedDomain of config.network.deniedDomains) {
      if (matchesNetworkRule(canonicalHost, port, deniedDomain)) {
        const rawReason = config.network.deniedDomainReasons?.[deniedDomain]
        const customReason =
          rawReason !== undefined ? sanitizeDenialReason(rawReason) : undefined
        logForDebugging(`Denied by config rule: ${host}:${port}`)
        recordNetworkViolation(
          canonicalHost,
          port,
          'denied',
          customReason
            ? `deny network ${canonicalHost}:${port} (${customReason})`
            : undefined,
          commandId,
        )
        return {
          allowed: false,
          reason: 'denied',
          ...(customReason ? { message: customReason } : {}),
        }
      }
    }

    // Check configured allowed domains
    for (const allowedDomain of config.network.allowedDomains) {
      if (matchesNetworkRule(canonicalHost, port, allowedDomain)) {
        logForDebugging(`Allowed by config rule: ${host}:${port}`)
        return allowVerdict({
          host: canonicalHost,
          port,
          source: 'allowlist',
          rule: allowedDomain,
          commandId,
        })
      }
    }

    // strictAllowlist denies immediately without checking per-command lists or ask callback
    if (config.network.strictAllowlist) {
      logForDebugging(
        `No matching config rule, denying (strictAllowlist): ${host}:${port}`,
      )
      recordNetworkViolation(
        canonicalHost,
        port,
        'allowlist',
        undefined,
        commandId,
      )
      return { allowed: false, reason: 'allowlist' }
    }

    // Check per-command network allowlists registered under commandId
    if (commandId !== undefined) {
      const cmdList = commandNetworkLists.get(commandId)
      if (cmdList) {
        for (const allowedDomain of cmdList) {
          if (matchesNetworkRule(canonicalHost, port, allowedDomain)) {
            logForDebugging(
              `Allowed by per-command rule (${allowedDomain}): ${host}:${port}`,
            )
            return allowVerdict({
              host: canonicalHost,
              port,
              source: 'command-allowlist',
              rule: allowedDomain,
              commandId,
            })
          }
        }
      }
    }

    if (!sandboxAskCallback) {
      logForDebugging(`No matching config rule, denying: ${host}:${port}`)
      recordNetworkViolation(
        canonicalHost,
        port,
        'allowlist',
        undefined,
        commandId,
      )
      return { allowed: false, reason: 'allowlist' }
    }

    logForDebugging(
      `No matching config rule, asking user: ${canonicalHost}:${port}`,
    )
    try {
      const decision = await sandboxAskCallback({
        host: canonicalHost,
        port,
      })
      const userAllowed = decision === true
      const rawDenyReason =
        typeof decision === 'object' && decision !== null && !decision.allow
          ? decision.reason
          : undefined
      const customReason =
        rawDenyReason !== undefined
          ? sanitizeDenialReason(rawDenyReason)
          : undefined
      logForDebugging(
        userAllowed
          ? `User allowed: ${host}:${port}`
          : `User denied: ${host}:${port}${customReason ? ` (${customReason})` : ''}`,
      )
      if (userAllowed) {
        // Re-check config after awaiting the host callback: a live updateConfig()
        // or reset() may have revoked or denied this destination while pending.
        // The port gate is a hard cap, so it must be re-checked here too —
        // an approval granted before a tightening updateConfig() must not
        // admit a now-denied port. strictAllowlist likewise turns the
        // ask-callback off, so a pending ask must not survive it either.
        if (!config) {
          return { allowed: false, reason: 'allowlist' }
        }
        if (config.network.strictAllowlist) {
          recordNetworkViolation(
            canonicalHost,
            port,
            'denied',
            undefined,
            commandId,
          )
          return { allowed: false, reason: 'denied' }
        }
        if (
          !isPortAllowed(
            config.network.allowedPorts,
            config.network.deniedPorts,
            port,
          )
        ) {
          return denyPortGate()
        }
        const postDenied = config.network.deniedDomains.find(p =>
          matchesNetworkRule(canonicalHost, port, p),
        )
        if (postDenied !== undefined) {
          recordNetworkViolation(
            canonicalHost,
            port,
            'denied',
            undefined,
            commandId,
          )
          return { allowed: false, reason: 'denied' }
        }
        return allowVerdict({
          host: canonicalHost,
          port,
          source: 'ask-callback',
          commandId,
        })
      }
      recordNetworkViolation(
        canonicalHost,
        port,
        'allowlist',
        customReason
          ? `deny network ${canonicalHost}:${port} (${customReason})`
          : undefined,
        commandId,
      )
      return {
        allowed: false,
        reason: 'allowlist' as const,
        ...(customReason ? { message: customReason } : {}),
      }
    } catch (error) {
      logForDebugging(`Error in permission callback: ${error}`, {
        level: 'error',
      })
      recordNetworkViolation(
        canonicalHost,
        port,
        'allowlist',
        undefined,
        commandId,
      )
      return { allowed: false, reason: 'allowlist' }
    }
  }

  /**
   * Which proxy legs are external (not the local mux): the auth token must
   * not be embedded in env URLs aimed at an external endpoint.
   */
  function externalProxyLegs(): {
    httpProxyExternal: boolean
    socksProxyExternal: boolean
  } {
    return {
      httpProxyExternal: config?.network?.httpProxyPort !== undefined,
      socksProxyExternal: config?.network?.socksProxyPort !== undefined,
    }
  }

  /**
   * Get the MITM proxy socket path for a given host, if configured.
   * Returns the socket path if the host matches any MITM domain pattern,
   * otherwise returns undefined.
   */
  /**
   * Build the header-mutation callback that substitutes sentinel→real for
   * masked credentials. Returns undefined when no `credentials` block is
   * configured — wiring the seam at all is unnecessary then.
   *
   * Per-host gating happens inside the registry: each sentinel carries its
   * own injectHosts list and substitutes independently, so credential A's
   * sentinel cannot be laundered through credential B's allowed host. The
   * returned closure does not log header values; the registry holds the only
   * copy of the real value.
   */
  /**
   * Custom DNS lookup for direct proxy dials using the resolved-address guard
   * (blocking loopback, link-local, cloud metadata, local host interfaces,
   * `deniedDomains` IP literals, and `deniedResolvedAddresses` CIDRs).
   */
  const makeSafeDnsLookup = (port: number): LookupFunction =>
    (
      resolvedAddressGuard ??
      createResolvedAddressGuard(resolvedAddressGuardOptions())
    ).lookupFor(port)

  const matchCredentialHost: HostMatcher = (target, pattern) =>
    target.port !== undefined
      ? matchesNetworkRule(target.host, target.port, pattern)
      : matchesDomainPattern(target.host, pattern)

  function buildCredentialInjector(): MutateForwardedHeaders | undefined {
    if (!config?.credentials && sentinelRegistry.size === 0) return undefined
    return (headers, target) => {
      const canonical = canonicalizeHost(target.host) ?? target.host
      sentinelRegistry.substituteInHeaders(
        headers,
        { host: canonical, port: target.port },
        matchCredentialHost,
      )
    }
  }

  function buildBodySubstitutions(): GetBodySubstitutions | undefined {
    if (!config?.credentials && sentinelRegistry.size === 0) return undefined
    return target => {
      const canonical = canonicalizeHost(target.host) ?? target.host
      return sentinelRegistry.bodySubstitutionsFor(
        { host: canonical, port: target.port },
        matchCredentialHost,
      )
    }
  }

  function buildSigv4Planner(): PlanSigv4 | undefined {
    if (awsPairRegistry.size === 0) return undefined
    return createSigv4Planner(
      awsPairRegistry,
      config?.credentials?.sigv4,
      matchCredentialHost,
    )
  }

  function getMitmSocketPath(host: string): string | undefined {
    if (!config?.network.mitmProxy) {
      return undefined
    }

    const { socketPath, domains } = config.network.mitmProxy
    const canonical = canonicalizeHost(host) ?? host

    for (const pattern of domains) {
      if (matchesDomainPattern(canonical, pattern)) {
        logForDebugging(`Host ${canonical} matches MITM pattern ${pattern}`)
        return socketPath
      }
    }

    return undefined
  }

  /**
   * Per-host TLS-termination opt-out from network.tlsTerminate.excludeDomains.
   * Only consulted by the HTTP proxy when tlsTerminate is enabled; exempted
   * hosts fall back to the opaque CONNECT tunnel (still allowlist-filtered),
   * so mTLS / cert-pinning clients can complete their own handshake.
   *
   * Matches the canonicalized hostname, like the allow/deny filter
   * (filterNetworkRequest) — otherwise a spelling the allowlist accepts after
   * canonicalization (`127.1`, a trailing-dot FQDN) would dodge the exclusion
   * and get terminated anyway.
   */
  function shouldTerminateTLSForHost(host: string): boolean {
    const excludeDomains = config?.network.tlsTerminate?.excludeDomains
    if (!excludeDomains?.length) return true
    const canonicalHost = canonicalizeHost(host) ?? host
    for (const pattern of excludeDomains) {
      if (!matchesDomainPattern(canonicalHost, pattern)) continue
      logForDebugging(
        `Host ${host} matches tlsTerminate.excludeDomains pattern ${pattern}; skipping TLS termination`,
      )
      // Masked-credential substitution only happens on the terminated path,
      // so a credential whose injectHosts cover this host can never be
      // injected here — the upstream gets the placeholder. Config validation
      // rejects the fully-contradictory spellings; this flags the partial
      // ones (e.g. default injectHosts = allowedDomains) at the moment they
      // actually bite.
      const masked = sentinelRegistry.namesInjectableAt(
        { host: canonicalHost },
        (target, pattern) => matchesDomainPattern(target.host, pattern),
      )
      if (masked.length > 0) {
        logForDebugging(
          `tlsTerminate.excludeDomains: masked credential(s) ${masked.join(', ')} ` +
            `are configured for injection at ${host}, but its connections are ` +
            `not terminated, so the upstream will receive the placeholder`,
          { level: 'error' },
        )
      }
      return false
    }
    return true
  }

  async function startMuxProxyServer(
    sandboxAskCallback: SandboxAskCallback | undefined,
  ): Promise<number> {
    httpProxyServer = createHttpProxyServer({
      filter: (port: number, host: string, _socket, commandId?: string) =>
        filterNetworkRequest(port, host, sandboxAskCallback, commandId),
      getMitmSocketPath,
      mitmCA,
      shouldTerminateTLS: shouldTerminateTLSForHost,
      getFilterRequest: () => config?.network.filterRequest,
      // TLS-terminated path always gets the injector; the plain-HTTP path
      // only when explicitly opted in. Without the opt-in, a sentinel sent
      // over plain HTTP reaches the upstream unchanged (fails closed).
      getMutateHeaders: () => buildCredentialInjector(),
      getMutateHeadersPlaintext: () =>
        config?.credentials?.allowPlaintextInject
          ? buildCredentialInjector()
          : undefined,
      getBodySubstitutions: () => buildBodySubstitutions(),
      getBodySubstitutionsPlaintext: () =>
        config?.credentials?.allowPlaintextInject
          ? buildBodySubstitutions()
          : undefined,
      getPlanSigv4: () => buildSigv4Planner(),
      getMaxTerminatedTunnels: () => config?.network.tlsTerminate?.maxTunnels,
      getHandshakeTimeoutMs: () =>
        config?.network.tlsTerminate?.handshakeTimeoutMs,
      getRefuseOpaqueTunnels: () => config?.network.refuseOpaqueTunnels,
      getRequireHostMatch: () => config?.network.requireHostMatch,
      getAmbiguousRequestTarget: () => config?.network.ambiguousRequestTarget,
      getAllowPlaintextHeaderSet: () => config?.network.allowPlaintextHeaderSet,
      getStripResponseHeaders: () => config?.network.stripResponseHeaders,
      getParentProxy: () => parentProxy,
      proxyAuthToken: config?.network.allowUnauthenticatedHttpProxy
        ? undefined
        : proxyAuthToken,
      lookupForPort: makeSafeDnsLookup,
    })

    socksProxyServer = createSocksProxyServer({
      filter: (port: number, host: string, commandId?: string) =>
        filterNetworkRequest(port, host, sandboxAskCallback, commandId),
      getParentProxy: () => parentProxy,
      proxyAuthToken: config?.network.allowUnauthenticatedSocksProxy
        ? undefined
        : proxyAuthToken,
      isBlocked: () =>
        Boolean(config?.network.filterRequest) ||
        Boolean(config?.network.refuseOpaqueTunnels),
      lookupForPort: makeSafeDnsLookup,
    })

    muxProxyServer = createMuxProxyServer({
      httpServer: httpProxyServer,
      handleSocksConnection: s => socksProxyServer!.handleConnection(s),
    })

    const muxPort = await muxProxyServer.listen()
    muxProxyServer.unref()
    logForDebugging(`Mux proxy (HTTP+SOCKS) listening on localhost:${muxPort}`)
    return muxPort
  }

  // ============================================================================
  // Public Module Functions (will be exported via namespace)
  // ============================================================================

  function computeLinuxMonitorDevicePaths(cfg: SandboxRuntimeConfig): string[] {
    if (getPlatform() !== 'linux') return []
    const hasActiveCaps = Boolean(
      cfg.capabilities && Object.values(cfg.capabilities).some(Boolean),
    )
    const allowDevices = hasActiveCaps
      ? resolveCapabilities(cfg).config.filesystem.allowDevices
      : cfg.filesystem.allowDevices
    return resolveAllowedDevicePaths(allowDevices)
  }

  /**
   * The resolved-address guard only runs on the direct-dial path. Behind a
   * parent proxy the parent resolves the name, so `deniedResolvedAddresses`
   * entries can never be enforced — fail closed instead of silently ignoring
   * them.
   */
  function assertParentProxyCompatible(cfg: SandboxRuntimeConfig): void {
    if (cfg.network.disabled || !cfg.network.deniedResolvedAddresses?.length) {
      return
    }
    // Resolve through resolveParentProxy, not just cfg.network.parentProxy:
    // HTTP_PROXY/HTTPS_PROXY/ALL_PROXY in SRT's own environment also selects
    // a parent proxy, and the guard must fail closed for that path too.
    if (resolveParentProxy(cfg.network.parentProxy)) {
      throw new Error(
        'network.deniedResolvedAddresses cannot be combined with ' +
          'network.parentProxy: the parent proxy resolves destinations, so the ' +
          'resolved-address guard cannot be enforced on parent-routed traffic. ' +
          'Drop deniedResolvedAddresses or the parentProxy (including any ' +
          'HTTP_PROXY/HTTPS_PROXY environment fallback).',
      )
    }
  }

  async function initialize(
    runtimeConfig: SandboxRuntimeConfig,
    sandboxAskCallback?: SandboxAskCallback,
    enableLogMonitor = false,
    options?: InitializeOptions,
  ): Promise<void> {
    if (resetPromise) await resetPromise

    if (initialized) {
      throw new Error(
        'SandboxManager is already initialized. Call reset() before ' +
          'initialize() again — a second initialize() would be silently ' +
          'ignored and the sandbox would keep running with the first ' +
          'config.',
      )
    }

    // Validate at the trust boundary before reading nested config fields so
    // malformed inputs throw ZodError (never TypeError).
    const parsed = SandboxRuntimeConfigSchema.parse(runtimeConfig)
    assertParentProxyCompatible(parsed)
    const callerFingerprint = {
      configKey: stableConfigKey(parsed),
      filterRequest: parsed.network.filterRequest,
      sandboxAskCallback,
      enableLogMonitor,
    }

    // Dedupe identical concurrent initialize() calls, but reject conflicting ones.
    if (initializationPromise) {
      if (
        inFlightInitFingerprint &&
        (inFlightInitFingerprint.configKey !== callerFingerprint.configKey ||
          inFlightInitFingerprint.filterRequest !==
            callerFingerprint.filterRequest ||
          inFlightInitFingerprint.sandboxAskCallback !==
            callerFingerprint.sandboxAskCallback ||
          inFlightInitFingerprint.enableLogMonitor !==
            callerFingerprint.enableLogMonitor)
      ) {
        throw new SandboxInitializeConflictError()
      }
      await initializationPromise
      return
    }

    inFlightInitFingerprint = callerFingerprint
    initializationPromise = (async () => {
      try {
        // Deep-clone validated config (pulling out filterRequest because
        // structuredClone cannot clone functions) so caller mutations cannot
        // alter live sandbox state.
        const { filterRequest, ...restNetwork } = parsed.network
        config = structuredClone({ ...parsed, network: restNetwork })
        config.network.filterRequest = filterRequest
        if (config.network.disabled) {
          resolvedAddressGuard = undefined
          parentProxy = undefined
        } else {
          rebuildResolvedAddressGuard()
          parentProxy = resolveParentProxy(config.network.parentProxy)
          if (parentProxy) {
            logForDebugging(
              `Parent proxy configured: http=${redactUrl(parentProxy.httpUrl)} ` +
                `https=${redactUrl(parentProxy.httpsUrl)}`,
            )
          }
        }

        if (config.network.tlsTerminate && config.network.mitmProxy) {
          throw new Error(
            'network.tlsTerminate and network.mitmProxy are mutually exclusive',
          )
        }
        mitmCA = config.network.tlsTerminate
          ? createMitmCA(config.network.tlsTerminate)
          : undefined

        const deps = checkDependencies()
        if (deps.errors.length > 0) {
          throw new Error(
            `Sandbox dependencies not available: ${deps.errors.join(', ')}`,
          )
        }

        const resolveCommandText = (cmd: string): string =>
          commandTextByKey.get(cmd) ?? cmd

        // telemetry.filesystem: false opts out of filesystem violation
        // telemetry on both platforms: on macOS `file-*` Seatbelt log events
        // are dropped, and on Linux the seccomp file observer is not started
        // (so observeSocketPath stays undefined and linux-sandbox-utils binds
        // no observe socket). Network and session telemetry
        // (recordNetworkViolation / NetworkAllowedCallback) are unaffected.
        const includeFilesystemTelemetry = isFilesystemTelemetryEnabled(config)

        if (enableLogMonitor && getPlatform() === 'macos') {
          logMonitorShutdown = startMacOSSandboxLogMonitor(
            sandboxViolationStore.addViolation.bind(sandboxViolationStore),
            config.ignoreViolations,
            macosSessionSuffix,
            resolveCommandText,
            { includeFilesystem: includeFilesystemTelemetry },
          )
          logForDebugging('Started macOS sandbox log monitor')
        }
        if (
          enableLogMonitor &&
          getPlatform() === 'linux' &&
          includeFilesystemTelemetry
        ) {
          monitorAllowDevicePaths = computeLinuxMonitorDevicePaths(config)
          const buildLinuxMonitorPolicy = (
            cfg: SandboxRuntimeConfig | undefined,
          ) => {
            const allowSplit = splitPathEntries(cfg?.filesystem.allowWrite)
            const denySplit = splitPathEntries(cfg?.filesystem.denyWrite)
            const spelledAllow = [
              ...getDefaultWritePaths(),
              ...stripLinuxWriteGlobs(allowSplit.spelled, 'allow'),
              ...monitorAllowDevicePaths,
            ]
            const spelledDeny = stripLinuxWriteGlobs(denySplit.spelled, 'deny')
            const gitMandatories = cfg?.filesystem.disabled
              ? []
              : linuxGetGitMandatoryDenyPaths(
                  Boolean(cfg?.filesystem.allowGitConfig),
                  cfg?.mandatoryDenySearchDepth,
                  process.cwd(),
                  [...spelledAllow, ...allowSplit.marked],
                )
            return {
              allowWritePaths: spelledAllow,
              denyWritePaths: spelledDeny,
              literalAllowWritePaths: allowSplit.marked,
              literalDenyWritePaths: [...denySplit.marked, ...gitMandatories],
              ignoreViolations: cfg?.ignoreViolations,
              disabled: cfg?.filesystem.disabled,
            }
          }
          const initialPolicy = buildLinuxMonitorPolicy(config)
          linuxMonitor = startLinuxSandboxViolationMonitor(
            sandboxViolationStore.addViolation.bind(sandboxViolationStore),
            {
              ...initialPolicy,
              resolveCommandText,
              getPolicy: () => buildLinuxMonitorPolicy(config),
            },
          )
          await linuxMonitor.ready
          logForDebugging('Started Linux seccomp violation monitor')
        }

        registerCleanup(
          reset,
          cleanupSessionSync,
          options?.registerSignalHandlers ?? true,
        )

        if (config.network.disabled) {
          proxyAuthToken = undefined
          managerContext = undefined
          logForDebugging(
            'Network isolation disabled (network.disabled: true); skipping proxy and bridge initialization',
          )
        } else {
          // Any local proxy leg needs a token, even when the other leg is an
          // external proxy: e.g. external HTTP + local SOCKS still runs a mux
          // SOCKS server, which must be authenticated (the config's
          // allowUnauthenticatedSocksProxy opt-in is the only way to leave it
          // open). The token is only embedded in env URLs for local legs —
          // generateProxyEnvVars takes httpProxyExternal/socksProxyExternal so
          // it never reaches an external proxy endpoint.
          const anyProxyLegLocal =
            config.network.httpProxyPort === undefined ||
            config.network.socksProxyPort === undefined
          proxyAuthToken = anyProxyLegLocal
            ? randomBytes(16).toString('hex')
            : undefined
          const muxPort = anyProxyLegLocal
            ? await startMuxProxyServer(sandboxAskCallback)
            : undefined
          const httpProxyPort = config.network.httpProxyPort ?? muxPort!
          const socksProxyPort = config.network.socksProxyPort ?? muxPort!
          if (config.network.httpProxyPort !== undefined) {
            logForDebugging(
              `Using external HTTP proxy on port ${httpProxyPort}`,
            )
          }
          if (config.network.socksProxyPort !== undefined) {
            logForDebugging(
              `Using external SOCKS proxy on port ${socksProxyPort}`,
            )
          }

          let linuxBridge: LinuxNetworkBridgeContext | undefined
          if (getPlatform() === 'linux') {
            const allowedPorts = config.network.allowedPorts
            const deniedPorts = config.network.deniedPorts ?? []
            linuxBridge = await initializeLinuxNetworkBridge(
              httpProxyPort,
              socksProxyPort,
              config.socatPath,
              // Loopback parity: relay the host's loopback listeners into the
              // netns on the same ports, skipping the proxy ports the sandbox
              // already reaches through the bridges and any port the port
              // rules deny. Domain rules stay out: loopback is open on macOS
              // and NO_PROXY covers it for proxy-aware clients. Only relay
              // when the proxy will run (allowedDomains defined): without it
              // the sandbox gets no in-sandbox listeners and these socats
              // would be orphans. A per-call customConfig carrying
              // allowedDomains on a manager initialized without one gets no
              // relays either — the two gates must agree at init time.
              config.network.allowedDomains !== undefined
                ? enumerateLoopbackListeners('/proc', [
                    httpProxyPort,
                    socksProxyPort,
                  ]).filter(listener =>
                    isPortAllowed(allowedPorts, deniedPorts, listener.port),
                  )
                : [],
            )
          }

          managerContext = {
            httpProxyPort,
            socksProxyPort,
            linuxBridge,
          }
          logForDebugging('Network infrastructure initialized')
        }
        initialized = true
        inFlightInitFingerprint = undefined
      } catch (error) {
        // Await full teardown BEFORE clearing initializationPromise so a
        // concurrent initialize() cannot start and get wiped by stale resetSession().
        await resetSession().catch(e => {
          logForDebugging(`Cleanup failed in initializationPromise ${e}`, {
            level: 'error',
          })
        })
        initializationPromise = undefined
        inFlightInitFingerprint = undefined
        throw error
      }
    })()

    await initializationPromise
  }

  function isSupportedPlatform(): boolean {
    const platform = getPlatform()
    if (platform === 'linux') {
      // WSL1 doesn't support bubblewrap
      return getWslVersion() !== '1'
    }
    return platform === 'macos'
  }

  function isSandboxingEnabled(): boolean {
    // Sandboxing is enabled if config has been set (via initialize())
    return config !== undefined
  }

  /**
   * Check sandbox dependencies for the current platform
   * @returns { warnings, errors } - errors mean sandbox cannot run, warnings mean degraded functionality
   */
  function checkDependencies(
    overrideConfig?: SandboxRuntimeConfig,
  ): SandboxDependencyCheck {
    if (!isSupportedPlatform()) {
      return { errors: ['Unsupported platform'], warnings: [] }
    }

    const errors: string[] = []
    const warnings: string[] = []
    const cfg = overrideConfig ?? config

    const platform = getPlatform()
    if (platform === 'linux') {
      const linuxDeps = checkLinuxDependencies({
        seccompConfig: cfg?.seccomp,
        bwrapPath: cfg?.bwrapPath,
        socatPath: cfg?.socatPath,
        networkDisabled: cfg?.network.disabled,
        enableWeakerNestedSandbox: cfg?.enableWeakerNestedSandbox,
      })
      errors.push(...linuxDeps.errors)
      warnings.push(...linuxDeps.warnings)
    }

    return { errors, warnings }
  }

  /**
   * Build the read-deny / env-unset / env-set maps implied by the
   * `credentials` config.
   *
   * Only explicitly declared sources are restricted: `mode: 'deny'` file
   * entries join the read-deny set, `mode: 'deny'` env vars are unset, and
   * `mode: 'mask'` env vars are set to a fake value (whole-value sentinel,
   * the real value with extract-captured spans swapped for sentinels, or a
   * JWT-shaped fake for `decode: 'jwt'` / `maskClaims` entries) registered
   * in {@link sentinelRegistry} — see {@link buildMaskedEnvVars}.
   */
  function getCredentialRestrictions(
    credentials: CredentialsConfig | undefined,
    allowedDomains: readonly string[] | undefined,
  ): CredentialRestrictionConfig {
    if (!credentials) {
      return {
        denyReadPaths: [],
        unsetEnvVars: [],
        setEnvVars: {},
        maskedFileBinds: [],
        maskedFileStoreDir: undefined,
      }
    }

    const denyReadPaths = getCredentialDenyReadPaths(credentials)

    const unsetEnvVars: string[] = []
    for (const v of credentials.envVars ?? []) {
      if (v.mode === 'deny') unsetEnvVars.push(v.name)
    }

    const { setEnvVars, degradeToUnsetNames } = buildMaskedEnvVars(
      credentials.envVars ?? [],
      allowedDomains ?? [],
      sentinelRegistry,
    )
    unsetEnvVars.push(...degradeToUnsetNames)

    registerAwsPairs(
      credentials.envVars ?? [],
      credentials.awsPairs,
      allowedDomains ?? [],
      setEnvVars,
      awsPairRegistry,
      process.env,
      sentinelRegistry,
    )

    const files = credentials.files ?? []
    const { binds: maskedFileBinds, degradeToDenyPaths } = buildMaskedFileBinds(
      files,
      allowedDomains ?? [],
      sentinelRegistry,
      maskedFileStore,
    )

    return {
      denyReadPaths: [...new Set([...denyReadPaths, ...degradeToDenyPaths])],
      unsetEnvVars: [...new Set(unsetEnvVars)],
      setEnvVars,
      maskedFileBinds,
      maskedFileStoreDir: maskedFileStore.dirPath,
    }
  }

  function getCredentialDenyReadPaths(
    credentials: CredentialsConfig | undefined,
  ): string[] {
    const files = credentials?.files ?? []
    return [...new Set(files.filter(f => f.mode === 'deny').map(f => f.path))]
  }

  /**
   * Union the explicit `filesystem.denyRead` with credential-derived
   * deny paths. The single source of "what files does this config
   * want read-denied" — all platforms route through here so a new
   * credential kind that contributes deny paths reaches every
   * backend.
   */
  function unionDenyReadPaths(
    denyRead: readonly string[],
    credentialDenyReadPaths: readonly string[],
  ): string[] {
    return [...new Set([...denyRead, ...credentialDenyReadPaths])]
  }

  function expandLinuxReadPaths(
    paths: readonly string[],
    kind: 'allow' | 'deny' = 'deny',
  ): string[] {
    const out: string[] = []
    for (const p of paths) {
      const stripped = removeTrailingGlobSuffix(p)
      if (getPlatform() === 'linux' && containsGlobChars(stripped)) {
        if (hasNameReading(stripped, kind)) {
          out.push(stripped)
        }
        for (const expanded of expandGlobPattern(p)) {
          if (!out.includes(expanded)) out.push(expanded)
        }
      } else {
        out.push(stripped)
      }
    }
    return out
  }

  function stripLinuxWriteGlobs(
    paths: readonly string[],
    kind: 'allow' | 'deny' = 'allow',
  ): string[] {
    return paths
      .map(p => removeTrailingGlobSuffix(p))
      .filter(p => {
        if (getPlatform() === 'linux' && containsGlobChars(p)) {
          if (hasNameReading(p, kind)) return true
          logForDebugging(`Skipping glob pattern on Linux/WSL: ${p}`)
          return false
        }
        return true
      })
  }

  function getFsReadConfig(): FsReadRestrictionConfig {
    if (!config || config.filesystem.disabled) {
      return { denyOnly: [], allowWithinDeny: [] }
    }

    const rawDenyRead = unionDenyReadPaths(
      spelledOf(config.filesystem.denyRead),
      getCredentialDenyReadPaths(config.credentials),
    )

    return {
      denyOnly: expandLinuxReadPaths(rawDenyRead, 'deny'),
      allowWithinDeny: expandLinuxReadPaths(
        spelledOf(config.filesystem.allowRead),
        'allow',
      ),
      ...literalReadLists(
        config.filesystem.denyRead,
        config.filesystem.allowRead,
      ),
    }
  }

  function getFsWriteConfig(): FsWriteRestrictionConfig {
    if (!config) {
      return { allowOnly: getDefaultWritePaths(), denyWithinAllow: [] }
    }

    if (config.filesystem.disabled) {
      return { allowOnly: ['/'], denyWithinAllow: [] }
    }

    return {
      allowOnly: [
        ...getDefaultWritePaths(),
        ...stripLinuxWriteGlobs(
          spelledOf(config.filesystem.allowWrite),
          'allow',
        ),
      ],
      denyWithinAllow: stripLinuxWriteGlobs(
        spelledOf(config.filesystem.denyWrite),
        'deny',
      ),
      ...literalWriteLists(
        config.filesystem.allowWrite,
        config.filesystem.denyWrite,
      ),
    }
  }

  function getNetworkRestrictionConfig(): NetworkRestrictionConfig {
    if (!config || config.network.disabled) {
      return {}
    }

    // Preserve an explicitly-empty allowlist: consumers need to distinguish
    // "no network restriction configured" (absent) from "allowlist configured
    // with zero entries" (block-all / ask-only). Stripping the empty array
    // made a host app's restriction-status UI report an airgapped config as
    // unrestricted. deniedHosts keeps the strip — an empty denylist and an
    // absent one are semantically identical.
    const allowedHosts = config.network.allowedDomains
    const deniedHosts = config.network.deniedDomains

    return {
      allowedHosts,
      ...(deniedHosts.length > 0 && { deniedHosts }),
    }
  }

  function getAllowUnixSockets(): string[] | undefined {
    return config?.network?.allowUnixSockets
  }

  function getAllowAllUnixSockets(): boolean | undefined {
    return config?.network?.allowAllUnixSockets
  }

  function getAllowLocalBinding(): boolean | undefined {
    return config?.network?.allowLocalBinding
  }

  function getAllowMachLookup(): string[] | undefined {
    return config?.network?.allowMachLookup
  }

  function getIgnoreViolations(): Record<string, string[]> | undefined {
    return config?.ignoreViolations
  }

  function getEnableWeakerNestedSandbox(): boolean | undefined {
    return config?.enableWeakerNestedSandbox
  }

  function getEnableWeakerNetworkIsolation(): boolean | undefined {
    return config?.enableWeakerNetworkIsolation
  }

  function getAllowAppleEvents(): boolean | undefined {
    return config?.allowAppleEvents
  }

  function getSeccompConfig(): SeccompConfig | undefined {
    return config?.seccomp
  }

  function getProxyAuthToken(): string | undefined {
    return proxyAuthToken
  }

  function getProxyPort(): number | undefined {
    return managerContext?.httpProxyPort
  }

  function getSocksProxyPort(): number | undefined {
    return managerContext?.socksProxyPort
  }

  function getLinuxHttpSocketPath(): string | undefined {
    return managerContext?.linuxBridge?.httpSocketPath
  }

  function getLinuxSocksSocketPath(): string | undefined {
    return managerContext?.linuxBridge?.socksSocketPath
  }

  /**
   * Wait for network initialization to complete if already in progress
   * Returns true if initialized successfully, false otherwise
   */
  async function waitForNetworkInitialization(): Promise<boolean> {
    if (!config) {
      return false
    }
    if (initializationPromise) {
      try {
        await initializationPromise
        return managerContext !== undefined
      } catch {
        return false
      }
    }
    return managerContext !== undefined
  }

  function registerCommandNetworkLists(
    commandId: string,
    lists: { allowedDomains?: string[] },
  ): void {
    if (countNonSurrogateChars(commandId) < MIN_COMMAND_ID_LEN) {
      throw new Error(
        `registerCommandNetworkLists: commandId must be at least ${MIN_COMMAND_ID_LEN} characters of unguessable randomness`,
      )
    }
    const allowed = lists.allowedDomains ?? []
    for (const rule of allowed) {
      const parsed = parseNetworkPattern(rule)
      if (!parsed || parsed.host === '*') {
        throw new Error(
          `registerCommandNetworkLists: invalid allowedDomains rule ${JSON.stringify(rule)}`,
        )
      }
    }
    assertCommandIdEncodable(commandId)
    commandNetworkLists.set(commandId, [...allowed])
  }

  function unregisterCommandNetworkLists(commandId: string): void {
    commandNetworkLists.delete(commandId)
    commandTextByKey.delete(commandId)
  }

  async function wrapWithSandbox(
    command: string,
    binShell?: string,
    customConfig?: Partial<SandboxRuntimeConfig>,
    abortSignal?: AbortSignal,
    options?: WrapWithSandboxOptions,
  ): Promise<string> {
    abortSignal?.throwIfAborted()
    if (!initialized && !initializationPromise && !customConfig) {
      throw new Error(
        'Sandbox network proxy is not initialized. Initialize the sandbox before running commands.',
      )
    }
    if (!initialized && initializationPromise) {
      await initializationPromise
    }
    if (customConfig !== undefined) {
      // Validate per-call overrides so malformed env var names or device paths
      // cannot bypass the schema checks enforced by initialize().
      if (customConfig.network !== undefined) {
        NetworkConfigSchema.parse(customConfig.network)
      }
      if (customConfig.filesystem !== undefined) {
        FilesystemConfigSchema.parse(customConfig.filesystem)
      }
      if (customConfig.git !== undefined) {
        GitConfigSchema.parse(customConfig.git)
      }
      if (customConfig.capabilities !== undefined) {
        CapabilitiesConfigSchema.parse(customConfig.capabilities)
      }
      if (customConfig.credentials !== undefined) {
        const parsedCreds = CredentialsConfigSchema.parse(
          customConfig.credentials,
        )
        if (
          hasMaskedCredentials(parsedCreds) ||
          (parsedCreds.awsPairs?.length ?? 0) > 0
        ) {
          throw new Error(
            'Per-command customConfig.credentials cannot enable mode "mask" or awsPairs; configure masked credentials via initialize() or updateConfig() instead.',
          )
        }
      }
      if (customConfig.ignoreViolations !== undefined) {
        IgnoreViolationsConfigSchema.parse(customConfig.ignoreViolations)
      }
    }
    const platform = getPlatform()

    if (options?.commandId) assertCommandIdEncodable(options.commandId)
    if (options?.commandId && options.commandText) {
      if (
        !commandTextByKey.has(options.commandId) &&
        commandTextByKey.size >= MAX_COMMAND_TEXT_ENTRIES
      ) {
        const oldest = commandTextByKey.keys().next().value
        if (oldest !== undefined) commandTextByKey.delete(oldest)
      }
      commandTextByKey.set(options.commandId, options.commandText)
    }
    const proxyUser = options?.commandId
      ? encodeProxyUser(options.commandId)
      : undefined

    // filesystem.disabled bypasses ALL filesystem rule generation. Both
    // platform wrappers treat readConfig/writeConfig === undefined as "no
    // filesystem restrictions" (seatbelt emits `(allow file-write*)`; bwrap
    // skips the `--ro-bind / /` root and all path binds).
    //
    // Precedence: when a caller passes a per-call filesystem override at all,
    // its `disabled` (defaulting to false) wins outright. A global
    // disabled=true must not silently discard a per-call tightening that
    // omits the new key.
    const fsDisabled =
      customConfig?.filesystem !== undefined
        ? (customConfig.filesystem.disabled ?? false)
        : (config?.filesystem.disabled ?? false)

    if (!fsDisabled && (platform === 'macos' || platform === 'linux')) {
      ensureSandboxTempDirectory(resolveSandboxTmpdir())
    }

    // Precedence mirrors filesystem.disabled: when a caller passes a per-call
    // network override, its `disabled` (defaulting to false) wins outright so
    // a global disabled=true cannot silently weaken a per-call restriction.
    const networkDisabled =
      customConfig?.network !== undefined
        ? (customConfig.network.disabled ?? false)
        : (config?.network.disabled ?? false)

    const effectiveCredentials =
      customConfig?.credentials ?? config?.credentials
    if (networkDisabled && hasMaskedCredentials(effectiveCredentials)) {
      throw new Error(
        'Cannot disable network (network.disabled: true) while masked credentials (mode: "mask") are active.',
      )
    }

    // Credential env handling is independent of filesystem policy: unsetEnvVars /
    // setEnvVars must be applied even when fsDisabled (the credential file
    // deny-reads are dropped, but env scrubbing still happens). Only use
    // customConfig.network.allowedDomains for credential injectHosts when
    // customConfig also overrides credentials, so a per-call network override
    // cannot mutate injectHosts on existing session sentinels.
    const credentialRestrictions = getCredentialRestrictions(
      effectiveCredentials,
      customConfig?.credentials
        ? (customConfig.network?.allowedDomains ??
            config?.network?.allowedDomains)
        : config?.network?.allowedDomains,
    )

    const effectiveCaps = customConfig?.capabilities ?? config?.capabilities
    const hasActiveCaps =
      effectiveCaps !== undefined && Object.values(effectiveCaps).some(Boolean)

    let effectiveFs = customConfig?.filesystem ?? config?.filesystem
    let effectiveAllowAllUnixSockets =
      customConfig?.network !== undefined
        ? customConfig.network.allowAllUnixSockets
        : getAllowAllUnixSockets()
    let effectiveAllowMachLookup =
      customConfig?.network !== undefined
        ? customConfig.network.allowMachLookup
        : getAllowMachLookup()
    let effectiveAllowPty = customConfig?.allowPty ?? config?.allowPty
    let macosDevices: MacOSDeviceFlags = {
      allowAudioCapture: false,
      allowVideoCapture: false,
      allowGpu: false,
      allowAllMach: false,
    }

    const needsCapOrGuardrailResolution =
      hasActiveCaps ||
      (platform === 'linux' && Boolean(effectiveAllowAllUnixSockets))

    if (needsCapOrGuardrailResolution) {
      const baseNetwork = customConfig?.network ?? config?.network
      const mergedForCaps: SandboxRuntimeConfig = {
        ...(config ?? {}),
        ...(customConfig ?? {}),
        network: baseNetwork ?? { allowedDomains: [], deniedDomains: [] },
        filesystem: effectiveFs ?? {
          denyRead: [],
          allowWrite: [],
          denyWrite: [],
        },
        capabilities: effectiveCaps,
        allowPty: effectiveAllowPty,
      }
      const resolvedCaps = resolveCapabilities(mergedForCaps)
      for (const w of resolvedCaps.warnings) {
        logForDebugging(`[Capabilities] ${w.code}: ${w.message}`, {
          level: 'warn',
        })
      }
      effectiveFs = resolvedCaps.config.filesystem
      effectiveAllowAllUnixSockets =
        resolvedCaps.config.network.allowAllUnixSockets
      effectiveAllowMachLookup = resolvedCaps.config.network.allowMachLookup
      effectiveAllowPty = resolvedCaps.config.allowPty
      macosDevices = resolvedCaps.macosDevices
    }

    const allowDevices = effectiveFs?.allowDevices

    // Get configs - use custom if provided, otherwise fall back to main config
    // If neither exists, defaults to empty arrays (most restrictive)
    // Always include default system write paths (like /dev/null, /tmp/agents)
    //
    // Strip trailing /** and filter remaining globs on Linux (bwrap needs
    // real paths, not globs; macOS subpath matching is also recursive so
    // stripping is harmless there).
    let writeConfig: FsWriteRestrictionConfig | undefined
    let readConfig: FsReadRestrictionConfig | undefined
    if (!fsDisabled) {
      const userAllowWrite = stripLinuxWriteGlobs(
        spelledOf(effectiveFs?.allowWrite),
        'allow',
      )
      writeConfig = {
        allowOnly: [...getDefaultWritePaths(), ...userAllowWrite],
        denyWithinAllow: stripLinuxWriteGlobs(
          spelledOf(effectiveFs?.denyWrite),
          'deny',
        ),
        ...literalWriteLists(effectiveFs?.allowWrite, effectiveFs?.denyWrite),
      }

      const rawDenyRead = unionDenyReadPaths(
        spelledOf(effectiveFs?.denyRead),
        credentialRestrictions.denyReadPaths,
      )
      const expandedDenyRead = expandLinuxReadPaths(rawDenyRead, 'deny')
      const expandedAllowRead = expandLinuxReadPaths(
        spelledOf(effectiveFs?.allowRead),
        'allow',
      )
      // Keep the MITM CA private key unreadable from inside the sandbox even
      // when its parent temp dir or user-supplied location is otherwise readable.
      if (mitmCA) {
        if (mitmCA.keyPath) {
          expandedDenyRead.push(mitmCA.keyPath)
          if (mitmCA.ephemeral) {
            expandedDenyRead.push(dirname(mitmCA.keyPath))
          }
        }
        expandedAllowRead.push(mitmCA.certPath, mitmCA.trustBundlePath)
      }
      readConfig = {
        denyOnly: expandedDenyRead,
        allowWithinDeny: expandedAllowRead,
        ...literalReadLists(effectiveFs?.denyRead, effectiveFs?.allowRead),
      }
    }

    // Check if network config is specified - this determines if we need network restrictions
    // Network restriction is needed when network.disabled is not true AND:
    // 1. customConfig has network.allowedDomains defined (even if empty array = block all)
    // 2. OR config has network.allowedDomains defined (even if empty array = block all)
    // An empty allowedDomains array means "no domains allowed" = block all network access
    const hasNetworkConfig =
      !networkDisabled &&
      (customConfig?.network?.allowedDomains !== undefined ||
        config?.network?.allowedDomains !== undefined)

    const baseAllowedDomains =
      customConfig?.network !== undefined
        ? customConfig.network.allowedDomains
        : config?.network?.allowedDomains
    const cmdAllowedDomains =
      options?.commandId && !config?.network.strictAllowlist
        ? commandNetworkLists.get(options.commandId)
        : undefined
    const effectiveAllowedDomains =
      cmdAllowedDomains && cmdAllowedDomains.length > 0
        ? [...new Set([...(baseAllowedDomains ?? []), ...cmdAllowedDomains])]
        : baseAllowedDomains

    // Which proxy legs are external (not the local mux): the auth token must
    // not be embedded in env URLs aimed at an external endpoint.
    const { httpProxyExternal, socksProxyExternal } = externalProxyLegs()

    // Network RESTRICTION is needed whenever network config is specified
    // This includes empty allowedDomains which means "block all network"
    const needsNetworkRestriction = hasNetworkConfig

    // Network PROXY is needed whenever network config is specified
    // Even with empty allowedDomains, we route through proxy so that:
    // 1. updateConfig() can enable network access for already-running processes
    // 2. The proxy blocks all requests when allowlist is empty
    const needsNetworkProxy = hasNetworkConfig

    // Backstop for a per-call customConfig on an uninitialized manager; an
    // in-flight initialize() was already awaited at the top of wrapWithSandbox
    // (propagating its error), so this only fires when no init ever started.
    if (needsNetworkProxy) {
      if (!(await waitForNetworkInitialization()) || !managerContext) {
        throw new Error(
          'Sandbox network proxy is not initialized. Initialize the sandbox before running commands.',
        )
      }
    }

    // Check custom config to allow browser process operations (Chrome/Chromium)
    const allowBrowserProcess =
      customConfig?.allowBrowserProcess ?? config?.allowBrowserProcess

    const effectiveAllowUnixSockets =
      customConfig?.network !== undefined
        ? customConfig.network.allowUnixSockets
        : getAllowUnixSockets()
    const effectiveAllowLocalBinding =
      customConfig?.network !== undefined
        ? customConfig.network.allowLocalBinding
        : getAllowLocalBinding()

    const effectiveAllowGitConfig = effectiveFs?.allowGitConfig ?? false
    const effectiveMandatoryDenySearchDepth =
      customConfig?.mandatoryDenySearchDepth ?? config?.mandatoryDenySearchDepth
    const effectiveGitSafeDirectories = (customConfig?.git ?? config?.git)
      ?.safeDirectories

    switch (platform) {
      case 'macos':
        // macOS sandbox profiles support glob patterns directly.
        return wrapCommandWithSandboxMacOS({
          command,
          needsNetworkRestriction,
          // Only pass proxy ports if proxy is running (when there are domains to filter)
          httpProxyPort: needsNetworkProxy ? getProxyPort() : undefined,
          socksProxyPort: needsNetworkProxy ? getSocksProxyPort() : undefined,
          proxyAuthToken: needsNetworkProxy ? proxyAuthToken : undefined,
          proxyUser: needsNetworkProxy ? proxyUser : undefined,
          commandId: options?.commandId,
          allowGitConfig: effectiveAllowGitConfig,
          gitSafeDirectories: effectiveGitSafeDirectories,
          httpProxyExternal,
          socksProxyExternal,
          allowedDomains: needsNetworkProxy
            ? effectiveAllowedDomains
            : undefined,
          caCertPath: needsNetworkProxy ? mitmCA?.trustBundlePath : undefined,
          readConfig,
          writeConfig,
          unsetEnvVars: credentialRestrictions.unsetEnvVars,
          setEnvVars: credentialRestrictions.setEnvVars,
          maskedFileBinds: credentialRestrictions.maskedFileBinds,
          allowUnixSockets: effectiveAllowUnixSockets,
          allowAllUnixSockets: effectiveAllowAllUnixSockets,
          allowLocalBinding: effectiveAllowLocalBinding,
          allowMachLookup: effectiveAllowMachLookup,
          ignoreViolations: getIgnoreViolations(),
          allowPty: effectiveAllowPty,
          allowAudioCapture: macosDevices.allowAudioCapture,
          allowVideoCapture: macosDevices.allowVideoCapture,
          allowGpu: macosDevices.allowGpu,
          allowAllMach: macosDevices.allowAllMach,
          allowBrowserProcess,
          allowProcessSignals:
            customConfig?.allowProcessSignals ?? config?.allowProcessSignals,
          enableWeakerNetworkIsolation: getEnableWeakerNetworkIsolation(),
          allowAppleEvents: getAllowAppleEvents(),
          binShell,
          sessionSuffix: macosSessionSuffix,
        })

      case 'linux':
        return wrapCommandWithSandboxLinux({
          command,
          needsNetworkRestriction,
          // Only pass socket paths if proxy is running (when there are domains to filter)
          httpSocketPath: needsNetworkProxy
            ? getLinuxHttpSocketPath()
            : undefined,
          socksSocketPath: needsNetworkProxy
            ? getLinuxSocksSocketPath()
            : undefined,
          loopbackSockets: needsNetworkProxy
            ? managerContext?.linuxBridge?.loopbackRelays
            : undefined,
          httpProxyPort: needsNetworkProxy
            ? managerContext?.httpProxyPort
            : undefined,
          socksProxyPort: needsNetworkProxy
            ? managerContext?.socksProxyPort
            : undefined,
          proxyAuthToken: needsNetworkProxy ? proxyAuthToken : undefined,
          proxyUser: needsNetworkProxy ? proxyUser : undefined,
          commandId: options?.commandId,
          allowGitConfig: effectiveAllowGitConfig,
          mandatoryDenySearchDepth: effectiveMandatoryDenySearchDepth,
          gitSafeDirectories: effectiveGitSafeDirectories,
          httpProxyExternal,
          socksProxyExternal,
          allowedDomains: needsNetworkProxy
            ? effectiveAllowedDomains
            : undefined,
          caCertPath: needsNetworkProxy ? mitmCA?.trustBundlePath : undefined,
          readConfig,
          writeConfig,
          unsetEnvVars: credentialRestrictions.unsetEnvVars,
          setEnvVars: credentialRestrictions.setEnvVars,
          maskedFileBinds: credentialRestrictions.maskedFileBinds,
          maskedFileStoreDir: credentialRestrictions.maskedFileStoreDir,
          allowDevices,
          enableWeakerNestedSandbox: getEnableWeakerNestedSandbox(),
          allowAllUnixSockets: effectiveAllowAllUnixSockets,
          binShell,
          seccompConfig: getSeccompConfig(),
          bwrapPath: config?.bwrapPath,
          socatPath: config?.socatPath,
          observeSocketPath: linuxMonitor?.observeSocketPath,
        })

      default:
        // Unsupported platform - this should not happen since isSandboxingEnabled() checks platform support
        throw new Error(
          `Sandbox configuration is not supported on platform: ${platform}`,
        )
    }
  }

  /**
   * Get the current sandbox configuration
   * @returns The current configuration, or undefined if not initialized
   */
  function getConfig(): SandboxRuntimeConfig | undefined {
    return config
  }

  /**
   * Update the sandbox configuration in place.
   *
   * **Network/allowlist changes are a live swap**: the running
   * mux proxy reads `config.network.allowedDomains` /
   * `deniedDomains` per-request (via `filterNetworkRequest`), so
   * reassigning `config` here takes effect on the next connection
   * with no proxy rebind and no port change. This is what lets a host
   * enable/deny domains for already-running sandboxed children.
   * `network.parentProxy` changes are live too: the proxies re-read
   * the re-resolved parent per request through a getter. Changing
   * `network.httpProxyPort`/`socksProxyPort`, `network.disabled`, or
   * `telemetry.filesystem` throws: topology and telemetry opt-out are fixed
   * at initialize() — call reset() + initialize() to change them.
   *
   * On macOS/Linux, new commands pick up filesystem changes when
   * their seatbelt profile / bwrap argv is generated. Already-running
   * processes keep their existing filesystem restrictions. Resetting
   * does not change those restrictions and disconnects their proxies.
   *
   * @param newConfig - The new configuration to use
   */
  function updateConfig(newConfig: SandboxRuntimeConfig): void {
    // Validate the full config at the trust boundary before inspecting nested
    // fields so malformed inputs throw ZodError instead of TypeError.
    const parsed = SandboxRuntimeConfigSchema.parse(newConfig)
    assertParentProxyCompatible(parsed)
    if (
      config &&
      Boolean(config.network.disabled) !== Boolean(parsed.network.disabled)
    ) {
      throw new Error(
        'updateConfig: network.disabled cannot change after initialize() — ' +
          'call reset() then initialize() to apply.',
      )
    }
    if (
      config &&
      isFilesystemTelemetryEnabled(config) !==
        isFilesystemTelemetryEnabled(parsed)
    ) {
      throw new Error(
        'updateConfig: telemetry.filesystem cannot change after initialize() — ' +
          'call reset() then initialize() to apply.',
      )
    }
    if (
      config &&
      (parsed.network.httpProxyPort !== config.network.httpProxyPort ||
        parsed.network.socksProxyPort !== config.network.socksProxyPort)
    ) {
      // Proxy topology is fixed at initialize(): env URLs and the
      // external-leg flags come from the initialize-time managerContext,
      // so a port change here would half-apply — the stale port paired
      // with a flipped external flag can embed the auth token in a URL
      // aimed at an external proxy (or 407 every client on the local mux).
      throw new Error(
        'updateConfig: network.httpProxyPort/socksProxyPort cannot change ' +
          'after initialize() — call reset() then initialize() to apply a ' +
          'new proxy topology.',
      )
    }
    if (config) {
      const prevTls = config.network.tlsTerminate
      const nextTls = parsed.network.tlsTerminate
      if (
        Boolean(prevTls) !== Boolean(nextTls) ||
        prevTls?.caCertPath !== nextTls?.caCertPath ||
        prevTls?.caKeyPath !== nextTls?.caKeyPath
      ) {
        throw new Error(
          'updateConfig: network.tlsTerminate enable/disable or CA paths ' +
            'cannot change after initialize() — call reset() then ' +
            'initialize() to apply.',
        )
      }
      for (const flag of [
        'allowUnauthenticatedSocksProxy',
        'allowUnauthenticatedHttpProxy',
      ] as const) {
        if (Boolean(config.network[flag]) !== Boolean(parsed.network[flag])) {
          throw new Error(
            `updateConfig: network.${flag} cannot change after ` +
              'initialize() — call reset() then initialize() to apply.',
          )
        }
      }
    }
    if (mitmCA && parsed.network.mitmProxy) {
      throw new Error(
        'updateConfig: network.mitmProxy cannot be enabled while tlsTerminate is active',
      )
    }
    // Deep-clone validated config (structuredClone cannot clone functions, so
    // pull filterRequest out after parsing, clone the rest, and put it back).
    const { filterRequest, ...restNetwork } = parsed.network
    config = structuredClone({ ...parsed, network: restNetwork })
    config.network.filterRequest = filterRequest
    // network.disabled is invariant here (checked above); initialize() owns
    // the disabled case — guard and parentProxy are already undefined.
    if (!config.network.disabled) {
      rebuildResolvedAddressGuard()
    }
    // Prune removed/downgraded credentials and update injectHosts on surviving
    // entries so narrowing injectHosts takes effect immediately on live proxies.
    syncCredentialsOnUpdateConfig(
      config.credentials,
      config.network.allowedDomains,
      sentinelRegistry,
      awsPairRegistry,
    )
    // Recompute monitor device allowlist and re-resolve parent proxy so
    // hot-reload picks up changes. The proxy servers read `parentProxy` per
    // request through a getter, so the new value applies to running sessions
    // immediately — no re-initialize.
    monitorAllowDevicePaths = computeLinuxMonitorDevicePaths(config)
    if (!config.network.disabled) {
      parentProxy = resolveParentProxy(config.network.parentProxy)
    }
    logForDebugging('Sandbox configuration updated')
  }

  /**
   * Lightweight cleanup to call after each sandboxed command completes.
   *
   * On Linux, bwrap creates empty files on the host filesystem as mount points
   * when protecting non-existent deny paths (e.g. ~/.bashrc, ~/.gitconfig).
   * These persist after bwrap exits. This function removes them.
   *
   * Safe to call on any platform — it's a no-op on macOS.
   * Also called automatically by reset() and on process exit as safety nets.
   */
  function cleanupAfterCommand(): void {
    cleanupBwrapMountPoints()
  }

  /**
   * How long to wait for a bridge process to exit after SIGTERM before
   * escalating to SIGKILL.
   *
   * socat exits within ~10ms of SIGTERM; this is purely a safety margin.
   * Keep it well below bun's default 5s test/hook timeout: when a bridge's
   * `'exit'` event is missed entirely (a Linux-only Bun pidfd notification
   * bug, oven-sh/bun#30301), this timer is the only thing that lets `reset()`
   * make progress, and a 5000ms value here loses the race against the hook
   * timer by a couple of milliseconds — that race was the dominant CI flake.
   */
  const BRIDGE_EXIT_TIMEOUT_MS = 1500

  /**
   * SIGTERM a bridge process and resolve once it has exited.
   *
   * Returns immediately if the process has already exited (`.exitCode` /
   * `.signalCode` set) — registering `.once('exit')` after the event has
   * already been emitted produces a listener that never fires.
   *
   * Falls back to SIGKILL after {@link BRIDGE_EXIT_TIMEOUT_MS}.
   */
  function killBridgeProcess(proc: ChildProcess, label: string): Promise<void> {
    // Already exited → 'exit' already emitted → a fresh once('exit') would
    // never fire. Don't wait on it.
    if (!proc.pid || proc.exitCode !== null || proc.signalCode !== null) {
      return Promise.resolve()
    }

    try {
      process.kill(proc.pid, 'SIGTERM')
      logForDebugging(`Sent SIGTERM to ${label} bridge process`)
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== 'ESRCH') {
        logForDebugging(`Error killing ${label} bridge: ${err}`, {
          level: 'error',
        })
      }
      // ESRCH = process already gone; nothing to wait for either way.
      return Promise.resolve()
    }

    return new Promise<void>(resolve => {
      let settled = false
      const done = () => {
        if (settled) return
        settled = true
        clearTimeout(timer)
        resolve()
      }
      proc.once('exit', () => {
        logForDebugging(`${label} bridge process exited`)
        done()
      })
      const timer = setTimeout(() => {
        // Re-check liveness — the 'exit' may have raced us.
        if (proc.exitCode === null && proc.signalCode === null) {
          logForDebugging(`${label} bridge did not exit, forcing SIGKILL`, {
            level: 'warn',
          })
          try {
            if (proc.pid) process.kill(proc.pid, 'SIGKILL')
          } catch {
            // Process may have already exited
          }
        }
        done()
      }, BRIDGE_EXIT_TIMEOUT_MS)
      // The bridge process is being torn down; this timer must not be the
      // only thing keeping the event loop alive.
      timer.unref?.()
    })
  }

  /**
   * Forcibly close an http.Server, including any in-flight requests.
   *
   * Plain `server.close()` waits for every active request to finish.
   * The proxy may be mid-upstream-request when reset() runs (e.g. a test's
   * curl was killed by --max-time while the proxy was still dialing the
   * real example.com / api.github.com), and `dialDirect()` allows up to
   * 30s before giving up. Combined with a socat fork that hasn't yet seen
   * its unix-socket EOF, that leaves a fully-open inbound connection and
   * `server.close()` never calls back. `closeAllConnections()` (Node 18.2+,
   * also implemented in Bun) tears down those sockets so `close()` resolves
   * immediately.
   */
  function forceCloseHttpServer(
    server: ReturnType<typeof createHttpProxyServer>,
  ): Promise<void> {
    return new Promise<void>(resolve => {
      // Must run *before* close(): in Bun, close() also detaches the
      // underlying handle, so a closeAllConnections() called afterwards
      // becomes a no-op and the close callback waits for the in-flight
      // request to drain — defeating the purpose. With closeAllConnections()
      // first, the connections are gone by the time close() runs and its
      // callback fires immediately (Bun reports "Server is not running.",
      // Node reports no error). Verified against both orderings.
      if (typeof server.closeAllConnections === 'function') {
        server.closeAllConnections()
      }
      server.close(error => {
        if (error && error.message !== 'Server is not running.') {
          logForDebugging(`Error closing HTTP proxy server: ${error.message}`, {
            level: 'error',
          })
        }
        resolve()
      })
    })
  }

  function reset(): Promise<void> {
    if (resetPromise) return resetPromise
    const pendingInitialization = initializationPromise
    resetPromise = (async () => {
      await pendingInitialization?.catch(() => {})
      await resetSession()
    })().finally(() => {
      resetPromise = undefined
    })
    return resetPromise
  }

  /**
   * Synchronous teardown used by `process.once('exit')`, where awaited promises
   * never run before the process terminates.
   */
  function cleanupSessionSync(): void {
    unregisterCleanup(reset)
    cleanupBwrapMountPoints({ completed: false })
    sentinelRegistry.clear()
    awsPairRegistry.clear()
    commandNetworkLists.clear()
    commandTextByKey.clear()
    networkAllowedListeners.clear()
    resolvedAddressGuard = undefined
    inFlightInitFingerprint = undefined
    maskedFileStore.dispose()
    if (mitmCA) {
      disposeMitmCASync(mitmCA)
      mitmCA = undefined
    }
    if (logMonitorShutdown) {
      logMonitorShutdown()
      logMonitorShutdown = undefined
    }
    if (linuxMonitor) {
      linuxMonitor.stop()
      linuxMonitor = undefined
    }
    if (managerContext?.linuxBridge) {
      const {
        bridgeDir,
        httpSocketPath,
        socksSocketPath,
        httpBridgeProcess,
        socksBridgeProcess,
        loopbackRelays,
      } = managerContext.linuxBridge
      for (const proc of [
        httpBridgeProcess,
        socksBridgeProcess,
        ...loopbackRelays.map(r => r.process),
      ]) {
        try {
          if (proc.pid && proc.exitCode === null && proc.signalCode === null) {
            proc.kill('SIGKILL')
          }
        } catch {
          // Process may already be gone
        }
      }
      if (bridgeDir) {
        try {
          fs.rmSync(bridgeDir, { recursive: true, force: true })
        } catch {
          // Best-effort exit cleanup
        }
      } else {
        for (const p of [httpSocketPath, socksSocketPath]) {
          if (p) {
            try {
              fs.rmSync(p, { force: true })
            } catch {
              // Best-effort exit cleanup
            }
          }
        }
      }
    }
  }

  async function resetSession(): Promise<void> {
    unregisterCleanup(reset)

    // Other managers may still have commands using these process-wide mounts.
    cleanupBwrapMountPoints({ completed: false })

    // Stop log monitors and dispose ephemeral temp stores synchronously before
    // any awaits so process exit handlers still clean up secrets on disk.
    sentinelRegistry.clear()
    awsPairRegistry.clear()
    commandNetworkLists.clear()
    commandTextByKey.clear()
    networkAllowedListeners.clear()
    resolvedAddressGuard = undefined
    inFlightInitFingerprint = undefined
    maskedFileStore.dispose()
    if (mitmCA) {
      disposeMitmCASync(mitmCA)
      mitmCA = undefined
    }
    if (logMonitorShutdown) {
      logMonitorShutdown()
      logMonitorShutdown = undefined
    }
    if (linuxMonitor) {
      linuxMonitor.stop()
      linuxMonitor = undefined
    }

    if (managerContext?.linuxBridge) {
      const {
        bridgeDir,
        httpSocketPath,
        socksSocketPath,
        httpBridgeProcess,
        socksBridgeProcess,
        loopbackRelays,
      } = managerContext.linuxBridge

      await Promise.all([
        killBridgeProcess(httpBridgeProcess, 'HTTP'),
        killBridgeProcess(socksBridgeProcess, 'SOCKS'),
        ...loopbackRelays.map(relay =>
          killBridgeProcess(relay.process, `loopback relay ${relay.port}`),
        ),
      ])

      if (bridgeDir) {
        try {
          fs.rmSync(bridgeDir, { recursive: true, force: true })
          logForDebugging('Cleaned up Linux bridge directory')
        } catch (err) {
          logForDebugging(`Linux bridge directory cleanup error: ${err}`, {
            level: 'error',
          })
        }
      } else {
        if (httpSocketPath) {
          try {
            fs.rmSync(httpSocketPath, { force: true })
            logForDebugging('Cleaned up HTTP socket')
          } catch (err) {
            logForDebugging(`HTTP socket cleanup error: ${err}`, {
              level: 'error',
            })
          }
        }

        if (socksSocketPath) {
          try {
            fs.rmSync(socksSocketPath, { force: true })
            logForDebugging('Cleaned up SOCKS socket')
          } catch (err) {
            logForDebugging(`SOCKS socket cleanup error: ${err}`, {
              level: 'error',
            })
          }
        }
      }
    }

    // Close servers in parallel (only if they exist, i.e., were started by us)
    const closePromises: Promise<void>[] = []

    if (muxProxyServer) {
      closePromises.push(
        muxProxyServer.close().catch((error: Error) => {
          logForDebugging(`Error closing mux proxy server: ${error.message}`, {
            level: 'error',
          })
        }),
      )
    }

    if (httpProxyServer) {
      closePromises.push(forceCloseHttpServer(httpProxyServer))
    }

    if (socksProxyServer) {
      const socksClose = socksProxyServer.close().catch((error: Error) => {
        logForDebugging(`Error closing SOCKS proxy server: ${error.message}`, {
          level: 'error',
        })
      })
      closePromises.push(socksClose)
    }

    // Wait for all servers to close
    await Promise.all(closePromises)

    // Clear references
    config = undefined
    monitorAllowDevicePaths = []
    sandboxViolationStore.clear()
    muxProxyServer = undefined
    httpProxyServer = undefined
    proxyAuthToken = undefined
    socksProxyServer = undefined
    managerContext = undefined
    initializationPromise = undefined
    initialized = false
    parentProxy = undefined
  }

  function getSandboxViolationStore() {
    return sandboxViolationStore
  }

  function annotateStderrWithSandboxFailures(
    command: string,
    stderr: string,
  ): string {
    if (!config) {
      return stderr
    }

    const violations = sandboxViolationStore.getViolationsForCommand(command)
    if (violations.length === 0) {
      return stderr
    }

    let annotated = stderr
    annotated += EOL + '<sandbox_violations>' + EOL
    for (const violation of violations) {
      annotated += violation.line + EOL
    }
    annotated += '</sandbox_violations>'

    return annotated
  }

  /**
   * Returns glob patterns from Edit/Read permission rules that are not
   * fully supported on Linux. Returns empty array on macOS or when
   * sandboxing is disabled.
   *
   * Patterns ending with /** are excluded since they work as subpaths.
   */
  function getLinuxGlobPatternWarnings(): string[] {
    // Only warn on Linux/WSL (bubblewrap doesn't support globs)
    // macOS supports glob patterns via regex conversion
    if (getPlatform() !== 'linux' || !config || config.filesystem.disabled) {
      return []
    }

    const globPatterns: string[] = []

    // Check filesystem paths for glob patterns (explicitly marked literal
    // entries are never globs and do not trigger warnings).
    // Note: denyRead is excluded because globs are now expanded to concrete paths on Linux
    const allPaths: FilesystemPathEntry[] = [
      ...config.filesystem.allowWrite,
      ...config.filesystem.denyWrite,
    ]

    for (const entry of allPaths) {
      if (typeof entry !== 'string') continue
      // Strip trailing /** since that's just a subpath (directory and everything under it)
      const pathWithoutTrailingStar = removeTrailingGlobSuffix(entry)

      // Only warn if there are still glob characters after removing trailing /**
      if (containsGlobChars(pathWithoutTrailingStar)) {
        globPatterns.push(entry)
      }
    }

    return globPatterns
  }

  return {
    initialize,
    isSupportedPlatform,
    isSandboxingEnabled,
    checkDependencies,
    getFsReadConfig,
    getFsWriteConfig,
    getNetworkRestrictionConfig,
    getAllowUnixSockets,
    getAllowLocalBinding,
    getAllowMachLookup,
    getIgnoreViolations,
    getEnableWeakerNestedSandbox,
    getProxyPort,
    getProxyAuthToken,
    getSocksProxyPort,
    getLinuxHttpSocketPath,
    getLinuxSocksSocketPath,
    waitForNetworkInitialization,
    wrapWithSandbox,
    registerCommandNetworkLists,
    unregisterCommandNetworkLists,
    askCallbackDenyReason: true as const,
    cleanupAfterCommand,
    reset,
    getMitmCA: () => mitmCA,
    getSentinelRegistry: () => sentinelRegistry,
    getAwsPairRegistry: () => awsPairRegistry,
    getMaskedFileStore: () => maskedFileStore,
    getSandboxViolationStore,
    onNetworkAllowed,
    annotateStderrWithSandboxFailures,
    getLinuxGlobPatternWarnings,
    getConfig,
    updateConfig,
  } as const
}

/** Backwards-compatible process-wide manager. */
export const SandboxManager: ISandboxManager = createSandboxManager()
