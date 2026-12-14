import { createHttpProxyServer } from './http-proxy.js'
import { createSocksProxyServer } from './socks-proxy.js'
import type { SocksProxyWrapper } from './socks-proxy.js'
import { createMuxProxyServer, type MuxProxyServer } from './mux-proxy.js'
import { listenInRange } from './listen-in-range.js'
import { SentinelRegistry } from './credential-sentinel.js'
import {
  MaskedFileStore,
  buildMaskedFileBinds,
} from './credential-mask-files.js'
import { buildMaskedEnvVars } from './credential-mask-env.js'
import {
  createMitmCA,
  CRL_PATH,
  disposeMitmCASync,
  type MitmCA,
} from './mitm-ca.js'
import { logForDebugging } from '../utils/debug.js'
import { getPlatform, getWslVersion } from '../utils/platform.js'
import * as fs from 'fs'
import { randomBytes, X509Certificate } from 'node:crypto'
import { lookup as dnsLookup } from 'node:dns'
import type { LookupFunction } from 'node:net'
import { SandboxRuntimeConfigSchema } from './sandbox-config.js'
import type {
  CredentialsConfig,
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
  type LinuxNetworkBridgeContext,
  checkLinuxDependencies,
  type SandboxDependencyCheck,
  cleanupBwrapMountPoints,
} from './linux-sandbox-utils.js'
import {
  wrapCommandWithSandboxMacOS,
  startMacOSSandboxLogMonitor,
} from './macos-sandbox-utils.js'
import {
  startLinuxSandboxViolationMonitor,
  type LinuxViolationMonitor,
} from './linux-violation-monitor.js'
import {
  checkWindowsDependencies,
  wrapCommandWithSandboxWindows,
  parseWindowsBinShell,
  expandWindowsFsPaths,
  stampWindowsAcl,
  restoreWindowsAcl,
  grantWindowsAcl,
  revokeWindowsAcl,
  getWindowsSandboxUserStatus,
  getWindowsSandboxCaCert,
  verifyWindowsWfpEgress,
  resolveSrtWin,
  type SrtWinSpawn,
  type WindowsBinShell,
  DEFAULT_WINDOWS_PROXY_PORT_RANGE,
} from './windows-sandbox-utils.js'
import {
  getDefaultWritePaths,
  containsGlobChars,
  removeTrailingGlobSuffix,
  expandGlobPattern,
  normalizePathForSandbox,
} from './sandbox-utils.js'
import { SandboxViolationStore } from './sandbox-violation-store.js'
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
import { matchesDomainPattern } from './domain-pattern.js'
import type { ChildProcess } from 'node:child_process'
import type { ResolvedParentProxy } from './parent-proxy.js'
import { EOL } from 'node:os'
import { dirname } from 'node:path'
import { whichSync } from '../utils/which.js'

interface HostNetworkManagerContext {
  httpProxyPort: number
  socksProxyPort: number
  linuxBridge: LinuxNetworkBridgeContext | undefined
}

const cleanupHandlers = new Map<() => Promise<void>, () => Promise<void>>()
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
  // Exit handlers cannot await initialization before releasing resources.
  void runCleanupHandlers([...cleanupHandlers.values()])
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
  cleanupOnExit: () => Promise<void>,
): void {
  if (!exitListenerRegistered) {
    process.once('exit', cleanupManagersOnExit)
    exitListenerRegistered = true
  }
  if (!sigintListenerRegistered) {
    process.once('SIGINT', cleanupManagers)
    sigintListenerRegistered = true
  }
  if (!sigtermListenerRegistered) {
    process.once('SIGTERM', cleanupManagers)
    sigtermListenerRegistered = true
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

export interface ISandboxManager {
  initialize(
    runtimeConfig: SandboxRuntimeConfig,
    sandboxAskCallback?: SandboxAskCallback,
    enableLogMonitor?: boolean,
  ): Promise<void>
  isSupportedPlatform(): boolean
  isSandboxingEnabled(): boolean
  checkDependencies(): SandboxDependencyCheck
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
  ): Promise<string>
  wrapWithSandboxArgv(
    command: string,
    binShell?: string | WindowsBinShell,
    customConfig?: Partial<SandboxRuntimeConfig>,
    abortSignal?: AbortSignal,
    cwd?: string,
  ): Promise<{ argv: string[]; env: NodeJS.ProcessEnv }>
  getSandboxViolationStore(): SandboxViolationStore
  annotateStderrWithSandboxFailures(command: string, stderr: string): string
  getLinuxGlobPatternWarnings(): string[]
  getConfig(): SandboxRuntimeConfig | undefined
  getMitmCA(): MitmCA | undefined
  getSentinelRegistry(): SentinelRegistry
  getMaskedFileStore(): MaskedFileStore
  updateConfig(newConfig: SandboxRuntimeConfig): void
  cleanupAfterCommand(): void
  reset(): Promise<void>
}

function createManager(legacySingleton: boolean): ISandboxManager {
  // ============================================================================
  // Private Session State
  // ============================================================================

  let config: SandboxRuntimeConfig | undefined
  let httpProxyServer: ReturnType<typeof createHttpProxyServer> | undefined
  let socksProxyServer: SocksProxyWrapper | undefined
  let muxProxyServer: MuxProxyServer | undefined
  let managerContext: HostNetworkManagerContext | undefined
  let initializationPromise: Promise<void> | undefined
  // True once initialize() has completed successfully. Distinguishes
  // "initializing" (concurrent callers dedupe on initializationPromise)
  // from "initialized with THIS config" (a second initialize() must not
  // silently no-op — the proxies/CA/monitors were built from the first
  // config and never see the new one).
  let initialized = false
  let resetPromise: Promise<void> | undefined
  let logMonitorShutdown: (() => void) | undefined
  let linuxMonitor: LinuxViolationMonitor | undefined
  let parentProxy: ResolvedParentProxy | undefined
  let mitmCA: MitmCA | undefined
  const macosSessionSuffix = `_${randomBytes(6).toString('hex')}_SBX`
  // Per-session proxy auth token. Generated at proxy start, exported only into
  // the sandbox child env, checked on every CONNECT/request — so a host process
  // dialing 127.0.0.1:<proxyPort> can't reach the filter callback.
  let proxyAuthToken: string | undefined
  // Windows: the resolved access set that was actually applied at
  // initialize(). `undefined` means no stamp/grant was applied
  // (gates running `acl restore`/`acl revoke` at reset()).
  let windowsFsStampedSet:
    | ReturnType<typeof computeWindowsFsAccessSet>
    | undefined
  // The sandbox user SID captured at initialize(). reset() uses this
  // so a config change between init and reset can't strand ACEs
  // under a different SID.
  let windowsFsSbUserSid: string | undefined
  // The RAW config inputs that produced `windowsFsStampedSet`.
  // updateConfig() compares these (not the resolved set) so it never
  // re-expands globs — see `sameWindowsStampSet`.
  let windowsFsRawInputs: ReturnType<typeof rawWindowsFsInputs> | undefined
  // `verifyWindowsWfpEgress()` is once per PROCESS (it spawns a
  // CreateProcessWithLogonW runner; first call may create the sandbox
  // user's profile). The WFP fence is install-scoped, not config- or
  // session-scoped — reset() does NOT clear this, so updateConfig()'s
  // reset+reinit and the test suite's per-test reset() don't re-verify.
  let windowsWfpVerified = false
  // Resolved once at initialize() (`resolveSrtWin` stats the disk).
  // Captured so wrapWithSandboxArgv/reset() don't re-resolve per call
  // and so reset()'s revoke/restore addresses the SAME binary the
  // grants/stamps were applied with even if `config` mutated between.
  let srtWinSpawn: SrtWinSpawn | undefined
  const sandboxViolationStore = new SandboxViolationStore()
  // Per-session sentinel↔real-value map for masked credentials. Lives only in
  // process memory; never written to disk or logged. Cleared on reset().
  const sentinelRegistry = new SentinelRegistry()
  // Temp dir holding the sentinel-content fake files for masked credential
  // files. Created lazily on first masked file; removed on reset().
  const maskedFileStore = new MaskedFileStore()

  // ============================================================================
  // Private Helper Functions (not exported)
  // ============================================================================

  async function filterNetworkRequest(
    port: number,
    host: string,
    sandboxAskCallback?: SandboxAskCallback,
  ): Promise<{ allowed: boolean; reason?: 'port' }> {
    if (!config) {
      logForDebugging('No config available, denying network request')
      return { allowed: false }
    }

    // Reject hosts containing control characters before pattern matching.
    // `matchesDomainPattern` uses string suffix matching which is trivially
    // fooled by e.g. `evil.com\x00.allowed.com` — the null byte passes
    // `.endsWith()` but truncates at the libc DNS layer. The SOCKS path is the
    // main exposure (DOMAINNAME is unvalidated bytes); HTTP is protected by
    // llhttp/URL parsing, but we check here for defence in depth.
    if (!isValidHost(host)) {
      logForDebugging(
        `Denying malformed host: ${JSON.stringify(host)}:${port}`,
        {
          level: 'error',
        },
      )
      return { allowed: false }
    }

    // Canonicalize so string comparisons match what getaddrinfo() will dial.
    // Without this, inet_aton shorthand like `2852039166` (= 169.254.169.254)
    // or `127.1` slips past a denylist entry for the dotted-decimal form.
    const canonicalHost = canonicalizeHost(host) ?? host

    // Port gate: checked before the domain rules and the ask callback, so
    // a port rule can only subtract access — it never opens a host the
    // domain rules would block. `allowedPorts` (when set) is a hard cap
    // and `deniedPorts` is ignored; an empty allowedPorts blocks all ports
    // (same convention as an empty allowedDomains). Session-level config
    // only: per-call customConfig.network does not reach this gate.
    // `reason: 'port'` lets the HTTP leg's 403 point at the port policy
    // instead of the domain allowlist.
    const allowedPorts = config.network.allowedPorts
    const portDenied = allowedPorts
      ? !allowedPorts.includes(port)
      : (config.network.deniedPorts ?? []).includes(port)
    if (portDenied) {
      logForDebugging(`Denied by port rule: ${host}:${port}`)
      return { allowed: false, reason: 'port' }
    }

    // Check denied domains first
    for (const deniedDomain of config.network.deniedDomains) {
      if (matchesDomainPattern(canonicalHost, deniedDomain)) {
        logForDebugging(`Denied by config rule: ${host}:${port}`)
        return { allowed: false }
      }
    }

    // Check allowed domains
    for (const allowedDomain of config.network.allowedDomains) {
      if (matchesDomainPattern(canonicalHost, allowedDomain)) {
        logForDebugging(`Allowed by config rule: ${host}:${port}`)
        return { allowed: true }
      }
    }

    // No matching rules - ask user or deny. strictAllowlist makes the
    // allowlist deterministic enforcement: never fall through to the callback.
    if (!sandboxAskCallback || config.network.strictAllowlist) {
      logForDebugging(`No matching config rule, denying: ${host}:${port}`)
      return { allowed: false }
    }

    logForDebugging(
      `No matching config rule, asking user: ${canonicalHost}:${port}`,
    )
    try {
      const userAllowed = await sandboxAskCallback({
        host: canonicalHost,
        port,
      })
      logForDebugging(
        userAllowed
          ? `User allowed: ${host}:${port}`
          : `User denied: ${host}:${port}`,
      )
      return { allowed: userAllowed }
    } catch (error) {
      logForDebugging(`Error in permission callback: ${error}`, {
        level: 'error',
      })
      return { allowed: false }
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
   * Custom DNS lookup for direct proxy dials that checks every resolved IP
   * against `config.network.deniedDomains`, blocking DNS rebinding / SSRF to
   * denylisted IPs (e.g. 169.254.169.254, 127.0.0.1).
   */
  const safeDnsLookup: LookupFunction = (hostname, options, callback) => {
    const denied = config?.network.deniedDomains
    if (!denied || denied.length === 0) {
      dnsLookup(hostname, options, callback as never)
      return
    }
    const isIpDenied = (addr: string): boolean => {
      const canon = canonicalizeHost(addr) ?? addr
      return denied.some(p => matchesDomainPattern(canon, p))
    }
    dnsLookup(hostname, options, ((
      err: NodeJS.ErrnoException | null,
      address: string | Array<{ address: string; family: number }>,
      family?: number,
    ) => {
      if (err) {
        ;(callback as (e: NodeJS.ErrnoException | null) => void)(err)
        return
      }
      if (Array.isArray(address)) {
        const filtered = address.filter(entry => !isIpDenied(entry.address))
        if (filtered.length === 0) {
          const blocked = Object.assign(
            new Error(
              `Resolved IP(s) for ${hostname} blocked by deniedDomains`,
            ),
            { code: 'EACCES' },
          )
          ;(callback as (e: NodeJS.ErrnoException | null) => void)(blocked)
          return
        }
        ;(
          callback as (
            e: null,
            addrs: Array<{ address: string; family: number }>,
          ) => void
        )(null, filtered)
        return
      }
      if (isIpDenied(address)) {
        const blocked = Object.assign(
          new Error(
            `Resolved IP ${address} for ${hostname} blocked by deniedDomains`,
          ),
          { code: 'EACCES' },
        )
        ;(callback as (e: NodeJS.ErrnoException | null) => void)(blocked)
        return
      }
      ;(callback as (e: null, addr: string, fam: number) => void)(
        null,
        address,
        family ?? 4,
      )
    }) as never)
  }

  function buildCredentialInjector(): MutateForwardedHeaders | undefined {
    if (!config?.credentials && sentinelRegistry.size === 0) return undefined
    return (headers, destHost) => {
      const canonical = canonicalizeHost(destHost) ?? destHost
      sentinelRegistry.substituteInHeaders(
        headers,
        canonical,
        matchesDomainPattern,
      )
    }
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
        canonicalHost,
        matchesDomainPattern,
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
    portRange: readonly [number, number] | undefined,
  ): Promise<number> {
    httpProxyServer = createHttpProxyServer({
      filter: (port: number, host: string) =>
        filterNetworkRequest(port, host, sandboxAskCallback),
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
      getParentProxy: () => parentProxy,
      proxyAuthToken,
      lookup: safeDnsLookup,
    })

    socksProxyServer = createSocksProxyServer({
      // SOCKS denials are protocol-level (reply code), so the reason is
      // not surfaced per-leg — just the boolean verdict.
      filter: async (port: number, host: string) =>
        (await filterNetworkRequest(port, host, sandboxAskCallback)).allowed,
      getParentProxy: () => parentProxy,
      proxyAuthToken: config?.network.allowUnauthenticatedSocksProxy
        ? undefined
        : proxyAuthToken,
      isBlocked: () => Boolean(config?.network.filterRequest),
      lookup: safeDnsLookup,
    })

    muxProxyServer = createMuxProxyServer({
      httpServer: httpProxyServer,
      handleSocksConnection: s => socksProxyServer!.handleConnection(s),
      httpBackendPortRange: portRange,
    })

    const mux = muxProxyServer
    // Backend first so the front-end never accepts a connection that would
    // dispatch to an unbound backend. On Windows the backend's port is
    // excluded when binding the front-end in the same WFP range.
    const backendPort = await mux.listenHttpBackend()
    await listenInRange(
      mux.server,
      p => mux.server.listen(p, '127.0.0.1'),
      portRange,
      backendPort !== undefined ? new Set([backendPort]) : new Set(),
    )
    const muxPort = mux.getPort()
    if (muxPort === undefined) {
      throw new Error('Failed to get mux proxy server port')
    }
    mux.unref()
    logForDebugging(`Mux proxy (HTTP+SOCKS) listening on localhost:${muxPort}`)
    return muxPort
  }

  // ============================================================================
  // Public Module Functions (will be exported via namespace)
  // ============================================================================

  async function initialize(
    runtimeConfig: SandboxRuntimeConfig,
    sandboxAskCallback?: SandboxAskCallback,
    enableLogMonitor = false,
  ): Promise<void> {
    if (!legacySingleton && getPlatform() === 'windows') {
      throw new Error(
        'Independent sandbox managers are supported on macOS and Linux only. Use SandboxManager on Windows.',
      )
    }
    if (resetPromise) await resetPromise

    if (initialized) {
      throw new Error(
        'SandboxManager is already initialized. Call reset() before ' +
          'initialize() again — a second initialize() would be silently ' +
          'ignored and the sandbox would keep running with the first ' +
          'config.',
      )
    }

    // Return if already initializing
    if (initializationPromise) {
      await initializationPromise
      return
    }

    initializationPromise = (async () => {
      try {
        // Validate the entire config at the trust boundary and deep-clone it
        // (pulling out filterRequest because structuredClone cannot clone
        // functions) so caller mutations cannot alter live sandbox state.
        const parsed = SandboxRuntimeConfigSchema.parse(runtimeConfig)
        const { filterRequest, ...restNetwork } = parsed.network
        config = structuredClone({ ...parsed, network: restNetwork })
        config.network.filterRequest = filterRequest

        parentProxy = resolveParentProxy(config.network.parentProxy)
        if (parentProxy) {
          logForDebugging(
            `Parent proxy configured: http=${redactUrl(parentProxy.httpUrl)} ` +
              `https=${redactUrl(parentProxy.httpsUrl)}`,
          )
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

        if (enableLogMonitor && getPlatform() === 'macos') {
          logMonitorShutdown = startMacOSSandboxLogMonitor(
            sandboxViolationStore.addViolation.bind(sandboxViolationStore),
            config.ignoreViolations,
            macosSessionSuffix,
          )
          logForDebugging('Started macOS sandbox log monitor')
        }
        if (enableLogMonitor && getPlatform() === 'linux') {
          linuxMonitor = startLinuxSandboxViolationMonitor(
            sandboxViolationStore.addViolation.bind(sandboxViolationStore),
            {
              allowWritePaths: [
                ...getDefaultWritePaths(),
                ...stripLinuxWriteGlobs(config.filesystem.allowWrite),
              ],
              denyWritePaths: stripLinuxWriteGlobs(config.filesystem.denyWrite),
              ignoreViolations: config.ignoreViolations,
              getPolicy: () => ({
                allowWritePaths: [
                  ...getDefaultWritePaths(),
                  ...stripLinuxWriteGlobs(config?.filesystem.allowWrite ?? []),
                ],
                denyWritePaths: stripLinuxWriteGlobs(
                  config?.filesystem.denyWrite ?? [],
                ),
                ignoreViolations: config?.ignoreViolations,
                disabled: config?.filesystem.disabled,
              }),
            },
          )
          await linuxMonitor.ready
          logForDebugging('Started Linux seccomp violation monitor')
        }

        registerCleanup(reset, resetSession)

        if (getPlatform() === 'windows') {
          srtWinSpawn = resolveSrtWin(runtimeConfig.windows?.srtWin)
          const srtWin = srtWinSpawn
          const u = getWindowsSandboxUserStatus({ srtWin })
          if (!u.provisioned || !u.credPresent) {
            throw new Error(
              `Windows sandbox user is not provisioned (user=` +
                `${u.provisioned}, cred=${u.credPresent}). Run \`npx ` +
                `sandbox-runtime windows-install\` (one UAC prompt) to ` +
                `provision it.`,
            )
          }
          if (!windowsWfpVerified) {
            await verifyWindowsWfpEgress({
              proxyPortRange: runtimeConfig.windows?.proxyPortRange,
              srtWin,
            })
            windowsWfpVerified = true
          }
          if (runtimeConfig.network.tlsTerminate && mitmCA) {
            const installed = getWindowsSandboxCaCert(u)
            const sessionThumb = new X509Certificate(mitmCA.certPem).fingerprint
              .replace(/:/g, '')
              .toUpperCase()
            if (!installed) {
              throw new Error(
                `tlsTerminate on Windows requires the sandbox to be ` +
                  `installed with this CA (thumb=${sessionThumb}): run ` +
                  `\`srt-win user trust-ca ${mitmCA.certPath}\`. Per-exec ` +
                  `installs into the sandbox user's Root store are not ` +
                  `supported.`,
              )
            }
            if (installed.thumb !== sessionThumb) {
              throw new Error(
                `tlsTerminate on Windows: the sandbox's installed CA ` +
                  `(thumb=${installed.thumb}) doesn't match this ` +
                  `session's CA (thumb=${sessionThumb}). Run \`srt-win ` +
                  `user trust-ca ${mitmCA.certPath}\` to update it.`,
              )
            }
          }

          const acc = computeWindowsFsAccessSet(runtimeConfig)
          if (mitmCA) {
            acc.grantRead.push(dirname(mitmCA.trustBundlePath))
            acc.denyRead.push(mitmCA.keyPath)
          }
          if (!u.sid) {
            throw new Error(
              'sandbox user SID missing from `srt-win user status` ' +
                '(provisioned but in an inconsistent state)',
            )
          }
          const sb = u.sid
          windowsFsSbUserSid = sb
          const anyApplied =
            acc.grantRead.length > 0 ||
            acc.grantWrite.length > 0 ||
            acc.denyRead.length > 0 ||
            acc.denyWrite.length > 0
          // Record the target set BEFORE mutating ACLs so if grantWindowsAcl
          // succeeds and stampWindowsAcl throws, resetSession() still revokes
          // the partial ALLOW grants instead of stranding them on disk.
          if (anyApplied) {
            windowsFsStampedSet = acc
          }
          if (acc.grantRead.length > 0 || acc.grantWrite.length > 0) {
            grantWindowsAcl({
              sandboxUserSid: sb,
              read: acc.grantRead,
              write: acc.grantWrite,
              srtWin,
            })
          }
          if (acc.denyRead.length > 0 || acc.denyWrite.length > 0) {
            stampWindowsAcl({
              sandboxUserSid: sb,
              denyRead: acc.denyRead,
              denyWrite: acc.denyWrite,
              srtWin,
            })
          }
          if (anyApplied) {
            logForDebugging(
              `[Sandbox Windows] fs applied: ` +
                `${acc.grantWrite.length} grantWrite, ` +
                `${acc.grantRead.length} grantRead, ` +
                `${acc.denyRead.length} denyRead, ` +
                `${acc.denyWrite.length} denyWrite`,
            )
          }
          windowsFsRawInputs = rawWindowsFsInputs(runtimeConfig)
        }

        const portRange: readonly [number, number] | undefined =
          getPlatform() === 'windows'
            ? (config.windows?.proxyPortRange ??
              DEFAULT_WINDOWS_PROXY_PORT_RANGE)
            : undefined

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
          ? await startMuxProxyServer(sandboxAskCallback, portRange)
          : undefined
        const httpProxyPort = config.network.httpProxyPort ?? muxPort!
        const socksProxyPort = config.network.socksProxyPort ?? muxPort!
        if (mitmCA && muxPort !== undefined && getPlatform() === 'windows') {
          mitmCA.crlUrl = `http://127.0.0.1:${muxPort}${CRL_PATH}`
        }
        if (config.network.httpProxyPort !== undefined) {
          logForDebugging(`Using external HTTP proxy on port ${httpProxyPort}`)
        }
        if (config.network.socksProxyPort !== undefined) {
          logForDebugging(
            `Using external SOCKS proxy on port ${socksProxyPort}`,
          )
        }

        let linuxBridge: LinuxNetworkBridgeContext | undefined
        if (getPlatform() === 'linux') {
          linuxBridge = await initializeLinuxNetworkBridge(
            httpProxyPort,
            socksProxyPort,
            config.socatPath,
          )
        }

        managerContext = {
          httpProxyPort,
          socksProxyPort,
          linuxBridge,
        }
        initialized = true
        logForDebugging('Network infrastructure initialized')
      } catch (error) {
        // Await full teardown BEFORE clearing initializationPromise so a
        // concurrent initialize() cannot start and get wiped by stale resetSession().
        await resetSession().catch(e => {
          logForDebugging(`Cleanup failed in initializationPromise ${e}`, {
            level: 'error',
          })
        })
        initializationPromise = undefined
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
    return platform === 'macos' || platform === 'windows'
  }

  function isSandboxingEnabled(): boolean {
    // Sandboxing is enabled if config has been set (via initialize())
    return config !== undefined
  }

  /**
   * Check sandbox dependencies for the current platform
   * @returns { warnings, errors } - errors mean sandbox cannot run, warnings mean degraded functionality
   */
  function checkDependencies(): SandboxDependencyCheck {
    if (!isSupportedPlatform()) {
      return { errors: ['Unsupported platform'], warnings: [] }
    }

    const errors: string[] = []
    const warnings: string[] = []

    const platform = getPlatform()
    if (platform === 'linux') {
      const linuxDeps = checkLinuxDependencies({
        seccompConfig: config?.seccomp,
        bwrapPath: config?.bwrapPath,
        socatPath: config?.socatPath,
        enableWeakerNestedSandbox: config?.enableWeakerNestedSandbox,
      })
      errors.push(...linuxDeps.errors)
      warnings.push(...linuxDeps.warnings)
    } else if (platform === 'windows') {
      let srtWin: SrtWinSpawn | undefined
      try {
        srtWin = resolveSrtWin(config?.windows?.srtWin)
      } catch (e) {
        errors.push((e as Error).message)
        return { errors, warnings }
      }
      const winDeps = checkWindowsDependencies({
        sublayerGuid:
          config?.windows?.sublayerGuid ?? config?.windows?.wfpSublayerGuid,
        srtWin,
      })
      errors.push(...winDeps.errors)
      warnings.push(...winDeps.warnings)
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

    const isWin = getPlatform() === 'windows'
    const denyReadPaths = getCredentialDenyReadPaths(credentials, isWin)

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

    // Windows ACLs cannot redirect reads, so masked files degrade directly to
    // denyRead via getCredentialDenyReadPaths(..., true) without creating
    // unused fake files in MaskedFileStore.
    const files = credentials.files ?? []
    const { binds: maskedFileBinds, degradeToDenyPaths } = isWin
      ? { binds: [], degradeToDenyPaths: [] }
      : buildMaskedFileBinds(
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
    includeMask = false,
  ): string[] {
    const files = credentials?.files ?? []
    return [
      ...new Set(
        files
          .filter(f => f.mode === 'deny' || (includeMask && f.mode === 'mask'))
          .map(f => f.path),
      ),
    ]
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

  function expandLinuxReadPaths(paths: readonly string[]): string[] {
    const out: string[] = []
    for (const p of paths) {
      const stripped = removeTrailingGlobSuffix(p)
      if (getPlatform() === 'linux' && containsGlobChars(stripped)) {
        out.push(...expandGlobPattern(p))
      } else {
        out.push(stripped)
      }
    }
    return out
  }

  function stripLinuxWriteGlobs(paths: readonly string[]): string[] {
    return paths
      .map(p => removeTrailingGlobSuffix(p))
      .filter(p => {
        if (getPlatform() === 'linux' && containsGlobChars(p)) {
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
      config.filesystem.denyRead,
      getCredentialDenyReadPaths(
        config.credentials,
        getPlatform() === 'windows',
      ),
    )

    return {
      denyOnly: expandLinuxReadPaths(rawDenyRead),
      allowWithinDeny: expandLinuxReadPaths(config.filesystem.allowRead ?? []),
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
        ...stripLinuxWriteGlobs(config.filesystem.allowWrite),
      ],
      denyWithinAllow: stripLinuxWriteGlobs(config.filesystem.denyWrite),
    }
  }

  /**
   * Build the Windows file-access set (deny stamps + sandbox-user
   * grants) from `runtimeConfig`. Globs are expanded to concrete
   * paths (point-in-time — a path appearing after this returns is NOT
   * covered). Directory targets are accepted (the `(OI)(CI)` ACEs
   * cover the subtree).
   *
   * The sandbox user has no inherent rights on real-user-owned files,
   * so `allowWrite` (the working-tree roots) becomes a per-session
   * `MODIFY_NO_FDC` ALLOW ACE for `<sb-SID>`, `allowRead` a
   * `READ|EXECUTE` ALLOW ACE, and `denyRead`/`denyWrite` become an
   * explicit DENY ACE for `<sb-SID>` on the target plus a
   * `(OI)(CI) FILE_DELETE_CHILD` DENY on its parent.
   */
  function computeWindowsFsAccessSet(c: SandboxRuntimeConfig): {
    grantRead: string[]
    grantWrite: string[]
    denyRead: string[]
    denyWrite: string[]
  } {
    const fs = c.filesystem
    // filesystem.disabled bypasses ALL filesystem rule generation —
    // same as the macOS/Linux wrapWithSandbox path (readConfig /
    // writeConfig left undefined). On Windows this means no ACL
    // stamp/grant; credential FILE denies are dropped along with the
    // rest (credential ENV: mode:'deny' is structural under the
    // fresh srt-sandbox env; mode:'mask' sentinels are passed via
    // the --env overlay).
    if (fs?.disabled) {
      return { grantRead: [], grantWrite: [], denyRead: [], denyWrite: [] }
    }
    const expand = expandWindowsFsPaths
    const denyRead = expand([
      ...new Set([
        ...(fs?.denyRead ?? []),
        ...getCredentialDenyReadPaths(c.credentials, true),
      ]),
    ])
    const denyWrite = expand(fs?.denyWrite ?? [])
    return {
      // `allowRead` also serves as `allowWithinDeny`: a file under a
      // denied dir gets an explicit ALLOW ACE for the sandbox user,
      // and explicit DENY on the parent doesn't override it because
      // the recompose chokepoint orders deny-before-allow per-path.
      grantRead: expand(fs?.allowRead ?? []),
      grantWrite: expand(fs?.allowWrite ?? []),
      denyRead,
      denyWrite,
    }
  }

  /**
   * Snapshot the raw config fields that feed
   * {@link computeWindowsFsAccessSet}. Used by updateConfig() to
   * short-circuit the resolved-set diff (which re-runs glob
   * expansion) when nothing relevant changed.
   */
  function rawWindowsFsInputs(c: SandboxRuntimeConfig) {
    // Keyed exactly on what {@link computeWindowsFsAccessSet} reads.
    // `network.allowedDomains` does NOT feed file-deny (only mask
    // injectHosts), so a network-only updateConfig hits the cache.
    return {
      disabled: c.filesystem.disabled ?? false,
      denyRead: [...c.filesystem.denyRead],
      denyWrite: [...c.filesystem.denyWrite],
      allowRead: [...(c.filesystem.allowRead ?? [])],
      allowWrite: [...c.filesystem.allowWrite],
      credFiles: getCredentialDenyReadPaths(c.credentials, true),
    }
  }

  function setEq(a: readonly string[], b: readonly string[]): boolean {
    const sa = new Set(a)
    const sb = new Set(b)
    if (sa.size !== sb.size) return false
    for (const x of sb) {
      if (!sa.has(x)) return false
    }
    return true
  }

  function sameRawWindowsFsInputs(
    a: ReturnType<typeof rawWindowsFsInputs>,
    b: ReturnType<typeof rawWindowsFsInputs>,
  ): boolean {
    return (
      a.disabled === b.disabled &&
      setEq(a.denyRead, b.denyRead) &&
      setEq(a.denyWrite, b.denyWrite) &&
      setEq(a.allowRead, b.allowRead) &&
      setEq(a.allowWrite, b.allowWrite) &&
      setEq(a.credFiles, b.credFiles)
    )
  }

  /**
   * True when `newConfig`'s file-deny inputs match what was
   * stamped at initialize(). Compares raw inputs only (cheap,
   * order-insensitive); never re-expands globs — updateConfig is
   * warn-only on Windows and the resolved set wouldn't be used.
   */
  function sameWindowsStampSet(newConfig: SandboxRuntimeConfig): boolean {
    return (
      windowsFsRawInputs !== undefined &&
      sameRawWindowsFsInputs(windowsFsRawInputs, rawWindowsFsInputs(newConfig))
    )
  }

  function getNetworkRestrictionConfig(): NetworkRestrictionConfig {
    if (!config) {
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
        return true
      } catch {
        return false
      }
    }
    return managerContext !== undefined
  }

  async function wrapWithSandbox(
    command: string,
    binShell?: string,
    customConfig?: Partial<SandboxRuntimeConfig>,
    abortSignal?: AbortSignal,
  ): Promise<string> {
    abortSignal?.throwIfAborted()
    if (!initialized && !initializationPromise && !customConfig) {
      throw new Error(
        'Sandbox network proxy is not initialized. Initialize the sandbox before running commands.',
      )
    }
    const platform = getPlatform()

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

    // Credential env handling is independent of filesystem policy: unsetEnvVars /
    // setEnvVars must be applied even when fsDisabled (the credential file
    // deny-reads are dropped, but env scrubbing still happens). Only use
    // customConfig.network.allowedDomains for credential injectHosts when
    // customConfig also overrides credentials, so a per-call network override
    // cannot mutate injectHosts on existing session sentinels.
    const credentialRestrictions = getCredentialRestrictions(
      customConfig?.credentials ?? config?.credentials,
      customConfig?.credentials
        ? (customConfig.network?.allowedDomains ??
            config?.network?.allowedDomains)
        : config?.network?.allowedDomains,
    )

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
        customConfig?.filesystem?.allowWrite ??
          config?.filesystem.allowWrite ??
          [],
      )
      writeConfig = {
        allowOnly: [...getDefaultWritePaths(), ...userAllowWrite],
        denyWithinAllow: stripLinuxWriteGlobs(
          customConfig?.filesystem?.denyWrite ??
            config?.filesystem.denyWrite ??
            [],
        ),
      }

      const rawDenyRead = unionDenyReadPaths(
        customConfig?.filesystem?.denyRead ?? config?.filesystem.denyRead ?? [],
        credentialRestrictions.denyReadPaths,
      )
      const expandedDenyRead = expandLinuxReadPaths(rawDenyRead)
      const expandedAllowRead = expandLinuxReadPaths(
        customConfig?.filesystem?.allowRead ??
          config?.filesystem.allowRead ??
          [],
      )
      // Keep the MITM CA private key unreadable from inside the sandbox even
      // when its parent temp dir or user-supplied location is otherwise readable.
      if (mitmCA) {
        expandedDenyRead.push(mitmCA.keyPath)
        if (mitmCA.ephemeral) {
          expandedDenyRead.push(dirname(mitmCA.keyPath))
        }
        expandedAllowRead.push(mitmCA.certPath, mitmCA.trustBundlePath)
      }
      readConfig = {
        denyOnly: expandedDenyRead,
        allowWithinDeny: expandedAllowRead,
      }
    }

    // Check if network config is specified - this determines if we need network restrictions
    // Network restriction is needed when:
    // 1. customConfig has network.allowedDomains defined (even if empty array = block all)
    // 2. OR config has network.allowedDomains defined (even if empty array = block all)
    // An empty allowedDomains array means "no domains allowed" = block all network access
    const hasNetworkConfig =
      customConfig?.network?.allowedDomains !== undefined ||
      config?.network?.allowedDomains !== undefined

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

    // Wait for network initialization only if proxy is actually needed
    if (needsNetworkProxy) {
      if (!(await waitForNetworkInitialization()) || !managerContext) {
        throw new Error(
          'Sandbox network proxy is not initialized. Initialize the sandbox before running commands.',
        )
      }
    }

    // Check custom config to allow pseudo-terminal (can be applied dynamically)
    const allowPty = customConfig?.allowPty ?? config?.allowPty

    // Check custom config to allow browser process operations (Chrome/Chromium)
    const allowBrowserProcess =
      customConfig?.allowBrowserProcess ?? config?.allowBrowserProcess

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
          httpProxyExternal,
          socksProxyExternal,
          caCertPath: mitmCA?.trustBundlePath,
          readConfig,
          writeConfig,
          unsetEnvVars: credentialRestrictions.unsetEnvVars,
          setEnvVars: credentialRestrictions.setEnvVars,
          maskedFileBinds: credentialRestrictions.maskedFileBinds,
          allowUnixSockets: getAllowUnixSockets(),
          allowAllUnixSockets: getAllowAllUnixSockets(),
          allowLocalBinding: getAllowLocalBinding(),
          allowMachLookup: getAllowMachLookup(),
          ignoreViolations: getIgnoreViolations(),
          allowPty,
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
          httpProxyPort: needsNetworkProxy
            ? managerContext?.httpProxyPort
            : undefined,
          socksProxyPort: needsNetworkProxy
            ? managerContext?.socksProxyPort
            : undefined,
          proxyAuthToken: needsNetworkProxy ? proxyAuthToken : undefined,
          httpProxyExternal,
          socksProxyExternal,
          caCertPath: mitmCA?.trustBundlePath,
          readConfig,
          writeConfig,
          unsetEnvVars: credentialRestrictions.unsetEnvVars,
          setEnvVars: credentialRestrictions.setEnvVars,
          maskedFileBinds: credentialRestrictions.maskedFileBinds,
          maskedFileStoreDir: credentialRestrictions.maskedFileStoreDir,
          enableWeakerNestedSandbox: getEnableWeakerNestedSandbox(),
          allowAllUnixSockets: getAllowAllUnixSockets(),
          binShell,
          seccompConfig: getSeccompConfig(),
          bwrapPath: config?.bwrapPath,
          socatPath: config?.socatPath,
          observeSocketPath: linuxMonitor?.observeSocketPath,
        })

      case 'windows':
        // Windows wraps to an argv array, not a shell string. Forcing
        // callers through wrapWithSandboxArgv() means they spawn with
        // {shell:false}, which is the security boundary that keeps the
        // user's command bytes off the HOST shell.
        throw new Error(
          'wrapWithSandbox() returns a shell string and is not supported ' +
            'on Windows. Use SandboxManager.wrapWithSandboxArgv() and ' +
            'spawn the result with {shell: false}.',
        )

      default:
        // Unsupported platform - this should not happen since isSandboxingEnabled() checks platform support
        throw new Error(
          `Sandbox configuration is not supported on platform: ${platform}`,
        )
    }
  }

  /**
   * Wrap `command` for the sandbox and return a spawn descriptor:
   * `{ argv, env }`, suitable for
   * `spawn(argv[0], argv.slice(1), {shell: false, env})`.
   *
   * On Windows this is the ONLY supported wrap method (see
   * {@link wrapWithSandbox}); `env` is the broker process's spawn env
   * — the sandboxed child gets a fresh `srt-sandbox` profile env with
   * only the `--env` overlay baked into `argv` (see
   * {@link wrapCommandWithSandboxWindows}). On
   * macOS/Linux `argv` is `[binShell, '-c', <wrapWithSandbox result>]`
   * (proxy env is baked into that command) and `env` is the unchanged
   * `process.env`, so callers can spawn uniformly across platforms.
   *
   * @param cwd the working directory the caller will spawn the result
   *   with. On Windows the child's cwd is whatever the caller passes
   *   as the spawn `{cwd:}` option (there is no `--cwd` flag), and
   *   the `safe.directory` git-config injection derives from this — so
   *   pass the same value here as to `spawn({cwd})`. Defaults to
   *   `process.cwd()`. Currently unused on macOS/Linux.
   */
  async function wrapWithSandboxArgv(
    command: string,
    binShell?: string | WindowsBinShell,
    customConfig?: Partial<SandboxRuntimeConfig>,
    abortSignal?: AbortSignal,
    cwd?: string,
  ): Promise<{ argv: string[]; env: NodeJS.ProcessEnv }> {
    abortSignal?.throwIfAborted()
    const platform = getPlatform()

    if (platform === 'windows') {
      const hasNetworkConfig =
        customConfig?.network?.allowedDomains !== undefined ||
        config?.network?.allowedDomains !== undefined
      // Which proxy legs are external (not the local mux): the auth token
      // must not be embedded in env URLs aimed at an external endpoint.
      const { httpProxyExternal, socksProxyExternal } = externalProxyLegs()
      if (hasNetworkConfig) {
        if (!(await waitForNetworkInitialization()) || !managerContext) {
          throw new Error(
            'Sandbox network proxy is not initialized. Initialize the sandbox before running commands.',
          )
        }
      }
      const credentialRestrictions = getCredentialRestrictions(
        customConfig?.credentials ?? config?.credentials,
        customConfig?.credentials
          ? (customConfig.network?.allowedDomains ??
              config?.network?.allowedDomains)
          : config?.network?.allowedDomains,
      )
      // Per-exec FILE denies (customConfig only — the session-level
      // config's denies were already stamped at initialize()).
      // Paths go through `expandWindowsFsPaths` — the SAME
      // chokepoint the session-level set uses (point-in-time glob
      // expand, normalize, missing→drop) — so a per-exec entry
      // resolves identically to its session-level equivalent.
      // macOS/Linux per-exec already reuses session-level expansion;
      // Windows now matches.
      //
      // The dedup against `windowsFsStampedSet` is an OPTIMIZATION,
      // not a correctness gate: re-stamping a session-held path
      // under the exec's distinct holder is refcount-safe but wastes
      // a SetSecurityInfo round-trip.
      //
      // filesystem.disabled bypasses ALL filesystem rule generation
      // — including credential-derived file denies — same ordering
      // as session-level `computeWindowsFsAccessSet` (credential
      // ENV: mode:'deny' is structural under the fresh srt-sandbox
      // env; mode:'mask' sentinels are passed via the --env
      // overlay).
      // Per-exec allowRead/allowWrite throw — `srt-win exec` only
      // exposes `--deny-*`; per-exec grants are not implemented.
      const fsCfg = customConfig?.filesystem
      let perExecDenyRead: string[] = []
      let perExecDenyWrite: string[] = []
      if (!fsCfg?.disabled) {
        if (fsCfg?.allowRead?.length || fsCfg?.allowWrite?.length) {
          throw new Error(
            `Per-exec filesystem.allowRead/allowWrite is not supported ` +
              `on Windows — \`srt-win exec\` only exposes per-exec ` +
              `denies. Set them at the session level (initialize()).`,
          )
        }
        const rawRead = [
          ...(fsCfg?.denyRead ?? []),
          ...getCredentialDenyReadPaths(customConfig?.credentials, true),
        ]
        const rawWrite = fsCfg?.denyWrite ?? []
        // Skip on the dominant path (no per-exec fs or
        // credential-file deny).
        if (rawRead.length > 0 || rawWrite.length > 0) {
          const sessRead = new Set(windowsFsStampedSet?.denyRead ?? [])
          const sessWrite = new Set(windowsFsStampedSet?.denyWrite ?? [])
          const expand = expandWindowsFsPaths
          perExecDenyRead = expand(rawRead).filter(p => !sessRead.has(p))
          perExecDenyWrite = expand(rawWrite).filter(
            p => !sessRead.has(p) && !sessWrite.has(p),
          )
        }
      }
      // Per-exec deny rides on argv (`acl stamp` reads stdin, but
      // exec's stdin belongs to the child). The CreateProcessW
      // length check lives in `wrapCommandWithSandboxWindows`
      // where the full argv (incl. shell + user command) is known.
      //
      // The `denyReadPaths` half of the SESSION-level credentials
      // is already unioned into the stamp set at initialize() time
      // via `computeWindowsFsAccessSet`.
      return wrapCommandWithSandboxWindows({
        command,
        httpProxyPort: hasNetworkConfig ? getProxyPort() : undefined,
        socksProxyPort: hasNetworkConfig ? getSocksProxyPort() : undefined,
        proxyAuthToken: hasNetworkConfig ? proxyAuthToken : undefined,
        httpProxyExternal,
        socksProxyExternal,
        // mode:'deny' env vars are structurally absent (fresh
        // srt-sandbox profile env). mode:'mask' sentinels are
        // passed via the --env overlay so the sandboxed child sees
        // the sentinel value, same as macOS/Linux.
        setEnvVars: credentialRestrictions.setEnvVars,
        denyRead: perExecDenyRead,
        denyWrite: perExecDenyWrite,
        // safe.directory: cwd + the resolved session-level write
        // grants — exactly the working-tree roots the sandbox user
        // has MODIFY on and where git will see real-user-owned files.
        cwd,
        allowWrite: windowsFsStampedSet?.grantWrite,
        caCertPath: mitmCA?.trustBundlePath,
        binShell: parseWindowsBinShell(binShell),
        srtWin: customConfig?.windows?.srtWin
          ? resolveSrtWin(customConfig.windows.srtWin)
          : (srtWinSpawn ?? resolveSrtWin(config?.windows?.srtWin)),
      })
    }

    // macOS/Linux: delegate to the existing string wrapper, then put
    // the result behind `<shell> -c` so the caller's argv-spawn works.
    if (typeof binShell === 'object') {
      throw new Error(
        'binShell object form is Windows-only; pass a shell path string ' +
          'on macOS/Linux',
      )
    }
    const wrapped = await wrapWithSandbox(
      command,
      binShell,
      customConfig,
      abortSignal,
    )
    const shell = binShell ?? whichSync('bash') ?? '/bin/sh'
    return { argv: [shell, '-c', wrapped], env: process.env }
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
   * with no proxy rebind and no port change — on every platform,
   * including Windows. This is what lets a host enable/deny domains
   * for already-running sandboxed children. `network.parentProxy`
   * changes are live too: the proxies re-read the re-resolved parent
   * per request through a getter. Changing
   * `network.httpProxyPort`/`socksProxyPort` throws: topology is fixed
   * at initialize() — call reset() + initialize() to change it.
   *
   * On macOS/Linux, new commands pick up filesystem changes when
   * their seatbelt profile / bwrap argv is generated. Already-running
   * processes keep their existing filesystem restrictions. Resetting
   * does not change those restrictions and disconnects their proxies.
   * Windows filesystem permissions are session-wide: call reset() +
   * initialize() to apply a new filesystem config there.
   *
   * @param newConfig - The new configuration to use
   */
  function updateConfig(newConfig: SandboxRuntimeConfig): void {
    if (
      config &&
      (newConfig.network.httpProxyPort !== config.network.httpProxyPort ||
        newConfig.network.socksProxyPort !== config.network.socksProxyPort)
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
    if (
      getPlatform() === 'windows' &&
      config &&
      !sameWindowsStampSet(newConfig)
    ) {
      logForDebugging(
        `[Sandbox Windows] updateConfig: the resolved file-access set ` +
          `(filesystem.* ∪ credentials.files) changed but the ACL ` +
          `stamp/grant is session-wide — call reset() then initialize() ` +
          `to apply. The previously-applied set stays in effect.`,
        { level: 'warn' },
      )
    }
    if (mitmCA && newConfig.network.mitmProxy) {
      throw new Error(
        'updateConfig: network.mitmProxy cannot be enabled while tlsTerminate is active',
      )
    }
    // Validate the full config at the trust boundary and deep-clone it.
    // structuredClone cannot clone functions, so pull filterRequest out after
    // parsing, clone the rest, and put it back.
    const parsed = SandboxRuntimeConfigSchema.parse(newConfig)
    const { filterRequest, ...restNetwork } = parsed.network
    config = structuredClone({ ...parsed, network: restNetwork })
    config.network.filterRequest = filterRequest
    // Prune removed/downgraded credentials and update injectHosts on surviving
    // entries so narrowing injectHosts takes effect immediately on live proxies.
    if (!config.credentials) {
      sentinelRegistry.clear()
    } else {
      const envInjectByName = new Map<string, readonly string[]>()
      for (const v of config.credentials.envVars ?? []) {
        if (v.mode === 'mask') {
          envInjectByName.set(
            v.name,
            v.injectHosts ?? config.network.allowedDomains,
          )
        }
      }
      const fileInjectByPath = new Map<string, readonly string[]>()
      for (const f of config.credentials.files ?? []) {
        if (f.mode === 'mask') {
          fileInjectByPath.set(
            normalizePathForSandbox(f.path),
            f.injectHosts ?? config.network.allowedDomains,
          )
        }
      }
      const stripCaptureSuffix = (s: string): string =>
        s.replace(/#(?:jwt\d+\.[^#]+|\d+)$/, '')
      const resolveInjectHosts = (
        entryName: string,
      ): readonly string[] | undefined => {
        if (entryName.startsWith('env:')) {
          const rest = entryName.slice(4)
          const hashIdx = rest.indexOf('#')
          const base = hashIdx === -1 ? rest : rest.slice(0, hashIdx)
          return envInjectByName.get(base)
        }
        if (entryName.startsWith('file:')) {
          const base = stripCaptureSuffix(entryName.slice(5))
          return fileInjectByPath.get(base)
        }
        return envInjectByName.get(entryName)
      }
      sentinelRegistry.prune(
        entryName => resolveInjectHosts(entryName) !== undefined,
      )
      sentinelRegistry.updateInjectHosts(resolveInjectHosts)
    }
    // Re-resolve parent proxy so hot-reload picks up changes. The proxy
    // servers read `parentProxy` per request through a getter, so the new
    // value applies to running sessions immediately — no re-initialize.
    parentProxy = resolveParentProxy(config.network.parentProxy)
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

  async function resetSession(): Promise<void> {
    unregisterCleanup(reset)
    // Windows: release this session's sandbox-user ACEs. Best-effort
    // — log anomalies rather than throw, so teardown always
    // completes. Leftover ACEs are recoverable later via
    // `srt-win acl recover` (which sweeps by trustee SID).
    if (windowsFsStampedSet && windowsFsSbUserSid) {
      const sb = windowsFsSbUserSid
      // Captured at initialize() — the SAME binary the grants/stamps
      // were applied with, immune to `config` mutation between.
      const srtWin = srtWinSpawn
      // 'restored'/'alreadyOriginal' are the pre- same-user-removal
      // srt-win's success vocabulary; 'revoked'/'stillHeld' are the
      // post-. Either is non-anomalous.
      const ok = new Set([
        'revoked',
        'stillHeld',
        'restored',
        'alreadyOriginal',
      ])
      const log = (kind: string, e: { path: string; status: string }) => {
        if (!ok.has(e.status)) {
          logForDebugging(
            `[Sandbox Windows] ${kind}: '${e.path}' ${e.status} — ` +
              `ACE may be left in place; resolve and run ` +
              `\`srt-win acl recover\` to clear`,
            { level: 'warn' },
          )
        }
      }
      for (const e of revokeWindowsAcl({ sandboxUserSid: sb, srtWin }) ?? []) {
        log('grant revoke', e)
      }
      for (const e of restoreWindowsAcl({ sandboxUserSid: sb, srtWin }) ?? []) {
        log('deny restore', e)
      }
    }
    windowsFsStampedSet = undefined
    windowsFsSbUserSid = undefined
    windowsFsRawInputs = undefined
    srtWinSpawn = undefined
    // windowsWfpVerified is NOT cleared — per-process, not per-session.

    // Other managers may still have commands using these process-wide mounts.
    cleanupBwrapMountPoints({ completed: false })

    // Stop log monitors and dispose ephemeral temp stores synchronously before
    // any awaits so process exit handlers still clean up secrets on disk.
    sentinelRegistry.clear()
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
      } = managerContext.linuxBridge

      await Promise.all([
        killBridgeProcess(httpBridgeProcess, 'HTTP'),
        killBridgeProcess(socksBridgeProcess, 'SOCKS'),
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

    // Check filesystem paths for glob patterns
    // Note: denyRead is excluded because globs are now expanded to concrete paths on Linux
    const allPaths = [
      ...config.filesystem.allowWrite,
      ...config.filesystem.denyWrite,
    ]

    for (const path of allPaths) {
      // Strip trailing /** since that's just a subpath (directory and everything under it)
      const pathWithoutTrailingStar = removeTrailingGlobSuffix(path)

      // Only warn if there are still glob characters after removing trailing /**
      if (containsGlobChars(pathWithoutTrailingStar)) {
        globPatterns.push(path)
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
    wrapWithSandboxArgv,
    cleanupAfterCommand,
    reset,
    getMitmCA: () => mitmCA,
    getSentinelRegistry: () => sentinelRegistry,
    getMaskedFileStore: () => maskedFileStore,
    getSandboxViolationStore,
    annotateStderrWithSandboxFailures,
    getLinuxGlobPatternWarnings,
    getConfig,
    updateConfig,
  } as const
}

/** Create an independent macOS/Linux sandbox session with its own policy and proxies. */
export function createSandboxManager(): ISandboxManager {
  return createManager(false)
}

/** Backwards-compatible process-wide manager, including Windows support. */
export const SandboxManager: ISandboxManager = createManager(true)
