import { homedir } from 'os'
import * as path from 'path'
import * as fs from 'fs'
import { getPlatform } from '../utils/platform.js'
import { logForDebugging } from '../utils/debug.js'
import {
  DEFAULT_SANDBOX_TMPDIR,
  resolveSandboxTmpdir,
} from './sandbox-temp-dir.js'

/**
 * Check if a path pattern contains glob characters
 */
export function containsGlobChars(pathPattern: string): boolean {
  return (
    pathPattern.includes('*') ||
    pathPattern.includes('?') ||
    pathPattern.includes('[') ||
    pathPattern.includes(']')
  )
}

/**
 * Windows-specific glob-char check. `[` and `]` are NOT
 * metachars here — they are legal in Win32 filenames, so a
 * literal `C:\app\[prod].env` must route to the literal-path
 * branch, not glob expansion (where it would match nothing and
 * be silently dropped). Only `*` and `?` trigger expansion.
 */
export function containsGlobCharsWin(p: string): boolean {
  // Ignore a leading Win32 extended-length prefix (`\\?\` or `//?/`) whose
  // `?` is a literal namespace sigil rather than a glob wildcard.
  const body = p.replace(/^[/\\]{2}\?[/\\]/, '')
  return body.includes('*') || body.includes('?')
}

/** Platform-appropriate glob-char check. */
function containsGlobCharsForPlatform(p: string): boolean {
  return getPlatform() === 'windows'
    ? containsGlobCharsWin(p)
    : containsGlobChars(p)
}

/**
 * Strip the Win32 `\\?\` extended-path prefix so the residue is
 * a conventional absolute path (drive-letter or UNC) with no `?`
 * for the glob-char check to misclassify. `\\?\UNC\srv\share\f`
 * → `\\srv\share\f`; `\\?\C:\f` → `C:\f`; anything else → input.
 * The UNC marker is matched case-insensitively (Windows accepts
 * `\\?\unc\…` in any casing; a case-sensitive check would fall
 * through to the 4-char strip and yield a cwd-relative residue).
 */
export function stripExtendedPathPrefix(p: string): string {
  if (/^[/\\]{2}\?[/\\]unc[/\\]/i.test(p)) {
    return '\\\\' + p.slice(8)
  }
  if (/^[/\\]{2}\?[/\\](?=[A-Za-z]:)/.test(p)) {
    return p.slice(4)
  }
  return p
}

/**
 * Remove trailing /** (or \** on Windows) glob suffix from a path pattern
 * when no earlier glob metacharacters remain, since dir/** just means
 * "directory and everything under it". If earlier glob characters are present
 * (e.g. /Users/*\/.ssh/**), keep the suffix so regex/expansion still matches
 * descendants.
 */
export function removeTrailingGlobSuffix(pathPattern: string): string {
  const stripped =
    getPlatform() === 'windows'
      ? pathPattern.replace(/[/\\]\*\*$/, '')
      : pathPattern.replace(/\/\*\*$/, '')
  if (stripped === pathPattern) return pathPattern || '/'
  if (containsGlobCharsForPlatform(stripped)) return pathPattern
  return stripped || '/'
}

/**
 * Extract the static base directory before any glob characters, or undefined
 * if the glob starts at the filesystem root (or Windows drive root).
 */
export function globBaseDir(
  normalizedPattern: string,
  isWindows = getPlatform() === 'windows',
): string | undefined {
  const splitRe = isWindows ? /[*?]/ : /[*?[\]]/
  const staticPrefix = normalizedPattern.split(splitRe)[0]
  if (!staticPrefix || staticPrefix === '/') return undefined
  let baseDir: string
  if (
    staticPrefix.endsWith('/') ||
    (isWindows && staticPrefix.endsWith('\\'))
  ) {
    baseDir = /^[A-Za-z]:[/\\]$/.test(staticPrefix)
      ? staticPrefix
      : staticPrefix.slice(0, -1)
  } else {
    baseDir = isWindows
      ? path.win32.dirname(staticPrefix)
      : path.dirname(staticPrefix)
  }
  if (
    !baseDir ||
    baseDir === '/' ||
    (isWindows && /^[A-Za-z]:[/\\]?$/.test(baseDir))
  ) {
    return undefined
  }
  return baseDir
}

/**
 * Check if a symlink resolution crosses expected path boundaries.
 *
 * When resolving symlinks for sandbox path normalization, we need to ensure
 * the resolved path doesn't unexpectedly broaden the scope. This function
 * returns true if the resolved path is an ancestor of the original path
 * or resolves to a system root, which would indicate the symlink points
 * outside expected boundaries.
 *
 * @param originalPath - The original path before symlink resolution
 * @param resolvedPath - The path after fs.realpathSync() resolution
 * @returns true if the resolved path is outside expected boundaries
 */
export function isSymlinkOutsideBoundary(
  originalPath: string,
  resolvedPath: string,
): boolean {
  const isWin = getPlatform() === 'windows'
  const norm = (p: string) => {
    const s = isWin ? p.replace(/\\/g, '/').toLowerCase() : p
    return s.length > 1 ? s.replace(/\/+$/, '') : s
  }
  const normalizedOriginal = norm(path.normalize(originalPath))
  const normalizedResolved = norm(path.normalize(resolvedPath))

  // Same path after normalization - OK
  if (normalizedResolved === normalizedOriginal) {
    return false
  }

  // Handle macOS /tmp -> /private/tmp, /var -> /private/var, and
  // /etc -> /private/etc canonical resolution (both exact and prefix forms).
  const isMacPrivateRoot = (p: string): boolean =>
    p === '/tmp' ||
    p.startsWith('/tmp/') ||
    p === '/var' ||
    p.startsWith('/var/') ||
    p === '/etc' ||
    p.startsWith('/etc/')

  if (
    isMacPrivateRoot(normalizedOriginal) &&
    normalizedResolved === '/private' + normalizedOriginal
  ) {
    return false
  }

  // If resolved path is root ("/" or "C:/") it's outside expected boundaries
  if (normalizedResolved === '/' || /^[a-z]:\/?$/i.test(normalizedResolved)) {
    return true
  }

  // If resolved path is very short (single component like /tmp, /usr, /var, or C:/Windows),
  // it's likely outside expected boundaries
  const resolvedParts = normalizedResolved.split('/').filter(Boolean)
  const minDepth = /^[a-z]:/i.test(normalizedResolved) ? 2 : 1
  if (resolvedParts.length <= minDepth) {
    return true
  }

  // If original path starts with resolved path, the resolved path is an ancestor
  // e.g., /tmp/claude -> /tmp means the symlink points to a broader scope
  const resolvedPrefix = normalizedResolved.endsWith('/')
    ? normalizedResolved
    : normalizedResolved + '/'
  if (normalizedOriginal.startsWith(resolvedPrefix)) {
    return true
  }

  // Also check the canonical form of the original path for macOS
  // e.g., /tmp/claude should also be checked as /private/tmp/claude
  const canonicalOriginal = isMacPrivateRoot(normalizedOriginal)
    ? '/private' + normalizedOriginal
    : normalizedOriginal

  if (
    canonicalOriginal !== normalizedOriginal &&
    canonicalOriginal.startsWith(resolvedPrefix)
  ) {
    return true
  }

  // STRICT CHECK: Only allow resolutions that stay within the expected path tree
  // (deeper under the original or canonical original path).
  const originalPrefix = normalizedOriginal.endsWith('/')
    ? normalizedOriginal
    : normalizedOriginal + '/'
  const resolvedStartsWithOriginal =
    normalizedResolved.startsWith(originalPrefix)
  const resolvedStartsWithCanonical =
    canonicalOriginal !== normalizedOriginal &&
    normalizedResolved.startsWith(
      canonicalOriginal.endsWith('/')
        ? canonicalOriginal
        : canonicalOriginal + '/',
    )

  if (!resolvedStartsWithOriginal && !resolvedStartsWithCanonical) {
    return true
  }

  return false
}

/**
 * Expand a leading `~` to the home directory. Handles bare `~`,
 * `~/…`, and (on Windows only) the `~\…` form so callers don't each
 * open-code the variants. `~\` is gated to Windows because `\` is a
 * valid POSIX filename byte — `~\foo` is a legal relative filename
 * on Linux/macOS and must NOT tilde-expand there.
 */
export function expandTilde(p: string): string {
  if (p === '~') return homedir()
  if (
    p.startsWith('~/') ||
    (getPlatform() === 'windows' && p.startsWith('~\\'))
  ) {
    return homedir() + p.slice(1)
  }
  return p
}

/**
 * Expand Windows-style `%USERPROFILE%` / `%HOMEDRIVE%` / `%HOMEPATH%`
 * references to the real user's home directory. Case-insensitive;
 * idempotent. Applied by {@link normalizePathForSandbox}'s Windows
 * pre-processing so every filesystem-config path field
 * (`allowRead`/`allowWrite`/`denyRead`/`denyWrite`) accepts these
 * forms uniformly.
 *
 * `%HOMEPATH%` is drive-RELATIVE (`\Users\name`) and `%HOMEDRIVE%` is
 * the drive-only (`C:`) — the split matches how cmd.exe defines them,
 * so `%HOMEDRIVE%%HOMEPATH%` composes to the full home path.
 */
function expandWindowsEnvRefs(p: string): string {
  const home = homedir()
  const drive = /^[A-Za-z]:/.test(home) ? home.slice(0, 2) : ''
  const homePath = drive ? home.slice(2) : home
  return p
    .replace(/%USERPROFILE%/gi, home)
    .replace(/%HOMEDRIVE%/gi, drive)
    .replace(/%HOMEPATH%/gi, homePath)
}

/**
 * Normalize a path for use in sandbox configurations
 * Handles:
 * - Tilde (~) expansion for home directory
 * - Relative paths (./foo, ../foo, etc.) converted to absolute
 * - Absolute paths remain unchanged
 * - Symlinks are resolved to their real paths for non-glob patterns
 * - Glob patterns preserve wildcards after path normalization
 *
 * Returns the absolute path with symlinks resolved (or normalized glob pattern)
 */
export function normalizePathForSandbox(pathPattern: string): string {
  const cwd = process.cwd()
  // Windows pre-processing: expand `%USERPROFILE%` / `%HOMEDRIVE%` /
  // `%HOMEPATH%`, strip the `\\?\` / `\\?\UNC\` extended prefix (its
  // `?` is a literal, not a glob char), and uppercase the drive
  // letter so `c:\…` and `C:\…` normalize identically.
  if (getPlatform() === 'windows') {
    pathPattern = stripExtendedPathPrefix(expandWindowsEnvRefs(pathPattern))
    if (/^[a-z]:/.test(pathPattern)) {
      pathPattern = pathPattern[0].toUpperCase() + pathPattern.slice(1)
    }
  }
  let normalizedPath = expandTilde(pathPattern)

  if (normalizedPath !== pathPattern) {
    // tilde was expanded above
  } else if (!path.isAbsolute(pathPattern)) {
    // Convert relative paths (., .., ./foo, ../foo, foo/bar) to absolute
    normalizedPath = path.resolve(cwd, pathPattern)
  }
  normalizedPath = path.normalize(normalizedPath)
  // Strip trailing slashes (except root "/" or drive root "C:\") so Seatbelt
  // (subpath ...) and prefix checks never see "/foo/".
  if (normalizedPath.length > 1 && !/^[A-Za-z]:[/\\]$/.test(normalizedPath)) {
    normalizedPath = normalizedPath.replace(/[/\\]+$/, '')
  }

  // For glob patterns, resolve symlinks for the directory portion only
  if (containsGlobCharsForPlatform(normalizedPath)) {
    const baseDir = globBaseDir(normalizedPath)
    if (baseDir) {
      // Try to resolve symlinks for the base directory
      try {
        const resolvedBaseDir = fs.realpathSync(baseDir)
        // Validate that resolution stays within expected boundaries
        if (!isSymlinkOutsideBoundary(baseDir, resolvedBaseDir)) {
          // Reconstruct the pattern with the resolved directory
          const patternSuffix = normalizedPath.slice(baseDir.length)
          return resolvedBaseDir + patternSuffix
        }
        // If resolution would broaden scope, keep original pattern
      } catch {
        // If directory doesn't exist or can't be resolved, keep the original pattern
      }
    }
    return normalizedPath
  }

  // Resolve symlinks to real paths to avoid bwrap/Seatbelt mismatches.
  // Validate that the resolution stays within expected boundaries.
  try {
    const resolvedPath = fs.realpathSync(normalizedPath)

    // Only use resolved path if it doesn't cross boundary (e.g., symlink to parent dir)
    if (!isSymlinkOutsideBoundary(normalizedPath, resolvedPath)) {
      normalizedPath = resolvedPath
    }
  } catch (err) {
    // For non-existent paths (e.g. /tmp/claude/locked.txt on macOS where /tmp
    // is a symlink to /private/tmp), resolve the deepest existing ancestor so
    // Seatbelt/bwrap rules match the canonical kernel path upon creation.
    if ((err as NodeJS.ErrnoException).code === 'ENOENT') {
      const tail: string[] = []
      let cur = normalizedPath
      while (cur && cur !== path.dirname(cur)) {
        tail.unshift(path.basename(cur))
        cur = path.dirname(cur)
        try {
          const resolvedAncestor = fs.realpathSync(cur)
          if (!isSymlinkOutsideBoundary(cur, resolvedAncestor)) {
            normalizedPath = path.join(resolvedAncestor, ...tail)
          }
          break
        } catch (ancestorErr) {
          if ((ancestorErr as NodeJS.ErrnoException).code !== 'ENOENT') break
        }
      }
    }
  }

  return normalizedPath
}

/**
 * Get recommended system paths that should be writable for commands to work properly
 *
 * WARNING: These default paths are intentionally broad for compatibility but may
 * allow access to files from other processes. In highly security-sensitive
 * environments, you should configure more restrictive write paths.
 */
export function getDefaultWritePaths(): string[] {
  const homeDir = homedir()
  const activeTmpdir = resolveSandboxTmpdir()
  const isMac = getPlatform() === 'macos'
  const macPrivateAlias = (p: string): string[] =>
    isMac && (p.startsWith('/tmp/') || p.startsWith('/var/'))
      ? [`/private${p}`]
      : []
  const recommendedPaths = [
    '/dev/stdout',
    '/dev/stderr',
    '/dev/null',
    '/dev/tty',
    '/dev/dtracehelper',
    '/dev/autofs_nowait',
    DEFAULT_SANDBOX_TMPDIR,
    ...macPrivateAlias(DEFAULT_SANDBOX_TMPDIR),
    ...(activeTmpdir !== DEFAULT_SANDBOX_TMPDIR
      ? [activeTmpdir, ...macPrivateAlias(activeTmpdir)]
      : []),
    path.join(homeDir, '.npm/_logs'),
    path.join(homeDir, '.claude/debug'),
  ]

  return recommendedPaths
}

/**
 * Generate proxy environment variables for sandboxed processes
 */
/**
 * Per-tool trust-store env vars set to the TLS-termination CA cert path so
 * HTTPS clients in the sandboxed child accept proxy-minted certs.
 */
export const CA_TRUST_VARS = [
  'NODE_EXTRA_CA_CERTS',
  'SSL_CERT_FILE',
  'CURL_CA_BUNDLE',
  'REQUESTS_CA_BUNDLE',
  'PIP_CERT',
  'GIT_SSL_CAINFO',
  'AWS_CA_BUNDLE',
  'CARGO_HTTP_CAINFO',
  'DENO_CERT',
  // gcloud ignores SSL_CERT_FILE/REQUESTS_CA_BUNDLE; this is its dedicated
  // override (maps to core/custom_ca_certs_file).
  'CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE',
  // Nix-built binaries are patched to read this instead of SSL_CERT_FILE, and
  // it's typically pre-set to the Nix system bundle in the parent env, so we
  // must override it explicitly.
  'NIX_SSL_CERT_FILE',
] as const

export function generateProxyEnvVars(
  httpProxyPort?: number,
  socksProxyPort?: number,
  caCertPath?: string,
  proxyAuthToken?: string,
  skipTmpdir?: boolean,
  opts?: {
    /** httpProxyPort points at an external proxy, not the local mux. */
    httpProxyExternal?: boolean
    /** socksProxyPort points at an external proxy, not the local mux. */
    socksProxyExternal?: boolean
  },
): string[] {
  // When a proxy requires auth, embed the credential in the URL so clients
  // send Proxy-Authorization automatically. Only the sandbox child sees this
  // env, so the token never reaches host processes. The token authenticates
  // the child to the LOCAL mux only: an external proxy endpoint must not
  // receive it — it is meaningless there and would leak the local secret to
  // a third party.
  const httpLocalAuth = Boolean(proxyAuthToken) && !opts?.httpProxyExternal
  const socksLocalAuth = Boolean(proxyAuthToken) && !opts?.socksProxyExternal
  const httpAuth = httpLocalAuth ? `srt:${proxyAuthToken}@` : ''
  const socksAuth = socksLocalAuth ? `srt:${proxyAuthToken}@` : ''
  const envVars: string[] = [`SANDBOX_RUNTIME=1`]
  // TMPDIR is overridden so temp-file writers land in a path the FS sandbox
  // allows (getDefaultWritePaths). When filesystem policy is disabled
  // (writeConfig === undefined → skipTmpdir), the host TMPDIR is already
  // writable, so leave it untouched.
  // CLAUDE_CODE_TMPDIR is the current name; CLAUDE_TMPDIR is kept for
  // backwards compatibility (#141).
  if (!skipTmpdir) {
    envVars.push(`TMPDIR=${resolveSandboxTmpdir()}`)
  }

  // When TLS termination is configured, the child only ever sees proxy-minted
  // certs signed by the configured CA. Point the common per-tool trust-store
  // env vars at it so HTTPS clients accept those certs.
  if (caCertPath) {
    for (const v of CA_TRUST_VARS) {
      envVars.push(`${v}=${caCertPath}`)
    }
  }

  // If no proxy ports provided, return minimal env vars
  if (!httpProxyPort && !socksProxyPort) {
    return envVars
  }

  // Always set NO_PROXY to exclude localhost and private networks from
  // proxying. *.local is intentionally absent: under network restriction the
  // child has no usable resolver/routes (bwrap --unshare-net on Linux,
  // loopback-only under seatbelt), so a NO_PROXY match makes the client try
  // direct getaddrinfo() and fail. Routing .local hostnames through the proxy
  // lets the parent resolve them (e.g. Kubernetes *.svc.cluster.local).
  const noProxyAddresses = [
    'localhost',
    '127.0.0.1',
    '::1',
    '169.254.0.0/16', // Link-local
    '10.0.0.0/8', // Private network
    '172.16.0.0/12', // Private network
    '192.168.0.0/16', // Private network
  ].join(',')
  envVars.push(`NO_PROXY=${noProxyAddresses}`)
  envVars.push(`no_proxy=${noProxyAddresses}`)

  if (httpProxyPort) {
    envVars.push(`HTTP_PROXY=http://${httpAuth}localhost:${httpProxyPort}`)
    envVars.push(`HTTPS_PROXY=http://${httpAuth}localhost:${httpProxyPort}`)
    // Lowercase versions for compatibility with some tools
    envVars.push(`http_proxy=http://${httpAuth}localhost:${httpProxyPort}`)
    envVars.push(`https_proxy=http://${httpAuth}localhost:${httpProxyPort}`)
    if (httpLocalAuth) {
      // Pre-send Basic so git never gets a 407 and never invokes a
      // credential helper for the proxy URL (Windows GCM intercepts the
      // challenge and the URL-embedded password doesn't survive it).
      envVars.push(`GIT_CONFIG_PARAMETERS='http.proxyAuthMethod=basic'`)
    }
  }

  // ALL_PROXY: prefer the HTTP proxy URL over SOCKS. httpx (and similar
  // Python clients) eagerly import `socksio` at client construction when
  // ALL_PROXY is a socks5h:// URL and crash with ImportError in envs that
  // lack the package — before any bytes hit the wire, so the mux's
  // protocol sniffing can't help. With the mux serving both protocols on
  // one port, anything that actually speaks SOCKS to this URL still
  // reaches the SOCKS handler, so nothing is lost by advertising http://.
  // Falls back to socks5h:// only when no HTTP proxy port exists, which no
  // current caller configures.
  const allProxy = httpProxyPort
    ? `http://${httpAuth}localhost:${httpProxyPort}`
    : `socks5h://${socksAuth}localhost:${socksProxyPort}`
  envVars.push(`ALL_PROXY=${allProxy}`)
  envVars.push(`all_proxy=${allProxy}`)

  if (socksProxyPort) {
    // Configure Git to use SSH through the proxy so DNS resolution happens outside the sandbox.
    // ControlMaster/ControlPath are disabled because SSH connection multiplexing breaks inside
    // the sandbox: the mux socket path from the user's ssh config (typically under ~/.ssh) is
    // not an allowed Unix socket path, and OpenSSH treats a mux listener bind failure as fatal
    // even with ControlMaster=auto — it exits right after authentication, before running the
    // git command. Command-line options take precedence over ssh_config, so this neutralizes
    // any user ControlMaster setup. ControlPath=none is needed in addition to ControlMaster=no:
    // with ControlMaster=no alone, ssh still tries to connect to an existing mux socket at the
    // configured ControlPath.
    const sshMuxOverride = '-o ControlMaster=no -o ControlPath=none'
    const platform = getPlatform()
    if (platform === 'macos') {
      // macOS: use BSD nc SOCKS5 proxy support (-X 5 -x). nc has no SOCKS5
      // auth, so when proxyAuthToken is set, git-over-ssh fails at the SOCKS
      // handshake — use git-over-https (HTTP_PROXY carries the credential).
      envVars.push(
        `GIT_SSH_COMMAND=ssh ${sshMuxOverride} -o ProxyCommand='nc -X 5 -x localhost:${socksProxyPort} %h %p'`,
      )
    } else if (platform === 'linux' && httpProxyPort) {
      // Linux: use socat HTTP CONNECT via the HTTP proxy bridge.
      // socat is already a required Linux sandbox dependency, and PROXY: is
      // portable across all socat versions (unlike SOCKS5-CONNECT which needs >= 1.8.0).
      const socatAuth = httpLocalAuth ? `,proxyauth=srt:${proxyAuthToken}` : ''
      envVars.push(
        `GIT_SSH_COMMAND=ssh ${sshMuxOverride} -o ProxyCommand='socat - PROXY:localhost:%h:%p,proxyport=${httpProxyPort}${socatAuth}'`,
      )
    }

    // FTP proxy support (use socks5h for DNS resolution through proxy)
    envVars.push(`FTP_PROXY=socks5h://${socksAuth}localhost:${socksProxyPort}`)
    envVars.push(`ftp_proxy=socks5h://${socksAuth}localhost:${socksProxyPort}`)

    // rsync proxy support — RSYNC_PROXY is host:port only, no userinfo. With
    // proxy auth on, rsync via this var fails at the CONNECT (407); use SSH
    // transport or wrap with proxychains instead.
    envVars.push(`RSYNC_PROXY=localhost:${socksProxyPort}`)

    // Database tools NOTE: Most database clients don't have built-in proxy support
    // You typically need to use SSH tunneling or a SOCKS wrapper like tsocks/proxychains

    // Docker CLI uses HTTP for the API
    // This makes Docker use the HTTP proxy for registry operations
    // Docker speaks HTTP to these vars; the credential only belongs to the
    // endpoint that actually terminates the connection.
    const dockerAuth = httpProxyPort ? httpAuth : socksAuth
    envVars.push(
      `DOCKER_HTTP_PROXY=http://${dockerAuth}localhost:${httpProxyPort || socksProxyPort}`,
    )
    envVars.push(
      `DOCKER_HTTPS_PROXY=http://${dockerAuth}localhost:${httpProxyPort || socksProxyPort}`,
    )

    // Kubernetes kubectl - uses standard HTTPS_PROXY
    // kubectl respects HTTPS_PROXY which we already set above

    // AWS CLI - uses standard HTTPS_PROXY (v2 supports it well)
    // AWS CLI v2 respects HTTPS_PROXY which we already set above

    // Google Cloud SDK - has specific proxy settings.
    // proxy/type names the protocol the *proxy* speaks, not the traffic it
    // tunnels. Our HTTP CONNECT proxy carries TLS to Google APIs, so the
    // correct value is "http" (gcloud only accepts http, http_no_tunnel,
    // socks4, socks5; "https" is rejected at startup).
    if (httpProxyPort) {
      envVars.push(`CLOUDSDK_PROXY_TYPE=http`)
      envVars.push(`CLOUDSDK_PROXY_ADDRESS=localhost`)
      envVars.push(`CLOUDSDK_PROXY_PORT=${httpProxyPort}`)
      if (httpLocalAuth) {
        envVars.push(`CLOUDSDK_PROXY_USERNAME=srt`)
        envVars.push(`CLOUDSDK_PROXY_PASSWORD=${proxyAuthToken}`)
      }
    }

    // Azure CLI - uses HTTPS_PROXY
    // Azure CLI respects HTTPS_PROXY which we already set above

    // Terraform - uses standard HTTP/HTTPS proxy vars
    // Terraform respects HTTP_PROXY/HTTPS_PROXY which we already set above

    // gRPC-based tools - use standard proxy vars
    envVars.push(`GRPC_PROXY=socks5h://${socksAuth}localhost:${socksProxyPort}`)
    envVars.push(`grpc_proxy=socks5h://${socksAuth}localhost:${socksProxyPort}`)
  }

  // Do not set HTTP_PROXY/HTTPS_PROXY to SOCKS URLs in the SOCKS-only path:
  // most HTTP clients reject socks*:// in those vars. ALL_PROXY (above)
  // already carries the route for clients that read it.

  return envVars
}

/**
 * Encode a command for sandbox monitoring
 * Truncates to 100 chars and base64 encodes to avoid parsing issues
 */
export function encodeSandboxedCommand(command: string): string {
  const truncatedCommand = command.slice(0, 100)
  return Buffer.from(truncatedCommand).toString('base64')
}

/**
 * Decode a base64-encoded command from sandbox monitoring
 */
export function decodeSandboxedCommand(encodedCommand: string): string {
  return Buffer.from(encodedCommand, 'base64').toString('utf8')
}

/**
 * Convert a glob pattern to a regular expression
 *
 * This implements gitignore-style pattern matching to match the behavior of the
 * `ignore` library used by the permission system.
 *
 * Supported patterns:
 * - * matches any characters except / (e.g., *.ts matches foo.ts but not foo/bar.ts)
 * - ** matches any characters including / (e.g., src/**\/*.ts matches all .ts files in src/)
 * - ? matches any single character except / (e.g., file?.txt matches file1.txt)
 * - [abc] matches any character in the set (e.g., file[0-9].txt matches file3.txt)
 *
 * Exported for testing and shared between macOS sandbox profiles and Linux glob expansion.
 */
function isValidCharClassBody(body: string): boolean {
  if (!body) return false
  let idx = 0
  if (body[0] === '!' || body[0] === '^') idx++
  if (idx >= body.length) return false
  // Check for reversed ranges (e.g. [z-a]), chained ranges (e.g. [a-b-c],
  // invalid in POSIX ERE / Seatbelt), and ranges spanning '/' (ASCII 47).
  let prevWasRangeEnd = false
  for (let k = idx + 1; k < body.length - 1; k++) {
    if (body[k] === '-') {
      if (prevWasRangeEnd) return false
      const lo = body.charCodeAt(k - 1)
      const hi = body.charCodeAt(k + 1)
      if (lo > hi || (lo <= 47 && 47 <= hi)) return false
      prevWasRangeEnd = true
      k++
    } else {
      prevWasRangeEnd = false
    }
  }
  return true
}

export function globToRegex(
  globPattern: string,
  opts: { literalBrackets?: boolean } = {},
): string {
  let out = '^'
  for (let i = 0; i < globPattern.length; i++) {
    const ch = globPattern[i]!
    // Trailing `/**` matches both the directory itself and everything under it
    // (e.g. `/Users/*/.ssh/**` matches `/Users/alice/.ssh` AND
    // `/Users/alice/.ssh/id_rsa`).
    if (
      ch === '/' &&
      globPattern[i + 1] === '*' &&
      globPattern[i + 2] === '*' &&
      i + 3 === globPattern.length
    ) {
      out += '(/.*)?'
      i += 2
      continue
    }
    if (ch === '*') {
      if (globPattern[i + 1] === '*') {
        if (globPattern[i + 2] === '/') {
          out += '(.*/)?'
          i += 2
        } else {
          out += '.*'
          i += 1
        }
      } else {
        out += '[^/]*'
      }
      continue
    }
    if (ch === '?') {
      out += '[^/]'
      continue
    }
    if (ch === '[') {
      if (opts.literalBrackets) {
        out += '\\['
        continue
      }
      const slashIdx = globPattern.indexOf('/', i + 1)
      const closeIdx = globPattern.indexOf(']', i + 1)
      if (
        closeIdx !== -1 &&
        (slashIdx === -1 || closeIdx < slashIdx) &&
        isValidCharClassBody(globPattern.slice(i + 1, closeIdx))
      ) {
        const rawBody = globPattern.slice(i + 1, closeIdx)
        // Negated character classes must also exclude '/' so a single-segment
        // class never crosses directory boundaries.
        const neg =
          rawBody[0] === '!' || rawBody[0] === '^'
            ? '^/' + rawBody.slice(1)
            : rawBody
        out += `[${neg.replace(/\\/g, '\\\\')}]`
        i = closeIdx
      } else {
        out += '\\['
      }
      continue
    }
    if (ch === ']' && opts.literalBrackets) {
      out += '\\]'
      continue
    }
    if ('.^$+{}()|\\'.includes(ch)) {
      out += '\\' + ch
    } else {
      out += ch
    }
  }
  return out + '$'
}

interface ExpandGlobOptions {
  /**
   * Match case-insensitively. Set this on Windows where the
   * pattern's static prefix may differ in case from what
   * `readdirSync` returns. Default: false (Linux/macOS callers
   * don't need it).
   */
  caseInsensitive?: boolean
}

/**
 * Expand a glob pattern into concrete file paths.
 *
 * Used on Linux (where bubblewrap doesn't support glob patterns
 * natively) and Windows (point-in-time expansion before `srt-win
 * acl stamp`). Resolves the static directory prefix, lists matching
 * directories, and filters using {@link globToRegex}.
 *
 * @param globPath - A path pattern containing glob characters (e.g., ~/test/*.env)
 * @returns Array of absolute paths matching the glob pattern
 */
export function expandGlobPattern(
  globPath: string,
  opts: ExpandGlobOptions = {},
): string[] {
  const isWin = getPlatform() === 'windows'
  // Normalize to `/` separators throughout so {@link globToRegex}
  // (which treats `/` as the segment boundary) and the static-prefix
  // split work on Windows paths. Gated to win32: `\` is a valid
  // filename byte on POSIX, so rewriting it there would change the
  // path (e.g. a Linux directory literally named `app\creds`).
  const toFwd = (s: string) => (isWin ? s.replace(/\\/g, '/') : s)
  const normalizedPattern = toFwd(normalizePathForSandbox(globPath))

  const baseDir = globBaseDir(normalizedPattern, isWin)
  if (!baseDir) {
    logForDebugging(`[Sandbox] Glob pattern too broad, skipping: ${globPath}`)
    return []
  }

  if (!fs.existsSync(baseDir)) {
    logForDebugging(
      `[Sandbox] Base directory for glob does not exist: ${baseDir}`,
    )
    return []
  }

  const results: string[] = []
  try {
    const flags = opts.caseInsensitive ? 'i' : ''
    const regex = new RegExp(
      globToRegex(normalizedPattern, { literalBrackets: isWin }),
      flags,
    )
    const suffix = normalizedPattern.slice(baseDir.length).replace(/^\/+/, '')
    const hasGlobstar = suffix.includes('**')
    const segments = hasGlobstar ? null : suffix.split('/').filter(Boolean)
    const segmentRegexes = segments
      ? segments.map(
          seg =>
            new RegExp(globToRegex(seg, { literalBrackets: isWin }), flags),
        )
      : null

    // Walk iteratively with per-directory try/catch so a single unreadable
    // subdirectory (e.g., EACCES junction) skips only itself instead of
    // dropping all matches across the pattern. When there is no `**`, prune
    // subdirectories by segment regex and cap depth to segments.length.
    const stack: Array<{ dir: string; depth: number }> = [
      { dir: baseDir, depth: 0 },
    ]
    while (stack.length > 0) {
      const { dir, depth } = stack.pop()!
      let entries: fs.Dirent[]
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true })
      } catch (err) {
        logForDebugging(
          `[Sandbox] Skipping unreadable dir during glob expansion ${dir}: ${err}`,
        )
        continue
      }
      const segRe = segmentRegexes?.[depth]
      const canDescend = hasGlobstar
        ? true
        : segmentRegexes !== null && depth + 1 < segmentRegexes.length
      for (const entry of entries) {
        if (segRe && !segRe.test(entry.name)) {
          continue
        }
        const fullPath = path.join(dir, entry.name)
        if (regex.test(toFwd(fullPath))) {
          results.push(fullPath)
        }
        if (canDescend && entry.isDirectory()) {
          stack.push({ dir: fullPath, depth: depth + 1 })
        }
      }
    }
  } catch (err) {
    logForDebugging(
      `[Sandbox] Error expanding glob pattern ${globPath}: ${err}`,
    )
  }

  return results
}
