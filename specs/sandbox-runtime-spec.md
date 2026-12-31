# `@bramvanoploo/sandbox-runtime` — Complete Codebase Specification

> **Purpose:** Authoritative technical specification for `@bramvanoploo/sandbox-runtime` (`srt`), intended for code reviewers (including the `code-review` skill's **Spec** axis), contributors, and downstream consumers (such as the companion Tauri v2 GUI configurator & launcher).

---

## 1. Overview, Supported Platforms & Non-Goals

`@bramvanoploo/sandbox-runtime` enforces OS-level **filesystem**, **device**, **Unix socket / IPC**, **credential**, and **network** boundaries around arbitrary child processes (CLI, TUI, GUI applications, AI agents, and local MCP servers) without requiring containers.

### Supported Platforms (`src/utils/platform.ts`)
- **Linux (`'linux'`):** `bubblewrap` (`bwrap`) + `socat` network bridges + `apply-seccomp` BPF/USER_NOTIF filters. Android/Termux also maps to `'linux'` when `bwrap` is present.
- **WSL2+ (`'linux'` + `getWslVersion() !== '1'`):** `getWslVersion()` (`parseWslVersion()`) recognizes `WSL<N>`, `microsoft-standard`, and `WSL_INTEROP` as WSL2+, using the Linux backend plus WSLg socket/symlink resolution and `/dev/dxg` GPU support. **WSL1 (`getWslVersion() === '1'`) is unsupported** and fails `isSupportedPlatform()`.
- **macOS (`'macos'`):** `sandbox-exec` with dynamically generated TinyScheme Seatbelt profiles and `log stream` violation monitoring.
- **Windows (Removed):** Windows support was removed. A legacy top-level `windows` configuration block is stripped with a warning during schema parsing for backwards compatibility; all other unknown keys fail strictly.

---

## 2. Configuration Schema & Validation Contract (`src/sandbox/sandbox-config.ts`)

All schemas use `zod/v3` and `.strict()` validation so typos or unknown keys fail loudly rather than silently weakening a security policy.

### 2.1 Top-Level `SandboxRuntimeConfigSchema`
- `network`: `NetworkConfigSchema` (required)
- `filesystem`: `FilesystemConfigSchema` (required)
- `capabilities`: `CapabilitiesConfigSchema` (optional; all flags default to `false`)
- `git`: `GitConfigSchema` (optional block; `{ safeDirectories: string[] }` defaulting to `[]`, injected via `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_<n>` / `GIT_CONFIG_VALUE_<n>`)
- `mandatoryDenySearchDepth`: `number` (`0–10`, optional; Linux nested `.git` scan depth, default `3`)
- `credentials`: `CredentialsConfigSchema` (optional; includes `files`, `envVars`, `awsPairs`, `sigv4`, `allowPlaintextInject`)
- `ignoreViolations`: `IgnoreViolationsConfigSchema` (`Record<string, string[]>`, optional)
- `telemetry`: `TelemetryConfigSchema` (`{ filesystem?: boolean }`, optional; `filesystem` defaults to `true`. When `false`, suppresses `kind: 'filesystem'` violation events on both Linux — skipping the seccomp file observer and observe socket — and macOS — dropping `file-*` Seatbelt log events — while leaving network and non-filesystem/session telemetry unaffected. Fixed at `initialize()` and ignored if passed via `customConfig` in `wrapWithSandbox()`).
- `enableWeakerNestedSandbox`: `boolean` (optional; Linux unprivileged container fallback; also the opt-in that permits initializing without the `apply-seccomp` binary — default fails closed)
- `enableWeakerNetworkIsolation`: `boolean` (optional; macOS `trustd.agent` / `configd` lookup)
- `allowAppleEvents`: `boolean` (optional; macOS Apple Events / `lsopen`)
- `allowProcessSignals`: `boolean` (optional; macOS cross-sandbox signaling)
- `allowPty`: `boolean` (optional; macOS PTY operations)
- `allowBrowserProcess`: `boolean` (optional; macOS Chromium/browser Mach/IOKit/SHM permissions)
- `seccomp`: `{ applyPath?, argv0? }` (optional; Linux `apply-seccomp` binary/multicall override; `applyPath` must be absolute)
- `bwrapPath` / `socatPath`: absolute binary path overrides (optional; Linux)
- `windows`: `z.unknown().optional()` (deprecated legacy key; stripped with a console warning)
- Legacy environment variables: `CLAUDE_CODE_TMPDIR` and `CLAUDE_TMPDIR` (legacy names for `SRT_TMPDIR`), and `~/.claude/debug` (legacy log directory). These are supported for backward compatibility but are undocumented in the main config schema.

### 2.2 `NetworkConfigSchema`
- `disabled`: `boolean` (optional, default `false`; disables outbound network isolation and proxy routing so TCP/UDP/WebRTC connect directly — omits local proxies, Linux `socat` bridges, `--unshare-net`, and proxy env vars, and emits `(allow network*)` in macOS Seatbelt. Domain/port allow/deny rules and `parentProxy` are still syntactically validated and ignored at runtime; filesystem, device, credential `deny`, capability, and Unix-socket/seccomp restrictions still apply).
- `allowedDomains`: `networkAllowedRuleSchema[]` — exact domains, `*.domain` wildcards, `localhost`, IPv4, IPv6 (`::1`, `[::1]`), and paired `:port` (`1–65535`) rules (`api.openai.com:443`, `127.0.0.1:11434`, `[::1]:8080`). Rejects `*`, `*:port`, overly broad wildcards (`*.com`), zone IDs (`%`), protocols, paths, whitespace, control characters, and all-numeric pseudo-domains (`999.999.999.999`). Empty array = block all outbound network.
- `deniedDomains`: `networkDeniedRuleSchema[]` — same syntax plus `*` and `*:port`.
- `deniedDomainReasons`: `Record<string, string>` (optional) — custom denial messages per denied rule surfaced in 403 responses and violations.
- `deniedResolvedAddresses`: `string[]` (optional; every entry must parse as an IP or CIDR) — additional IP/CIDR ranges blocked after DNS resolution via `resolved-address-guard.ts`. Cannot be combined with `parentProxy` — `initialize()`/`updateConfig()` throw when both are set (the parent proxy resolves destinations, so the guard cannot be enforced on parent-routed traffic); both are ignored when `network.disabled: true`.
- `allowedPorts` / `deniedPorts`: `number[]` (`1–65535`, integers). Session-level global port cap evaluated before domain rules.
- `strictAllowlist`: `boolean` (optional) — skips per-command network allowlists and `SandboxAskCallback` when true.
- `allowUnixSockets`: `string[]` (optional; macOS path-based allowlist. On Linux it does not filter sockets — seccomp cannot match paths — but listed paths exempt the matching entries from the sensitive-socket guardrail's `filesystem.denyRead` additions).
- `allowAllUnixSockets`: `boolean` (optional; lifts Unix socket blocking on both platforms. On Linux `apply-seccomp` still runs — it receives `SRT_ALLOW_UNIX=1` and installs the vsock-only BPF variant, so `AF_VSOCK` and `io_uring_*` remain blocked and `USER_NOTIF` monitoring stays active unless `telemetry.filesystem: false`).
- `allowLocalBinding`: `boolean` (optional; allows binding local ports).
- `allowMachLookup`: `string[]` (optional; macOS XPC/Mach service names with optional single trailing `*`).
- `httpProxyPort` / `socksProxyPort`: `number` (optional; external proxy ports).
- `allowUnauthenticatedSocksProxy`: `boolean` (optional).
- `allowUnauthenticatedHttpProxy`: `boolean` (optional; default `false`). Drops the per-session bearer auth on the local HTTP proxy for clients that cannot send `Proxy-Authorization` (e.g. Chromium with `--proxy-server`, which ignores `HTTP_PROXY` user:pass and does not accept credentials in `--proxy-server`). Domain/port filtering still applies; any local process that discovers the port can use the proxy while the sandbox is running. Fixed at `initialize()`.
- `mitmProxy`: `{ socketPath, domains }` (optional; `domains` rejects `:port` and `*`, and accepts IP literals such as `127.0.0.1` and `::1`).
- `tlsTerminate`: `{ caCertPath?, caKeyPath?, excludeDomains?, extraCaCertPaths?, maxTunnels?, handshakeTimeoutMs? }` (optional; `caCertPath` and `caKeyPath` must be paired; `excludeDomains` rejects `:port` and `*`, and accepts IP literals; `maxTunnels` defaults to `256` and `handshakeTimeoutMs` defaults to `30000`).
- `parentProxy`: `{ http?, https?, noProxy? }` (optional; `http`/`https` URLs only; incompatible with `deniedResolvedAddresses` — `initialize()`/`updateConfig()` throw when both are set).
- `filterRequest`: `FilterRequestCallback` (optional, library-only; supports `setHeaders`, `removeHeaders`, `onResponse`, custom `status`/`mark`, and refuses `TRACE`/`TRACK` with `405`).
- `allowPlaintextHeaderSet` (`boolean`), `stripResponseHeaders` (`string[]`), `refuseOpaqueTunnels` (`boolean`), `requireHostMatch` (`boolean`), `ambiguousRequestTarget` (`'refuse' | 'asSpelled' | 'normalize'`).

### 2.3 `FilesystemConfigSchema`
- `disabled`: `boolean` (optional; disables read/write policy enforcement and built-in `.git` mandatory write denies; Linux `allowDevices` still applies).
- `denyRead`: `FilesystemPathEntry[]` (`string | { path: string; literal: true }`)
- `allowRead`: `FilesystemPathEntry[]` (optional; re-allows paths within `denyRead`)
- `allowWrite`: `FilesystemPathEntry[]`
- `denyWrite`: `FilesystemPathEntry[]` (takes precedence over `allowWrite`)
- `allowGitConfig`: `boolean` (optional, default `false`; allows writes to `.git/config` while keeping `.git/hooks` write-protected).
- `allowDevices`: `devicePathSchema[]` (optional; Linux-only `--dev-bind` paths/single-level globs starting with `/dev/`, rejecting `/dev`, `/dev/`, `/dev/*`, `/dev/?*` / `/dev/??` all-wildcard top-level globs, `/dev/**` and inline `**` globstars (`/dev/d**`), nested or multi-level globs (`/dev/*/*`, `/dev/dri/**`, `/dev/dri/?/?`) across `*`/`?`/`[...]`, redundant separators that normalize back to a catch-all (`/dev//*`, `/dev/./*`), `..`, whitespace, and control chars).

### 2.4 `CapabilitiesConfigSchema`
Optional boolean toggles (all default `false`):
`display`, `gpu`, `audioPlayback`, `audioCapture`, `videoCapture`, `desktopPortals`, `clipboard`, `pty`.

### 2.5 Cross-Field `superRefine` Invariants
- `network.tlsTerminate` and `network.mitmProxy` are mutually exclusive.
- `network.disabled: true` cannot be combined with proxy-dependent features: `network.tlsTerminate`, `network.mitmProxy`, `network.filterRequest`, `network.httpProxyPort`, `network.socksProxyPort`, or any credential (`credentials.files` / `credentials.envVars`) with `mode: 'mask'` (`mode: 'deny'` remains allowed).
- Masked credentials (`mode: 'mask'`) require `network.tlsTerminate` or `credentials.allowPlaintextInject: true`.
- Explicit `injectHosts` on masked credentials must not be `[]`, must be reachable via `network.allowedDomains` (semantic wildcard coverage; `:port` suffixes on `allowedDomains` are ignored when checking host reachability), and must not be completely covered by `tlsTerminate.excludeDomains`.
- Absent `injectHosts` (= defaults to `allowedDomains`) is rejected when `tlsTerminate.excludeDomains` covers every entry in `allowedDomains`.
- `maskClaims` requires `decode` (e.g. `'jwt'`) and cannot be `[]`.
- Masked file entries cannot end with `'/'` (directories cannot be masked as single files).

---

## 3. Network Isolation & Proxy Architecture

### 3.1 Proxy Topology (`mux-proxy.ts`, `http-proxy.ts`, `socks-proxy.ts`, `proxy-auth.ts`)
- When `network.disabled: true`, no local HTTP/SOCKS/mux proxy or Linux `socat` bridge is started (`getProxyPort()` / `getSocksProxyPort()` / `getProxyAuthToken()` / `getLinuxHttpSocketPath()` / `getLinuxSocksSocketPath()` return `undefined`, `getNetworkRestrictionConfig()` returns `{}`, and `waitForNetworkInitialization()` returns `false`). Linux omits `--unshare-net` and proxy env vars (while keeping `SANDBOX_RUNTIME=1` and writable `TMPDIR` when filesystem restrictions are active, plus PID/IPC/user namespaces, filesystem/device rules, credential `deny`, and `apply-seccomp` (always applied; `allowAllUnixSockets: true` only swaps in the vsock-only BPF variant)); macOS Seatbelt emits `(allow network*)` (plus `(allow system-socket (socket-domain AF_UNIX))` when `allowAllUnixSockets` or `allowUnixSockets` is set) with no proxy env vars while keeping filesystem, Mach/capability, and credential `deny` rules enforced.
- A single multiplexed local TCP listener (`mux-proxy.ts`) sniffs the first byte (`0x05` → SOCKS5, otherwise HTTP/CONNECT) and routes to the in-process HTTP and SOCKS5 servers. SOCKS5 negotiation is parsed per RFC 1928/1929 (fragmented greeting/auth/request frames are buffered across TCP segments; bad version, unacceptable method, bad auth framing, unsupported ATYP, and non-CONNECT commands fail with proper status bytes `0x05 0xFF` / `0x01 0x01` / `0x08` / `0x07`; IPv6 ATYP hosts are expanded before filtering), and application data sent before the tunnel opens is buffered up to 64 KiB (client socket paused beyond that) and flushed once the tunnel is established. HTTP-proxy upstream requests carry a 30 s idle timeout that destroys the request after 30 s of inactivity (active transfers keep flowing).
- Per-session random bearer auth (`Proxy-Authorization: Basic base64("srt:<token>")` or `Basic base64("srt.<base64url-commandId>:<token>")` and matching SOCKS5 RFC 1929 username/password) prevents unauthorized local processes from using the host proxies (unless `allowUnauthenticatedSocksProxy: true` for SOCKS5 or `allowUnauthenticatedHttpProxy: true` for HTTP) and carries per-invocation `commandId` attribution. `commandId` is never truncated: it must be at most 180 UTF-8 bytes so it encodes within the 240-character username budget, and longer ids are rejected at `registerCommandNetworkLists` / `wrapWithSandbox`.
- On Linux, `bwrap` runs with `--unshare-net` and `--unshare-ipc`; two `socat` listeners inside the sandbox bridge `localhost:3128` (HTTP) and `localhost:1080` (SOCKS5) over bind-mounted Unix domain sockets in a `0700` host bridge directory.
- **Loopback parity (Linux):** every host loopback TCP listener is also relayed into each sandbox netns on the same port number — one host `socat` per listener over the same bridge directory, plus an in-sandbox listener and bind for its socket — so apps that dial `localhost` reach host loopback services (macOS keeps loopback open; this matches it). Relays are TCP-only: UDP loopback services do not get parity, since a datagram relay over a stream-oriented socket cannot preserve datagram boundaries reliably. Relays skip the proxy ports and any port the Global Port Gate denies; domain rules are deliberately not applied to loopback. They only start when `allowedDomains` is defined (the same gate that starts the proxy), so no orphan relays run when the sandbox has no network rules. Direct outbound dials remain policed by the resolved-address guard below — the relay is a netns-level listener, not a dial.
- On macOS, Seatbelt restricts outbound connections solely to `localhost:<muxPort>` unless `allowLocalBinding` is enabled.
- `generateProxyEnvVars()` sets `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` and strips any default `NO_PROXY`/`no_proxy` entry (`localhost`, `127.0.0.1`, `::1`, or private/link-local CIDRs `169.254.0.0/16`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) matched by `allowedDomains`, so sandboxed HTTP clients route explicitly allowed loopback or LAN `host:port` targets through the proxy rather than attempting blocked direct connections.

### 3.2 Pattern Matching & Filtering Precedence (`domain-pattern.ts`, `sandbox-manager.ts`, `parent-proxy.ts`)
1. **Validation & Canonicalization:** `isValidHost()` rejects control chars and `%` zone IDs; `canonicalizeHost()` normalizes `inet_aton` shorthands (`127.1`), hex/octal octets, trailing dots, IPv6 compression (`0:0:0:0:0:0:0:1` → `::1`), and unwraps IPv4-mapped IPv6 (`::ffff:127.0.0.1` → `127.0.0.1`).
2. **Global Port Gate:** `allowedPorts` (if defined) acts as a hard cap; else `deniedPorts` is checked. Denials return `{ allowed: false, reason: 'port' }` (`X-Proxy-Error: blocked-by-port`).
3. **`deniedDomains` (Deny Wins):** Evaluated via `matchesNetworkRule(canonicalHost, port, rule)`. Denies matching host (and optional `:port`).
4. **`allowedDomains`:** Evaluated via `matchesNetworkRule(canonicalHost, port, rule)`. Allows matching host (and optional `:port`).
5. **Per-Command Allowlists & Fallback:** If `strictAllowlist` is true, deny immediately (`reason: 'allowlist'`). Otherwise, check per-command rules registered under `commandId` via `registerCommandNetworkLists(commandId, { allowedDomains })`; if still unmatched and `SandboxAskCallback` is registered, consult `sandboxAskCallback({ host, port })` (supporting `{ allow: false, reason }` via `askCallbackDenyReason: true`).
6. **Resolved-Address / DNS Rebinding Guard (`resolved-address-guard.ts`, `address.ts`):** Direct outbound HTTP/HTTPS/TLS-terminate/SOCKS dials pass a port-aware guard blocking loopback, unspecified, link-local, multicast, broadcast, cloud metadata (IPv4 & IPv6), NAT64/6to4 embedded IPv4, local host interface addresses, `deniedDomains` IP literals, and `network.deniedResolvedAddresses` CIDRs (while permitting explicit `allowedDomains` IP literals and `.localhost` → loopback). Refusals throw `ResolvedAddressDeniedError`, return HTTP `403` (`X-Proxy-Error: address_not_allowed`), and record a `dns-rebinding` violation. The guard wraps DNS resolution, so a destination that is already an IP literal bypasses it; those are policed by the `deniedDomains` / `allowedDomains` pattern matcher instead.
7. **Denial Rendering (`request-filter.ts`):** Plain-HTTP policy denials go through `respondDenied()`, which keeps the `X-Proxy-Error` code and picks the body by client: a plain-HTTP client whose `Accept` includes `text/html` (case-insensitive) gets a self-contained animated "Blocked by Sandbox" page (target, reason, code — all HTML-escaped), anything else gets the plain-text reason. Policy denials on `CONNECT` tunnels are refused silently — the socket closes with no HTTP status — because browsers map any non-200 CONNECT status to a misleading security interstitial, while a closed tunnel reads as a plain connection failure; denials remain observable via the event stream. Other `CONNECT` refusals (`refuseOpaqueTunnels`, resolved-address denial) keep their explicit status lines.
8. **Request Inspection, Body Substitution, SigV4 & TLS Termination (`request-filter.ts`, `body-substitution.ts`, `aws-sigv4.ts`, `credential-aws-pairs.ts`, `tls-terminate-proxy.ts`, `mitm-ca.ts`, `mitm-leaf.ts`):** When `tlsTerminate` is enabled, `CONNECT` tunnels (capped by `maxTunnels`, handshake-bounded by `handshakeTimeoutMs`; the ClientHello sniff is capped at 16 KiB with a 10 s peek timeout) for non-excluded domains are terminated with a configured CA or an ephemeral CA whose private key never leaves memory, enabling `filterRequest` inspection (`setHeaders`/`removeHeaders`/`onResponse`), streaming sentinel→real header and body substitution, and AWS SigV4 re-signing (bodies capped at 10 MiB); `refuseOpaqueTunnels`, `requireHostMatch`, `ambiguousRequestTarget`, `allowPlaintextHeaderSet`, and `stripResponseHeaders` enforce request/response hardening across HTTP and terminated HTTPS.

---

## 4. Filesystem & Device Isolation

### 4.1 Linux (`src/sandbox/linux-sandbox-utils.ts`, `src/sandbox/sandbox-utils.ts`, `src/sandbox/path-entries.ts`)
- Base root is `--ro-bind / /` (or `--bind / /` when `filesystem.disabled: true`).
- `allowWrite` paths emit `--bind <path> <path>`; `denyWrite` paths re-bind read-only (or mount `/dev/null` for non-existent targets/ancestors, tracked in `bwrapMountPoints` for post-command cleanup).
- Built-in mandatory write protection (`linuxGetGitMandatoryDenyPaths`) automatically protects `.git/hooks`, (unless `filesystem.allowGitConfig: true`) `.git/config`, worktree/submodule `.git` pointer files (plus resolved `gitdir:`/`commondir` targets), and `.git/modules/**` / `.git/worktrees/**` across `cwd`, enclosing parent (monorepo) repos, and sibling writable roots up to `mandatoryDenySearchDepth` (default `3`), while leaving absent `.git` dirs unmounted (so `git init` works) and skipping entirely when `filesystem.disabled: true`.
- `denyRead` paths mount `--tmpfs` (for directories) or `--ro-bind /dev/null` (for files/symlinks), with `allowRead` re-binding allowed subtrees and re-applying `denyWrite` / masked-file precedence afterwards.
- Symlink-boundary checks (`isSymlinkOutsideBoundary`) prevent escaping via symlinks; globs in `denyRead`/`allowRead` expand via `expandGlobPattern()`, while `allowWrite`/`denyWrite` strip trailing `/**` and skip remaining glob patterns (reported via `getLinuxGlobPatternWarnings()`). Entries marked `{ path, literal: true }` (`FilesystemPathEntry`) are never glob-expanded, never trigger glob warnings, and resolve symlinks as literal paths.
- `git.safeDirectories` injects `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_<n>` / `GIT_CONFIG_VALUE_<n>` (`safe.directory`) via `buildPosixGitSafeDirEnv`, preserving any existing `GIT_CONFIG_*` env vars.
- Minimal `--dev /dev` is always mounted, followed immediately by `generateDevBindArgs(allowDevices)` (backed by `resolveAllowedDevicePaths(allowDevices)`) emitting `--dev-bind <path> <path>` for explicitly listed `/dev/...` devices or globs (missing/unmatched optional devices are skipped cleanly, and `..` traversal or non-`/dev/...` paths are normalized and rejected defensively even when called directly outside schema validation).

### 4.2 macOS (`src/sandbox/macos-sandbox-utils.ts`)
- Generates Seatbelt `(version 1)` `(deny default (with message "<logTag>"))` profiles.
- Supports read-deny with `allowRead` carve-outs, write-allow with `denyWrite` exceptions, `{ path, literal: true }` literal entries (always emitted as `(subpath ...)` rather than `(regex ...)`), built-in mandatory `.git` write protections (case-insensitive APFS matching, regex-escaped `cwd` glob chars, nested `.git` rename protection, worktree `.git` file + `gitdir:`/`commondir` + `.git/modules/**`/`.git/worktrees/**` protection, parent monorepo & sibling writable roots, while leaving absent `cwd/.git` creatable for `git init`), `git.safeDirectories` env injection, recursive `.gitignore`-style globs (`globToRegex`), symlink-creation blocking, and `file-write-unlink` move-blocking rules to prevent moving denied files into readable locations.

---

## 5. Capabilities & Host Environment Detection (`src/sandbox/resolve-capabilities.ts`)

- **`detectHostEnvironment()`:**
  - On Linux/WSL2: detects `displayServer` (`wayland` | `x11` | `xwayland` | `none`), resolves `waylandSocket`, `x11Socket`, `pipewireSocket`, `pulseSocket` (supporting both `unix:` and bare absolute `PULSE_SERVER` paths), and `dbusSessionSocket` via `realpathSync` (including WSLg `/mnt/wslg/runtime-dir/...`, `/mnt/wslg/.X11-unix/X<N>`, and `/mnt/wslg/PulseServer` fallbacks), records symlink aliases (`waylandSocketAlias`, `x11SocketAlias`, `pulseSocketAlias`), detects `xauthorityPath`, `pulseCookiePath`, `hasDri`, `gpuDevices` (`/dev/dri`, `/dev/kfd`, `/dev/dxg`, `/dev/nvidia*`), `videoDevices` (`/dev/video*`), `sshAuthSock`, `usernsRestricted` (Ubuntu 24.04+ AppArmor `apparmor_restrict_unprivileged_userns`), `wslVersion`, and `wslInterop` (`WSL_INTEROP`).
- **`resolveCapabilities(config, env?)`:**
  - Preserves `network.filterRequest` across deep-cloning.
  - **Linux / WSL2:**
    - `display`: elevates `allowAllUnixSockets`, bind-mounts active Wayland/X11 sockets (rw), adds `$XAUTHORITY` to `allowRead` (read-only, ro via the base bind) and passes it through, and adds GPU/DRI nodes to `allowDevices`.
    - `gpu`: adds detected `gpuDevices` without elevating `allowAllUnixSockets`.
    - `audioPlayback` / `audioCapture`: binds PipeWire/PulseAudio sockets (rw) + Pulse cookie (ro) or `/dev/snd` on ALSA-only hosts; emits `linux-audio-capture-not-separable` warning if only one of playback/capture is enabled on PipeWire/PulseAudio.
    - `videoCapture`: adds `videoDevices` (`/dev/video*`) to `allowDevices`.
    - `desktopPortals`: binds session D-Bus socket and emits `linux-dbus-broad-ipc` warning, or `missing-dbus-session` when no session bus socket exists (no silent no-op).
    - **Sensitive-socket guardrail:** whenever `allowAllUnixSockets` is true on Linux — whether a capability elevated it or the user set `network.allowAllUnixSockets: true` directly without active `capabilities` — sensitive host sockets (`/var/run/docker.sock`, `/run/docker.sock`, `/run/dbus/system_bus_socket`, `$SSH_AUTH_SOCK`, plus `/run/WSL` and `$WSL_INTEROP` on WSL2 to prevent host `.exe` sandbox escapes) are automatically added to `filesystem.denyRead` unless explicitly allowed by the user (resolving `~`, symlinks, and parent symlinks such as `/var/run/docker.sock` ↔ `/run/docker.sock`). When elevated by a capability, `$XDG_RUNTIME_DIR` itself is masked via `filesystem.denyRead` (`tmpfs`, re-exposing only the enabled capability sockets and user-allowed subpaths) and `/tmp/.X11-unix` (`x11SocketDir`) is masked when `display` is off; on direct `allowAllUnixSockets` or when the user explicitly allows `$XDG_RUNTIME_DIR`, the guardrail falls back to denying `$XDG_RUNTIME_DIR/systemd`, `podman/podman.sock`, `gnupg`, `keyring`, and `bus` (unless `desktopPortals` is on). Because this guardrail operates through `filesystem.denyRead`, it does not apply when `filesystem.disabled: true`.
  - **`envPassthrough`:** informational list of host environment variables the resolved capabilities need (`WAYLAND_DISPLAY`, `DISPLAY`, `XAUTHORITY`, `XDG_RUNTIME_DIR`, `XDG_SESSION_TYPE`, `PULSE_SERVER`, `DBUS_SESSION_BUS_ADDRESS`). The child inherits the host environment, so this is reported (via `--check-env`) for GUI/launcher consumers and is not enforced.
  - **Warning codes:** `linux-audio-capture-not-separable`, `linux-dbus-broad-ipc`, `missing-display-server`, `missing-audio-daemon`, `missing-video-devices`, `missing-gpu-devices`, `missing-dbus-session`.
  - **macOS:**
    - Maps `display`, `gpu`, `audioPlayback`, `audioCapture`, `videoCapture`, `clipboard`, and `pty` to `allowMachLookup` services, `allowPty`, and Seatbelt directives (`device-microphone`, `device-camera`, Metal/IOKit GPU rules). `display` does not grant `com.apple.pasteboard.1` (gated solely by `clipboard`), while `audioCapture` and `videoCapture` include `com.apple.tccd` (and CoreAudio includes `com.apple.audio.audiohald`) so headless capture works without `display`.
    - **GUI render grants:** `display` adds `MACOS_DISPLAY_MACH_SERVICES` + `MACOS_GPU_MACH_SERVICES`, then grants blanket `(allow mach*)` and `(allow iokit-open)` — the window server, window manager, dock, and input-method services vary by macOS version/hardware, so an exhaustive allowlist can't cover them (same rationale as `allowBrowserProcess`). `gpu` alone adds `MACOS_GPU_MACH_SERVICES` + `(allow iokit-open)` (GPU user-client classes are vendor/generation-specific — `AMDRadeonX4000_*`, `AGX*`, `Intel*`, `NVIDIA*` — so the IOKit domain is granted wholesale; scoped to the `gpu` capability). Without these, sandboxed GUI apps (e.g. Zed) launch but render no window.
    - **Browser sysctl:** `kern.hv_vmm_present` is in the sysctl allowlist — Chromium's `IsVirtualMachine()` PCHECKs it at startup and aborts the browser outright when denied.

---

## 6. Credential Protection (`credential-*.ts`)

- `credentials.files` and `credentials.envVars` support `mode: 'deny'` (read-deny / `env -u` or `--unsetenv`) and `mode: 'mask'` (per-session `fake_value_<uuid4>` sentinels stored only in memory in `SentinelRegistry`, capped at 8,192 distinct sentinels per session — registering beyond the cap throws).
- Both `credentials.files` and `credentials.envVars` support `extract` regexes, `decode: 'jwt'` + `maskClaims`, and `onExtractNoMatch` (`'warn' | 'deny' | 'error'`); `maskDuplicates` applies to `credentials.files` (non-UTF-8 files fail closed with `deny`), while `credentials.envVars` `decode: 'jwt'` / `maskClaims` fail open with a stderr warning when verification fails.
- On Linux, whole-file masking ro-binds sentinel files over targets from an immutable `MaskedFileStore` directory; on macOS, masked files degrade to read/write deny.
- Host proxy substitutes sentinel→real in forwarded headers and uncompressed request bodies (`body-substitution.ts`) only when the destination — a `CredentialTarget` (`{ host, port? }`) matched against `injectHosts` via a `HostMatcher`, keeping the match port-aware — covers that credential's `injectHosts` over TLS-terminated HTTPS (or plaintext when `credentials.allowPlaintextInject: true`).
- Linked AWS credential pairs (`credentials.awsPairs` or auto-detected `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN`) are held in `AwsPairRegistry` and re-signed (`AWS4-HMAC-SHA256`) on the TLS-terminated path (`aws-sigv4.ts`, `credential-aws-pairs.ts`); unsupported shapes (`streaming`, `presigned`, `sigv4a`) follow `credentials.sigv4` (`'deny'` by default, or `'passthrough'`).

---

## 7. Process, Namespace, Unix Socket & OS Hardening

- **Linux (`generate-seccomp-filter.ts`, `linux-sandbox-utils.ts`):**
  - `bwrap` isolates PID (`--unshare-pid`), user (`--unshare-user --cap-drop ALL`), IPC (`--unshare-ipc`), and net (`--unshare-net`) namespaces, mounting private `/proc` (unless `enableWeakerNestedSandbox`).
  - `apply-seccomp` (for `x64`/`arm64`) creates a nested non-dumpable PID 1 init, drops capabilities, sets `PR_SET_NO_NEW_PRIVS`, and installs a seccomp-BPF filter blocking `socket(AF_UNIX, ...)` (`SOCK_STREAM`/`SOCK_DGRAM`/`SOCK_RAW`), `socketpair(AF_UNIX, SOCK_DGRAM|SOCK_RAW)` (`SOCK_STREAM`/`SOCK_SEQPACKET` pairs are preserved for normal IPC), `socket(AF_VSOCK, ...)`, and `io_uring_*`. When `allowAllUnixSockets: true`, only the `AF_UNIX` filter is omitted (`SRT_ALLOW_UNIX=1`); `AF_VSOCK` and `io_uring_*` remain blocked.
  - `getLocalSeccompPaths()` resolves `vendor/seccomp/<arch>/apply-seccomp` relative to both `import.meta.url` and `dirname(process.execPath)` (for `bun build --compile` sidecars) before falling back to global npm paths.
- **macOS (`macos-sandbox-utils.ts`):**
  - Enforces process/signal isolation, explicit Mach service allowlists, optional `allowPty`, `allowAppleEvents`, `allowProcessSignals`, `allowBrowserProcess`, and capability-driven `device-microphone`, `device-camera`, and GPU IOKit access.

---

## 8. Violation Monitoring & Telemetry

- **`SandboxViolationStore` (`src/sandbox/sandbox-violation-store.ts`):**
  - Tail-capped (100 entries) store supporting `subscribe()` (with full list replay), `onViolation()` (live per-event stream without history replay, isolating throwing listeners), and `getViolationsForCommand()`.
  - `SandboxViolationEvent` carries `line`, `timestamp`, optional `command`/`encodedCommand`, and structured fields: `kind` (`'filesystem' | 'network' | 'seccomp'`), `path`, `host`, `port`, and `reason` (`'allowlist' | 'denied' | 'port' | 'malformed' | 'dns-rebinding'`).
- **Producers:**
  - `startLinuxSandboxViolationMonitor()` (`linux-violation-monitor.ts`): `apply-seccomp` `USER_NOTIF` Unix socket stream (rate-capped and line-sanitized), classified against `allowWrite`/`denyWrite`/`ignoreViolations` (`kind: 'filesystem'`, `path`); `SandboxManager` precomputes expanded `allowDevices` (including capability-resolved devices) during `initialize()` and `updateConfig()` and includes them in `allowWritePaths` so `O_RDWR` opens on allowed `/dev` nodes do not emit false violations. Because `apply-seccomp` always runs — even with `allowAllUnixSockets: true` (including when elevated by Linux `display`, PipeWire/PulseAudio, or `desktopPortals` capabilities, which only swap in the vsock-only BPF filter) — Linux filesystem violation monitoring stays active in every configuration unless opted out via `telemetry.filesystem: false` (in which case the Linux seccomp file observer is not started and no observe socket is bound).
  - `startMacOSSandboxLogMonitor()` (`macos-sandbox-utils.ts`): `log stream` predicate on session tag; `classifyMacOSViolationKind()` maps `file-*` operations to `'filesystem'` (with `extractMacOSViolationPath()` populating `path`) and `network-*` / `system-socket` to `'network'`, leaving other operations (`mach-lookup`, `iokit-open`, etc.) with `kind` unset. When `telemetry.filesystem: false`, `file-*` (`kind: 'filesystem'`) events are dropped while `network-*`, `system-socket`, and other Seatbelt denials remain active.
  - `SandboxManager` (`sandbox-manager.ts`): emits `kind: 'network'` events on `malformed`, `port`, `denied`, `allowlist`, and `dns-rebinding` blocks.
- **Allowed-Network Telemetry (`onNetworkAllowed` on `SandboxManager` / `ISandboxManager`):**
  - Lightweight, non-buffered live subscription (`onNetworkAllowed(callback)` returning an unsubscribe function, isolating throwing listeners and cleared automatically on `reset()`). Zero allocation / zero lookup-wrapping overhead when no listener is registered. Filesystem monitoring remains blocked-only.
  - `NetworkAllowedEvent` carries `host` (canonical host), `port`, `timestamp` (`Date`), `source` (`'allowlist' | 'command-allowlist' | 'ask-callback'`), optional `rule` (the matched rule string for `'allowlist'` and `'command-allowlist'`), and optional `command` (`commandText` or `commandId` when attributed via proxy auth, matching violations).
  - Emitted only after a request clears both the host/port filter AND proxy-level checks plus the resolved-address / DNS-rebinding guard (`http-proxy.ts`, `tls-terminate-proxy.ts`, `socks-proxy.ts`) — so a request that matches `allowedDomains` but is subsequently blocked by `ResolvedAddressDeniedError` emits only the `dns-rebinding` violation and never `network_allowed`.

---

## 9. Library Lifecycle API (`src/index.ts`, `src/sandbox/sandbox-manager.ts`)

- Both singleton `SandboxManager` and isolated multi-session `createSandboxManager()` expose:
  - `initialize(config, sandboxAskCallback?, enableLogMonitor?, options?)` — validates config, resolves parent proxy / MITM CA (skipped when `network.disabled: true`), checks dependencies, starts violation monitor and (unless `network.disabled: true`) proxies/bridges; concurrent in-flight calls with identical arguments dedupe, while conflicting concurrent calls throw `SandboxInitializeConflictError` (`code: 'initialize_conflict'`). `options` is `InitializeOptions` (`registerSignalHandlers?: boolean`, default `true`): when `false`, no process-level SIGINT/SIGTERM handlers are registered — the caller (e.g. the `srt` CLI) forwards signals to the child and calls `reset()` after it exits.
  - `wrapWithSandbox(command, binShell?, customConfig?, abortSignal?, options?)` — resolves `capabilities` (logging any warnings) and the Linux sensitive-socket guardrail, expands Linux paths/globs (keeping `{ path, literal: true }` entries literal), applies built-in `.git/hooks` / `.git/config` write protection and `git.safeDirectories`, embeds `options.commandId` (≤180 UTF-8 bytes) into proxy auth & violation tags, applies credentials, and returns the wrapped shell command. Per-call `customConfig.filesystem` and `customConfig.network` replace the corresponding session config blocks consistently (including `disabled`, `allowUnixSockets`, and `allowLocalBinding`) whether or not `capabilities` are enabled; a per-call `network.disabled: true` fails closed if masked credentials are active, and a per-call network restriction on a manager initialized with `network.disabled: true` fails closed because no proxy was started. Per-call `customConfig.credentials` accepts only `deny` entries; `mask` and `awsPairs` throw (configure masked credentials via `initialize()` / `updateConfig()` instead). Session-level options such as `telemetry` are `initialize()`-only and ignored if passed in `customConfig`.
  - `registerCommandNetworkLists(commandId, { allowedDomains })` / `unregisterCommandNetworkLists(commandId)` — registers/removes per-command allowlists (requiring an unguessable `commandId` of at least 22 non-surrogate characters and at most 180 UTF-8 bytes).
  - `updateConfig(newConfig)` — validates and hot-swaps `network.allowedDomains`/`deniedDomains`, port rules, `parentProxy`, `tlsTerminate` hardening (including open keep-alive tunnels), and credential `injectHosts`/AWS pairs; throws if `network.disabled`, `telemetry.filesystem`, `httpProxyPort`/`socksProxyPort`, `tlsTerminate` enable/disable/CA paths, or `allowUnauthenticatedSocksProxy`/`allowUnauthenticatedHttpProxy` changed, or if `mitmProxy` conflicts with active `tlsTerminate`; throws when `network.deniedResolvedAddresses` is set while `network.parentProxy` is configured.
  - `onNetworkAllowed(listener)` — subscribes to live `NetworkAllowedEvent` notifications for permitted network connections (post-resolved-address-guard), returning an unsubscribe function; isolates throwing listeners and clears all listeners on `reset()`.
  - `cleanupAfterCommand()` & `reset()` — tears down bridges, proxies, CA temp files, sentinel registries, `onNetworkAllowed` listeners, and bwrap mount artifacts.
  - `checkDependencies(overrideConfig?)` — checks platform support, `bwrap`, `socat` (skipped when `network.disabled: true`), `apply-seccomp`, and private `/proc` capability; explicit `bwrapPath`, `socatPath`, and `seccomp.applyPath` overrides fail closed in `errors` when missing or non-executable instead of falling back to defaults.
- `src/index.ts` also exports `SandboxInitializeConflictError`, `WrapWithSandboxOptions`, `ISandboxManager`, `NetworkAllowedSource`, `NetworkAllowedEvent`, `NetworkAllowedCallback`, `SandboxViolationStore`, `SandboxViolationCallback`, `sanitizeDenialReason`, `MAX_DENIAL_REASON_LENGTH`, violation types, config schemas & types (`FilesystemPathEntry`, `GitConfig`, `CredentialFileConfig`, `CredentialEnvVarConfig`, `AwsPairConfig`, `Sigv4Config`, `CredentialMode`, `TelemetryConfig`, `TelemetryConfigSchema`, etc.), restriction & filter types (`SandboxAskDecision`, `CredentialRestrictionConfig`, `NetworkHostPattern`, `MutateForwardedHeaders`, `AmbiguousRequestTargetMode`, etc.), `ResolvedAddressDeniedError`, `isResolvedAddressDenied`, `SandboxDependencyCheck`, `detectHostEnvironment`, `resolveCapabilities`, `parseNetworkPattern`, `matchesNetworkRule`, `getDefaultWritePaths`, `writeRootsOf`, `getWslVersion`, and `Platform`.

---

## 10. CLI & Sidecar Protocol (`src/cli.ts`, `src/utils/config-loader.ts`)

- Binary: `srt` (`dist/cli.js`), also compilable into a standalone binary via `bun build --compile src/cli.ts`.
- **Flags:** `-V/--version` (reads `package.json`), `-d/--debug`, `-s/--settings <path>` (defaults to `~/.srt-settings.json`; fails closed on invalid configs or explicit missing `--settings`), `-c <command>`, `--control-fd <fd>`, `--events-fd <fd>`, `--ask-network`, `--ask-timeout-ms <ms>`, `--check-env`.
- **`--check-env`:** Prints JSON `{ version, dependencies, hostEnvironment, resolvedCapabilities? }` — `resolvedCapabilities` carries `warnings` and `envPassthrough` when any capability is active — and exits `0` (or `1` if `--settings` / default config is invalid).
- **`--control-fd <fd>` / `--events-fd <fd>`:** descriptors must be `>= 3` (reserved stdio `0-2` are rejected at startup). Control updates are capped at 1 MiB per line; an oversized line emits `config_error` and the reader resyncs at the next newline.
- **`--control-fd <fd>`:** Reads newline-delimited JSON messages:
  - `{"type":"ask_response","requestId":"<uuid>","allow":true}` or `{"type":"ask_response","requestId":"<uuid>","allow":false,"reason?":"<string>"}` — resolves a pending `--ask-network` prompt (`requestId` must be a non-empty string, `allow` must be a boolean, and optional `reason` must be a string; malformed `ask_response` lines emit `config_error`, while unknown or already-settled `requestId`s are ignored cleanly).
  - Any other JSON object is parsed as a full `SandboxRuntimeConfig` update and applied via `SandboxManager.updateConfig()` (emitting `config_updated` or `config_error`).
- **`--events-fd <fd>`:** Enables `enableLogMonitor` and streams NDJSON lines: `ready` (`pid`, `warnings`), `violation` (`line`, `timestamp`, optional `kind` omitted when unmapped, `path`/`host`/`port`/`reason`, `command`), `network_allowed` (`host`, `port`, `source`, optional `rule`, optional `command`, `timestamp` as ISO 8601 string), `ask_network` (`requestId`, `host`, `port`, `timestamp` as ISO 8601 string), `config_updated`, `config_error`, and `exit` (`code`, `signal`), flushing cleanly on shutdown (unsubscribing listeners and closing the events stream only after session teardown, so teardown-time events still stream) and forwarding `SIGINT`/`SIGTERM` to the child. If the child survives 3 s after the signal, the sidecar escalates to `SIGKILL`, emits a terminal `exit` event (`code: null`, `signal: 'SIGKILL'`), flushes it best-effort (≤200 ms), and exits `0`. A 2 s guard caps teardown so a hung reset cannot wedge shutdown. **Process exit-code contract:** the sidecar exits with the child's exit code; it exits `0` for a signal death only when the child died from the exact signal the sidecar forwarded after its own `SIGINT`/`SIGTERM` (or via the `SIGKILL` escalation above). A signal the child died from on its own, or a different signal after a forwarded one, exits `130` (`SIGINT`), `143` (`SIGTERM`), or `1` (any other signal).
- **`--ask-network` & `--ask-timeout-ms <ms>`:** Registers a `SandboxAskCallback` over `--events-fd` / `--control-fd` for unmatched hosts (when `network.strictAllowlist` is not `true`). Fails closed at startup if either `--events-fd` or `--control-fd` is missing, if `network.disabled` is `true`, or if `--ask-timeout-ms` is not an integer in `1000..300000` (default `30000`). Concurrent pending prompts are capped at `128` (denying beyond the cap with `ask-queue-full`). Each pending prompt fails closed on timeout (`ask-timeout`), control/events FD EOF or error (`ask-channel-closed`), or process teardown (`SIGINT`/`SIGTERM`/child exit), clearing timers (`unref()`d) so shutdown never hangs. An allowed `ask_network` request still runs through the resolved-address / DNS-rebinding guard and the destination-port gate (re-checked after approval, closing the ask/port race) and emits `network_allowed` (`source: 'ask-callback'`) only if permitted; denied or timed-out prompts emit `violation` and never `network_allowed`.

---

## 11. Verification & Test Coverage Matrix

| Area | Primary Test Files |
|---|---|
| Schema & validation | `test/config-validation.test.ts`, `test/cli-config-loading.test.ts`, `test/utils/platform.test.ts` |
| Domain, IP, CIDR & per-command rules | `test/sandbox/domain-pattern.test.ts`, `test/sandbox/host-port-policy.test.ts`, `test/sandbox/port-policy.test.ts`, `test/sandbox/proxy-env-vars.test.ts`, `test/sandbox/resolved-address-guard.test.ts`, `test/sandbox/command-network-lists.test.ts`, `test/sandbox/network-disabled.test.ts` |
| Proxies, MITM, TLS & parent proxy | `test/sandbox/http-proxy-*.test.ts`, `test/sandbox/unauthenticated-http-proxy.test.ts`, `test/sandbox/socks-proxy.test.ts`, `test/sandbox/mux-proxy*.test.ts`, `test/sandbox/tls-terminate-*.test.ts`, `test/sandbox/mitm-*.test.ts`, `test/sandbox/parent-proxy*.test.ts`, `test/sandbox/request-filter.test.ts`, `test/sandbox/proxy-hardening.test.ts`, `test/configurable-proxy-ports.test.ts`, `test/sandbox/connect-non-tls.test.ts` |
| Credentials, SigV4 & body substitution | `test/sandbox/credential-deny.test.ts`, `test/sandbox/credential-mask*.test.ts`, `test/sandbox/credential-decode.test.ts`, `test/sandbox/credential-sentinel.test.ts`, `test/sandbox/aws-sigv4-and-body-sub.test.ts` |
| Linux filesystem, `.git`, literal paths, `/dev` & seccomp | `test/sandbox/allow-read.test.ts`, `test/sandbox/write-permissions.test.ts`, `test/sandbox/path-entries-and-git.test.ts`, `test/sandbox/filesystem-disabled.test.ts`, `test/sandbox/glob-expand.test.ts`, `test/sandbox/symlink*.test.ts`, `test/sandbox/dev-bind.test.ts`, `test/sandbox/seccomp-*.test.ts`, `test/sandbox/pid-namespace-isolation.test.ts`, `test/sandbox/hardening-regressions.test.ts`, `test/sandbox/linux-dependency-error.test.ts`, `test/sandbox/linux-bridge-spawn-error.test.ts`, `test/sandbox/sandbox-temp-dir.test.ts`, `test/sandbox/sandbox-env-tmpdir.test.ts` |
| macOS Seatbelt & directives | `test/sandbox/macos-*.test.ts`, `test/sandbox/resolve-capabilities.test.ts` |
| Capabilities & host detection | `test/sandbox/resolve-capabilities.test.ts` |
| Violation store & monitors | `test/sandbox/sandbox-violation-store*.test.ts`, `test/sandbox/linux-violation-monitor.test.ts`, `test/sandbox/network-allowed.test.ts`, `test/sandbox/telemetry.test.ts` |
| CLI, control-fd & sidecar | `test/cli.test.ts`, `test/control-fd.test.ts`, `test/sidecar-events.test.ts`, `test/sidecar-ask.test.ts`, `test/sidecar-shutdown.test.ts` |
| Multi-manager & E2E | `test/sandbox/manager-instances.test.ts`, `test/sandbox/integration.test.ts`, `test/sandbox/wrap-with-sandbox.test.ts`, `test/sandbox/update-config.test.ts` |
