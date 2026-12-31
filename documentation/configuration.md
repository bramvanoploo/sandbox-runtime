# Configuration

By default, `srt` loads configuration from `~/.srt-settings.json`. You can pass a custom path with `--settings`:

```bash
srt --settings /path/to/srt-settings.json <command>
```

Unknown keys in any configuration block are rejected (`.strict()` validation) so typos in security rules fail loudly instead of being silently ignored. The one exception: a legacy top-level `windows` block (Windows support was removed) is dropped with a warning rather than rejected, so old config files keep loading.

## Complete Example

```json
{
  "network": {
    "allowedDomains": ["github.com", "*.github.com", "npmjs.org", "*.npmjs.org"],
    "deniedDomains": ["malicious.com"],
    "allowedPorts": [80, 443],
    "allowUnixSockets": ["/var/run/docker.sock"],
    "allowLocalBinding": false
  },
  "filesystem": {
    "denyRead": ["~/.ssh"],
    "allowRead": [],
    "allowWrite": [".", "src/", "test/", "/tmp"],
    "denyWrite": [".env", "config/production.json"]
  },
  "ignoreViolations": {
    "*": ["/usr/bin", "/System"],
    "git push": ["/usr/bin/nc"],
    "npm": ["/private/tmp"]
  },
  "enableWeakerNestedSandbox": false,
  "enableWeakerNetworkIsolation": false,
  "allowAppleEvents": false
}
```

## Network

Network access uses an **allow-only** model — all outbound connections are denied by default.

- `network.disabled` — Disable outbound network isolation entirely (boolean, default `false`): no local proxies or Linux `socat` bridges start, TCP/UDP connect directly, Linux omits `--unshare-net` and proxy env vars, and macOS Seatbelt emits `(allow network*)`. Domain/port rules and `parentProxy` are still validated but ignored at runtime; filesystem, device, credential `deny`, capability, and Unix-socket restrictions still apply. Cannot be combined with `tlsTerminate`, `mitmProxy`, `filterRequest`, `httpProxyPort`, `socksProxyPort`, or masked credentials (`mode: 'mask'`).
- `network.allowedDomains` — Allowed host/domain rules. Supports exact domains (`"github.com"`), subdomain wildcards (`"*.github.com"`), `"localhost"`, IPv4 (`"127.0.0.1"`), IPv6 (`"::1"`, `"[::1]"`), and paired `host:port` rules (`"api.openai.com:443"`, `"*.anthropic.com:443"`, `"127.0.0.1:11434"`, `"[::1]:8080"`). Empty array = no network access. Explicitly allowed loopback or private/link-local targets are automatically stripped from the sandbox's `NO_PROXY`/`no_proxy` environment variables so HTTP clients route them through the proxy. On Linux, host loopback listeners are relayed into the sandbox's network namespace on the same port (TCP only — UDP loopback services do not get macOS parity, since a datagram relay cannot preserve message boundaries reliably).
- `network.deniedDomains` — Denied host/domain rules (checked first; overrides `allowedDomains`). Supports the same syntax plus `"*"` and `"*:port"`.
- `network.deniedDomainReasons` — Optional `Record<string, string>` mapping denied domain/rule patterns to human-readable denial reasons surfaced in 403 responses and violation logs.
- `network.deniedResolvedAddresses` — Additional IP addresses or CIDR ranges (e.g. `["10.0.0.0/8", "fc00::/7"]`) that allow-listed hostnames may not resolve to. Loopback, unspecified, link-local, multicast, broadcast, cloud metadata, and local interface addresses are always guarded against DNS rebinding unless explicitly allow-listed as IP literals (`.localhost` names remain allowed to resolve to loopback). Cannot be combined with `network.parentProxy` (including a parent proxy derived from the `HTTP_PROXY`/`HTTPS_PROXY` environment) — the parent proxy resolves destinations itself, so the resolved-address guard cannot be enforced on parent-routed traffic; `initialize()`/`updateConfig()` throw when both are set (both are ignored when `network.disabled: true`).
- `network.allowedPorts` — Destination ports allowed for outbound connections (integers 1–65535). If unset, all ports are allowed; an empty array blocks all ports. Checked before the domain rules: a connection to a port outside the list is denied even for `allowedDomains` hosts. The gate only runs when network filtering is active — without `allowedDomains`, network access is unrestricted and port lists are never consulted. Port rules are session-level: they come from the settings file or `initialize()`/`updateConfig()` — per-call network overrides in library code do not apply port rules.
- `network.deniedPorts` — Destination ports to block (e.g. `[25]` to stop SMTP egress). Only applies when `allowedPorts` is unset; ignored when `allowedPorts` is set (every non-listed port is already denied then). Empty array = deny no ports. Port rules only restrict — they never allow a host that `allowedDomains` would block.

> **External proxies:** pointing `httpProxyPort`/`socksProxyPort` at external proxies skips SRT's own filtering — the external proxy must enforce domain and port policy itself. When both legs are external, nothing is filtered locally.
- `network.allowLocalBinding` — Allow binding to local ports (boolean, default `false`).
- `network.allowMachLookup` — *(macOS)* Additional XPC/Mach service names to allow looking up. Supports an optional single trailing `"*"` wildcard (e.g. `"com.example.*"`).
- `network.allowUnauthenticatedSocksProxy` — Disable SOCKS5 auth (boolean, default `false`). Needed for Git-over-SSH with macOS `nc`. Domain filtering still applies, though any local process that discovers the port can use the proxy while the sandbox is running.
- `network.allowUnauthenticatedHttpProxy` — Disable HTTP proxy auth (boolean, default `false`). Needed for clients that cannot send `Proxy-Authorization`, such as Chromium with `--proxy-server` (it ignores `HTTP_PROXY` user:pass credentials and rejects credentials inside `--proxy-server`). Domain/port filtering still applies, though any local process that discovers the port can use the proxy while the sandbox is running.
- `network.strictAllowlist` — Deny hosts not in `allowedDomains` without consulting per-command allowlists or `SandboxAskCallback` (boolean, default `false`).
- `network.mitmProxy` — Optional upstream MITM proxy configuration (`{ socketPath, domains }`), mutually exclusive with `network.tlsTerminate`. Routes matching domains over a Unix socket while SRT enforces allow/deny domain and port filtering.
- `network.httpProxyPort` / `network.socksProxyPort` — External proxy ports to use instead of starting local HTTP/SOCKS5 proxies.
- `network.parentProxy` — Upstream HTTP proxy (`{ http?, https?, noProxy? }`) used when SRT runs behind a corporate proxy. Falls back to `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` env vars when unset. Incompatible with `network.deniedResolvedAddresses` (`initialize()`/`updateConfig()` throw — see above).
- `network.filterRequest` — *(Library API only)* Per-request async callback `(req: Request) => Promise<RequestDecision>` for plain HTTP and terminated HTTPS. Supports `setHeaders`, `removeHeaders`, `onResponse`, custom `status`/`mark`, and refuses `TRACE`/`TRACK` with `405`. Throwing/rejecting denies with `403`.
- `network.allowPlaintextHeaderSet` — Allow `filterRequest` allow decisions to attach `setHeaders` on plain-HTTP requests (boolean, default `false`; refuses with `403` on cleartext HTTP otherwise).
- `network.stripResponseHeaders` — Response header names to strip (folded `-`/`_`/`.` matching) from forwarded HTTP/HTTPS responses before returning them to the sandboxed client.
- `network.refuseOpaqueTunnels` — Refuse opaque (non-TLS-terminated) `CONNECT` tunnels and SOCKS5 connections with `403` (boolean, default `false`).
- `network.requireHostMatch` — Enforce that each forwarded HTTP/HTTPS request `Host` header (and TLS SNI on terminated connections, when the client sends one) matches the allowed destination host and port (boolean, default `false`).
- `network.ambiguousRequestTarget` — How to handle ambiguous HTTP request-targets containing dot segments, leading duplicate slashes, or backslashes: `"refuse"` (400), `"asSpelled"`, or `"normalize"`.

### TLS Termination (Experimental)

When `network.tlsTerminate` is configured, HTTPS `CONNECT` requests are terminated in-process so `network.filterRequest` and credential sentinel substitution can inspect/rewrite decrypted requests. The sandboxed process receives a trust bundle combining the MITM CA (or an ephemeral CA) with the host's root certificates.

- `network.tlsTerminate.caCertPath` & `caKeyPath` — Optional PEM CA cert + RSA private key (must be provided together; non-certificate blocks are stripped from `caCertPath` before building the trust bundle). Omit both to generate an ephemeral session CA.
- `network.tlsTerminate.excludeDomains` — Domain patterns to tunnel opaquely without termination (`filterRequest` and credential injection do not apply). Use for **mTLS upstreams** and **certificate-pinning clients**.
- `network.tlsTerminate.maxTunnels` — Maximum concurrent TLS-terminated `CONNECT` tunnels (integer `>= 1`, default `256`; excess connections receive `503`).
- `network.tlsTerminate.handshakeTimeoutMs` — Timeout in milliseconds for client and upstream TLS handshakes (integer `>= 100`, default `30000`).
- WebSocket upgrades are **not supported** under termination — the proxy answers them with `426 Upgrade Required`. Add such domains to `excludeDomains` to tunnel them opaquely.
- `network.tlsTerminate.extraCaCertPaths` — Paths to PEM CA files appended to the trust bundle (only `CERTIFICATE` blocks are copied; missing or unreadable files are skipped). Needed for site-local roots on excluded hosts because trust env vars (`SSL_CERT_FILE`, `GIT_SSL_CAINFO`, etc.) replace each tool's default trust config.

```json
{
  "network": {
    "allowedDomains": ["*.example.com", "internal-mtls.example.net"],
    "deniedDomains": [],
    "tlsTerminate": {
      "excludeDomains": ["internal-mtls.example.net"],
      "extraCaCertPaths": ["/etc/internal-mtls-roots.pem"]
    }
  }
}
```

### Unix Sockets

Unix sockets are **blocked by default** on macOS and Linux:

| Setting | macOS | Linux |
| --- | --- | --- |
| `allowUnixSockets: string[]` | Allowlist of socket paths (e.g. `["/var/run/docker.sock"]`) | Not used for seccomp filtering (seccomp cannot match paths); on Linux the listed paths exempt the sensitive-socket guardrail's `denyRead` additions |
| `allowAllUnixSockets: boolean` | Allow all sockets | Lift `AF_UNIX` seccomp blocking (`AF_VSOCK` and `io_uring_*` stay blocked; monitoring unaffected) |

On Linux, blocking uses seccomp filters (`x64`/`arm64` only). If the `apply-seccomp` binary is unavailable, initialization fails closed rather than running with unrestricted Unix sockets — build it with `npm run build:seccomp`, install the published package (which bundles it), or explicitly opt out with `enableWeakerNestedSandbox: true` (warning only). `allowAllUnixSockets: true` is not an opt-out here: it only selects the vsock-only filter when the binary is present; without the binary there is no filtering at all.

## Filesystem

Read and write rules use intentionally opposite precedence:

- **Reads (deny-then-allow):** All reads are allowed by default. `allowRead` overrides `denyRead`, letting you block broad trees (e.g. `/home`) and re-allow specific paths (e.g. `.`).
- **Writes (allow-only):** All writes are denied by default. `denyWrite` overrides `allowWrite`, letting you protect sensitive files (e.g. `.env`) inside writable directories. Built-in mandatory write protections always guard `.git/hooks` (and `.git/config` unless `filesystem.allowGitConfig: true`) in the working directory and nested repositories (up to `mandatoryDenySearchDepth`, default `3` on Linux).

Paths can be absolute, relative to the current working directory, or use `~` for the home directory. Any entry in `denyRead`, `allowRead`, `allowWrite`, or `denyWrite` may also be marked literal with `{ "path": "/path/with/[brackets]", "literal": true }` so glob metacharacters (`*`, `?`, `[`, `]`) are never expanded.

- **macOS:** Supports `.gitignore`-style globs (`*`, `**`, `?`, `[abc]`), e.g. `"allowWrite": ["src/**/*.ts"]`.
- **Linux:** Read rules (`denyRead`, `allowRead`) expand globs to matching host paths at wrap time; trailing `/**` works as a directory subpath across read/write rules, while other glob patterns in `allowWrite` and `denyWrite` are skipped (and reported by `getLinuxGlobPatternWarnings()`). Marked `{ path, literal: true }` entries are treated as concrete paths and never trigger glob warnings.
- `filesystem.disabled` — Disable all filesystem policy enforcement (`denyRead`/`allowRead`/`allowWrite`/`denyWrite` and built-in `.git` mandatory write protections are ignored). Network and credential-env restrictions still apply. `allowDevices` still applies on Linux.
- `filesystem.allowGitConfig` — Allow writes to `.git/config` files (boolean, default `false`), enabling git remote/config updates while keeping `.git/hooks` protected.
- `filesystem.allowDevices` — *(Linux only; ignored on macOS)* Explicit `/dev/...` device paths or single-level globs (e.g. `["/dev/dri", "/dev/video*"]`) to expose via `bwrap --dev-bind`. Rejects `/dev`, `/dev/*`, `/dev/**`, nested or multi-level globs (e.g. `/dev/*/*`, `/dev/dri/**`), and `..` traversal; missing devices or unmatched globs are skipped cleanly.

## Capabilities

The optional `capabilities` block provides platform-agnostic hardware, display, audio, and terminal toggles (all default to `false`):

```json
{
  "capabilities": {
    "display": true,
    "gpu": false,
    "audioPlayback": true,
    "audioCapture": false,
    "videoCapture": false,
    "desktopPortals": false,
    "clipboard": false,
    "pty": true
  }
}
```

- `display` — GUI display output: on Linux/WSL2, detects Wayland/X11/XWayland sockets (including `/mnt/wslg`), `$XAUTHORITY` (read-only), and GPU nodes (`/dev/dri`, `/dev/kfd`, `/dev/dxg`, `/dev/nvidia*`); on macOS, grants WindowServer/rendering Mach lookups and GPU IOKit access (clipboard remains gated separately by `clipboard`).
- `gpu` — Hardware GPU acceleration without full display access.
- `audioPlayback` / `audioCapture` — Audio output and microphone input. On macOS, `audioCapture` is gated independently via `(allow device-microphone)`. On Linux, PipeWire and PulseAudio share a single Unix socket for playback and capture, so enabling `audioPlayback` without `audioCapture` emits a `linux-audio-capture-not-separable` warning.
- `videoCapture` — Webcam / camera access (`/dev/video*` on Linux; `(allow device-camera)` on macOS).
- `desktopPortals` — *(Linux)* Session D-Bus socket access for desktop portals (emits a `linux-dbus-broad-ipc` warning, or `missing-dbus-session` when no session bus socket exists).
- `clipboard` — Clipboard access (implied by `display` on Linux; `com.apple.pasteboard.1` on macOS).
- `pty` — Interactive pseudo-terminal (PTY) operations for TUI and CLI apps.

> **Linux sensitive-socket guardrail:** Whenever the seccomp `AF_UNIX` block is lifted on Linux — by a desktop capability (`display`, audio, or `desktopPortals`) or by you setting `network.allowAllUnixSockets` directly — `resolveCapabilities()` automatically adds sensitive host sockets (`/var/run/docker.sock`, `/run/docker.sock`, `/run/dbus/system_bus_socket`, `$SSH_AUTH_SOCK`, plus `/run/WSL` and `$WSL_INTEROP` on WSL2) to `filesystem.denyRead` unless you explicitly allow them. When elevated by a capability, it masks `$XDG_RUNTIME_DIR` on `tmpfs` (exposing only active capability sockets and your allowed paths), masks `/tmp/.X11-unix` when `display` is off, and falls back to per-path denies (`$XDG_RUNTIME_DIR/systemd`, `bus` when `desktopPortals` is off, `keyring`, `gnupg`, `podman/podman.sock`) on direct `allowAllUnixSockets` or when `$XDG_RUNTIME_DIR` is explicitly allowed. Because this guardrail operates through `filesystem.denyRead`, it does not apply when `filesystem.disabled: true`.

## Credentials

Declare sensitive files and environment variables under `credentials` (`files` and `envVars`):

- `mode: "deny"` — Block reads (`files`) or unset the variable (`envVars`) inside the sandbox.
- `mode: "mask"` — Replace the secret inside the sandbox with a per-session sentinel; the host proxy substitutes the real secret in both forwarded request headers and streaming request bodies (uncompressed) on outbound requests matching `injectHosts` (defaults to `network.allowedDomains`; non-Latin-1 env secrets are kept masked and never injected into headers). Masked credentials require `network.tlsTerminate` unless `credentials.allowPlaintextInject: true` is explicitly set (not recommended outside trusted test fixtures). Distinct sentinels are capped at 8,192 per session — registering more throws.
  - Supported on both `credentials.files` (Linux only; degrades to `deny` on macOS) and `credentials.envVars`: `extract` (regex with capture group 1), `decode: "jwt"` + `maskClaims`, and `onExtractNoMatch` (`"warn"` | `"deny"` | `"error"`).
  - `maskDuplicates` applies to `credentials.files` (and non-UTF-8 files fail closed with `deny`); on `credentials.envVars`, `decode: "jwt"` and `maskClaims` fail open with a stderr warning if verification or claim matching finds nothing.
  - **AWS SigV4 re-signing (`credentials.awsPairs`, `credentials.sigv4`):** Conventional `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` / `AWS_SESSION_TOKEN` env vars masked whole-value are auto-detected (or grouped explicitly via `credentials.awsPairs`), and the TLS-terminating proxy re-signs `AWS4-HMAC-SHA256` requests using the real secret and session token. Unsupported SigV4 shapes (`streaming`, `presigned`, `sigv4a`) default to `"deny"` and can be set to `"passthrough"` under `credentials.sigv4`. Re-signing and those policies run only on the TLS-terminated path: with `credentials.allowPlaintextInject: true`, plain-HTTP requests get sentinel substitution but no re-signing, so their SigV4 requests fail upstream.

## Other Options

- `git.safeDirectories` — Directories marked as Git `safe.directory` inside the sandbox via `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_<n>` / `GIT_CONFIG_VALUE_<n>` (preserving existing `GIT_CONFIG_*` env vars).
- `mandatoryDenySearchDepth` — *(Linux)* Maximum directory depth below `cwd` to scan for nested `.git` directories (integer `0–10`, default `3`).

- `ignoreViolations` — Map of command patterns to path arrays whose violations should be ignored.
- `telemetry.filesystem` — Emit `kind: "filesystem"` violation events (boolean, default `true`). When `false`, filesystem violation events are suppressed on both Linux (the seccomp file observer is not started and no observe socket is bound) and macOS (`file-*` Seatbelt log events are dropped); network and non-filesystem/session telemetry remain active. Fixed at `initialize()` (changing it via `updateConfig()` throws, and per-call `customConfig.telemetry` in `wrapWithSandbox()` is ignored).
- `enableWeakerNestedSandbox` — Weaker Linux mode for running inside Docker without privileged namespaces (boolean, default `false`).
- `bwrapPath` / `socatPath` — *(Linux)* Absolute paths to `bwrap` and `socat` binaries instead of resolving via `PATH`. Explicit overrides fail closed in `checkDependencies()` when missing or non-executable rather than falling back to `PATH`.
- `seccomp` — *(Linux)* Custom `{ applyPath?, argv0? }` for `apply-seccomp` (supports multicall binaries dispatching on `ARGV0`). When `applyPath` is set without `argv0`, `checkDependencies()` fails closed if the binary is missing or non-executable rather than falling back to bundled binaries.
- `enableWeakerNetworkIsolation` — *(macOS)* Allow `com.apple.trustd.agent` and `com.apple.SystemConfiguration.configd` (boolean, default `false`). Needed by Go/Rust tools (`gh`, `gcloud`, `terraform`, `kubectl`, `uv`, `cargo`) for system TLS verification or proxy discovery. **Security warning:** opens a potential exfiltration vector via `trustd` and exposes host network config via `configd`.
- `allowAppleEvents` — *(macOS)* Allow Apple Events and Launch Services `open` requests (boolean, default `false`). **Security warning:** removes code-execution isolation, as sandboxed commands can launch external apps outside the sandbox via `open` without a prompt, and can script running apps subject to TCC consent. Only source from trusted user config, never project-local files.
- `allowProcessSignals` — *(macOS)* Allow signaling processes outside the current sandbox (boolean, default `false`), e.g. stopping a dev server started by an earlier command. **Security warning:** not scoped to sandbox-started processes; can signal any process the user owns. Only source from trusted user config.
- `allowPty` — *(macOS)* Allow pseudo-terminal (PTY) operations (boolean, default `false`; also enabled by `capabilities.pty`).
- `allowBrowserProcess` — *(macOS)* Grant Mach IPC, process-info, IOKit, and shared-memory permissions needed by Chromium-based browsers (e.g. `agent-browser`) (boolean, default `false`). **Security warning:** significantly widens the Mach IPC and process-inspection surface.

## Common Recipes

**Allow GitHub access:**

```json
{
  "network": {
    "allowedDomains": ["github.com", "*.github.com", "lfs.github.com", "api.github.com"],
    "deniedDomains": []
  },
  "filesystem": {
    "denyRead": [],
    "allowWrite": ["."],
    "denyWrite": []
  }
}
```

On macOS, Git-over-SSH also requires `"allowUnauthenticatedSocksProxy": true` because built-in `nc` cannot send SOCKS5 credentials.

**Workspace-only reads and writes:**

```json
{
  "network": {
    "allowedDomains": [],
    "deniedDomains": []
  },
  "filesystem": {
    "denyRead": ["/Users"],
    "allowRead": ["."],
    "allowWrite": ["."],
    "denyWrite": [".env"]
  }
}
```

*(Use `"/home"` instead of `"/Users"` on Linux. System paths like `/usr` and `/lib` remain readable.)*
