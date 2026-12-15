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

- `network.allowedDomains` — Allowed domain patterns (supports wildcards like `*.example.com`). Empty array = no network access.
- `network.deniedDomains` — Denied domain patterns (checked first; overrides `allowedDomains`).
- `network.allowedPorts` — Destination ports allowed for outbound connections (integers 1–65535). If unset, all ports are allowed; an empty array blocks all ports. Checked before the domain rules: a connection to a port outside the list is denied even for `allowedDomains` hosts. The gate only runs when network filtering is active — without `allowedDomains`, network access is unrestricted and port lists are never consulted. Port rules are session-level: they come from the settings file or `initialize()`/`updateConfig()` — per-call network overrides in library code do not apply port rules.
- `network.deniedPorts` — Destination ports to block (e.g. `[25]` to stop SMTP egress). Only applies when `allowedPorts` is unset; ignored when `allowedPorts` is set (every non-listed port is already denied then). Empty array = deny no ports. Port rules only restrict — they never allow a host that `allowedDomains` would block.

> **External proxies:** pointing `httpProxyPort`/`socksProxyPort` at external proxies skips SRT's own filtering — the external proxy must enforce domain and port policy itself. When both legs are external, nothing is filtered locally.
- `network.allowLocalBinding` — Allow binding to local ports (boolean, default `false`).
- `network.allowUnauthenticatedSocksProxy` — Disable SOCKS5 auth (boolean, default `false`). Needed for Git-over-SSH with macOS `nc`. Domain filtering still applies, though any local process that discovers the port can use the proxy while the sandbox is running.
- `network.strictAllowlist` — Deny hosts not in `allowedDomains` without consulting `SandboxAskCallback` (boolean, default `false`).
- `network.parentProxy` — Upstream HTTP proxy (`{ http?, https?, noProxy? }`) used when SRT runs behind a corporate proxy. Falls back to `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` env vars when unset.
- `network.filterRequest` — *(Library API only)* Per-request async callback `(req: Request) => Promise<RequestDecision>` for plain HTTP and terminated HTTPS. Throwing/rejecting denies with `403`.

### TLS Termination (Experimental)

When `network.tlsTerminate` is configured, HTTPS `CONNECT` requests are terminated in-process so `network.filterRequest` and credential sentinel substitution can inspect/rewrite decrypted requests. The sandboxed process receives a trust bundle combining the MITM CA (or an ephemeral CA) with the host's root certificates.

- `network.tlsTerminate.caCertPath` & `caKeyPath` — Optional PEM CA cert + RSA private key (must be provided together; non-certificate blocks are stripped from `caCertPath` before building the trust bundle). Omit both to generate an ephemeral session CA.
- `network.tlsTerminate.excludeDomains` — Domain patterns to tunnel opaquely without termination (`filterRequest` and credential injection do not apply). Use for **mTLS upstreams** and **certificate-pinning clients**.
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
| `allowUnixSockets: string[]` | Allowlist of socket paths (e.g. `["/var/run/docker.sock"]`) | _Ignored_ (seccomp cannot filter by path) |
| `allowAllUnixSockets: boolean` | Allow all sockets | Disable seccomp socket blocking |

On Linux, blocking uses seccomp filters (`x64`/`arm64` only). If seccomp is unavailable, sockets are unrestricted and a warning is logged.

## Filesystem

Read and write rules use intentionally opposite precedence:

- **Reads (deny-then-allow):** All reads are allowed by default. `allowRead` overrides `denyRead`, letting you block broad trees (e.g. `/home`) and re-allow specific paths (e.g. `.`).
- **Writes (allow-only):** All writes are denied by default. `denyWrite` overrides `allowWrite`, letting you protect sensitive files (e.g. `.env`) inside writable directories. No filenames are automatically write-protected — add sensitive files to `denyWrite` explicitly.

Paths can be absolute, relative to the current working directory, or use `~` for the home directory.

- **macOS:** Supports `.gitignore`-style globs (`*`, `**`, `?`, `[abc]`), e.g. `"allowWrite": ["src/**/*.ts"]`.
- **Linux:** **Does not support glob matching** — use literal paths only (e.g. `"src/"`, `"/home/user/.ssh"`).
- `filesystem.disabled` — Disable all filesystem policy enforcement (`denyRead`/`allowRead`/`allowWrite`/`denyWrite` are ignored). Network and credential-env restrictions still apply.

## Credentials

Declare sensitive files and environment variables under `credentials` (`files` and `envVars`):

- `mode: "deny"` — Block reads (`files`) or unset the variable (`envVars`) inside the sandbox.
- `mode: "mask"` — Replace the secret inside the sandbox with a per-session sentinel; the host proxy substitutes the real secret on outbound HTTP/terminated-HTTPS requests matching `injectHosts` (defaults to `network.allowedDomains`; non-Latin-1 env secrets are kept masked and never injected).
  - For `credentials.files` (Linux only; degrades to `deny` on macOS): optional `extract` (regex with capture group 1), `decode: "jwt"` + `maskClaims`, `maskDuplicates`, and `onExtractNoMatch` (`"warn"` | `"deny"` | `"error"`). Non-UTF-8 files fail closed (`deny`).

## Other Options

- `ignoreViolations` — Map of command patterns to path arrays whose violations should be ignored.
- `enableWeakerNestedSandbox` — Weaker Linux mode for running inside Docker without privileged namespaces (boolean, default `false`).
- `bwrapPath` / `socatPath` — *(Linux)* Absolute paths to `bwrap` and `socat` binaries instead of resolving via `PATH`.
- `seccomp` — *(Linux)* Custom `{ applyPath?, argv0? }` for `apply-seccomp` (supports multicall binaries dispatching on `ARGV0`).
- `enableWeakerNetworkIsolation` — *(macOS)* Allow `com.apple.trustd.agent` and `com.apple.SystemConfiguration.configd` (boolean, default `false`). Needed by Go/Rust tools (`gh`, `gcloud`, `terraform`, `kubectl`, `uv`, `cargo`) for system TLS verification or proxy discovery. **Security warning:** opens a potential exfiltration vector via `trustd` and exposes host network config via `configd`.
- `allowAppleEvents` — *(macOS)* Allow Apple Events and Launch Services `open` requests (boolean, default `false`). **Security warning:** removes code-execution isolation, as sandboxed commands can launch external apps outside the sandbox via `open` without a prompt. Only source from trusted user config, never project-local files.
- `allowProcessSignals` — *(macOS)* Allow signaling processes outside the current sandbox (boolean, default `false`), e.g. stopping a dev server started by an earlier command. **Security warning:** not scoped to sandbox-started processes; can signal any process the user owns. Only source from trusted user config.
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
