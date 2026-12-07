# Configuration

By default, `srt` loads configuration from `~/.srt-settings.json`. You can pass a custom path with `--settings`:

```bash
srt --settings /path/to/srt-settings.json <command>
```

Unknown keys in any configuration block are rejected (`.strict()` validation) so typos in security rules fail loudly instead of being silently ignored.

## Complete Example

```json
{
  "network": {
    "allowedDomains": ["github.com", "*.github.com", "npmjs.org", "*.npmjs.org"],
    "deniedDomains": ["malicious.com"],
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
- `network.allowLocalBinding` — Allow binding to local ports (boolean, default `false`).
- `network.allowUnauthenticatedSocksProxy` — Disable SOCKS5 auth (boolean, default `false`). Needed for Git-over-SSH with macOS `nc`. Domain filtering still applies, though any local process that discovers the port can use the proxy while the sandbox is running.

### TLS Termination (Experimental)

When `network.tlsTerminate` is configured, HTTPS `CONNECT` requests are terminated in-process so `network.filterRequest` can inspect and filter decrypted requests. The sandboxed process receives a trust bundle combining the MITM CA (or an ephemeral CA) with the host's root certificates.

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

## Other Options

- `ignoreViolations` — Map of command patterns to path arrays whose violations should be ignored.
- `enableWeakerNestedSandbox` — Weaker Linux mode for running inside Docker without privileged namespaces (boolean, default `false`).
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
