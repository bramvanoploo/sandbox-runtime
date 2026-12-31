# Usage & API

## CLI

Wrap any command with `srt`:

```bash
# Run a command in the sandbox
srt echo "hello world"

# Enable debug logging
srt --debug curl https://example.com

# Use a custom settings file
srt --settings /path/to/srt-settings.json npm install

# Run a shell command string directly
srt -c "echo hello && pwd"

# Stream live JSON config updates over a control file descriptor
srt --control-fd 3 3<updates.jsonl my-agent

# Stream structured NDJSON lifecycle & violation events over an events fd
srt --events-fd 4 4>events.jsonl my-agent

# Interactive network prompts: blocked requests wait for allow/deny over the control fd
srt --events-fd 3 --control-fd 4 --ask-network my-agent

# Check CLI version (from package.json)
srt --version

# Print host environment & dependency diagnostics as JSON and exit
srt --check-env --settings /path/to/srt-settings.json
```

- **Settings loading:** Explicit `--settings <path>` or an invalid `~/.srt-settings.json` fails closed with exit code `1`. If default `~/.srt-settings.json` does not exist, `srt` uses a default deny-all network and read-all/write-none filesystem config.
- **Exit codes:** `srt` exits with the child's exit code. It exits `0` for a signal death only when the child died from the exact signal the parent forwarded after its own `SIGINT`/`SIGTERM` (graceful shutdown, including the `SIGKILL` force-kill escalation); a child that dies by signal on its own, or by a different signal after a forwarded one, exits `130` (SIGINT), `143` (SIGTERM), or `1` (other signals).
- **`--check-env`:** Emits `{ version, dependencies, hostEnvironment, resolvedCapabilities? }` (`resolvedCapabilities` is included when any capability is enabled and carries `warnings` and `envPassthrough`).
- **`--events-fd <fd>`:** Enables OS violation monitoring and streams newline-delimited JSON events (`ready`, `violation`, `config_updated`, `config_error`, and `exit`), flushing cleanly on exit while forwarding `SIGINT`/`SIGTERM` to the child process. If the child survives 3 s after either signal, the sidecar escalates to `SIGKILL`, emits a terminal `exit` event (`code: null`, `signal: 'SIGKILL'`), and exits `0`.
- **`--control-fd <fd>` / `--events-fd <fd>`:** descriptors must be `>= 3` (reserved stdio `0-2` are rejected at startup); control updates are capped at 1 MiB per line — an oversized line emits `config_error` and the reader resyncs at the next newline.
- **`--ask-network`:** Host-interactive mode. Each request not covered by `allowedDomains` emits an `ask_network` event and blocks until the host writes an `ask_response` (`{ type: "ask_response", requestId, allow, reason? }`) on the control fd; `allow: false` denies with `reason` as the violation line. Requires both `--events-fd` and `--control-fd` (fails closed at startup if either is missing). Pending prompts fail closed with `ask-channel-closed` on control-fd EOF or process signals.
- **`--ask-timeout-ms <ms>`:** Per-prompt timeout for `--ask-network` (default `30000`, range `1000`–`300000`); on expiry the prompt fails closed with an `ask-timeout` violation.

Flags appearing after the command name (e.g. `srt node -v`) are passed through to the child command rather than parsed by `srt`.

### Example: Sandboxing Local MCP Servers

Wrap a local MCP server command in `.mcp.json` with `srt`:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "srt",
      "args": ["npx", "-y", "@modelcontextprotocol/server-filesystem"]
    }
  }
}
```

Configure restrictions in `~/.srt-settings.json` (for example, denying writes to `~/sensitive-folder`), and any blocked write returns `EPERM`.

## Library API

### Process-Wide Singleton

```typescript
import {
  SandboxManager,
  type SandboxRuntimeConfig,
} from '@bramvanoploo/sandbox-runtime'
import { spawn } from 'child_process'

const config: SandboxRuntimeConfig = {
  network: {
    allowedDomains: ['example.com', 'api.github.com'],
    deniedDomains: [],
  },
  filesystem: {
    denyRead: ['~/.ssh'],
    allowWrite: ['.', '/tmp'],
    denyWrite: ['.env'],
  },
}

await SandboxManager.initialize(config)
const sandboxedCommand = await SandboxManager.wrapWithSandbox(
  'curl https://example.com',
)

const child = spawn(sandboxedCommand, { shell: true, stdio: 'inherit' })
child.on('exit', async code => {
  console.log(`Command exited with code ${code}`)
  await SandboxManager.reset()
})
```

### Independent Sessions (macOS / Linux)

When multiple agents or sessions run in the same process, create one manager per session:

```typescript
import { createSandboxManager } from '@bramvanoploo/sandbox-runtime'

const sandbox = createSandboxManager()
await sandbox.initialize(config)

const command = await sandbox.wrapWithSandbox('curl https://example.com')
// Execute command, then call sandbox.cleanupAfterCommand() when it finishes.

// At session shutdown, after stopping its commands:
await sandbox.reset()
```

Each instance owns its proxy ports, credentials, permissions, and violation store, so updating or resetting one instance does not affect another. Do not share an instance across independent sessions.

**Dynamic updates:** `updateConfig(newConfig)` hot-swaps `network.allowedDomains`/`deniedDomains`, port rules, `network.parentProxy`, `tlsTerminate` request/response hardening (even on open keep-alive tunnels), and `credentials` `injectHosts`/AWS pairs for already-running sandboxed children — the proxies read config per request, so no rebind is needed. Proxy topology (`network.httpProxyPort`/`socksProxyPort`), `network.tlsTerminate` enable/disable or CA paths, `network.allowUnauthenticatedSocksProxy`/`network.allowUnauthenticatedHttpProxy`, and `mitmProxy` (while `tlsTerminate` CA is active) are fixed at `initialize()`: changing them throws — call `reset()` + `initialize()` to apply a new topology. `network.disabled` and `telemetry.filesystem` also cannot change after `initialize()`.

**Allowed-network telemetry:** `onNetworkAllowed(callback)` subscribes to live `network_allowed` events (`NetworkAllowedEvent`: `host`, `port`, `timestamp`, `source` — `'allowlist' | 'command-allowlist' | 'ask-callback'`, optional `rule` and `command`) emitted only after a request clears both the host/port filter and the resolved-address guard, so DNS-rebinding-blocked hosts never emit one. Returns an unsubscribe function; listeners are isolated from each other and cleared on `reset()`.

### Key Exports

- **Managers & tracking:** `SandboxManager`, `createSandboxManager`, `SandboxInitializeConflictError`, `ISandboxManager` (including `registerCommandNetworkLists` / `unregisterCommandNetworkLists`, `askCallbackDenyReason: true`, `getAwsPairRegistry`, `onNetworkAllowed`), `WrapWithSandboxOptions`, `NetworkAllowedSource`, `NetworkAllowedEvent`, `NetworkAllowedCallback`, `SandboxViolationStore` (including `.onViolation()` for live event streaming), `sanitizeDenialReason`, `MAX_DENIAL_REASON_LENGTH`, `SandboxViolationEvent`, `SandboxViolationKind`, `NetworkDenialReason`
- **Config types & schemas:** `SandboxRuntimeConfig`, `NetworkConfig`, `FilesystemConfig`, `FilesystemPathEntry`, `GitConfig`, `CapabilitiesConfig`, `CredentialsConfig`, `CredentialFileConfig`, `CredentialEnvVarConfig`, `AwsPairConfig`, `Sigv4Config`, `CredentialMode`, `IgnoreViolationsConfig`, `TelemetryConfig` (and corresponding `*Schema` Zod validators)
- **Capabilities & host detection:** `detectHostEnvironment`, `resolveCapabilities`, `HostEnvironmentInfo`, `LinuxHostEnvironment`, `ResolvedCapabilities`, `CapabilityResolutionWarning`, `CapabilityWarningCode`, `MacOSDeviceFlags`
- **Network rule parsing & resolved-address guard:** `parseNetworkPattern`, `matchesNetworkRule`, `ParsedNetworkPattern`, `ResolvedAddressDeniedError`, `isResolvedAddressDenied`
- **Restriction, dependency & platform types/helpers:** `SandboxAskCallback`, `SandboxAskDecision`, `FsReadRestrictionConfig`, `FsWriteRestrictionConfig`, `CredentialRestrictionConfig`, `NetworkRestrictionConfig`, `NetworkHostPattern`, `FilterRequestCallback`, `RequestDecision`, `MutateForwardedHeaders`, `AmbiguousRequestTargetMode`, `SandboxDependencyCheck`, `getDefaultWritePaths`, `writeRootsOf`, `getWslVersion`, `Platform`

See [`src/index.ts`](../src/index.ts) for the full export list.

## Tips & Troubleshooting

- **Jest:** Run `srt "jest --no-watchman"` — Watchman accesses files outside sandbox boundaries and triggers permission errors.
- **zsh exit status (Linux):** Since the release after `v0.0.77`, network-restricted wraps preserve the wrapped command's exit status when `binShell` is `zsh` (earlier versions could report `0` on failure). `bash` and `dash` were unaffected.
- **Linux `USER_NOTIF` & `allowAllUnixSockets`:** `allowAllUnixSockets: true` (including when elevated by Linux `display`, PipeWire/PulseAudio, or `desktopPortals` capabilities) only swaps Linux seccomp to the vsock-only BPF filter — `AF_UNIX` is lifted, `AF_VSOCK` and `io_uring_*` stay blocked, and `kind: 'filesystem'` violation monitoring stays active alongside network proxy violations unless `telemetry.filesystem: false` is set.
- **`zod` v4 in the same dependency tree:** The package depends on `zod` `^3.25.0` and imports `zod/v3`, keeping v3 compatibility when a host project resolves `zod` v4.
