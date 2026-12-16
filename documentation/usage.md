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

# Check CLI version (from package.json)
srt --version

# Print host environment & dependency diagnostics as JSON and exit
srt --check-env --settings /path/to/srt-settings.json
```

- **Settings loading:** Explicit `--settings <path>` or an invalid `~/.srt-settings.json` fails closed with exit code `1`. If default `~/.srt-settings.json` does not exist, `srt` uses a default deny-all network and read-all/write-none filesystem config.
- **`--check-env`:** Emits `{ version, dependencies, hostEnvironment, resolvedCapabilities? }` (`resolvedCapabilities` is included when any capability is enabled and carries `warnings` and `envPassthrough`).
- **`--events-fd <fd>`:** Enables OS violation monitoring and streams newline-delimited JSON events (`ready`, `violation`, `config_updated`, `config_error`, and `exit`), flushing cleanly on exit while forwarding `SIGINT`/`SIGTERM` to the child process.
- **`--control-fd <fd>` / `--events-fd <fd>`:** descriptors must be `>= 3` (reserved stdio `0-2` are rejected at startup); control updates are capped at 1 MiB per line — an oversized line emits `config_error` and the reader resyncs at the next newline.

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

**Dynamic updates:** `updateConfig(newConfig)` hot-swaps `network.allowedDomains`/`deniedDomains`, port rules, `network.parentProxy`, `tlsTerminate` request/response hardening (even on open keep-alive tunnels), and `credentials` `injectHosts`/AWS pairs for already-running sandboxed children — the proxies read config per request, so no rebind is needed. Proxy topology (`network.httpProxyPort`/`socksProxyPort`), `network.tlsTerminate` enable/disable or CA paths, `network.allowUnauthenticatedSocksProxy`, and `mitmProxy` (while `tlsTerminate` CA is active) are fixed at `initialize()`: changing them throws — call `reset()` + `initialize()` to apply a new topology.

### Key Exports

- **Managers & tracking:** `SandboxManager`, `createSandboxManager`, `SandboxInitializeConflictError`, `ISandboxManager` (including `registerCommandNetworkLists` / `unregisterCommandNetworkLists`, `askCallbackDenyReason: true`, `getAwsPairRegistry`), `WrapWithSandboxOptions`, `SandboxViolationStore` (including `.onViolation()` for live event streaming), `sanitizeDenialReason`, `MAX_DENIAL_REASON_LENGTH`, `SandboxViolationEvent`, `SandboxViolationKind`, `NetworkDenialReason`
- **Config types & schemas:** `SandboxRuntimeConfig`, `NetworkConfig`, `FilesystemConfig`, `FilesystemPathEntry`, `GitConfig`, `CapabilitiesConfig`, `CredentialsConfig`, `CredentialFileConfig`, `CredentialEnvVarConfig`, `AwsPairConfig`, `Sigv4Config`, `CredentialMode`, `IgnoreViolationsConfig` (and corresponding `*Schema` Zod validators)
- **Capabilities & host detection:** `detectHostEnvironment`, `resolveCapabilities`, `HostEnvironmentInfo`, `LinuxHostEnvironment`, `ResolvedCapabilities`, `CapabilityResolutionWarning`, `CapabilityWarningCode`, `MacOSDeviceFlags`
- **Network rule parsing & resolved-address guard:** `parseNetworkPattern`, `matchesNetworkRule`, `ParsedNetworkPattern`, `ResolvedAddressDeniedError`, `isResolvedAddressDenied`
- **Restriction, dependency & platform types/helpers:** `SandboxAskCallback`, `SandboxAskDecision`, `FsReadRestrictionConfig`, `FsWriteRestrictionConfig`, `CredentialRestrictionConfig`, `NetworkRestrictionConfig`, `NetworkHostPattern`, `FilterRequestCallback`, `RequestDecision`, `MutateForwardedHeaders`, `AmbiguousRequestTargetMode`, `SandboxDependencyCheck`, `getDefaultWritePaths`, `writeRootsOf`, `getWslVersion`, `Platform`

See [`src/index.ts`](../src/index.ts) for the full export list.

## Tips & Troubleshooting

- **Jest:** Run `srt "jest --no-watchman"` — Watchman accesses files outside sandbox boundaries and triggers permission errors.
- **zsh exit status (Linux):** Since the release after `v0.0.77`, network-restricted wraps preserve the wrapped command's exit status when `binShell` is `zsh` (earlier versions could report `0` on failure). `bash` and `dash` were unaffected.
- **Linux `USER_NOTIF` & `allowAllUnixSockets`:** Because Linux filesystem violation monitoring runs inside `apply-seccomp`, `kind: 'filesystem'` violations are not emitted when `network.allowAllUnixSockets: true` (including when elevated by Linux `display`, PipeWire/PulseAudio, or `desktopPortals` capabilities); network proxy violations remain active.
- **`zod` v4 in the same dependency tree:** The package depends on `zod` `^3.25.0` and imports `zod/v3`, keeping v3 compatibility when a host project resolves `zod` v4.
