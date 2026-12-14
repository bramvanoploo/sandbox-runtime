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
```

Flags appearing after the command name (e.g. `srt node -v`) are passed through to the child command rather than parsed by `srt`. On Windows, `srt windows-install` and `srt windows-uninstall` manage the machine-wide setup.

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

Each instance owns its proxy ports, credentials, permissions, and violation store, so updating or resetting one instance does not affect another. Do not share an instance across independent sessions. On Windows, `createSandboxManager()` rejects initialization because filesystem ACL ownership is process-wide — use `SandboxManager` instead.

**Dynamic updates:** `updateConfig(newConfig)` hot-swaps `network.allowedDomains`/`deniedDomains`, port rules, `network.parentProxy`, and `credentials` `injectHosts` for already-running sandboxed children — the proxies read config per request, so no rebind is needed. Proxy topology (`network.httpProxyPort`/`socksProxyPort`) and `mitmProxy` (while `tlsTerminate` CA is active) are fixed at `initialize()`: changing them throws — call `reset()` + `initialize()` to apply a new topology.

### Key Exports

- **Managers & tracking:** `SandboxManager`, `createSandboxManager`, `SandboxViolationStore`
- **Config types & schemas:** `SandboxRuntimeConfig`, `NetworkConfig`, `FilesystemConfig`, `CredentialsConfig`, `IgnoreViolationsConfig`, `WindowsConfig` (and corresponding `*Schema` Zod validators)
- **Restriction & filter types:** `SandboxAskCallback`, `FsReadRestrictionConfig`, `FsWriteRestrictionConfig`, `NetworkRestrictionConfig`, `FilterRequestCallback`, `RequestDecision`
- **Windows helpers:** `installWindowsSandbox`, `uninstallWindowsSandbox`, `windowsTrustCa` (see [Windows Support](./windows.md))

See [`src/index.ts`](../src/index.ts) for the full export list.

## Tips & Troubleshooting

- **Jest:** Run `srt "jest --no-watchman"` — Watchman accesses files outside sandbox boundaries and triggers permission errors.
- **zsh exit status (Linux):** Since the release after `v0.0.77`, network-restricted wraps preserve the wrapped command's exit status when `binShell` is `zsh` (earlier versions could report `0` on failure). `bash` and `dash` were unaffected.
- **`zod` v4 in the same dependency tree:** The package depends on `zod` `^3.25.0` and imports `zod/v3`, keeping v3 compatibility when a host project resolves `zod` v4.
