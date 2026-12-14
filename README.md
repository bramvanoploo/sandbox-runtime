# sandbox-runtime (`srt`)

Lightweight OS-level sandboxing for enforcing filesystem and network restrictions on arbitrary processes, CLI commands, AI agents, and local MCP servers — without requiring a container.

- **macOS:** `sandbox-exec` with dynamically generated Seatbelt profiles
- **Linux:** `bubblewrap` (`bwrap`) with network namespace isolation and `seccomp` BPF Unix socket filtering
- **Windows (alpha):** dedicated `srt-sandbox` account with Windows Filtering Platform (WFP) egress/ingress fencing and NTFS ACLs

## Key Capabilities

- **Filesystem restrictions:** control which paths processes can read and write
- **Network restrictions:** allowlist/denylist domains and destination ports via local HTTP and SOCKS5 proxies, with optional `filterRequest` inspection, `tlsTerminate`, and `parentProxy` chaining
- **Credential protection:** deny or mask declared secret files and env vars with proxy-side sentinel substitution
- **Unix socket restrictions:** block or selectively allow local IPC sockets
- **Violation monitoring:** real-time blocked-access alerts on macOS and Linux (`SandboxViolationStore`)

## Prerequisites

- **macOS:** No additional dependencies.
- **Linux:** `bubblewrap` and `socat` on your `PATH` (e.g. `apt-get install bubblewrap socat`, `dnf install bubblewrap socat`, or `pacman -S bubblewrap socat`).
  - *Ubuntu 24.04+:* if unprivileged user namespaces are restricted by AppArmor, run `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` or add an AppArmor profile granting `userns`.
- **Windows (alpha):** No external dependencies, but requires a one-time elevated `windows-install` step (see [Windows Support](./documentation/windows.md)).

## Installation

```bash
npm install -g @bramvanoploo/sandbox-runtime
```

Or install as a library dependency in your project:

```bash
npm install @bramvanoploo/sandbox-runtime
```

## Quick Start

### CLI (`srt`)

```bash
# Network restrictions (allowlisted domains only)
srt "curl https://example.com"

# Filesystem restrictions (e.g. ~/.ssh blocked via ~/.srt-settings.json)
srt "cat ~/.ssh/id_rsa"
```

### Library

```typescript
import {
  SandboxManager,
  type SandboxRuntimeConfig,
} from '@bramvanoploo/sandbox-runtime'
import { spawn } from 'child_process'

const config: SandboxRuntimeConfig = {
  network: {
    allowedDomains: ['example.com'],
    deniedDomains: [],
  },
  filesystem: {
    denyRead: ['~/.ssh'],
    allowWrite: ['.', '/tmp'],
    denyWrite: ['.env'],
  },
}

await SandboxManager.initialize(config)
const cmd = await SandboxManager.wrapWithSandbox('curl https://example.com')

const child = spawn(cmd, { shell: true, stdio: 'inherit' })
child.on('exit', async () => {
  await SandboxManager.reset()
})
```

For multi-session processes on macOS/Linux, use `createSandboxManager()` to isolate proxy ports, permissions, and violation stores per session.

## Documentation

- [Configuration](./documentation/configuration.md) — `~/.srt-settings.json`, network/filesystem rules, TLS termination, platform options, and recipes
- [Usage & API](./documentation/usage.md) — CLI flags, library API, independent sessions, MCP server sandboxing, and troubleshooting tips
- [Architecture & Security](./documentation/architecture-and-security.md) — OS isolation model, Linux seccomp filtering, violation monitoring, and security limitations
- [Windows Support (Alpha)](./documentation/windows.md) — setup, WFP/NTFS security model, TLS termination, configuration, limitations, and uninstall
- [Development](./documentation/development.md) — local build, tests, linting, seccomp binaries, and source layout

## Credits & Acknowledgements

- **Fork base:** [`carderne/sandbox-runtime`](https://github.com/carderne/sandbox-runtime) ([`@carderne/sandbox-runtime`](https://www.npmjs.com/package/@carderne/sandbox-runtime)) by **Chris Arderne** (`@carderne`), which this fork is based on.
- **Original upstream project:** [`anthropic-experimental/sandbox-runtime`](https://github.com/anthropic-experimental/sandbox-runtime) ([`@anthropic-ai/sandbox-runtime`](https://www.npmjs.com/package/@anthropic-ai/sandbox-runtime)) by **Anthropic PBC**, Apache-2.0 License.

## License

[Apache-2.0](./LICENSE)
