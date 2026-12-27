# sandbox-runtime (`srt`)

Lightweight OS-level sandboxing for enforcing filesystem, device, IPC, credential, and network restrictions on arbitrary processes — CLI/TUI/GUI applications, AI agents, and local MCP servers — without requiring a container.

- **macOS:** `sandbox-exec` with dynamically generated Seatbelt profiles
- **Linux & WSL2 / WSLg:** `bubblewrap` (`bwrap`) with network namespace isolation, `seccomp` BPF Unix socket filtering, and WSLg socket/GPU support (WSL1 and native Windows are unsupported)

## Key Capabilities

- **Filesystem, Git & device restrictions:** control which paths processes can read and write (including `{ path, literal: true }` literal entries), built-in mandatory write protection for `.git/hooks` and `.git/config` (opt-out via `filesystem.allowGitConfig`) + `git.safeDirectories` env injection, and explicit `/dev/...` device access (`filesystem.allowDevices` on Linux)
- **Network restrictions & proxy hardening:** allowlist/denylist domains, IPv4/IPv6 literals, `host:port` rules, global destination-port caps, per-command network allowlists (`registerCommandNetworkLists`), `deniedDomainReasons`, `askCallbackDenyReason`, resolved-address CIDR/SSRF guard (`deniedResolvedAddresses`), `filterRequest` inspection (`setHeaders`/`removeHeaders`/`onResponse`), HTTP/TLS hardening (`refuseOpaqueTunnels`, `requireHostMatch`, `ambiguousRequestTarget`, `allowPlaintextHeaderSet`, `stripResponseHeaders`), bounded `tlsTerminate` (`maxTunnels`, `handshakeTimeoutMs`), `parentProxy` chaining, full network opt-out (`network.disabled`), and browser-legible denials — an HTML "Blocked by Sandbox" page for plain-HTTP clients that accept `text/html`, with the `X-Proxy-Error` code and reason escaped into it — while `CONNECT` policy denials close the tunnel without any status, so browsers report a plain connection failure instead of a misleading tunnel interstitial
- **Hardware & desktop capabilities:** platform-agnostic `capabilities` toggles (`display`, `gpu`, `audioPlayback`, `audioCapture`, `videoCapture`, `desktopPortals`, `clipboard`, `pty`) resolved into OS-specific socket, device, and Mach IPC rules
- **Credential protection:** deny or mask declared secret files and env vars with proxy-side header & streaming body sentinel substitution, plus AWS SigV4 (`credentials.awsPairs` / `credentials.sigv4`) re-signing
- **Unix socket restrictions:** block `AF_UNIX` / `AF_VSOCK` / `io_uring_*` via Linux `seccomp` (or Seatbelt on macOS) or selectively allow IPC sockets with the Linux sensitive-socket guardrail
- **Violation monitoring & sidecar protocol:** real-time blocked-access alerts on macOS and Linux (`SandboxViolationStore`, including live `.onViolation()` streaming and optional `telemetry.filesystem: false` opt-out for filesystem violation events on both platforms), allowed-connection telemetry (`onNetworkAllowed`), interactive network prompts (`--ask-network`), and CLI sidecar integration (`--control-fd`, `--events-fd`, `--check-env`)

## Prerequisites

- **Runtime:** Node.js `>=26.13.0`
- **macOS:** No additional dependencies.
- **Linux & WSL2 / WSLg:** `bubblewrap` and `socat` on your `PATH` (e.g. `apt-get install bubblewrap socat`, `dnf install bubblewrap socat`, or `pacman -S bubblewrap socat`). WSL1 is unsupported.
  - *Ubuntu 24.04+:* if unprivileged user namespaces are restricted by AppArmor, run `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` or add an AppArmor profile granting `userns`.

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

- [Configuration](./documentation/configuration.md) — `~/.srt-settings.json`, `host:port` & filesystem rules, `capabilities`, credentials, TLS termination, platform options, and recipes
- [Usage & API](./documentation/usage.md) — CLI flags, sidecar (`--events-fd` / `--control-fd` / `--check-env`), library API, independent sessions, MCP server sandboxing, and troubleshooting tips
- [Architecture & Security](./documentation/architecture-and-security.md) — OS isolation model, Linux seccomp filtering, violation monitoring, and security limitations
- [Development](./documentation/development.md) — local build, tests, linting, seccomp binaries, and source layout
- [Codebase Specification](./specs/sandbox-runtime-spec.md) — complete technical specification across config validation, network/filesystem/capability enforcement, sidecar protocol, and test coverage

## Credits & Acknowledgements

- **Fork base:** [`carderne/sandbox-runtime`](https://github.com/carderne/sandbox-runtime) ([`@carderne/sandbox-runtime`](https://www.npmjs.com/package/@carderne/sandbox-runtime)) by **Chris Arderne** (`@carderne`), which this fork is based on.
- **Original upstream project:** [`anthropic-experimental/sandbox-runtime`](https://github.com/anthropic-experimental/sandbox-runtime) ([`@anthropic-ai/sandbox-runtime`](https://www.npmjs.com/package/@anthropic-ai/sandbox-runtime)) by **Anthropic PBC**, Apache-2.0 License.

## License

[Apache-2.0](./LICENSE)
