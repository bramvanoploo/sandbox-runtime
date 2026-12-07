# Development

## Scripts

```bash
npm install          # Install dependencies
npm run build        # Compile TypeScript (dist/)
npm test             # Run tests (bun test)
npm run typecheck    # Type check without emitting
npm run lint         # ESLint with --fix
npm run lint:check   # ESLint without modifying files
npm run format       # Prettier formatting
```

## Building Seccomp Binaries (Linux)

The pre-built static `apply-seccomp` binaries and BPF filters (`x64` and `arm64`) are compiled from C source in `vendor/seccomp-src/`:

```bash
npm run build:seccomp
```

Requires `gcc` and `libseccomp-dev` (or `libseccomp-devel` / `libseccomp` depending on your distro).

## Project Layout

```
src/
├── index.ts                          # Library exports
├── cli.ts                            # CLI entrypoint (srt)
├── utils/                            # Config loader, debug, platform, shell-quote, which
└── sandbox/
    ├── sandbox-manager.ts            # Main sandbox manager & session factory
    ├── sandbox-config.ts             # Zod config schemas & types
    ├── sandbox-schemas.ts            # Runtime restriction types
    ├── sandbox-violation-store.ts    # Violation tracking
    ├── sandbox-utils.ts              # Shared sandbox helpers & env sanitization
    ├── sandbox-temp-dir.ts           # Private temp dir & unix socket paths
    ├── domain-pattern.ts             # Domain allowlist/denylist matching
    ├── listen-in-range.ts            # Port-range listener helper
    ├── http-proxy.ts                 # HTTP/HTTPS filtering proxy
    ├── socks-proxy.ts                # SOCKS5 filtering proxy
    ├── mux-proxy.ts                  # Port-multiplexed HTTP/SOCKS5 front-end
    ├── parent-proxy.ts               # Upstream/parent HTTP proxy chaining
    ├── tls-terminate-proxy.ts        # In-process TLS termination for filterRequest
    ├── request-filter.ts             # Per-request inspection & header mutation
    ├── mitm-ca.ts                    # MITM CA loading & ephemeral CA generation
    ├── mitm-leaf.ts                  # Per-host leaf certificate minting
    ├── credential-*.ts               # Credential decode/extract/mask/sentinel
    ├── generate-seccomp-filter.ts    # Linux seccomp BPF filter loader
    ├── linux-sandbox-utils.ts        # Linux bubblewrap + seccomp
    ├── linux-violation-monitor.ts    # Linux seccomp observe-socket monitor
    ├── macos-sandbox-utils.ts        # macOS sandbox-exec
    └── windows-sandbox-utils.ts      # Windows srt-win integration
```
