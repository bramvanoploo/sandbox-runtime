# Development

## Scripts

```bash
npm install          # Install dependencies
npm run build        # Compile TypeScript (dist/)
npm run clean        # Remove build artifacts (rm -rf dist)
npm test             # Run tests (bun test) — run npm run build first for CLI/sidecar tests
npm run typecheck    # Type check without emitting
npm run lint         # ESLint with --fix
npm run lint:check   # ESLint without modifying files
npm run format       # Prettier formatting
```

To compile a standalone CLI binary, use `bun build --compile src/cli.ts`.

## Building Seccomp Binaries (Linux)

The pre-built static `apply-seccomp` binaries and BPF filters (`x64` and `arm64`) are compiled from C source in `vendor/seccomp-src/` into `vendor/seccomp/<arch>/`:

```bash
npm run build:seccomp  # runs bun vendor/seccomp/build.ts
```

Requires `gcc` and `libseccomp-dev` (or `libseccomp-devel` / `libseccomp` depending on your distro).

## Project Layout

```
src/
├── index.ts                          # Library exports
├── cli.ts                            # CLI entrypoint (srt)
├── sidecar-io.ts                     # Sidecar fd parsing, control stream & ask-channel helpers
├── utils/                            # Config loader, debug, platform, shell-quote, which
└── sandbox/
    ├── sandbox-manager.ts            # Main sandbox manager & session factory
    ├── sandbox-config.ts             # Zod config schemas & types
    ├── sandbox-schemas.ts            # Runtime restriction types
    ├── sandbox-violation-store.ts    # Violation tracking
    ├── sandbox-utils.ts              # Shared sandbox helpers & env sanitization
    ├── sandbox-temp-dir.ts           # Private temp dir & unix socket paths
    ├── resolve-capabilities.ts       # Capabilities → concrete OS rules & host detection
    ├── path-entries.ts               # Literal vs glob filesystem path entry helpers
    ├── address.ts                    # IP-literal / CIDR BlockList & embedded-IPv4 helpers
    ├── resolved-address-guard.ts     # Dial-time DNS rebinding / SSRF / CIDR guard
    ├── domain-pattern.ts             # Domain allowlist/denylist & host:port matching
    ├── http-proxy.ts                 # HTTP/HTTPS filtering & hardened proxy
    ├── socks-proxy.ts                # SOCKS5 filtering proxy
    ├── mux-proxy.ts                  # Port-multiplexed HTTP/SOCKS5 front-end
    ├── parent-proxy.ts               # Upstream/parent HTTP proxy chaining
    ├── http-forward.ts               # Shared HTTP request/response forwarding helpers
    ├── proxy-auth.ts                 # Per-session proxy tokens & commandId usernames
    ├── tls-terminate-proxy.ts        # In-process TLS termination, SigV4 & body substitution
    ├── request-filter.ts             # Per-request inspection, Host/target hardening, header edits & denial rendering
    ├── body-substitution.ts          # Streaming sentinel→real request body substitution
    ├── aws-sigv4.ts                  # AWS SigV4 classification, canonicalization & signing
    ├── mitm-ca.ts                    # MITM CA loading & ephemeral CA generation
    ├── mitm-leaf.ts                  # Per-host leaf certificate minting
    ├── credential-*.ts               # Credential decode/extract/mask/sentinel/AWS pairs
    ├── generate-seccomp-filter.ts    # Linux seccomp BPF filter loader
    ├── linux-sandbox-utils.ts        # Linux bubblewrap + seccomp
    ├── linux-violation-monitor.ts    # Linux seccomp observe-socket monitor
    └── macos-sandbox-utils.ts        # macOS sandbox-exec
```
