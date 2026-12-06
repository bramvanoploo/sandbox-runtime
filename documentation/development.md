# Development

## Scripts

```bash
npm install        # Install dependencies
npm run build      # Compile TypeScript (dist/)
npm test           # Run tests (bun test)
npm run typecheck  # Type check without emitting
npm run lint       # ESLint with --fix
npm run format     # Prettier formatting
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
├── index.ts                      # Library exports
├── cli.ts                        # CLI entrypoint (srt)
├── utils/                        # Debug, settings, platform, exec helpers
└── sandbox/
    ├── sandbox-manager.ts        # Main sandbox manager & session factory
    ├── sandbox-config.ts         # Zod config schemas & types
    ├── sandbox-schemas.ts        # Runtime restriction types
    ├── sandbox-violation-store.ts# Violation tracking
    ├── http-proxy.ts             # HTTP/HTTPS filtering proxy
    ├── socks-proxy.ts            # SOCKS5 filtering proxy
    ├── linux-sandbox-utils.ts    # Linux bubblewrap + seccomp
    ├── macos-sandbox-utils.ts    # macOS sandbox-exec
    └── windows-sandbox-utils.ts  # Windows srt-win integration
```
