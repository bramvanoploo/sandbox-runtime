# Handoff Specification: Preparing `sandbox-runtime` for a Cross-Platform GUI & Launcher

> **Scope of this document:** This specification is for agents working **in this repository (`@bramvanoploo/sandbox-runtime`)**. It defines the exact changes, extensions, and API contracts needed in `sandbox-runtime` so a **separate Tauri v2 GUI + launcher project** can later consume it cleanly across **Linux** (Phase 1) and **macOS** (Phase 2).

---

## 1. Strategic Context & Constraints

- **Supported Platforms:** **Linux** (all WMs & DEs: GNOME, KDE, Sway, Hyprland, i3, XFCE; X11, Wayland, XWayland) and **macOS**. Windows support has been removed from this project.
- **Target Consumer:** A separate **Tauri v2** desktop application that will:
  1. Let users pick any **GUI, TUI, or CLI** application (especially **AI agents, harnesses, and MCP servers**).
  2. Configure OS, hardware, IPC/socket, credential, and network permissions in a simple UI.
  3. Bundle a **headless `sandbox-runtime` sidecar binary** (compiled with `bun build --compile` or Node SEA) invoked by native launchers (`.desktop` on Linux, `.app` wrapper on macOS) so sandboxed apps launch transparently without opening the Tauri GUI window.
- **Guiding Principle:** Where implementation choices exist, always pick the option with the **widest compatibility across Linux distros/WMs/DEs** and **long-term maintainability** (clean schemas, backwards compatibility, no fragile per-DE hacks).

---

## 2. Current `sandbox-runtime` Baseline (Verified)

- **Public Exports ([src/index.ts](file:///home/bram/Projects/sandbox-runtime/src/index.ts)):**
  - `SandboxManager`, `createSandboxManager`, `SandboxViolationStore`
  - `SandboxRuntimeConfigSchema`, `NetworkConfigSchema`, `FilesystemConfigSchema`, `CredentialsConfigSchema`, `IgnoreViolationsConfigSchema`
  - `SandboxDependencyCheck`, `getDefaultWritePaths`, `SandboxViolationEvent`
- **Network Filtering ([src/sandbox/sandbox-config.ts](file:///home/bram/Projects/sandbox-runtime/src/sandbox/sandbox-config.ts), [src/sandbox/sandbox-manager.ts](file:///home/bram/Projects/sandbox-runtime/src/sandbox/sandbox-manager.ts), [src/sandbox/domain-pattern.ts](file:///home/bram/Projects/sandbox-runtime/src/sandbox/domain-pattern.ts)):**
  - `allowedDomains` / `deniedDomains` support exact hostnames, `*.domain` wildcards, and IP literals (`*` allowed in `deniedDomains`).
  - `allowedPorts` / `deniedPorts` are currently **global lists** applied across all allowed hosts—there is no `domain:port` or `ip:port` pairing yet.
- **Linux Backend ([src/sandbox/linux-sandbox-utils.ts](file:///home/bram/Projects/sandbox-runtime/src/sandbox/linux-sandbox-utils.ts)):**
  - Uses `bubblewrap` (`bwrap`) with `--unshare-net`, `--unshare-ipc`, `--unshare-pid`, `--dev /dev` (minimal virtual `/dev`), and `socat` bridges to host HTTP/SOCKS5 proxies.
  - Filesystem bind logic skips `/dev/` paths.
  - `apply-seccomp` blocks `socket(AF_UNIX, ...)` and `io_uring_*` globally unless `allowAllUnixSockets: true`. `allowUnixSockets` is **not** path-based on Linux.
- **macOS Backend ([src/sandbox/macos-sandbox-utils.ts](file:///home/bram/Projects/sandbox-runtime/src/sandbox/macos-sandbox-utils.ts)):**
  - Uses `sandbox-exec` with Seatbelt profiles; already supports `allowMachLookup`, `allowAppleEvents`, and `allowBrowserProcess`.
- **Credential Protection:**
  - File/env masking and proxy-side sentinel substitution (`credential-sentinel.ts`, `credential-mask-*.ts`) are already built in.

---

## 3. Required Work in `sandbox-runtime`

### 3.1 Paired `domain:port` and `ip:port` Network Rules
- **Goal:** Allow per-host port restrictions (e.g., `api.openai.com:443`, `*.anthropic.com:443`, `127.0.0.1:11434`, `[::1]:8080`) in both allow and deny rules.
- **Implementation:**
  1. Extend `NetworkConfigSchema` in `src/sandbox/sandbox-config.ts` (either by allowing optional `:port` suffixes in `allowedDomains`/`deniedDomains` or adding structured host:port entries—keep existing `allowedDomains` + `allowedPorts` 100% backwards-compatible).
  2. Update `matchesDomainPattern` / host-port matching in `src/sandbox/domain-pattern.ts` and the request-evaluation path in `src/sandbox/sandbox-manager.ts` (`allowedPorts` / `deniedPorts` checks around lines 263–272) so paired `host:port` rules are enforced accurately for both HTTP and SOCKS5 proxy traffic.
  3. Add unit tests covering exact `domain:port`, `*.domain:port`, `ipv4:port`, `[ipv6]:port`, and interaction with global `allowedPorts`/`deniedPorts`.

### 3.2 Explicit Linux `/dev` Device Binding (`--dev-bind`)
- **Goal:** Let a config opt in to specific hardware devices (e.g., `/dev/dri` for GPU/video output, `/dev/video0` or `/dev/video*` for video capture) without exposing all of `/dev`.
- **Implementation:**
  1. Add a schema-validated field (e.g., `filesystem.allowDevices` or `linux.allowDevices` in `src/sandbox/sandbox-config.ts`, supporting exact `/dev/...` paths and safe glob expansion like `/dev/video*`).
  2. In `src/sandbox/linux-sandbox-utils.ts`, emit `--dev-bind <path> <path>` after `--dev /dev` for existing matching device nodes (silently skipping missing optional devices or reporting via warnings rather than crashing if a camera isn't plugged in).
  3. Keep `/dev/` excluded from normal `allowRead`/`allowWrite` filesystem rules so arbitrary `/dev` access cannot be granted accidentally.
  4. Add unit tests verifying generated `bwrap` arguments.

### 3.3 Linux Desktop / GUI Socket & Environment Support
- **Goal:** Make `sandbox-runtime` reliably support GUI apps across all Linux WMs/DEs (Wayland, X11, XWayland, PipeWire, PulseAudio, D-Bus, `xdg-desktop-portal`) while maintaining strong isolation.
- **Design Choice (Widest Compatibility):**
  - On Linux, `apply-seccomp` blocks `AF_UNIX` globally unless `allowAllUnixSockets: true`.
  - For CLI/TUI/AI-agent profiles that do not need desktop sockets, keep `allowAllUnixSockets: false` (`apply-seccomp` active).
  - For GUI profiles that need Wayland/X11/audio/D-Bus, rely on **`bwrap` filesystem isolation** (`allowAllUnixSockets: true` + bind-mounting *only* the specific allowed socket paths, while keeping sensitive host sockets like `/var/run/docker.sock` and `$SSH_AUTH_SOCK` unmounted/blocked).
- **Implementation:**
  1. Verify `linux-sandbox-utils.ts` cleanly bind-mounts individual socket files (e.g., `$XDG_RUNTIME_DIR/wayland-0`, `$XDG_RUNTIME_DIR/pipewire-0`, `$XDG_RUNTIME_DIR/pulse/native`, `/tmp/.X11-unix/X0`, D-Bus session socket) without errors when paths are symlinks or in `/run/user/<uid>`.
  2. Export a **Linux environment/prerequisite helper** from `src/index.ts` (extending `SandboxDependencyCheck`) that detects:
     - `bwrap` and `socat` availability
     - Unprivileged `userns` availability (detecting Ubuntu 24.04+ AppArmor restriction)
     - Active display/audio/IPC paths (`DISPLAY`, `WAYLAND_DISPLAY`, `XAUTHORITY`, `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`, PipeWire/PulseAudio socket presence)
  3. Export helper presets or capability builders (or document the exact `SandboxRuntimeConfig` patterns) for:
     - **Display (X11 / Wayland / GPU)**
     - **Audio (PipeWire / PulseAudio)** — noting that PipeWire/Pulse sockets expose both playback and capture unless gated by `xdg-desktop-portal` / PipeWire permissions.
     - **TUI / CLI** (preserving PTY/TTY stdio).

### 3.4 Sidecar & Machine-Readable Runner Readiness
- **Goal:** Make `sandbox-runtime` effortless to embed as a compiled Tauri v2 sidecar (`externalBin`).
- **Implementation:**
  1. Verify `bun build --compile` works cleanly against `src/index.ts` and `src/cli.ts` (ensure `vendor/seccomp` prebuilt binaries and any relative asset paths can be resolved or configured when compiled into a single binary).
  2. Ensure `SandboxViolationStore` events (from macOS sandbox logs and Linux seccomp observe socket) have a stable, well-typed JSON-serializable shape (`SandboxViolationEvent`) exported from `src/index.ts` so a sidecar can stream them as JSON lines (`stdout`) to the Tauri GUI.
  3. Ensure clean lifecycle shutdown: `SandboxManager.reset()` reliably tears down proxies, temp dirs, and `socat` bridges on child exit, `SIGINT`, and `SIGTERM`.

### 3.5 Keep Config & Exports macOS-Compatible (Phase 2 Readiness)
- Any new top-level config fields added to `SandboxRuntimeConfigSchema` should be **platform-agnostic** (or cleanly namespaced under `linux` / `macos` if strictly OS-specific), with `src/sandbox/macos-sandbox-utils.ts` safely ignoring Linux-only fields until Phase 2 maps macOS equivalents (`device-microphone`, `device-camera`, `mach-lookup` GUI presets).

---

## 4. Verification Checklist Before Consuming from the GUI Project

Before starting the separate Tauri v2 GUI repo, all of the following should pass in this repo:
- [ ] `npm run typecheck`, `npm run lint:check`, and `bun test` pass.
- [ ] Unit tests cover `domain:port` / `ip:port` filtering and Linux `--dev-bind` generation.
- [ ] `bun build --compile` (or target sidecar build) produces a working standalone binary on Linux that can:
  1. Run a **CLI / AI agent** (e.g. `opencode` or `claude` / `node` script) with `allowedDomains` + `host:port` rules and credential masking.
  2. Run a **TUI** app with full interactive PTY/TTY support.
  3. Run a **GUI** app under both **Wayland** and **X11** with display + audio enabled while blocking unauthorized filesystem paths and network hosts.
  4. Stream `SandboxViolationStore` events cleanly and exit with zero leftover temp files or proxy processes.
