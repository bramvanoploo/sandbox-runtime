# Handoff Specification: Cross-Platform Sandboxed App Configurator & Launcher (GUI Project)

> **Scope of this document:** This specification is for agents working in the **new, separate Tauri v2 GUI & launcher repository** that consumes `@bramvanoploo/sandbox-runtime`. The sandboxing engine (`@bramvanoploo/sandbox-runtime`) already implements the required schemas, capability resolver, network `host:port` rules, Linux `--dev-bind`, live violation streaming, and sidecar CLI protocol described below.

---

## 1. Project Goal & Use Cases

Build a **lightweight, cross-platform desktop application** (single codebase) that lets users:
1. **Select any installed application or custom command** (GUI, TUI, or CLI—with a primary focus on **AI agents, harnesses, and MCP servers**).
2. **Configure per-app sandbox permissions** through a clean, accessible UI:
   - **Filesystem:** read/write/deny paths, explicit `/dev` device nodes (`filesystem.allowDevices`), and credential/secret protection (`credentials`).
   - **Capabilities (Hardware & Desktop):** `display`, `gpu`, `audioPlayback`, `audioCapture`, `videoCapture`, `desktopPortals`, `clipboard`, `pty`.
   - **Network:** domains, `*.domain` wildcards, `localhost`, IPv4, IPv6 (`::1`, `[::1]`), ports, and `domain:port` / `ip:port` rules (`network.allowedDomains`, `network.deniedDomains`, `allowedPorts`, `deniedPorts`).
3. **Create a native clickable launcher** so clicking/double-clicking the app runs it transparently inside the sandbox—the user notices no difference except that disallowed actions are blocked.

---

## 2. Core Architectural Decisions

### Decision 1: Tech Stack — Tauri v2 + Compiled `sandbox-runtime` Sidecar
- **Shell & UI:** **Tauri v2** (Rust backend + lightweight native webview).
- **Sandboxing Sidecar (`externalBin`):** Bundle `@bramvanoploo/sandbox-runtime` (`src/cli.ts`) compiled via `bun build --compile` as a headless sidecar binary (`srt-sidecar`), shipping `vendor/seccomp/<arch>/apply-seccomp` beside it on Linux (automatically resolved relative to `process.execPath`).
- **Why this split is mandatory:**
  - `sandbox-runtime` (`SandboxManager`) must stay alive in the background for the entire lifetime of the sandboxed app to host the local HTTP/SOCKS5 filtering proxies and run `SandboxManager.reset()` cleanup on exit.
  - Native launchers (`.desktop` / `.app`) must invoke **only the headless sidecar** (`srt-sidecar --settings <profile-sandbox-config.json> -- <cmd>`), **not** the Tauri GUI window, so launching a sandboxed app is fast and invisible.
  - When launched from inside the Tauri GUI in **"Test / Learn" mode**, invoke the sidecar with `--events-fd <fd>` (and optionally `--control-fd <fd>` for live rule toggling without restarting the app).

### Decision 2: Phased Platform Rollout
- **Supported Platforms:** **Linux** and **macOS** only (Windows support was removed from `sandbox-runtime`).
- **Phase 1 — Linux First:** Support **all Linux window managers and desktop environments** (GNOME, KDE, Sway, Hyprland, i3, XFCE; Wayland, X11, XWayland).
- **Phase 2 — macOS:** Implement the macOS platform adapter using the exact same UI, profile schema, and sidecar protocol.

---

## 3. Ready-to-Use Engine & Sidecar Contract (`@bramvanoploo/sandbox-runtime`)

All of the following are **already implemented and exported** by `@bramvanoploo/sandbox-runtime`:

### 3.1 CLI / Sidecar Flags (`src/cli.ts`)
- `srt --check-env [--settings <path>]`
  - Prints JSON to stdout and exits:
    ```jsonc
    {
      "version": "0.8.0",
      "dependencies": { "errors": [], "warnings": [] },
      "hostEnvironment": {
        "platform": "linux",
        "linux": {
          "displayServer": "xwayland",
          "waylandSocket": "/run/user/1000/wayland-1",
          "x11Socket": "/tmp/.X11-unix/X0",
          "audioDaemon": "pipewire",
          "pipewireSocket": "/run/user/1000/pipewire-0",
          "pulseSocket": "/run/user/1000/pulse/native",
          "dbusSessionSocket": "/run/user/1000/bus",
          "hasDri": true,
          "gpuDevices": ["/dev/dri", "/dev/nvidia0", "/dev/nvidiactl"],
          "videoDevices": ["/dev/video0"],
          "usernsRestricted": false
        }
      },
      "resolvedCapabilities": {
        "warnings": [
          { "code": "linux-audio-capture-not-separable", "message": "..." }
        ],
        "envPassthrough": ["WAYLAND_DISPLAY", "DISPLAY", "XDG_RUNTIME_DIR"]
      }
    }
    ```
- `srt --settings <config.json> [--events-fd <fd>] [--control-fd <fd>] -- <command...>`
  - **`--events-fd <fd>`** streams newline-delimited JSON (NDJSON) events:
    - `{ "type": "ready", "pid": 12345, "warnings": [...] }`
    - `{ "type": "violation", "kind": "network" | "filesystem" | "seccomp", "line": "...", "host"?: "...", "port"?: 443, "reason"?: "allowlist" | "denied" | "port" | "malformed" | "dns-rebinding", "path"?: "...", "command"?: "...", "timestamp": "..." }`
    - `{ "type": "config_updated" }` / `{ "type": "config_error", "message": "..." }`
    - `{ "type": "exit", "code": 0, "signal": null }`
  - **`--control-fd <fd>`** accepts newline-delimited full `SandboxRuntimeConfig` JSON updates and hot-swaps network rules (`allowedDomains`, `deniedDomains`, port rules, `parentProxy`, `credentials.*.injectHosts`) for already-running processes.

### 3.2 `SandboxRuntimeConfig` Capabilities & Rules
Because `SandboxRuntimeConfig` now includes `capabilities`, `filesystem.allowDevices`, and `host:port`/IPv4/IPv6 rules in `network.allowedDomains`/`deniedDomains`, **the GUI profile's sandbox policy maps 1:1 to `SandboxRuntimeConfig`**—no duplicate Wayland/X11/PipeWire/D-Bus/GPU translation logic is needed in the GUI repo!

The GUI's saved app profile only needs app/launcher metadata *wrapping* a `SandboxRuntimeConfig`:
```jsonc
{
  "id": "opencode-agent",
  "name": "OpenCode",
  "appType": "tui", // "gui" | "tui" | "cli"
  "icon": "opencode",
  "target": {
    "command": "/usr/bin/opencode",
    "args": [],
    "workingDir": "~/Projects"
  },
  "sandbox": {
    "capabilities": {
      "display": false,
      "gpu": false,
      "audioPlayback": false,
      "audioCapture": false,
      "videoCapture": false,
      "desktopPortals": false,
      "clipboard": false,
      "pty": true
    },
    "network": {
      "allowedDomains": ["api.anthropic.com:443", "api.openai.com:443"],
      "deniedDomains": []
    },
    "filesystem": {
      "denyRead": ["~/.ssh", "~/.aws"],
      "allowWrite": ["~/Projects", "/tmp"],
      "denyWrite": [".env"]
    },
    "credentials": {}
  }
}
```

---

## 4. Platform Adapter Responsibilities (In the Tauri v2 GUI Repo)

Each OS implements a small `PlatformAdapter` interface in Rust/TS:

### 4.1 `LinuxPlatformAdapter` (Phase 1)
1. **Prerequisite Diagnostics:** Call `srt-sidecar --check-env`; surface missing `bwrap`/`socat` or `hostEnvironment.linux.usernsRestricted === true` (Ubuntu 24.04+ AppArmor) with remediation instructions.
2. **Application Discovery:**
   - Scan XDG directories (`~/.local/share/applications`, `/usr/share/applications`, `/usr/local/share/applications`, Flatpak/Snap exports) for `.desktop` files, parsing `Name`, `Exec`, `Icon`, and `Terminal`.
   - Always allow **manual command / binary selection** (for CLI tools, TUI apps like `opencode`, scripts, and AppImages).
3. **Chromium / Electron Proxy Hint:** For Chromium/Electron GUI apps that ignore `HTTP_PROXY`/`HTTPS_PROXY` env vars, append `--proxy-server` / proxy flags when network rules are configured (or surface a toggle in app settings).
4. **Native Launcher Generation:**
   - Write a `.desktop` file in `~/.local/share/applications/` (works uniformly across GNOME, KDE, Sway, Hyprland, i3, XFCE, rofi, wofi, fuzzel, etc.) with:
     - `Exec=<srt-sidecar-path> --settings <resolved-sandbox.json> -- <target-cmd>`
     - `Terminal=true` when `appType` is `"cli"` or `"tui"`
     - Original app's `Name` and `Icon`.

### 4.2 `MacOSPlatformAdapter` (Phase 2)
1. **Prerequisite Diagnostics:** Call `srt-sidecar --check-env`.
2. **Application Discovery:** Scan `/Applications` and `~/Applications` `.app` bundles (`Info.plist` + `.icns`) plus manual CLI/TUI binary selection.
3. **Native Launcher Generation:** Build a minimal wrapper `.app` bundle in `~/Applications/` (`Info.plist`, copied `.icns`, launcher invoking `srt-sidecar --settings <resolved-sandbox.json> -- <target-cmd>`). Note that macOS TCC permissions (Camera, Mic, Screen Recording) and Gatekeeper prompts attach to the wrapper `.app`.

---

## 5. Key UX & Operational Notes

- **Live "Test / Learn" Mode:** Spawn `srt-sidecar --settings <cfg> --events-fd <fd> --control-fd <fd> -- <cmd>`. Display `ready.warnings` (e.g., `linux-audio-capture-not-separable`, `linux-dbus-broad-ipc`) and stream `violation` events in real time with one-click **"Allow"** buttons that update the config and push via `--control-fd`.
- **Linux Audio Playback vs. Recording:** PipeWire and PulseAudio share a single Unix socket; `srt-sidecar --check-env` / `ready.warnings` reports `linux-audio-capture-not-separable` when only `audioPlayback` or only `audioCapture` is enabled—display this warning clearly in the UI.
- **Process Lifecycle & Single-Instance Apps:** `srt-sidecar` stays running until the app exits and handles `SIGINT`/`SIGTERM` cleanly to run `SandboxManager.reset()`. Warn users if a GUI app delegates to an existing unsandboxed single-instance process (e.g., browsers without a separate profile/flag).
- **Optional System Tray:** Tauri's system tray can list active sandboxed apps and allow inspecting live violations or terminating a session.

---

## 6. Open Implementation Choices (To Decide When Scaffolding the GUI Repo)

1. **Frontend stack inside Tauri v2:** e.g., React + TypeScript, Svelte, or Solid (with Tailwind / shadcn).
2. **Profile storage path:** e.g., `~/.config/srt-gui/profiles/<id>.json` (XDG-compliant on Linux, `~/Library/Application Support/srt-gui/profiles/<id>.json` on macOS).
