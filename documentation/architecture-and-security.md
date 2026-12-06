# Architecture & Security

## Dual Isolation Model

Effective sandboxing requires both filesystem and network isolation: without filesystem isolation, a process could exfiltrate secrets; without network isolation, it could escape or tunnel out unrestricted.

### Network Isolation

Host-side HTTP and SOCKS5 proxies enforce `allowedDomains` and `deniedDomains`:

- **macOS:** Seatbelt profiles allow localhost communication only on the proxy ports and block all other network access.
- **Linux:** The bubblewrap container has its network namespace removed (`--unshare-net`). Traffic is bridged via `socat` over bind-mounted Unix domain sockets to the host proxies.
- **Windows (alpha):** A Windows Filtering Platform (WFP) `ALE_AUTH_CONNECT` filter blocks all outbound connections from the `srt-sandbox` account except loopback to the proxy port range.

### Filesystem Isolation

- **macOS:** `sandbox-exec` with dynamically generated Seatbelt profiles.
- **Linux:** `bubblewrap` bind mounts marking paths read-only or read-write.
- **Windows (alpha):** Additive inheriting NTFS ACEs for the `srt-sandbox` SID, removed on `reset()`. See [Windows Support](./windows.md).

## Unix Socket Restrictions (Linux)

On Linux (`x64` and `arm64`), a pre-built static `apply-seccomp` binary blocks `socket(AF_UNIX, ...)` and `io_uring_setup` / `io_uring_enter` / `io_uring_register` syscalls with `EPERM`:

1. Outer `bwrap` sets up filesystem, network, and PID namespaces.
2. `socat` network bridges start inside the sandbox.
3. `apply-seccomp` creates a nested user + PID + mount namespace, remounts `/proc`, sets `PR_SET_DUMPABLE=0` as PID 1, forks, applies the seccomp BPF filter via `prctl()`, and `exec`s the target command.

The nested PID namespace prevents the sandboxed command from inspecting or `ptrace`-ing the unfiltered `bwrap` init or `socat` helpers. Inherited Unix socket file descriptors or those passed via `SCM_RIGHTS` are not blocked. On unsupported architectures, set `allowAllUnixSockets: true` to run without seccomp socket blocking.

## Violation Monitoring

Denied operations return `EPERM` at the OS level.

- **macOS:** `SandboxViolationStore` taps into the macOS system sandbox violation log store for real-time alerts. You can also stream logs manually:
  ```bash
  log stream --predicate 'process == "sandbox-exec"' --style syslog
  ```
- **Linux:** `bubblewrap` has no built-in violation log; use `strace` to inspect `EPERM` failures:
  ```bash
  strace -f srt <your-command> 2>&1 | grep EPERM
  ```

## Security Limitations

- **Domain allowlists are not content inspection:** Allowing broad domains like `github.com` permits pushing or uploading to any repository on that host, and domain fronting may bypass host-based filtering.
- **Unix sockets:** Allowing sensitive sockets (e.g. `/var/run/docker.sock`) can grant host-level privilege escalation.
- **Broad write paths:** Allowing writes to `$PATH` directories, system configs, or shell profiles (`.bashrc`, `.zshrc`) can enable code execution outside the sandbox.
- **Linux proxy env vars:** Proxy routing on Linux relies on `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY`. Programs that ignore these variables cannot reach the network (`--unshare-net` still blocks direct connections).
- **Weakening flags:** `enableWeakerNestedSandbox`, `enableWeakerNetworkIsolation`, `allowAppleEvents`, `allowProcessSignals`, and `allowBrowserProcess` widen the attack surface — see [Configuration](./configuration.md#other-options) for details and only load them from trusted user config.
