# Architecture & Security

## Dual Isolation Model

Effective sandboxing requires both filesystem and network isolation: without filesystem isolation, a process could exfiltrate secrets; without network isolation, it could escape or tunnel out unrestricted.

### Network Isolation

Host-side HTTP and SOCKS5 proxies enforce `allowedDomains` and `deniedDomains` (exact domains, wildcards, IPv4/IPv6 literals, and `host:port` rules, with canonicalization for `inet_aton` shorthands and IPv4-mapped IPv6), per-command allowlists (`registerCommandNetworkLists` authenticated via `srt.<base64url-commandId>` proxy usernames), and the optional `allowedPorts`/`deniedPorts` destination-port gate (a hard port cap that can only subtract access). At dial time, a port-aware **resolved-address guard** (`resolved-address-guard.ts`) inspects DNS results to block loopback, unspecified, link-local, multicast, broadcast, cloud metadata (IPv4 & IPv6), NAT64/6to4 embedded IPv4, local host interface addresses, `deniedDomains` IP literals, and configured `network.deniedResolvedAddresses` CIDRs — rejecting blocked resolutions with HTTP `403` (`X-Proxy-Error: address_not_allowed`) and recording a `dns-rebinding` violation while preserving explicit `allowedDomains` IP literals and `.localhost` → loopback. Explicitly allowed loopback or private/link-local targets are stripped from `NO_PROXY`/`no_proxy` inside the sandbox so HTTP clients route them through the proxy.

When `network.tlsTerminate` is enabled (bounded by `maxTunnels` and `handshakeTimeoutMs`), `CONNECT` tunnels are terminated in-process to run `filterRequest` inspection (`setHeaders`/`removeHeaders`/`onResponse`, refusing `TRACE`/`TRACK` with `405`), streaming header & body sentinel substitution, and AWS SigV4 re-signing. Additional HTTP/TLS hardening options (`refuseOpaqueTunnels`, `requireHostMatch`, `ambiguousRequestTarget`, `allowPlaintextHeaderSet`, `stripResponseHeaders`) enforce strict request/response hygiene.

- **macOS:** Seatbelt profiles allow outbound localhost communication only to the proxy ports and block all other network access.
- **Linux:** The bubblewrap container has its network and IPC namespaces removed (`--unshare-net`, `--unshare-ipc`). Traffic is bridged via `socat` over bind-mounted Unix domain sockets (in a `0700` bridge directory) to the host proxies.

HTTP denials carry an `X-Proxy-Error` header — `blocked-by-allowlist` for domain rules, `blocked-by-port` for the port gate, `address_not_allowed` for resolved-address/DNS-rebinding blocks, `opaque-tunnel-refused` for `refuseOpaqueTunnels`, `host-mismatch` for `requireHostMatch`, `ambiguous-request-target` for `ambiguousRequestTarget: "refuse"`, `tunnel-limit-reached` (`503`) for `maxTunnels`, `sigv4-denied` for unsupported SigV4 shapes, `plaintext_header_set` for cleartext `setHeaders`, and `method_refused` (`405`) for `TRACE`/`TRACK` — so tools and operators can tell which rule rejected a connection. On the plain-HTTP leg, a denial whose client sends `Accept: text/html` is rendered as a self-contained "Blocked by Sandbox" page (target, reason, and the `X-Proxy-Error` code, HTML-escaped) so browsers get a legible explanation; everything else keeps the plain-text body. `CONNECT` policy denials take a different path: the tunnel closes with no HTTP status, because browsers map any non-200 CONNECT status to a misleading interstitial while a closed tunnel reads as a plain connection failure; the denial stays observable through the violation event stream. Other `CONNECT` refusals (`refuseOpaqueTunnels`, resolved-address denial) keep their explicit status lines.

Allowed connections are observable too: `onNetworkAllowed` streams `network_allowed` events (source `allowlist`, `command-allowlist`, or `ask-callback`) after a request clears both the host/port filter and the resolved-address guard. `network.disabled` opts out of isolation entirely — no proxies, direct TCP/UDP, `(allow network*)` on macOS — while filesystem, credential, and Unix-socket restrictions still apply; proxy-dependent options are rejected at config validation when it is set.

### Filesystem Isolation

- **macOS:** `sandbox-exec` with dynamically generated Seatbelt profiles, supporting `{ path, literal: true }` literal entries and built-in mandatory write protection for `.git/hooks` and `.git/config` (unless `filesystem.allowGitConfig: true`).
- **Linux:** `bubblewrap` bind mounts marking paths read-only or read-write (with `{ path, literal: true }` support and built-in mandatory write denies for `.git/hooks` and `.git/config` in `cwd` and nested repos up to `mandatoryDenySearchDepth`), plus a minimal `--dev /dev` mount and explicit `--dev-bind` entries for `filesystem.allowDevices`.

## Unix Socket Restrictions (Linux)

On Linux (`x64` and `arm64`), a pre-built static `apply-seccomp` binary blocks `socket(AF_UNIX, ...)`, `socketpair(AF_UNIX, SOCK_DGRAM|SOCK_RAW, ...)`, `socket(AF_VSOCK, ...)`, and `io_uring_setup` / `io_uring_enter` / `io_uring_register` syscalls with `EPERM`:

1. Outer `bwrap` sets up filesystem, network, IPC, and PID namespaces.
2. `socat` network bridges start inside the sandbox.
3. `apply-seccomp` creates a nested user + PID + mount namespace, remounts `/proc`, sets `PR_SET_DUMPABLE=0` as PID 1, forks (dropping capabilities and setting `PR_SET_DUMPABLE=0` / `PR_SET_NO_NEW_PRIVS=1` in the outer stub too), applies the seccomp BPF filter via `prctl()`, and `exec`s the target command.

The nested PID namespace prevents the sandboxed command from inspecting or `ptrace`-ing the unfiltered `bwrap` init or `socat` helpers. Inherited Unix socket file descriptors or those passed via `SCM_RIGHTS` are not blocked. On unsupported architectures, set `allowAllUnixSockets: true` to run without seccomp socket blocking.

## Violation Monitoring

Denied operations return `EPERM` at the OS level.

- **macOS:** `SandboxViolationStore` taps into the macOS system sandbox violation log store for real-time alerts (when `telemetry.filesystem: false`, `file-*` / `kind: 'filesystem'` events are dropped while network and other Seatbelt denials remain active). You can also stream logs manually:
  ```bash
  log stream --predicate 'process == "sandbox-exec"' --style syslog
  ```
- **Linux:** `apply-seccomp`'s `USER_NOTIF` observer reports write-intent filesystem syscalls over a Unix observe socket and classifies them against `allowWrite`/`denyWrite`/`ignoreViolations` to emit `kind: 'filesystem'` violations in `SandboxViolationStore` (`allowDevices` paths are included in allowed write paths so `O_RDWR` opens on allowed `/dev` nodes do not emit false positives). Linux filesystem violation monitoring stays active in every configuration unless `telemetry.filesystem: false` is set (which skips starting the observer and observe socket altogether): `apply-seccomp` always runs, and `allowAllUnixSockets: true` (including when elevated by Linux `display`, PipeWire/PulseAudio, or `desktopPortals` capabilities) only swaps in a vsock-only BPF filter that keeps `AF_VSOCK` and `io_uring_*` blocked. Network proxy violations (`malformed`, `port`, `denied`, `allowlist`, `dns-rebinding`) remain active on both platforms. For manual syscall debugging, use `strace`:
  ```bash
  strace -f srt <your-command> 2>&1 | grep EPERM
  ```

## Security Limitations

- **Domain allowlists are not content inspection:** Allowing broad domains like `github.com` permits pushing or uploading to any repository on that host, and domain fronting may bypass host-based filtering.
- **Unix sockets:** Allowing sensitive sockets (e.g. `/var/run/docker.sock`) can grant host-level privilege escalation.
- **Broad write paths:** Allowing writes to `$PATH` directories, system configs, or shell profiles (`.bashrc`, `.zshrc`) can enable code execution outside the sandbox.
- **Linux proxy env vars:** Proxy routing on Linux relies on `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY`. Programs that ignore these variables cannot reach the network (`--unshare-net` still blocks direct connections).
- **Weakening flags:** `enableWeakerNestedSandbox`, `enableWeakerNetworkIsolation`, `allowAppleEvents`, `allowProcessSignals`, and `allowBrowserProcess` widen the attack surface — see [Configuration](./configuration.md#other-options) for details and only load them from trusted user config. The proxy opt-outs `allowUnauthenticatedSocksProxy` and `allowUnauthenticatedHttpProxy` belong in the same category: domain filtering still applies, but any local process that discovers the proxy port can use it while the sandbox is running.
- **Capability toggles:** `capabilities.display`, `capabilities.audioPlayback`/`audioCapture`, and `capabilities.desktopPortals` lift the process-wide seccomp `AF_UNIX` block on Linux (they set `allowAllUnixSockets`) so the sandbox can reach the Wayland/X11, audio, and D-Bus sockets they need. Treat them like weakening flags: only enable what a trusted command requires. The [sensitive-socket guardrail](./configuration.md#capabilities) denies the highest-risk host sockets in that mode (note that because it operates via `filesystem.denyRead`, it does not apply when `filesystem.disabled: true`). The guardrail is a denylist of known high-risk sockets, matched through symlinks so allowing an aliased path exempts its alias; a sensitive socket not on the list stays reachable under an allowed directory.
