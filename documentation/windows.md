# Windows Support (Alpha)

Windows support is **alpha**. Sandboxed processes run under a dedicated `srt-sandbox` local user account isolated by a Windows Filtering Platform (WFP) egress fence and per-session NTFS ACLs. No external dependencies are required — the `srt-win.exe` helper (`x64` and `arm64`) is bundled with the package.

## Setup

Run once per machine (self-elevates; triggers one UAC prompt, no logout required):

```powershell
npx @bramvanoploo/sandbox-runtime windows-install
```

This provisions the `srt-sandbox` local account (password stored DPAPI-encrypted in `%LOCALAPPDATA%\sandbox-runtime\state.db`), the `sandbox-runtime-users` local group, and the machine-wide WFP filter set. Re-running is idempotent and rotates the account password.

Programmatic helpers `installWindowsSandbox()` and `uninstallWindowsSandbox()` are also exported.

## Security Model

- **Process isolation:** `srt-win.exe` (`x64` and `arm64`) + `state.db` (`%LOCALAPPDATA%\sandbox-runtime\state.db`, protected by a fail-closed DACL) perform a two-hop launch (`CreateProcessWithLogonW` as `srt-sandbox`, then a restricted token inside a job object), isolating `%USERPROFILE%`, `%TEMP%`, and `HKCU` and structurally blocking surrogate-spawn escapes. Both the broker and runner lock down their process and thread DACLs fail-closed.
- **Network isolation:** WFP filters at `FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6` permit TCP loopback only inside `windows.proxyPortRange` (default `60080–60089`) and block all other outbound connections from the `srt-sandbox` SID, while `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4/V6` blocks inbound accepts (`6` filters total).
- **Filesystem isolation:** At `initialize()`, the sandbox stamps additive, inheriting explicit ACEs for `srt-sandbox` while preserving `SE_DACL_PROTECTED` and keeping pre-existing explicit `DENY` ACEs ahead of `srt-sandbox`'s `ALLOW` (`allowWrite` → `MODIFY` without `FILE_DELETE_CHILD`; `allowRead` → `READ|EXECUTE`; `denyRead`/`denyWrite` → `DENY` on target + `FILE_DELETE_CHILD` `DENY` on parent). `reset()` removes session ACEs (refcounted across concurrent hosts, with disk-before-DB-delete and crash recovery on next `initialize()`). Glob patterns are expanded at `initialize()` time.

## TLS Termination on Windows

`network.tlsTerminate` requires the MITM CA in the sandbox user's `CurrentUser\Root` store (used by `schannel` clients such as `System32\curl.exe`, PowerShell `Invoke-WebRequest`, .NET, and default-backend `git`):

```typescript
import { windowsTrustCa } from '@bramvanoploo/sandbox-runtime'
windowsTrustCa('/path/to/mitm-ca.crt') // or: srt-win user trust-ca <path>
```

`initialize()` verifies the installed CA thumbprint matches the session CA; calling `windowsTrustCa()` with a rotated CA removes the previous thumbprint from `CurrentUser\Root`. OpenSSL-backed clients (Node, Python, cargo, msys2 `curl`) use the injected env-var trust bundle (`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, etc.).

## Windows-Specific Configuration

Configure under the `windows` key:

- `windows.proxyPortRange` — `[low, high]` inclusive port range for the JS proxies (default `[60080, 60089]`; must match `windows-install --proxy-port-range`).
- `windows.sublayerGuid` — Custom WFP sublayer GUID (omit to use the default).
- `windows.srtWin.path` — Custom local drive-letter absolute path to `srt-win` when embedding its CLI into a multicall binary (UNC and drive-relative paths are rejected; spawns pass `--srt-win` as `argv[1]`).
- The `windows.sandboxUser` config key was removed — it was never read from configuration. The sandbox account name is chosen at install time: `windows-install --sandbox-user <name>` (default `srt-sandbox`).

## Known Limitations

- **Schannel certificate revocation:** CryptoAPI CRL/OCSP checks bypass proxy env vars and are blocked by WFP (`CRYPT_E_REVOCATION_OFFLINE`). Disable per tool when needed (`curl --ssl-no-revoke`, `git -c http.schannelCheckRevoke=false`, `CARGO_HTTP_CHECK_REVOKE=false`).
- **Per-user tool installs:** Tools under your user profile (nvm/fnm Node, per-user Scoop/winget, `pip install --user`) are not readable by `srt-sandbox`. Prefer machine-wide installs or add those paths to `filesystem.allowRead`.
- **Per-exec allow overrides:** `allowRead`/`allowWrite` must be set at `initialize()`, not per command in `wrapWithSandbox`.
- **Local `proxyAuthToken` visibility:** Passed via `--env` argv to `srt-win exec`, so same-session local principals with `PROCESS_QUERY_LIMITED_INFORMATION` can read it.
- **System DNS resolver:** `getaddrinfo()` via `Dnscache` succeeds even though `connect()` is blocked; direct UDP/53 tools (`nslookup`, `dig`) are fenced.

## Uninstall

```powershell
npx @bramvanoploo/sandbox-runtime windows-uninstall
```

Removes the WFP filters, `srt-sandbox` account/profile, `sandbox-runtime-users` group, and setup state. Delete `%LOCALAPPDATA%\sandbox-runtime` manually if you want a full sweep.
