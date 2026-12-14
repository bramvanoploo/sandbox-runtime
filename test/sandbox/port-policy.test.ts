import { describe, it, expect, afterAll } from 'bun:test'
import { spawnAsync } from '../helpers/spawn.js'
import { SandboxManager } from '../../src/sandbox/sandbox-manager.js'
import type { SandboxRuntimeConfig } from '../../src/sandbox/sandbox-config.js'
import { isLinux } from '../helpers/platform.js'

/**
 * Port-policy e2e tests that need a fresh SandboxManager per test: the ask
 * callback is fixed at initialize(), and the SOCKS-leg test needs the
 * manager's proxy env. Same %{http_code} technique as integration.test.ts:
 * '403' = denied by policy; '200'/'502' = gate passed (upstream reachable /
 * unreachable).
 */
describe.if(isLinux)('Port Policy E2E', () => {
  const GATE_PASSED_CODES = ['200', '502']

  const config = (
    network: Partial<SandboxRuntimeConfig['network']> = {},
  ): SandboxRuntimeConfig => ({
    network: {
      allowedDomains: ['example.com'],
      deniedDomains: [],
      allowUnauthenticatedSocksProxy: true,
      ...network,
    },
    filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
  })

  afterAll(async () => {
    await SandboxManager.reset()
  })

  async function curlCode(
    command: string,
  ): Promise<{ status: number; code: string }> {
    const result = await spawnAsync(
      await SandboxManager.wrapWithSandbox(command),
      {
        shell: true,
        encoding: 'utf8',
        timeout: 4000,
      },
    )
    return { status: result.status, code: result.stdout.trim() }
  }

  it('the ask callback cannot override a port denial', async () => {
    // Permissive callback (would allow anything) + a hard port cap.
    await SandboxManager.reset()
    await SandboxManager.initialize(
      config({ allowedPorts: [80] }),
      async () => true,
    )

    // The port gate runs before the callback: a non-listed port is denied
    // without asking, even for an allowlisted domain.
    const denied = await curlCode(
      `curl -s -o /dev/null -w '%{http_code}' --connect-timeout 2 --max-time 3 http://example.com:8080`,
    )
    expect(denied.code).toBe('403')

    // The callback path still works for policy-compliant traffic: a host
    // outside allowedDomains on a listed port is approved by the callback
    // (502 = gate passed, upstream unreachable) instead of denied.
    const callbackApproved = await curlCode(
      `curl -s -o /dev/null -w '%{http_code}' --connect-timeout 2 --max-time 3 http://nonmatching.example`,
    )
    expect(GATE_PASSED_CODES).toContain(callbackApproved.code)
  })

  it('applies port rules to the SOCKS leg', async () => {
    await SandboxManager.reset()
    await SandboxManager.initialize(config({ allowedPorts: [443] }))

    // The sandboxed client reaches the SOCKS leg via its proxy env URL
    // ($FTP_PROXY: socks5h://...@localhost:<bridge port>), so the test does
    // not hardcode the bridge topology.
    const denied = await curlCode(
      `curl --proxy "$FTP_PROXY" -s -o /dev/null --connect-timeout 2 --max-time 3 http://example.com:8080`,
    )
    // Denied port: the gate replies SOCKS 0x02 ("connection not allowed by
    // ruleset"), which curl reports as exit 97 (CURLE_PROXY). Exit 0 would
    // mean the tunnel was established; exit 6 would mean DNS failed.
    expect(denied.status).toBe(97)

    // Allowed port: full request through the SOCKS tunnel (live network
    // required — same exposure as the suite's other e2e assertions).
    SandboxManager.updateConfig(config({ allowedPorts: [80] }))
    const allowed = await curlCode(
      `curl --proxy "$FTP_PROXY" -s -o /dev/null -w '%{http_code}' --connect-timeout 2 --max-time 3 http://example.com`,
    )
    expect(GATE_PASSED_CODES).toContain(allowed.code)
  })
})
