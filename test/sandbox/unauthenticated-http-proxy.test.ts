import { afterEach, describe, expect, it } from 'bun:test'
import { SandboxManager } from '../../src/sandbox/sandbox-manager.js'
import type { SandboxRuntimeConfig } from '../../src/sandbox/sandbox-config.js'
import { rawResponse } from '../helpers/raw-http.js'

/**
 * `allowUnauthenticatedHttpProxy` is the HTTP-leg counterpart of
 * `allowUnauthenticatedSocksProxy`: clients that cannot send
 * Proxy-Authorization (Chromium with --proxy-server) must still reach the
 * allowlist filter instead of being 407'd at the auth gate. Uses a denied
 * host so no egress happens — only the gate's reply is asserted.
 */
const config = (
  network: Partial<SandboxRuntimeConfig['network']> = {},
): SandboxRuntimeConfig => ({
  network: { allowedDomains: [], deniedDomains: [], ...network },
  filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
})

/** Plain-HTTP GET through the mux, without any Proxy-Authorization header. */
function plainRequest(proxyPort: number): Promise<string> {
  return rawResponse(
    proxyPort,
    'GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n' +
      'Accept: text/html\r\nConnection: close\r\n\r\n',
  )
}

describe('allowUnauthenticatedHttpProxy', () => {
  afterEach(async () => {
    await SandboxManager.reset()
  })

  it('lets a plain-HTTP request reach the allowlist without credentials', async () => {
    await SandboxManager.initialize(
      config({ allowUnauthenticatedHttpProxy: true }),
    )
    const res = await plainRequest(SandboxManager.getProxyPort()!)
    // 403 = filtered by policy; 407 would mean the auth gate ran first.
    expect(res).toContain('403')
    expect(res).not.toContain('407')
  })

  it('still requires the session token by default', async () => {
    await SandboxManager.initialize(config())
    const res = await plainRequest(SandboxManager.getProxyPort()!)
    expect(res).toContain('407')
  })

  it('cannot be toggled by updateConfig', async () => {
    await SandboxManager.initialize(
      config({ allowUnauthenticatedHttpProxy: true }),
    )
    expect(() => SandboxManager.updateConfig(config())).toThrow(
      /allowUnauthenticatedHttpProxy/,
    )
  })
})
