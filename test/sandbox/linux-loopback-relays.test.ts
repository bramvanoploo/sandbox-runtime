import { describe, test, expect } from 'bun:test'
import * as fs from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  enumerateLoopbackListeners,
  initializeLinuxNetworkBridge,
  wrapCommandWithSandboxLinux,
} from '../../src/sandbox/linux-sandbox-utils.js'
import { isLinux } from '../helpers/platform.js'

// Loopback parity: the host's loopback listeners are relayed into the sandbox
// netns on the same ports, so apps that dial localhost (opencode-desktop and
// friends) reach their backends instead of failing on an empty netns.
describe('enumerateLoopbackListeners', () => {
  function fakeProc(
    rows: Array<{ table: 'tcp' | 'tcp6'; local: string }>,
  ): string {
    const dir = fs.mkdtempSync(join(tmpdir(), 'srt-loopback-enum-'))
    fs.mkdirSync(`${dir}/net`, { recursive: true })
    for (const table of ['tcp', 'tcp6']) {
      const lines = rows
        .filter(r => r.table === table)
        .map((r, i) => `${i}: ${r.local} 00000000:0000 0A 0 0 0:0 0 0 4242 1 0`)
      fs.writeFileSync(
        `${dir}/net/${table}`,
        ['sl local_address rem_address st', ...lines].join('\n'),
      )
    }
    return dir
  }

  test('dedupes by port, skips non-listeners and non-loopback, honours excludes', () => {
    const dir = fakeProc([
      { table: 'tcp', local: '0100007F:C0DE' }, // 127.0.0.1:49374
      { table: 'tcp', local: '0100007F:C0DE' }, // duplicate row
      { table: 'tcp', local: '0100007F:0C38' }, // proxy port
      { table: 'tcp', local: '00000000:1F90' }, // wildcard bind: not loopback-only
      { table: 'tcp6', local: '00000000000000000000000001000000:0050' }, // [::1]:80
      { table: 'tcp6', local: '00000000000000000000ffff00000100007f:0050' }, // ::ffff:127.0.0.1:80
    ])
    const listeners = enumerateLoopbackListeners(dir, [3128])
    expect(listeners).toEqual([
      { port: 80, v6Only: true },
      { port: 49374, v6Only: false },
    ])
    fs.rmSync(dir, { recursive: true, force: true })
  })

  test('UDP tables are ignored (TCP-only loopback parity)', () => {
    const dir = fs.mkdtempSync(join(tmpdir(), 'srt-loopback-udp-'))
    fs.mkdirSync(`${dir}/net`, { recursive: true })
    fs.writeFileSync(
      `${dir}/net/udp`,
      'sl local_address rem_address st\n0: 0100007F:0050 00000000:0000 07 0 0 0:0 0 0 4242 1 0\n',
    )
    expect(enumerateLoopbackListeners(dir)).toEqual([])
    fs.rmSync(dir, { recursive: true, force: true })
  })

  test('missing tables yield nothing instead of throwing', () => {
    const dir = fs.mkdtempSync(join(tmpdir(), 'srt-loopback-empty-'))
    expect(enumerateLoopbackListeners(dir)).toEqual([])
    fs.rmSync(dir, { recursive: true, force: true })
  })
})

// bwrap and socat are Linux-only here: the in-sandbox listeners and the host
// relays both depend on Linux bridge semantics.
describe.if(isLinux)(
  'buildSandboxCommand via wrapCommandWithSandboxLinux',
  () => {
    test('relays get in-sandbox listeners, a bind, and the EXIT trap', async () => {
      // wrap() validates the bridge sockets exist before building the script.
      const dir = fs.mkdtempSync(join(tmpdir(), 'srt-relay-cmd-'))
      const http = `${dir}/http.sock`
      const socks = `${dir}/socks.sock`
      const relay = `${dir}/loop-49374.sock`
      for (const p of [http, socks, relay]) fs.writeFileSync(p, '')
      const script = await wrapCommandWithSandboxLinux({
        command: 'true',
        needsNetworkRestriction: true,
        httpSocketPath: http,
        socksSocketPath: socks,
        loopbackSockets: [{ port: 49374, socketPath: relay }],
      })
      expect(script).toContain('TCP-LISTEN:49374,fork,reuseaddr,nodelay')
      expect(script).toContain(`UNIX-CONNECT:${relay}`)
      // The relay socket must be bind-mounted like the proxy sockets, or the
      // in-sandbox listener dials a path that does not exist under denyRead.
      expect(script).toContain(`--bind ${relay} ${relay}`)
      expect(script).toMatch(/kill \$_srt_p1 \$_srt_p2 \$_srt_p3 2>\/dev\/null/)
      fs.rmSync(dir, { recursive: true, force: true })
    })
  },
)

describe.if(isLinux)('initializeLinuxNetworkBridge relays', () => {
  test('spawns one host socat per relay and reports it in the context', async () => {
    // A port nothing listens on is fine: the relay accepts sandbox connections
    // and only fails when dialling upstream.
    const ctx = await initializeLinuxNetworkBridge(3128, 1080, undefined, [
      { port: 39997, v6Only: false },
    ])
    try {
      expect(ctx.loopbackRelays).toHaveLength(1)
      const relay = ctx.loopbackRelays[0]
      expect(relay.port).toBe(39997)
      expect(relay.process.pid).toBeGreaterThan(0)
      expect(fs.existsSync(relay.socketPath)).toBe(true)
    } finally {
      ctx.httpBridgeProcess.kill()
      ctx.socksBridgeProcess.kill()
      for (const relay of ctx.loopbackRelays) relay.process.kill()
      if (ctx.bridgeDir)
        fs.rmSync(ctx.bridgeDir, { recursive: true, force: true })
    }
  }, 20_000)
})
