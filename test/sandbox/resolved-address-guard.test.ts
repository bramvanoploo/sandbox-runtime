import { describe, test, expect } from 'bun:test'
import { request as httpRequest } from 'node:http'
import { BlockList, connect, type AddressInfo } from 'node:net'
import {
  addRange,
  addressInSet,
  embeddedIPv4,
  isLoopbackAddress,
  isLoopbackName,
  mappedIPv4,
  parseAddressRange,
} from '../../src/sandbox/address.js'
import {
  createResolvedAddressGuard,
  isResolvedAddressDenied,
  ResolvedAddressDeniedError,
} from '../../src/sandbox/resolved-address-guard.js'
import { createHttpProxyServer } from '../../src/sandbox/http-proxy.js'
import { createSandboxManager } from '../../src/sandbox/sandbox-manager.js'
import { parseNetworkPattern } from '../../src/sandbox/domain-pattern.js'
import { SandboxRuntimeConfigSchema } from '../../src/sandbox/sandbox-config.js'
import { isSupportedPlatform } from '../helpers/platform.js'

describe('address utilities', () => {
  test('parseAddressRange handles IPv4, IPv6, CIDR, mapped IPv4, and zone IDs', () => {
    expect(parseAddressRange('10.0.0.0/8')).toEqual({
      address: '10.0.0.0',
      prefix: 8,
      family: 'ipv4',
    })
    expect(parseAddressRange('::1')).toEqual({
      address: '::1',
      prefix: 128,
      family: 'ipv6',
    })
    expect(parseAddressRange('::ffff:10.0.0.0/104')).toEqual({
      address: '10.0.0.0',
      prefix: 8,
      family: 'ipv4',
    })
    expect(parseAddressRange('fe80::1%eth0/64')).toEqual({
      address: 'fe80::1',
      prefix: 64,
      family: 'ipv6',
    })
    expect(parseAddressRange('::ffff:10.0.0.0/64')).toBeUndefined()
    expect(parseAddressRange('not-an-ip')).toBeUndefined()
    expect(parseAddressRange('10.0.0.1/33')).toBeUndefined()
  })

  test('mappedIPv4 and embeddedIPv4 decode special IPv6 transition encodings', () => {
    expect(mappedIPv4('::ffff:127.0.0.1')).toBe('127.0.0.1')
    expect(mappedIPv4('::1')).toBeUndefined()
    expect(embeddedIPv4('64:ff9b::169.254.169.254')).toBe('169.254.169.254')
    expect(embeddedIPv4('2002:a9fe:a9fe::1')).toBe('169.254.169.254')
    expect(embeddedIPv4('::ffff:0:127.0.0.1')).toBe('127.0.0.1')
    expect(embeddedIPv4('2001:db8::1')).toBeUndefined()
  })

  test('isLoopbackAddress and isLoopbackName recognize loopback forms', () => {
    expect(isLoopbackAddress('127.0.0.1')).toBe(true)
    expect(isLoopbackAddress('127.42.0.1')).toBe(true)
    expect(isLoopbackAddress('::1')).toBe(true)
    expect(isLoopbackAddress('::ffff:127.0.0.1')).toBe(true)
    expect(isLoopbackAddress('8.8.8.8')).toBe(false)

    expect(isLoopbackName('localhost')).toBe(true)
    expect(isLoopbackName('LOCALHOST.')).toBe(true)
    expect(isLoopbackName('app.localhost')).toBe(true)
    expect(isLoopbackName('notlocalhost')).toBe(false)
  })

  test('addRange and addressInSet handle zoned IPv6 lookups', () => {
    const bl = new BlockList()
    expect(addRange(bl, 'fe80::/10')).toBe(true)
    expect(addressInSet(bl, 'fe80::1%en0')).toBe(true)
    expect(addressInSet(bl, '2001:db8::1')).toBe(false)
  })
})

describe('createResolvedAddressGuard', () => {
  const localAddrs = () => ['192.0.2.50']

  test('blocks loopback, link-local, metadata, unspecified, multicast, broadcast, and host interface IPs', () => {
    const guard = createResolvedAddressGuard({ localAddresses: localAddrs })
    expect(guard.permits('evil.test', '127.0.0.1', 443)).toBe(false)
    expect(guard.permits('evil.test', '::1', 443)).toBe(false)
    expect(guard.permits('evil.test', '0.0.0.0', 443)).toBe(false)
    expect(guard.permits('evil.test', '169.254.169.254', 80)).toBe(false)
    expect(guard.permits('evil.test', 'fe80::1', 80)).toBe(false)
    expect(guard.permits('evil.test', '224.0.0.1', 80)).toBe(false)
    expect(guard.permits('evil.test', '255.255.255.255', 80)).toBe(false)
    expect(guard.permits('evil.test', '168.63.129.16', 80)).toBe(false)
    expect(guard.permits('evil.test', 'fd00:ec2::254', 80)).toBe(false)
    expect(guard.permits('evil.test', '64:ff9b::169.254.169.254', 80)).toBe(
      false,
    )
    expect(guard.permits('evil.test', '192.0.2.50', 443)).toBe(false)
    expect(guard.permits('example.com', '93.184.216.34', 443)).toBe(true)
  })

  test('enforces configurable deniedResolvedAddresses CIDRs while keeping private ranges opt-in', () => {
    const defaultGuard = createResolvedAddressGuard({
      localAddresses: () => [],
    })
    expect(defaultGuard.permits('intranet.corp', '10.20.30.40', 443)).toBe(true)

    const strictGuard = createResolvedAddressGuard({
      deniedResolvedAddresses: ['10.0.0.0/8', 'fc00::/7'],
      localAddresses: () => [],
    })
    expect(strictGuard.permits('intranet.corp', '10.20.30.40', 443)).toBe(false)
    expect(strictGuard.permits('intranet.corp', 'fd12:3456::1', 443)).toBe(
      false,
    )
    expect(strictGuard.permits('public.example', '93.184.216.34', 443)).toBe(
      true,
    )
  })

  test('allows IP literals directly, localhost to loopback only, and allowlisted IP carve-outs', () => {
    const guard = createResolvedAddressGuard({
      allowedDomains: ['10.1.2.3:8443'],
      deniedResolvedAddresses: ['10.0.0.0/8'],
      localAddresses: () => [],
    })
    expect(guard.permits('127.0.0.1', '127.0.0.1', 80)).toBe(true)
    expect(guard.permits('localhost', '127.0.0.1', 80)).toBe(true)
    expect(guard.permits('localhost', '93.184.216.34', 80)).toBe(false)
    expect(guard.permits('svc.internal', '10.1.2.3', 8443)).toBe(true)
    expect(guard.permits('svc.internal', '10.1.2.3', 80)).toBe(false)
  })

  test('lookupFor drops blocked answers, keeps surviving ones, and emits ResolvedAddressDeniedError when all blocked', async () => {
    const deniedCalls: Array<{
      hostname: string
      port: number
      reason: string
    }> = []
    const guard = createResolvedAddressGuard({
      deniedResolvedAddresses: ['10.0.0.0/8'],
      localAddresses: () => [],
      resolve: (hostname, _opts, cb) => {
        if (hostname === 'mixed.test') {
          cb(null, [
            { address: '10.0.0.1', family: 4 },
            { address: '93.184.216.34', family: 4 },
          ])
        } else {
          cb(null, [{ address: '169.254.169.254', family: 4 }])
        }
      },
      onDenied: (hostname, port, reason) =>
        deniedCalls.push({ hostname, port, reason }),
    })

    const lookup = guard.lookupFor(443)

    const mixedResult = await new Promise<{ addr: string; fam: number }>(
      (resolve, reject) => {
        lookup('mixed.test', {}, (err, addr, fam) => {
          if (err) reject(err)
          else resolve({ addr: addr as unknown as string, fam })
        })
      },
    )
    expect(mixedResult).toEqual({ addr: '93.184.216.34', fam: 4 })

    const blockedErr = await new Promise<unknown>(resolve => {
      lookup('rebind.test', {}, err => resolve(err))
    })
    expect(isResolvedAddressDenied(blockedErr)).toBe(true)
    expect(blockedErr).toBeInstanceOf(ResolvedAddressDeniedError)
    expect((blockedErr as ResolvedAddressDeniedError).reason).toContain(
      'link-local',
    )
    expect(deniedCalls).toHaveLength(1)
    expect(deniedCalls[0]?.hostname).toBe('rebind.test')
  })

  test('schema validates network.deniedResolvedAddresses entries', () => {
    const base = {
      network: { allowedDomains: ['example.com'], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    }
    expect(
      SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          ...base.network,
          deniedResolvedAddresses: ['10.0.0.0/8', 'fc00::/7', '192.168.1.1'],
        },
      }).success,
    ).toBe(true)

    expect(
      SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          ...base.network,
          deniedResolvedAddresses: ['not-a-cidr'],
        },
      }).success,
    ).toBe(false)
  })

  test('HTTP proxy returns 403 address_not_allowed on both plain HTTP and CONNECT when guard refuses resolved IP', async () => {
    const guard = createResolvedAddressGuard({
      deniedResolvedAddresses: ['10.0.0.0/8'],
      localAddresses: () => [],
      resolve: (_host, _opts, cb) =>
        cb(null, [{ address: '10.99.0.1', family: 4 }]),
    })
    const proxy = createHttpProxyServer({
      filter: () => true,
      lookupForPort: guard.lookupFor,
    })
    await new Promise<void>(r => proxy.listen(0, '127.0.0.1', r))
    const proxyPort = (proxy.address() as AddressInfo).port
    try {
      const httpRes = await new Promise<{
        status: number | undefined
        errorHeader: string | string[] | undefined
        body: string
      }>((resolve, reject) => {
        const req = httpRequest(
          {
            host: '127.0.0.1',
            port: proxyPort,
            path: 'http://rebind.example.test:80/',
          },
          res => {
            const chunks: Buffer[] = []
            res.on('data', d => chunks.push(d))
            res.on('end', () =>
              resolve({
                status: res.statusCode,
                errorHeader: res.headers['x-proxy-error'],
                body: Buffer.concat(chunks).toString('utf8'),
              }),
            )
          },
        )
        req.on('error', reject)
        req.end()
      })
      expect(httpRes.status).toBe(403)
      expect(httpRes.errorHeader).toBe('address_not_allowed')
      expect(httpRes.body).toContain('listed address')

      const connectRes = await new Promise<string>((resolve, reject) => {
        const sock = connect(proxyPort, '127.0.0.1', () => {
          sock.write(
            'CONNECT rebind.example.test:443 HTTP/1.1\r\nHost: rebind.example.test:443\r\n\r\n',
          )
        })
        const chunks: Buffer[] = []
        sock.on('data', d =>
          chunks.push(Buffer.isBuffer(d) ? d : Buffer.from(d)),
        )
        sock.on('error', reject)
        sock.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
      })
      expect(connectRes).toContain('HTTP/1.1 403 Forbidden')
      expect(connectRes).toContain('X-Proxy-Error: address_not_allowed')
    } finally {
      proxy.closeAllConnections?.()
      await new Promise<void>(r => proxy.close(() => r()))
    }
  })

  test.if(isSupportedPlatform)(
    'SandboxManager updateConfig() hot-swaps resolved-address rules live',
    async () => {
      const mgr = createSandboxManager()
      await mgr.initialize({
        network: { allowedDomains: ['localhost'], deniedDomains: [] },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      })
      try {
        const token = mgr.getProxyAuthToken()!
        const proxyPort = mgr.getProxyPort()!
        // Initially localhost is allowed (connection refused -> 502, not 403)
        const probe = () =>
          new Promise<{
            status: number | undefined
            errHdr: string | string[] | undefined
          }>((resolve, reject) => {
            const req = httpRequest(
              {
                host: '127.0.0.1',
                port: proxyPort,
                path: 'http://localhost:1/',
                headers: {
                  'Proxy-Authorization': `Basic ${Buffer.from(`srt:${token}`).toString('base64')}`,
                },
              },
              res => {
                res.resume()
                res.on('end', () =>
                  resolve({
                    status: res.statusCode,
                    errHdr: res.headers['x-proxy-error'],
                  }),
                )
              },
            )
            req.on('error', reject)
            req.end()
          })

        expect((await probe()).status).toBe(502)

        // Hot-reload deniedDomains with loopback IPs -> guard now refuses with 403 address_not_allowed
        mgr.updateConfig({
          network: {
            allowedDomains: ['localhost'],
            deniedDomains: ['127.0.0.1', '::1'],
          },
          filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
        })
        const afterUpdate = await probe()
        expect(afterUpdate.status).toBe(403)
        expect(afterUpdate.errHdr).toBe('address_not_allowed')
      } finally {
        await mgr.reset()
      }
    },
  )

  test('embeddedIPv4 excludes :: and ::1, and parseNetworkPattern rejects hex IPv4 as a domain', () => {
    expect(embeddedIPv4('::1')).toBeUndefined()
    expect(embeddedIPv4('::')).toBeUndefined()
    expect(embeddedIPv4('::ffff:127.0.0.1')).toBe('127.0.0.1')
    expect(parseNetworkPattern('0x7f.0.0.1')).toBeNull()

    // Denying 0.0.0.1 must NOT accidentally block localhost -> ::1
    const guard = createResolvedAddressGuard({
      allowedDomains: ['localhost'],
      deniedDomains: ['0.0.0.1'],
    })
    expect(guard.permits('localhost', '::1', 80)).toBe(true)
  })
})
