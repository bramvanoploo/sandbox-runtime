import { describe, test, expect } from 'bun:test'
import {
  isInjectHostCoveredByAllowedDomains,
  matchesDomainPattern,
  matchesNetworkRule,
  parseNetworkPattern,
} from '../../src/sandbox/domain-pattern.js'

describe('parseNetworkPattern', () => {
  test('parses valid domains, wildcards, localhost, IPs, and :port variants', () => {
    expect(parseNetworkPattern('API.Example.com')).toEqual({
      host: 'api.example.com',
    })
    expect(parseNetworkPattern('api.openai.com:443')).toEqual({
      host: 'api.openai.com',
      port: 443,
    })
    expect(parseNetworkPattern('*.Anthropic.com:8443')).toEqual({
      host: '*.anthropic.com',
      port: 8443,
    })
    expect(parseNetworkPattern('localhost:11434')).toEqual({
      host: 'localhost',
      port: 11434,
    })
    expect(parseNetworkPattern('127.0.0.1')).toEqual({ host: '127.0.0.1' })
    expect(parseNetworkPattern('127.0.0.1:11434')).toEqual({
      host: '127.0.0.1',
      port: 11434,
    })
    expect(parseNetworkPattern('::1')).toEqual({ host: '::1' })
    expect(parseNetworkPattern('0:0:0:0:0:0:0:1')).toEqual({ host: '::1' })
    expect(parseNetworkPattern('[::1]')).toEqual({ host: '::1' })
    expect(parseNetworkPattern('[::1]:8080')).toEqual({
      host: '::1',
      port: 8080,
    })
    expect(parseNetworkPattern('[::ffff:127.0.0.1]:8080')).toEqual({
      host: '127.0.0.1',
      port: 8080,
    })
    expect(parseNetworkPattern('*')).toEqual({ host: '*' })
    expect(parseNetworkPattern('*:25')).toEqual({ host: '*', port: 25 })
    expect(parseNetworkPattern('example.com:1')).toEqual({
      host: 'example.com',
      port: 1,
    })
    expect(parseNetworkPattern('example.com:65535')).toEqual({
      host: 'example.com',
      port: 65535,
    })
  })

  test('rejects invalid patterns, ports, zone IDs, and numeric pseudo-domains', () => {
    const invalid = [
      '',
      'not-a-domain',
      'https://example.com:443',
      'example.com/path',
      'example.com:0',
      'example.com:65536',
      'example.com:080',
      'example.com:abc',
      'example.com:',
      ':443',
      '2001:db8:1:2:3:4:5:6:8080',
      '[::1%eth0]:8080',
      'fe80::1%eth0',
      '[127.0.0.1]:8080',
      '999.999.999.999',
      '127.0.0.999:80',
      '*.com:443',
      '*example.com',
      '*.',
      'example.com\n',
    ]
    for (const entry of invalid) {
      expect(parseNetworkPattern(entry)).toBeNull()
    }
  })
})

describe('matchesDomainPattern', () => {
  test('exact match is case-insensitive', () => {
    expect(matchesDomainPattern('API.Example.com', 'api.example.com')).toBe(
      true,
    )
  })

  test('wildcard matches strict subdomains only', () => {
    expect(matchesDomainPattern('a.example.com', '*.example.com')).toBe(true)
    expect(matchesDomainPattern('a.b.example.com', '*.example.com')).toBe(true)
    expect(matchesDomainPattern('example.com', '*.example.com')).toBe(false)
    expect(matchesDomainPattern('notexample.com', '*.example.com')).toBe(false)
  })

  test('strips :port suffix from pattern and canonicalizes IP literals', () => {
    expect(matchesDomainPattern('api.example.com', 'api.example.com:443')).toBe(
      true,
    )
    expect(matchesDomainPattern('0:0:0:0:0:0:0:1', '[::1]:8080')).toBe(true)
    expect(matchesDomainPattern('[::1]', '::1')).toBe(true)
    expect(matchesDomainPattern('::ffff:127.0.0.1', '127.0.0.1:8080')).toBe(
      true,
    )
  })

  test('refuses wildcard matching on IPv6 zone-ID payloads', () => {
    expect(
      matchesDomainPattern('::ffff:1.2.3.4%x.allowed.com', '*.allowed.com'),
    ).toBe(false)
  })

  test('unparseable patterns match nothing (fail closed)', () => {
    expect(matchesDomainPattern('example.com', 'not a domain')).toBe(false)
    expect(matchesNetworkRule('example.com', 443, 'not a domain')).toBe(false)
  })
})

describe('matchesNetworkRule', () => {
  test('enforces optional port constraints on domains, wildcards, IPs, and *', () => {
    expect(
      matchesNetworkRule('api.openai.com', 443, 'api.openai.com:443'),
    ).toBe(true)
    expect(matchesNetworkRule('api.openai.com', 80, 'api.openai.com:443')).toBe(
      false,
    )
    expect(matchesNetworkRule('api.openai.com', 80, 'api.openai.com')).toBe(
      true,
    )
    expect(
      matchesNetworkRule('sub.anthropic.com', 443, '*.anthropic.com:443'),
    ).toBe(true)
    expect(
      matchesNetworkRule('sub.anthropic.com', 8443, '*.anthropic.com:443'),
    ).toBe(false)
    expect(matchesNetworkRule('0:0:0:0:0:0:0:1', 8080, '[::1]:8080')).toBe(true)
    expect(matchesNetworkRule('::1', 8081, '[::1]:8080')).toBe(false)
    expect(matchesNetworkRule('::ffff:127.0.0.1', 8080, '127.0.0.1:8080')).toBe(
      true,
    )
    expect(matchesNetworkRule('smtp.example.com', 25, '*:25')).toBe(true)
    expect(matchesNetworkRule('smtp.example.com', 443, '*:25')).toBe(false)
  })
})

// Generic "is this pattern fully covered by that pattern list" predicate.
// Used for injectHosts ⊆ allowedDomains and, since tlsTerminate
// excludeDomains, for "could this injectHost ever be injected".
describe('isInjectHostCoveredByAllowedDomains', () => {
  test('exact host covered by an exact entry or a wildcard (including :port)', () => {
    expect(
      isInjectHostCoveredByAllowedDomains('api.example.com', [
        'api.example.com',
      ]),
    ).toBe(true)
    expect(
      isInjectHostCoveredByAllowedDomains('api.example.com', [
        'api.example.com:443',
      ]),
    ).toBe(true)
    expect(
      isInjectHostCoveredByAllowedDomains('api.example.com', ['*.example.com']),
    ).toBe(true)
    expect(
      isInjectHostCoveredByAllowedDomains('api.example.com', [
        '*.example.com:443',
      ]),
    ).toBe(true)
    expect(
      isInjectHostCoveredByAllowedDomains('api.example.com', ['example.com']),
    ).toBe(false)
    expect(isInjectHostCoveredByAllowedDomains('::1', ['[::1]:8080'])).toBe(
      true,
    )
  })

  test('a wildcard is never covered by exact entries', () => {
    expect(
      isInjectHostCoveredByAllowedDomains('*.example.com', [
        'api.example.com',
        'b.example.com',
      ]),
    ).toBe(false)
  })

  test('a wildcard is covered by an equal or ancestor wildcard only', () => {
    expect(
      isInjectHostCoveredByAllowedDomains('*.api.example.com', [
        '*.example.com',
      ]),
    ).toBe(true)
    expect(
      isInjectHostCoveredByAllowedDomains('*.api.example.com', [
        '*.example.com:443',
      ]),
    ).toBe(true)
    expect(
      isInjectHostCoveredByAllowedDomains('*.example.com', [
        '*.api.example.com',
      ]),
    ).toBe(false)
    expect(isInjectHostCoveredByAllowedDomains('*.example.com', ['*'])).toBe(
      true,
    )
  })
})
