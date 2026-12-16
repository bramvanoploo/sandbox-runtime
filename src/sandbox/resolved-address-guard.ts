/**
 * Resolved-address guard for hostname destinations.
 *
 * Wraps `dns.lookup` so a direct dial resolves once, drops denied addresses,
 * and connects to a surviving one — preventing DNS rebinding from routing an
 * allow-listed hostname to loopback, link-local, cloud metadata, local host
 * interfaces, `deniedDomains` IP literals, or configured
 * `network.deniedResolvedAddresses` CIDR/IP entries.
 */
import {
  lookup as dnsLookup,
  type LookupAddress,
  type LookupAllOptions,
} from 'node:dns'
import { BlockList, isIP, type LookupFunction } from 'node:net'
import { networkInterfaces } from 'node:os'
import { logForDebugging } from '../utils/debug.js'
import { ipLiteralRules, type IpLiteralRule } from './domain-pattern.js'
import {
  addRange,
  addressInSet,
  embeddedIPv4,
  isLoopbackAddress,
  isLoopbackName,
  LOOPBACK_RANGES,
} from './address.js'

/**
 * Cloud instance-metadata / platform endpoints outside link-local space.
 */
const CLOUD_METADATA_ADDRESSES: readonly string[] = [
  '100.100.100.200', // Alibaba Cloud
  '168.63.129.16', // Azure WireServer / host agent endpoint
  '192.0.0.192', // Oracle Cloud Infrastructure Classic
  'fd00:ec2::/32', // AWS IPv6 service block (IMDS, EKS Pod Identity, DNS, NTP)
  'fd20:ce::254', // Google Cloud, IPv6-only instances
  'fd00:c1::a9fe:a9fe', // Oracle Cloud Infrastructure IPv6
  'fd00:42::42', // Scaleway IPv6
  'fd00:a9fe:a9fe::1', // Akamai / Linode IPv6
  'fd00:100::100:200', // Alibaba Cloud IPv6
]

const DENIED_CLASSES: ReadonlyArray<readonly [string, readonly string[]]> = [
  ['a loopback address', LOOPBACK_RANGES],
  ['an unspecified address', ['0.0.0.0/8', '::']],
  ['a link-local address', ['169.254.0.0/16', 'fe80::/10']],
  ['a multicast address', ['224.0.0.0/4', 'ff00::/8']],
  ['the broadcast address', ['255.255.255.255']],
  ['a cloud metadata address', CLOUD_METADATA_ADDRESSES],
]

const REASON_ORDER: readonly string[] = [
  'a deny-listed address',
  ...DENIED_CLASSES.map(([why]) => why),
  'a listed address',
  "one of this host's addresses",
  'a non-loopback address',
  'an unparsable address',
]

/** Unicast addresses currently assigned to this host's network interfaces. */
export function localInterfaceAddresses(): string[] {
  let byInterface: ReturnType<typeof networkInterfaces>
  try {
    byInterface = networkInterfaces()
  } catch {
    return []
  }
  return Object.values(byInterface)
    .flat()
    .flatMap(i => (i ? [i.address] : []))
}

export class ResolvedAddressDeniedError extends Error {
  readonly hostname: string
  readonly reason: string
  readonly addresses: readonly string[]
  readonly code = 'ERR_SRT_RESOLVED_ADDRESS_DENIED'

  constructor(hostname: string, reason: string, addresses: readonly string[]) {
    super(`Connection to ${hostname} blocked: ${reason}`)
    this.hostname = hostname
    this.reason = reason
    this.addresses = addresses
    this.name = 'ResolvedAddressDeniedError'
  }
}

export function isResolvedAddressDenied(
  err: unknown,
): err is ResolvedAddressDeniedError {
  return err instanceof ResolvedAddressDeniedError
}

/**
 * Wrap a `LookupFunction` so `onAllowed` fires once DNS resolution settles
 * without a `ResolvedAddressDeniedError` (including on normal lookup failures
 * such as ENOTFOUND, where sandbox policy permitted the host/port).
 */
export function wrapLookupForAllowed(
  lookup: LookupFunction,
  onAllowed: () => void,
): LookupFunction {
  return (hostname, options, callback) => {
    lookup(hostname, options, ((
      err: NodeJS.ErrnoException | null,
      ...rest: unknown[]
    ) => {
      if (!isResolvedAddressDenied(err)) {
        onAllowed()
      }
      ;(
        callback as (
          e: NodeJS.ErrnoException | null,
          ...args: unknown[]
        ) => void
      )(err, ...rest)
    }) as Parameters<LookupFunction>[2])
  }
}

/**
 * The lookup to dial with, wired so `onAllowed` fires exactly once: when the
 * address guard settles without a denial — or immediately when no DNS lookup
 * will run (IP literal host, or no guard lookup configured).
 */
export function wireLookupToAllowed(
  lookup: LookupFunction | undefined,
  host: string,
  onAllowed: (() => void) | undefined,
): LookupFunction | undefined {
  if (!onAllowed) return lookup
  if (!lookup || isIP(host) !== 0) {
    onAllowed()
    return lookup
  }
  return wrapLookupForAllowed(lookup, onAllowed)
}

interface RuleSet {
  anyPort: BlockList
  byPort: Map<number, BlockList>
}

function buildRuleSet(rules: readonly (string | IpLiteralRule)[]): RuleSet {
  const set: RuleSet = { anyPort: new BlockList(), byPort: new Map() }
  for (const rule of rules) {
    const { range, port } =
      typeof rule === 'string' ? { range: rule, port: undefined } : rule
    let list = port === undefined ? set.anyPort : set.byPort.get(port)
    if (!list) {
      list = new BlockList()
      if (port !== undefined) set.byPort.set(port, list)
    }
    if (!addRange(list, range)) {
      throw new Error(
        `Invalid IP address or CIDR range: ${JSON.stringify(range)}`,
      )
    }
  }
  return set
}

function inRuleSet(set: RuleSet, address: string, port: number): boolean {
  const forPort = set.byPort.get(port)
  return (
    addressInSet(set.anyPort, address) ||
    (forPort !== undefined && addressInSet(forPort, address))
  )
}

export type ResolveAllFn = (
  hostname: string,
  options: LookupAllOptions,
  callback: (
    err: NodeJS.ErrnoException | null,
    addresses: LookupAddress[],
  ) => void,
) => void

export interface ResolvedAddressGuardOptions {
  allowedDomains?: readonly string[]
  deniedDomains?: readonly string[]
  deniedResolvedAddresses?: readonly string[]
  resolve?: ResolveAllFn
  localAddresses?: () => readonly string[]
  onDenied?: (
    hostname: string,
    port: number,
    reason: string,
    addresses: readonly string[],
  ) => void
}

export interface ResolvedAddressGuard {
  permits(hostname: string, address: string, port: number): boolean
  lookupFor(port: number): LookupFunction
}

export function createResolvedAddressGuard(
  opts: ResolvedAddressGuardOptions = {},
): ResolvedAddressGuard {
  const refused = buildRuleSet(ipLiteralRules(opts.deniedDomains ?? []))
  const allowed = buildRuleSet(ipLiteralRules(opts.allowedDomains ?? []))
  const denied: Array<[string, RuleSet]> = [
    ...DENIED_CLASSES.map(([why, ranges]): [string, RuleSet] => [
      why,
      buildRuleSet(ranges),
    ]),
    ['a listed address', buildRuleSet(opts.deniedResolvedAddresses ?? [])],
  ]
  const resolve: ResolveAllFn =
    opts.resolve ??
    ((hostname, options, cb) => {
      dnsLookup(hostname, options, cb)
    })

  const localSet = (): BlockList => {
    const list = new BlockList()
    for (const a of (opts.localAddresses ?? localInterfaceAddresses)()) {
      addRange(list, a)
    }
    return list
  }

  const denial = (
    hostname: string,
    address: string,
    port: number,
    local: BlockList,
  ): string | undefined => {
    if (isIP(hostname) !== 0) return undefined
    if (isIP(address) === 0) return 'an unparsable address'

    const v4 = embeddedIPv4(address)
    const denies = (set: RuleSet): boolean =>
      inRuleSet(set, address, port) ||
      (v4 !== undefined && inRuleSet(set, v4, port))

    if (denies(refused)) return 'a deny-listed address'
    if (inRuleSet(allowed, address, port)) return undefined
    if (isLoopbackName(hostname)) {
      return isLoopbackAddress(address) ? undefined : 'a non-loopback address'
    }
    const why = denied.find(([, set]) => denies(set))?.[0]
    if (why) return why
    if (
      addressInSet(local, address) ||
      (v4 !== undefined && addressInSet(local, v4))
    ) {
      return "one of this host's addresses"
    }
    return undefined
  }

  const lookupFor =
    (port: number): LookupFunction =>
    (hostname, options, callback) => {
      const lookupOpts =
        typeof options === 'number'
          ? { family: options, all: true as const }
          : { ...options, all: true as const }
      resolve(hostname, lookupOpts, (err, addresses) => {
        if (err) {
          ;(callback as (e: NodeJS.ErrnoException | null) => void)(err)
          return
        }
        const local = localSet()
        const kept: LookupAddress[] = []
        const dropped: string[] = []
        const whys = new Set<string>()
        for (const a of addresses) {
          const why = denial(hostname, a.address, port, local)
          if (why === undefined) {
            kept.push(a)
          } else {
            dropped.push(a.address)
            whys.add(why)
          }
        }
        const classes = REASON_ORDER.filter(w => whys.has(w))
        if (dropped.length > 0) {
          logForDebugging(
            `Denied address(es) for ${hostname}:${port}: ${dropped.join(', ')} (${classes.join('; ')})`,
          )
        }
        const first = kept[0]
        if (!first) {
          if (dropped.length > 0) {
            const reason = `resolved to ${classes.join(' / ')}`
            opts.onDenied?.(hostname, port, reason, dropped)
            const blocked = new ResolvedAddressDeniedError(
              hostname,
              reason,
              dropped,
            )
            ;(callback as (e: NodeJS.ErrnoException | null) => void)(blocked)
          } else {
            const notFound = Object.assign(
              new Error(`getaddrinfo ENOTFOUND ${hostname}`),
              { code: 'ENOTFOUND' },
            )
            ;(callback as (e: NodeJS.ErrnoException | null) => void)(notFound)
          }
          return
        }
        if (typeof options === 'object' && options !== null && options.all) {
          ;(callback as (e: null, addrs: LookupAddress[]) => void)(null, kept)
        } else {
          ;(callback as (e: null, addr: string, fam: number) => void)(
            null,
            first.address,
            first.family,
          )
        }
      })
    }

  return {
    permits: (hostname, address, port) =>
      denial(hostname, address, port, localSet()) === undefined,
    lookupFor,
  }
}
