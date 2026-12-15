/**
 * MITM CA loader/generator for the in-process TLS-terminating proxy.
 *
 * The CA is supplied via `network.tlsTerminate.{caCertPath,caKeyPath}` (see
 * sandbox-config.ts). If both paths are omitted, SRT generates an ephemeral
 * RSA-2048 self-signed CA into a temp directory; the cert path is what the
 * trust env vars point at. The caller is responsible for cleaning up via
 * `disposeMitmCASync()` (SandboxManager.reset() does this).
 */

import forge from 'node-forge'
import { sign as cryptoSign } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, dirname } from 'node:path'
import { rootCertificates, type SecureContext } from 'node:tls'
import { logForDebugging } from '../utils/debug.js'
import type { LeafCert } from './mitm-leaf.js'

const { asn1, pki, md, random, util } = forge

// node-forge exports pki.getTBSCertificate at runtime; @types/node-forge omits it.
const getTBSCertificate = (
  pki as unknown as {
    getTBSCertificate: (c: forge.pki.Certificate) => forge.asn1.Asn1
  }
).getTBSCertificate

/**
 * Matches one PEM CERTIFICATE block. Used to extract just the certificates
 * out of files listed in tlsTerminate.extraCaCertPaths before they are
 * copied into the (world-readable) trust bundle.
 */
const PEM_CERT_BLOCK =
  /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g

const PEM_KEY_BLOCK =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/

export type MitmCA = {
  certPath: string
  keyPath: string
  /**
   * PEM bundle the sandboxed child's trust env vars point at: this CA
   * followed by the host's regular roots (Node's bundled Mozilla store plus
   * the parent's NODE_EXTRA_CA_CERTS, if any) and any configured
   * tlsTerminate.extraCaCertPaths. Most of the per-tool vars
   * (SSL_CERT_FILE, CURL_CA_BUNDLE, REQUESTS_CA_BUNDLE, ...) REPLACE the
   * tool's trust store rather than extend it, so pointing them at the CA
   * alone would leave the child unable to verify any real certificate —
   * which matters for connections SRT does not terminate
   * (tlsTerminate.excludeDomains). Always lives in an SRT-owned temp dir.
   */
  trustBundlePath: string
  certPem: string
  keyPem: string
  /** Parsed CA certificate (issuer for minted leaf certs). */
  cert: forge.pki.Certificate
  /** Parsed CA private key. RSA only. */
  key: forge.pki.rsa.PrivateKey
  /** Cached CA Subject Key Identifier bytes for leaf AKI extensions. */
  subjectKeyId: string
  /** Lazily generated per-session RSA leaf keypair shared across minted leaves. */
  leafKeyPair?: {
    publicKey: forge.pki.rsa.PublicKey
    keyPem: string
  }
  /** Per-hostname cache of leaf certs minted against this CA. */
  leafCerts: Map<string, LeafCert>
  /** Per-hostname cache of TLS SecureContexts wrapping the leaf certs. */
  secureContexts: Map<string, SecureContext>
  /**
   * True when SRT generated this CA into a temp directory. disposeMitmCASync()
   * removes that directory; user-supplied CAs are left alone.
   */
  ephemeral: boolean
}

/**
 * Return the CA's Subject Key Identifier as raw bytes for use as an
 * authorityKeyIdentifier.keyIdentifier on leaf certs.
 *
 * node-forge stores a cert's subjectKeyIdentifier extension value as a *hex
 * string* (both for in-memory certs and certs parsed from PEM), but expects
 * AKI's keyIdentifier as *raw bytes* — passing the hex through verbatim
 * encodes the ASCII hex chars as the key id and the chain fails to verify.
 * If the CA has no SKI extension (e.g. a v1 user-supplied CA), derive the
 * RFC 5280 method-1 value from its public key.
 */
export function caSubjectKeyId(caCert: forge.pki.Certificate): string {
  const ext = caCert.getExtension('subjectKeyIdentifier') as
    | { subjectKeyIdentifier?: string }
    | undefined
  return ext?.subjectKeyIdentifier
    ? util.hexToBytes(ext.subjectKeyIdentifier)
    : caCert.generateSubjectKeyIdentifier().getBytes()
}

/**
 * Drop-in replacement for `cert.sign(key, md.sha256.create())` that computes
 * the RSASSA-PKCS1-v1_5 / SHA-256 signature via Node's native `crypto.sign()`
 * instead of node-forge's pure-JS RSA.
 *
 * node-forge routes RSA *keypair generation* to native `crypto` when available,
 * but its `PrivateKey.sign()` is always pure JS: jsbn `BigInteger.modPow`
 * (~3000 Montgomery squarings for a 2048-bit modulus). On a JIT engine that's
 * ~50–70 ms per signature; on an interpreter or baseline-only tier it can be
 * an order of magnitude worse — and `generateEphemeralCA()` runs on the cold
 * path of every process that constructs a SandboxManager. Native
 * `crypto.sign()` is ~1–2 ms and, because RSASSA-PKCS1-v1_5 is deterministic,
 * produces byte-identical output. See test/sandbox/mitm-ca.test.ts for the
 * byte-for-byte equivalence check.
 */
export function signCertificateNative(
  cert: forge.pki.Certificate,
  keyPem: string,
): void {
  const oid = pki.oids.sha256WithRSAEncryption
  cert.siginfo.algorithmOid = oid
  cert.signatureOid = oid
  cert.tbsCertificate = getTBSCertificate(cert)
  const tbsDer = asn1.toDer(cert.tbsCertificate).getBytes()
  cert.signature = cryptoSign(
    'sha256',
    Buffer.from(tbsDer, 'binary'),
    keyPem,
  ).toString('binary')
  // Match cert.sign()'s side effect so callers that read cert.md see the same
  // populated digest a forge-signed cert would carry.
  cert.md = md.sha256.create()
  cert.md.update(tbsDer)
}

/**
 * Create a MitmCA. If `caCertPath`/`caKeyPath` are provided, load from disk
 * (throws if either file is missing, unreadable, not PEM, fails to parse, or
 * the key is not RSA). If both are omitted, generate an ephemeral CA into a
 * fresh temp directory.
 *
 * Pure factory: no module-level state. The caller (SandboxManager) owns the
 * returned object and its lifetime.
 */
export function createMitmCA(opts: {
  caCertPath?: string
  caKeyPath?: string
  /** PEM CA files appended to the trust bundle; unreadable paths skipped. */
  extraCaCertPaths?: string[]
}): MitmCA {
  if (opts.caCertPath && opts.caKeyPath) {
    return loadCA(opts.caCertPath, opts.caKeyPath, opts.extraCaCertPaths)
  }
  if (opts.caCertPath || opts.caKeyPath) {
    throw new Error(
      'tlsTerminate: caCertPath and caKeyPath must be provided together',
    )
  }
  return generateEphemeralCA(opts.extraCaCertPaths)
}

/**
 * Remove the SRT-owned temp directories for this CA: the trust-bundle dir
 * always, and the cert/key dir too when SRT generated the CA (for an
 * ephemeral CA they are the same directory). User-supplied CA files are
 * left alone.
 */
function mitmCaDirs(ca: MitmCA): Set<string> {
  const dirs = new Set([dirname(ca.trustBundlePath)])
  if (ca.ephemeral) {
    dirs.add(dirname(ca.certPath))
    dirs.add(dirname(ca.keyPath))
  }
  return dirs
}

export function disposeMitmCASync(ca: MitmCA): void {
  for (const dir of mitmCaDirs(ca)) {
    try {
      rmSync(dir, { recursive: true, force: true })
    } catch (err) {
      logForDebugging(`[mitm-ca] cleanup failed: ${(err as Error).message}`, {
        level: 'warn',
      })
    }
  }
}

/**
 * Write the child-facing trust bundle into `dir` and return its path: the
 * MITM CA first, then the roots the host would normally trust, so HTTPS
 * clients in the sandbox accept proxy-minted leaves AND can still verify the
 * real certificate of any host SRT tunnels opaquely instead of terminating
 * (tlsTerminate.excludeDomains). Bundling Node's root store is best-effort
 * compatibility — a tool with its own CA file config is unaffected. Extra
 * roots from tlsTerminate.extraCaCertPaths go last, with the same append
 * semantics as NODE_EXTRA_CA_CERTS.
 */
function writeTrustBundle(
  dir: string,
  caCertPem: string,
  extraCaCertPaths?: string[],
): string {
  // Extract only CERTIFICATE blocks from caCertPem and NODE_EXTRA_CA_CERTS
  // so a combined cert+key PEM never leaks a private key into the
  // sandbox-readable trust bundle (0o644).
  const caBlocks = caCertPem.match(PEM_CERT_BLOCK)
  const parts = [...(caBlocks ?? [caCertPem.trim()]), ...rootCertificates]
  // Honour extra roots the parent process trusts (e.g. a corporate CA).
  const extra = process.env.NODE_EXTRA_CA_CERTS
  if (extra) {
    try {
      const extraCerts = readFileSync(extra, 'utf8').match(PEM_CERT_BLOCK)
      if (extraCerts) parts.push(...extraCerts)
    } catch {
      // Missing/unreadable NODE_EXTRA_CA_CERTS: ignore, same as Node does.
    }
  }
  // Honour site-local roots from config (tlsTerminate.extraCaCertPaths),
  // e.g. an internal mTLS CA presented by excluded/passthrough hosts. Paths
  // may exist on only some hosts, so a missing file is skipped, not fatal —
  // but log it, or a typo'd path is undiagnosable.
  for (const extraPath of extraCaCertPaths ?? []) {
    let raw: string
    try {
      raw = readFileSync(extraPath, 'utf8')
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code ?? String(err)
      logForDebugging(
        `[mitm-ca] extraCaCertPaths: cannot read ${extraPath} (${code}); ` +
          `skipping`,
        { level: 'warn' },
      )
      continue
    }
    // Append only the CERTIFICATE blocks. The bundle is world-readable
    // (0o644) and handed to the sandboxed child, so anything else the file
    // carries (e.g. the key of a combined cert+key PEM) must not be copied.
    const certs = raw.match(PEM_CERT_BLOCK)
    if (!certs) {
      logForDebugging(
        `[mitm-ca] extraCaCertPaths: ${extraPath} has no PEM CERTIFICATE ` +
          `block; skipping`,
        { level: 'warn' },
      )
      continue
    }
    parts.push(...certs)
  }
  const path = join(dir, 'trust-bundle.crt')
  writeFileSync(path, parts.join('\n') + '\n', { mode: 0o644 })
  return path
}

function loadCA(
  certPath: string,
  keyPath: string,
  extraCaCertPaths?: string[],
): MitmCA {
  const rawCertPem = readPem(certPath, 'CERTIFICATE', 'tlsTerminate.caCertPath')
  // Strip any non-certificate PEM blocks (e.g. private keys in combined PEMs)
  // so ca.certPem never leaks private key material into leaf chains or bundles.
  const certBlocks = rawCertPem.match(PEM_CERT_BLOCK)
  const certPem = certBlocks ? certBlocks.join('\n') + '\n' : rawCertPem
  const rawKeyPem = readPem(keyPath, 'PRIVATE KEY', 'tlsTerminate.caKeyPath')
  const keyMatch = rawKeyPem.match(PEM_KEY_BLOCK)
  const keyPem = keyMatch ? keyMatch[0] + '\n' : rawKeyPem

  let cert: forge.pki.Certificate
  let key: forge.pki.PrivateKey
  try {
    cert = pki.certificateFromPem(certPem)
    key = pki.privateKeyFromPem(keyPem)
  } catch (err) {
    throw new Error(
      `tlsTerminate: failed to parse CA from ${certPath}: ` +
        (err as Error).message,
    )
  }
  if (!('n' in key) || !('d' in key)) {
    // node-forge can only sign with RSA private keys.
    throw new Error(`tlsTerminate.caKeyPath: CA key at ${keyPath} must be RSA`)
  }
  const rsaKey = key as forge.pki.rsa.PrivateKey
  const certPub = cert.publicKey as Partial<forge.pki.rsa.PublicKey>
  if (
    !certPub.n ||
    !certPub.e ||
    !certPub.n.equals(rsaKey.n) ||
    !certPub.e.equals(rsaKey.e)
  ) {
    throw new Error(
      `tlsTerminate: CA certificate at ${certPath} does not match private key at ${keyPath}`,
    )
  }

  const subjectKeyId = caSubjectKeyId(cert)

  // The CA files are the user's; the trust bundle still needs an SRT-owned
  // directory of its own.
  const bundleDir = mkdtempSync(join(tmpdir(), 'srt-ca-'))
  const trustBundlePath = writeTrustBundle(bundleDir, certPem, extraCaCertPaths)

  logForDebugging(`[mitm-ca] loaded CA from ${certPath}`)
  return {
    certPath,
    keyPath,
    trustBundlePath,
    certPem,
    keyPem,
    cert,
    key: rsaKey,
    subjectKeyId,
    leafCerts: new Map(),
    secureContexts: new Map(),
    ephemeral: false,
  }
}

function generateEphemeralCA(extraCaCertPaths?: string[]): MitmCA {
  const keys = pki.rsa.generateKeyPair(2048)
  const cert = pki.createCertificate()
  cert.publicKey = keys.publicKey
  cert.serialNumber = randomSerial()
  cert.validity.notBefore = daysFromNow(-1)
  cert.validity.notAfter = daysFromNow(825)
  const subject = [
    { name: 'commonName', value: 'sandbox-runtime ephemeral CA' },
    { name: 'organizationName', value: 'sandbox-runtime' },
  ]
  cert.setSubject(subject)
  cert.setIssuer(subject)
  cert.setExtensions([
    { name: 'basicConstraints', cA: true, critical: true },
    {
      name: 'keyUsage',
      critical: true,
      keyCertSign: true,
      digitalSignature: true,
    },
    { name: 'subjectKeyIdentifier' },
  ])
  const keyPem = pki.privateKeyToPem(keys.privateKey)
  signCertificateNative(cert, keyPem)

  const certPem = pki.certificateToPem(cert)
  const subjectKeyId = caSubjectKeyId(cert)

  // Write cert + trust bundle to a readable dir, and isolate the ephemeral
  // CA private key in its own 0o700 dir so dirname(SSL_CERT_FILE) never
  // exposes ca.key to the sandboxed process.
  const dir = mkdtempSync(join(tmpdir(), 'srt-ca-'))
  const keyDir = mkdtempSync(join(tmpdir(), 'srt-ca-key-'))
  const certPath = join(dir, 'ca.crt')
  const keyPath = join(keyDir, 'ca.key')
  writeFileSync(certPath, certPem, { mode: 0o644 })
  writeFileSync(keyPath, keyPem, { mode: 0o600 })
  const trustBundlePath = writeTrustBundle(dir, certPem, extraCaCertPaths)

  logForDebugging(`[mitm-ca] generated ephemeral CA at ${certPath}`)
  return {
    certPath,
    keyPath,
    trustBundlePath,
    certPem,
    keyPem,
    cert,
    key: keys.privateKey,
    subjectKeyId,
    leafCerts: new Map(),
    secureContexts: new Map(),
    ephemeral: true,
  }
}

function readPem(path: string, label: string, field: string): string {
  let pem: string
  try {
    pem = readFileSync(path, 'utf8')
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code ?? String(err)
    throw new Error(`${field}: cannot read ${path} (${code})`)
  }
  // Accept either the exact label or a prefixed variant (e.g. "RSA PRIVATE KEY",
  // "EC PRIVATE KEY") for the key case.
  if (!new RegExp(`-----BEGIN [A-Z ]*${label}-----`).test(pem)) {
    throw new Error(`${field}: ${path} is not a PEM ${label}`)
  }
  return pem
}

export function randomSerial(): string {
  // 16 random bytes, high bit cleared so the DER INTEGER stays positive.
  const bytes = random.getBytesSync(16)
  const hex = util.bytesToHex(bytes)
  const firstNibble = parseInt(hex[0]!, 16) & 0x7
  return firstNibble.toString(16) + hex.slice(1)
}

export function daysFromNow(days: number): Date {
  const d = new Date()
  d.setDate(d.getDate() + days)
  return d
}
