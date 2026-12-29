/**
 * Configuration for Sandbox Runtime
 * This is the main configuration interface that consumers pass to SandboxManager.initialize()
 */

import type { FilterRequestCallback } from './request-filter.js'

import { isAbsolute, normalize } from 'node:path'
import { z } from 'zod/v3'
import { parseAddressRange } from './address.js'
import {
  isInjectHostCoveredByAllowedDomains,
  parseNetworkPattern,
} from './domain-pattern.js'

/**
 * Schema for host-only domain/IP patterns (e.g., "example.com", "*.npmjs.org",
 * "127.0.0.1", "::1") — rejects `:port` suffixes and bare `*`.
 * Used for `mitmProxy.domains`, `credentials.*.injectHosts`, and
 * `tlsTerminate.excludeDomains`.
 */
const domainPatternSchema = z.string().refine(
  val => {
    const parsed = parseNetworkPattern(val)
    return parsed !== null && parsed.port === undefined && parsed.host !== '*'
  },
  {
    message:
      'Invalid host pattern. Must be a valid domain (e.g., "example.com"), wildcard (e.g., "*.example.com"), or IP address (e.g., "127.0.0.1", "::1"). Overly broad patterns like "*.com" or "*" and ":port" suffixes are not allowed here.',
  },
)

const NETWORK_RULE_MESSAGE =
  'Invalid network rule. Must be a valid domain ("example.com"), wildcard ("*.example.com"), "localhost", IPv4 ("127.0.0.1"), IPv6 ("::1", "[::1]"), or any of those with ":port" (e.g., "api.openai.com:443", "127.0.0.1:11434", "[::1]:8080"). Overly broad patterns like "*.com" or "*" are not allowed.'

/**
 * Schema for `network.allowedDomains` rules (supports `:port`; disallows `*` / `*:port`).
 */
const networkAllowedRuleSchema = z.string().refine(
  val => {
    const parsed = parseNetworkPattern(val)
    return parsed !== null && parsed.host !== '*'
  },
  { message: NETWORK_RULE_MESSAGE },
)

/**
 * Schema for `network.deniedDomains` rules (supports `:port` and `*` / `*:port`).
 */
const networkDeniedRuleSchema = z
  .string()
  .refine(val => parseNetworkPattern(val) !== null, {
    message:
      'Invalid denied network rule. Must be a valid domain, wildcard ("*.example.com"), "localhost", IPv4, IPv6, "*", or any of those with ":port" (e.g., "127.0.0.1:8080", "*:25").',
  })

/**
 * Schema for filesystem paths: either a string (glob when it contains `*`, `?`,
 * `[`, `]`) or `{ path, literal: true }` (always treated as a literal path).
 */
const filesystemPathSchema = z.string().min(1, 'Path cannot be empty')

export const FilesystemPathEntrySchema = z.union([
  filesystemPathSchema,
  z
    .object({
      path: filesystemPathSchema,
      literal: z.literal(true),
    })
    .strict(),
])

const addressRangeSchema = z
  .string()
  .refine(val => parseAddressRange(val) !== undefined, {
    message:
      'Invalid IP address or CIDR range. Must be an IPv4/IPv6 literal or CIDR range (e.g., "10.0.0.0/8", "fc00::/7", "169.254.169.254").',
  })

const httpHeaderNameSchema = z
  .string()
  .min(1, 'Header name cannot be empty')
  .regex(
    /^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/,
    'Invalid HTTP header name (must be an RFC 9110 token)',
  )

/**
 * Schema for explicit Linux `/dev/...` device paths or single-level globs.
 * Trusts explicit device choices (e.g., `/dev/dri`, `/dev/video*`) while
 * rejecting broad `/dev` or `/dev/*` catch-alls and traversal segments.
 */
const devicePathSchema = z
  .string()
  .min(1, 'Device path cannot be empty')
  .refine(
    val => {
      // eslint-disable-next-line no-control-regex
      if (/[\x00-\x1f\x7f]/.test(val) || /\s/.test(val)) return false
      if (!val.startsWith('/dev/')) return false
      if (val.split('/').includes('..')) return false
      // Normalize before comparing: `/dev//*` and `/dev/./*` collapse to the
      // `/dev/*` catch-all, and glob expansion runs on the normalized path.
      const subpath = normalize(val).slice(5).replace(/\/+$/, '')
      if (!subpath || subpath.includes('**')) return false
      if (/^[?*]+$/.test(subpath)) return false
      const segments = subpath.split('/')
      if (segments.filter(s => /[*?[\]]/.test(s)).length > 1) return false
      return true
    },
    {
      message:
        'Invalid device path. Must start with "/dev/", name a specific device or a single-level glob (e.g., "/dev/dri", "/dev/video*"), and cannot be "/dev/*", "/dev/**", a nested/multi-level glob, or contain "..".',
    },
  )

/**
 * Schema for an absolute path to an external binary.
 * Relative paths are rejected to prevent PATH/CWD-based hijacking — these
 * overrides are intended for admin-managed installs at fixed locations.
 */
const binaryPathSchema = z
  .string()
  .min(1, 'Path cannot be empty')
  .refine(val => isAbsolute(val), {
    message: 'Binary path must be absolute',
  })

/**
 * Schema for MITM proxy configuration
 * Allows routing specific domains through an upstream MITM proxy via Unix socket
 */
const MitmProxyConfigSchema = z
  .object({
    socketPath: z
      .string()
      .min(1)
      .describe('Unix socket path to the MITM proxy'),
    domains: z
      .array(domainPatternSchema)
      .min(1)
      .describe(
        'Domains to route through the MITM proxy (e.g., ["api.example.com", "*.internal.org"])',
      ),
  })
  .strict()

/**
 * Schema for upstream/parent HTTP proxy configuration.
 * Used when SRT itself runs behind a corporate proxy and cannot make direct
 * outbound connections.
 */
const httpProxyUrlSchema = z
  .string()
  .url()
  .refine(val => /^https?:\/\//i.test(val), {
    message: 'Parent proxy URL must use http:// or https:// scheme',
  })

const ParentProxyConfigSchema = z
  .object({
    http: httpProxyUrlSchema
      .optional()
      .describe('Upstream proxy URL for plain HTTP traffic'),
    https: httpProxyUrlSchema
      .optional()
      .describe(
        'Upstream proxy URL for HTTPS/CONNECT traffic (falls back to http if unset)',
      ),
    noProxy: z
      .string()
      .optional()
      .describe(
        'Comma-separated NO_PROXY list (hostname suffixes and CIDR ranges). ' +
          'Matching destinations connect directly instead of via the parent proxy.',
      ),
  })
  .strict()

/**
 * Schema for the access mode of a declared credential source.
 *
 * - `deny` — the sandboxed process cannot read the file / does not see the
 *   environment variable.
 * - `mask` — the sandboxed process sees a per-session sentinel value; the
 *   host proxy substitutes sentinel→real on egress to `injectHosts`.
 *   For files this is whole-file masking (Linux only; degrades to `deny`
 *   on macOS — see {@link CredentialFileConfigSchema}).
 */
const credentialModeSchema = z.enum(['deny', 'mask'])

/**
 * Schema for an environment variable name. Restricted to POSIX identifiers so
 * the name can never be parsed as a flag by `env -u` (macOS) or bwrap
 * `--unsetenv` (Linux).
 */
const envVarNameSchema = z
  .string()
  .regex(
    /^[A-Za-z_][A-Za-z0-9_]*$/,
    'Environment variable name must start with a letter or underscore and contain only letters, digits, and underscores',
  )

/**
 * Schema for the optional structured-extraction regex on a masked file.
 *
 * Validates that the string compiles as a JavaScript RegExp and declares at
 * least one capturing group — capture group 1 is the contract for "the
 * credential value to mask". A pattern with zero groups would silently mask
 * nothing useful, so it is rejected at config time rather than at runtime.
 *
 * Group count is determined by appending `|` (alternation with empty) and
 * matching the empty string: the result array length is `1 + groupCount`,
 * which counts capturing groups (including named ones) and ignores
 * non-capturing `(?:…)`.
 */
const extractPatternSchema = z.string().superRefine((val, ctx) => {
  let re: RegExp
  try {
    re = new RegExp(val)
  } catch (err) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      message: `extract is not a valid regular expression: ${(err as Error).message}`,
    })
    return
  }
  const groupCount = new RegExp(re.source + '|').exec('')!.length - 1
  if (groupCount < 1) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      message:
        'extract must contain at least one capturing group — group 1 is ' +
        'the credential value to mask (e.g. "token:\\s*(\\S+)").',
    })
  }
})

/**
 * Schema for a single credential file/directory entry.
 *
 * `mode: "mask"` without `extract` is **whole-file** masking: the entire
 * file content is replaced inside the sandbox with one sentinel string,
 * and the proxy substitutes that sentinel back to the real bytes on egress.
 * This works for files whose content *is* the credential (a token file, a
 * single-line secret).
 *
 * `mode: "mask"` with `extract` is **structured** masking: the regex is
 * applied globally to the real file, capture group 1 of each match is a
 * credential value, and only those captured spans are replaced with
 * sentinels — the rest of the file is preserved byte-for-byte. This lets a
 * tool that parses the file (`.netrc`, JSON/YAML configs) still succeed
 * inside the sandbox while the credential values are protected. If the
 * pattern matches nothing, behaviour is governed by `onExtractNoMatch`
 * (default `"warn"` — the file is left readable as-is and a stderr
 * warning is emitted).
 *
 * `mode: "mask"` with `decode: "jwt"` extends structured masking into
 * encoded values: where `extract` opens plain text to mask a span inside
 * it, `decode` opens the encoding so masking can target fields inside the
 * decoded payload (`maskClaims`):
 *
 * - **Default pattern**: when `extract` is absent, a built-in JWT regex is
 *   used (every JWT starts `eyJ` — base64url of `{"`), so authors don't
 *   hand-write it. An explicit `extract` wins; its group-1 captures are the
 *   candidates.
 * - **Decode-verification**: each candidate must actually BE a JWT (three
 *   segments, JSON header/payload, `alg` in the header) before it is
 *   masked; candidates failing verification are left untouched.
 * - **Claim-level masking** (`maskClaims`): each named top-level payload
 *   claim present with a string value is replaced by its own sentinel and
 *   the token is rebuilt around the modified payload (original header,
 *   filler signature). All other claims stay real, so a client that
 *   decodes the token and reads a non-secret claim keeps working. The
 *   proxy substitutes both the whole rebuilt token (sent as a bearer
 *   credential) and each claim sentinel (extracted and sent alone).
 * - **Whole-token fallback** (no `maskClaims`): the whole decoded value is
 *   treated as the credential — for bearer-style usage where the token
 *   itself is the secret — and replaced with a structurally valid fake JWT
 *   (parseable header/payload, far-future `exp`), so client-side token
 *   parsing inside the sandbox doesn't break. Its header declares
 *   `alg: HS256` (not `alg: none`, which misconfigured validators accept)
 *   with a garbage signature, so any validator the unswapped fake reaches
 *   rejects it.
 * - **No verified candidate**: if nothing matches, no candidate verifies,
 *   or (with `maskClaims`) no named claim matches in any verified token,
 *   behaviour is governed by `onExtractNoMatch` — same as a non-matching
 *   `extract` (default `"warn"`: stderr warning, file left readable
 *   as-is).
 *
 * `maskDuplicates: true` (only meaningful with `extract` or `decode`)
 * additionally replaces every verbatim occurrence of each masked value
 * *outside* the regex-matched spans — for a secret repeated where the
 * regex does not reach (e.g. pasted into a comment). The scan is raw
 * substring matching, so a short or common captured value may also hit
 * unrelated content that happens to contain it; intended for long,
 * high-entropy secrets. Composed with `decode`, only captures that passed
 * verification are scanned — a duplicate is the same value and reuses the
 * verified capture's fake without re-verification.
 *
 * On macOS, SBPL cannot redirect reads, so `mode: "mask"` (with or without
 * `extract`/`decode`) currently degrades to `mode: "deny"` (the file is
 * unreadable inside the sandbox).
 */
export const CredentialFileConfigSchema = z
  .object({
    path: filesystemPathSchema.describe(
      'Path to a credential file or directory. Supports the same path forms as ' +
        'filesystem.denyRead (absolute paths and ~ expansion).',
    ),
    mode: credentialModeSchema.describe('Access mode for this path'),
    extract: extractPatternSchema
      .optional()
      .describe(
        'Optional regex for structured masking. Applied globally; capture ' +
          'group 1 of each match is masked, the rest of the file is preserved. ' +
          'If the pattern matches nothing, behaviour is governed by ' +
          'onExtractNoMatch (default "warn"). Only meaningful when mode is ' +
          '"mask"; accepted but ignored for "deny".',
      ),
    /**
     * What to do when `extract` matches nothing in the file at runtime —
     * or, with `decode`, when no candidate survives verification.
     *
     * - `"warn"` (default): emit a stderr warning and leave the file
     *   readable as-is inside the sandbox (fail-open). A non-matching
     *   pattern is treated as a config error to surface and fix, not a
     *   reason to break a tool that needs the file when the credential is
     *   legitimately absent.
     * - `"deny"`: degrade the entry to `mode: "deny"` so the file is
     *   unreadable inside the sandbox (fail-closed). The operator declared
     *   this file as containing a credential; if the regex cannot find it,
     *   block access rather than expose it.
     * - `"error"`: throw at wrap time so nothing runs until the operator
     *   fixes the config.
     *
     * Only meaningful when `mode` is `"mask"` and `extract` or `decode` is
     * set; accepted but ignored otherwise.
     */
    onExtractNoMatch: z
      .enum(['warn', 'deny', 'error'])
      .optional()
      .describe(
        'What to do when extract matches nothing (or, with decode, no ' +
          'candidate verifies): "warn" (default — stderr warning, file left ' +
          'readable), "deny" (degrade to mode "deny" — file unreadable), or ' +
          '"error" (throw at wrap time). Only meaningful with mode "mask" ' +
          'and extract or decode set.',
      ),
    decode: z
      .enum(['jwt'])
      .optional()
      .describe(
        'Optional encoded-credential format. "jwt": decodes recognized JWTs ' +
          'so masking can target fields inside them (see maskClaims). ' +
          'Candidates are located with a built-in JWT regex (or the explicit ' +
          'extract pattern, if set) and verified to actually be JWTs before ' +
          'masking. Without maskClaims, the whole decoded value is treated ' +
          'as the credential and replaced with a structurally valid fake ' +
          'JWT, so client-side token parsing keeps working. If no candidate ' +
          'verifies, behaviour is governed by onExtractNoMatch (default ' +
          '"warn"). Only meaningful when mode is "mask"; accepted but ' +
          'ignored for "deny".',
      ),
    /**
     * Names of top-level payload claims to mask inside each decoded value —
     * the claim-level counterpart of `extract`: where `extract` opens plain
     * text to mask a span inside it, `decode` + `maskClaims` opens the
     * encoding to mask a field inside the decoded payload.
     *
     * For each verified JWT candidate, every named claim present with a
     * string value is replaced by its own sentinel and the token is rebuilt
     * around the modified payload (original header, filler signature). All
     * other claims are preserved verbatim, so a tool that decodes the token
     * and reads a non-secret claim (issuer, audience, user id) keeps
     * working while the secret claim is protected. A named claim that is
     * absent or non-string in a given token is skipped. If no named claim
     * matches in any verified token, behaviour is governed by
     * `onExtractNoMatch` — same as no candidate verifying.
     *
     * Requires `decode` (there is no payload to look inside otherwise); an
     * explicitly empty list is rejected — see the superRefine below.
     */
    maskClaims: z
      .array(z.string().min(1))
      .optional()
      .describe(
        'Names of top-level payload claims to mask inside each decoded ' +
          'value, instead of replacing the whole token. Each named claim ' +
          'present with a string value gets its own sentinel; all other ' +
          'claims are preserved so claim-reading clients keep working. ' +
          'Requires decode. If no named claim matches in any verified ' +
          'token, behaviour is governed by onExtractNoMatch (default ' +
          '"warn"). Only meaningful when mode is "mask"; accepted but ' +
          'ignored for "deny".',
      ),
    maskDuplicates: z
      .boolean()
      .optional()
      .describe(
        'If true, verbatim occurrences of each captured credential value ' +
          'outside the regex-matched spans are also replaced with the ' +
          'corresponding sentinel — for a secret repeated where the regex ' +
          'does not reach (e.g. in a comment). Matches raw substrings: short ' +
          'or common credential values may corrupt unrelated content, so ' +
          'this is intended for long, high-entropy secrets. With decode, ' +
          'only values that passed verification are scanned; duplicates ' +
          "reuse the verified value's fake without re-verification. " +
          'Defaults to false. Only meaningful with mode "mask" and extract ' +
          'or decode set; accepted but ignored otherwise.',
      ),
    injectHosts: z
      .array(domainPatternSchema)
      .optional()
      .describe(
        'Optional narrowing of where the proxy substitutes this credential. ' +
          'If unset, defaults to network.allowedDomains — the credential is ' +
          'injected at every reachable host. Only meaningful when mode is ' +
          '"mask"; accepted but ignored for "deny".',
      ),
  })
  .strict()

/**
 * Schema for a single credential environment variable entry.
 *
 * `mode: "mask"` replaces the variable's value inside the sandbox with a
 * per-session sentinel; the proxy substitutes sentinel→real on egress to
 * the credential's injectHosts. A masked var that is unset on the host is
 * skipped — there is nothing to protect.
 *
 * `mode: "mask"` without `extract` is **whole-value** masking: the entire
 * value is replaced inside the sandbox with one sentinel string, and the
 * proxy substitutes that sentinel back to the real value on egress. This
 * works for variables whose value *is* the credential (a bare token).
 *
 * `mode: "mask"` with `extract` is **structured** masking: the regex is
 * applied globally to the real value, capture group 1 of each match is a
 * credential value, and only those captured spans are replaced with
 * sentinels — the rest of the value is preserved byte-for-byte. This lets
 * a tool that parses the value (a `DATABASE_URL` connection string, a
 * composite `KEY:SECRET` pair) still succeed inside the sandbox while the
 * credential spans are protected. If the pattern matches nothing,
 * behaviour is governed by `onExtractNoMatch` (default `"warn"` — the
 * variable passes through unmasked and a stderr warning is emitted).
 *
 * `mode: "mask"` with `decode: "jwt"` handles a variable whose whole value
 * is a JWT (CI OIDC tokens, Supabase keys, ...). `decode` opens the encoded
 * value for masking: without claim-level configuration the entire token is
 * replaced by a structurally valid fake JWT — parseable three-segment shape
 * with JSON header/payload and far-future `exp`, so a tool that inspects
 * the token before sending it (segment count, exp, claims) keeps working.
 * The fake's header declares `alg: HS256` — never `alg: none`, which
 * misconfigured validators accept — with a filler signature, so a verifier
 * the unswapped fake ever reaches rejects it cryptographically. The proxy
 * swaps the whole fake token for the real one on egress.
 *
 * `decode: "jwt"` with `maskClaims` masks at the claim level instead: each
 * named top-level payload claim present with a string value is replaced by
 * its own sentinel and the token is rebuilt around the modified payload
 * (original header segment, filler signature). All other claims stay real,
 * so a client that decodes the token and reads a non-secret claim keeps
 * working. The proxy substitutes both the whole rebuilt token (sent as a
 * bearer credential) and each claim sentinel (extracted and sent alone).
 *
 * If the variable is set but its value does not verify as a JWT — or, with
 * `maskClaims`, no named claim is present as a string — nothing was masked:
 * the entry currently fails open — the real value stays in the sandbox
 * environment and a loud stderr warning names the variable.
 */
export const CredentialEnvVarConfigSchema = z
  .object({
    name: envVarNameSchema.describe('Environment variable name'),
    mode: credentialModeSchema.describe(
      'Access mode for this environment variable',
    ),
    extract: extractPatternSchema
      .optional()
      .describe(
        'Optional regex for structured masking. Applied globally; capture ' +
          'group 1 of each match is masked, the rest of the value is ' +
          'preserved. If the pattern matches nothing, behaviour is governed ' +
          'by onExtractNoMatch (default "warn"). Only meaningful when mode ' +
          'is "mask"; accepted but ignored for "deny".',
      ),
    /**
     * What to do when `extract` matches nothing in the value at runtime.
     *
     * - `"warn"` (default): emit a stderr warning and let the variable pass
     *   through unmasked inside the sandbox (fail-open). A non-matching
     *   pattern is treated as a config error to surface and fix, not a
     *   reason to break a tool that needs the variable when the credential
     *   is legitimately absent from it.
     * - `"deny"`: unset the variable inside the sandbox (fail-closed) — the
     *   env analog of degrading a file to `mode: "deny"`. The operator
     *   declared this variable as containing a credential; if the regex
     *   cannot find it, withhold the value rather than expose it.
     * - `"error"`: throw at wrap time so nothing runs until the operator
     *   fixes the regex.
     *
     * Only meaningful when `mode` is `"mask"` and `extract` is set;
     * accepted but ignored otherwise.
     */
    onExtractNoMatch: z
      .enum(['warn', 'deny', 'error'])
      .optional()
      .describe(
        'What to do when extract matches nothing: "warn" (default — stderr ' +
          'warning, variable passes through unmasked), "deny" (variable ' +
          'unset inside the sandbox), or "error" (throw at wrap time). Only ' +
          'meaningful with mode "mask" and extract set.',
      ),
    decode: z
      .enum(['jwt'])
      .optional()
      .describe(
        'Optional encoded-credential format. "jwt": the variable\'s whole ' +
          'value is verified to actually be a JWT and replaced with a ' +
          'structurally valid fake JWT so client-side token parsing keeps ' +
          'working; the proxy swaps the whole fake token on egress. If the ' +
          'value does not verify, the variable is left unmasked with a ' +
          'stderr warning (fail-open). Only meaningful when mode is "mask"; ' +
          'accepted but ignored for "deny".',
      ),
    /**
     * Names of top-level payload claims to mask inside the decoded value —
     * the env-var counterpart of the `maskClaims` on a file entry: `decode`
     * opens the variable's encoded value so masking can target a field
     * inside the decoded payload instead of replacing the whole token.
     *
     * Every named claim present with a string value is replaced by its own
     * sentinel and the token is rebuilt around the modified payload
     * (original header segment, filler signature). All other claims are
     * preserved verbatim, so a tool that decodes the token and reads a
     * non-secret claim (issuer, audience, user id) keeps working while the
     * secret claim is protected. A named claim that is absent or non-string
     * is skipped. If no named claim matches, nothing was masked and the
     * entry fails open with a stderr warning — same path as a value that
     * does not verify as a JWT.
     *
     * Requires `decode` (there is no payload to look inside otherwise); an
     * explicitly empty list is rejected — see the superRefine below.
     */
    maskClaims: z
      .array(z.string().min(1))
      .optional()
      .describe(
        'Names of top-level payload claims to mask inside the decoded ' +
          'value, instead of replacing the whole token. Each named claim ' +
          'present with a string value gets its own sentinel; all other ' +
          'claims are preserved so claim-reading clients keep working. ' +
          'Requires decode. If no named claim matches, the variable is left ' +
          'unmasked with a stderr warning (fail-open). Only meaningful when ' +
          'mode is "mask"; accepted but ignored for "deny".',
      ),
    injectHosts: z
      .array(domainPatternSchema)
      .optional()
      .describe(
        'Optional narrowing of where the proxy substitutes this credential. ' +
          'If unset, defaults to network.allowedDomains — the credential is ' +
          'injected at every reachable host. Only meaningful when mode is ' +
          '"mask"; accepted but ignored for "deny".',
      ),
  })
  .strict()

/**
 * Credentials configuration schema for validation.
 *
 * Declares credential sources (files and environment variables) with a
 * per-source mode:
 * - `deny` blocks the source inside the sandbox (file reads are denied via the
 *   filesystem read-deny mechanism, env vars are unset in the child).
 *
 * Additional modes (e.g. `mask`) will be added in future releases.
 *
 * Only the sources declared here are affected; the section applies no
 * implicit restrictions beyond them.
 */
/**
 * Schema for an explicit linked AWS credential env-var group used for SigV4 re-signing.
 */
export const AwsPairConfigSchema = z
  .object({
    accessKeyIdVar: envVarNameSchema,
    secretAccessKeyVar: envVarNameSchema,
    sessionTokenVar: envVarNameSchema.optional(),
  })
  .strict()

/**
 * Policy for AWS SigV4 request shapes the proxy cannot re-sign.
 */
export const Sigv4ConfigSchema = z
  .object({
    streaming: z.enum(['deny', 'passthrough']).optional(),
    presigned: z.enum(['deny', 'passthrough']).optional(),
    sigv4a: z.enum(['deny', 'passthrough']).optional(),
  })
  .strict()

export const CredentialsConfigSchema = z
  .object({
    files: z
      .array(CredentialFileConfigSchema)
      .optional()
      .describe('Credential files or directories to protect'),
    envVars: z
      .array(CredentialEnvVarConfigSchema)
      .optional()
      .describe('Environment variables to protect'),
    awsPairs: z
      .array(AwsPairConfigSchema)
      .optional()
      .describe(
        'Explicit AWS credential env-var groups (accessKeyIdVar, secretAccessKeyVar, optional sessionTokenVar) for SigV4 re-signing. Conventional AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_SESSION_TOKEN are auto-detected when masked whole-value.',
      ),
    sigv4: Sigv4ConfigSchema.optional().describe(
      'Handling policy ("deny" | "passthrough") for SigV4 shapes that cannot be re-signed (streaming, presigned, sigv4a). Defaults to "deny".',
    ),
    allowPlaintextInject: z
      .boolean()
      .optional()
      .describe(
        'Allow sentinel→real substitution on the plain-HTTP proxy path. ' +
          'Defaults to false: without TLS termination the upstream identity ' +
          'is unverified and the credential travels in cleartext. Set only ' +
          'for trusted-network test fixtures.',
      ),
  })
  // Reject unknown keys so a stale `credentials.injectHosts` (the removed
  // block-level default) fails loudly instead of being silently stripped.
  .strict()

/**
 * Network configuration schema for validation
 */
export const NetworkConfigSchema = z
  .object({
    disabled: z
      .boolean()
      .optional()
      .describe(
        'Disable outbound network policy enforcement and proxy routing. When true, no local HTTP/SOCKS proxy or Linux socat bridge is started, Linux omits --unshare-net and proxy env vars, and macOS Seatbelt allows network access directly (TCP/UDP/WebRTC). Domain/port allow/deny rules and parentProxy are ignored; incompatible proxy features (tlsTerminate, mitmProxy, filterRequest, httpProxyPort, socksProxyPort, and credentials with mode "mask") are rejected. Filesystem, device, credential-deny, capability, and Unix-socket/seccomp restrictions still apply.',
      ),
    allowedDomains: z
      .array(networkAllowedRuleSchema)
      .describe(
        'List of allowed hosts/rules (e.g., ["github.com", "*.npmjs.org", "api.openai.com:443", "127.0.0.1:11434", "[::1]:8080"])',
      ),
    deniedDomains: z
      .array(networkDeniedRuleSchema)
      .describe(
        'List of denied hosts/rules (domains, wildcards, IPs, or host:port). Unlike allowedDomains, "*" and "*:port" are accepted here.',
      ),
    deniedDomainReasons: z
      .record(z.string(), z.string())
      .optional()
      .describe(
        'Optional map of denied domain/rule patterns to human-readable denial reasons surfaced in 403 responses and violation logs.',
      ),
    deniedResolvedAddresses: z
      .array(addressRangeSchema)
      .optional()
      .describe(
        'Additional IP addresses or CIDR ranges (e.g., ["10.0.0.0/8", "fc00::/7"]) that allow-listed hostnames may not resolve to. Loopback, link-local, multicast, broadcast, unspecified, cloud metadata, and local interface addresses are always guarded unless explicitly allow-listed as IP literals. Not enforceable when `parentProxy` is set (the parent resolves names); combining the two is rejected at initialize/update time.',
      ),
    allowedPorts: z
      .array(z.number().int().min(1).max(65535))
      .optional()
      .describe(
        'Destination ports allowed for outbound connections (1-65535). ' +
          'If unset, all ports are allowed. An empty array blocks all ports ' +
          '(same convention as an empty allowedDomains). The port check is a ' +
          'hard cap applied before the domain rules: a connection to a port ' +
          'outside this list is denied even for allowedDomains hosts. ' +
          'Only enforced when a network config (allowedDomains) is set — ' +
          'without one no proxy runs, so port rules never apply. ' +
          'Session-level only — set via initialize()/updateConfig(); ' +
          'per-call network overrides do not apply port rules.',
      ),
    deniedPorts: z
      .array(z.number().int().min(1).max(65535))
      .optional()
      .describe(
        'Destination ports to block (1-65535), e.g. [25] to stop SMTP ' +
          'egress. Applies only when allowedPorts is unset — with an ' +
          'allowedPorts list every non-listed port is already denied, so ' +
          'deniedPorts is ignored. Empty array = deny no ports.',
      ),
    strictAllowlist: z
      .boolean()
      .optional()
      .describe(
        'If true, hosts not in allowedDomains are denied without consulting per-command allowlists or the ask callback. Set this when allowedDomains is policy enforcement, not a prompt-suppression hint.',
      ),
    allowUnixSockets: z
      .array(z.string())
      .optional()
      .describe(
        'Unix socket paths to allow (macOS path-based allowlist). On Linux seccomp cannot filter by path, so entries only exempt those paths from the sensitive-socket guardrail denyRead additions.',
      ),
    allowAllUnixSockets: z
      .boolean()
      .optional()
      .describe(
        'If true, allow all Unix sockets (disables blocking on both platforms). On Linux this also unblocks VM sockets (AF_VSOCK).',
      ),
    allowLocalBinding: z
      .boolean()
      .optional()
      .describe('Whether to allow binding to local ports (default: false)'),
    allowMachLookup: z
      .array(
        z.string().refine(
          val => {
            const prefix = val.endsWith('*') ? val.slice(0, -1) : val
            return !prefix.includes('*')
          },
          {
            message:
              'Wildcards are only allowed as a single trailing "*" (e.g., "com.example.*" or "*" for all services).',
          },
        ),
      )
      .optional()
      .describe(
        'macOS only: Additional XPC/Mach service names to allow looking up. Supports trailing-wildcard prefix matching (e.g., "2BUA8C4S2C.com.1password.*"). Needed for tools like 1Password CLI, Playwright, or the iOS Simulator that communicate via XPC.',
      ),
    httpProxyPort: z
      .number()
      .int()
      .min(1)
      .max(65535)
      .optional()
      .describe(
        'Port of an external HTTP proxy to use instead of starting a local one. When provided, the library will skip starting its own HTTP proxy and use this port. The external proxy must handle domain and port filtering.',
      ),
    socksProxyPort: z
      .number()
      .int()
      .min(1)
      .max(65535)
      .optional()
      .describe(
        'Port of an external SOCKS proxy to use instead of starting a local one. When provided, the library will skip starting its own SOCKS proxy and use this port. The external proxy must handle domain and port filtering.',
      ),
    allowUnauthenticatedSocksProxy: z
      .boolean()
      .optional()
      .describe(
        'Allow unauthenticated access to the local SOCKS proxy. This enables Git-over-SSH with the built-in macOS nc, but lets other local processes use the proxy while it is running.',
      ),
    allowUnauthenticatedHttpProxy: z
      .boolean()
      .optional()
      .describe(
        'Allow unauthenticated access to the local HTTP proxy. Needed for clients that cannot send Proxy-Authorization (e.g. Chromium with --proxy-server, which ignores HTTP_PROXY credentials); domain/port filtering still applies, but any local process that discovers the port can use the proxy while it is running.',
      ),
    mitmProxy: MitmProxyConfigSchema.optional().describe(
      'Optional MITM proxy configuration. Routes matching domains through an upstream proxy via Unix socket while SRT still handles allow/deny filtering.',
    ),
    filterRequest: z
      .custom<FilterRequestCallback>(v => typeof v === 'function', {
        message: 'filterRequest must be a function',
      })
      .optional()
      .describe(
        'Per-request filter callback. Receives the parsed HTTP request ' +
          '(web-standard Request) and returns {action, reason?}. Denied ' +
          'requests get a 403 with the reason. If the callback throws, the ' +
          'request is denied. Applies to plain HTTP through the proxy and, ' +
          'when tlsTerminate is configured, to terminated HTTPS. SRT does not ' +
          'provide a policy language; library consumers own matching.',
      ),
    allowPlaintextHeaderSet: z
      .boolean()
      .optional()
      .describe(
        'Allow filterRequest allow decisions to attach setHeaders on plain-HTTP requests (default: false; refuses with 403 when setHeaders is returned on cleartext HTTP).',
      ),
    stripResponseHeaders: z
      .array(httpHeaderNameSchema)
      .optional()
      .describe(
        'Response header names to strip (using folded `-`/`_`/`.` matching) from forwarded HTTP/HTTPS responses before returning them to the sandboxed client.',
      ),
    refuseOpaqueTunnels: z
      .boolean()
      .optional()
      .describe(
        'Refuse opaque (non-TLS-terminated) CONNECT tunnels and SOCKS5 connections with 403. Ensures every tunneled connection is inspected via tlsTerminate.',
      ),
    requireHostMatch: z
      .boolean()
      .optional()
      .describe(
        'Enforce that each forwarded HTTP/HTTPS request Host header (and TLS SNI on terminated connections) matches the allow-listed CONNECT or request-URI target.',
      ),
    ambiguousRequestTarget: z
      .enum(['refuse', 'asSpelled', 'normalize'])
      .optional()
      .describe(
        'How to handle ambiguous HTTP request-targets containing dot segments, leading duplicate slashes, or backslashes ("refuse", "asSpelled", or "normalize").',
      ),
    tlsTerminate: z
      .object({
        caCertPath: z
          .string()
          .min(1)
          .optional()
          .describe(
            'Path to a PEM-encoded CA certificate. The sandboxed child is ' +
              'configured to trust this CA, and the TLS-terminating proxy uses ' +
              'it to sign per-host certificates. If omitted, SRT generates an ' +
              'ephemeral CA into a temp directory for the lifetime of the ' +
              'session.',
          ),
        caKeyPath: z
          .string()
          .min(1)
          .optional()
          .describe('Path to the PEM-encoded private key for caCertPath.'),
        excludeDomains: z
          .array(domainPatternSchema)
          .optional()
          .describe(
            'Domain patterns (same syntax as allowedDomains) whose HTTPS ' +
              'connections are NOT terminated. Matching CONNECTs are opaque ' +
              'byte tunnels: still subject to the allow/deny domain lists, ' +
              'but the sandboxed client completes its own TLS handshake with ' +
              'the upstream, so filterRequest and credential injection do not ' +
              'apply to their HTTPS traffic (plain-HTTP requests to the same ' +
              'hosts keep the normal request pipeline). Use for hosts the ' +
              'proxy must not re-originate: ' +
              'mTLS upstreams (only the client holds the client certificate) ' +
              'and clients that pin the upstream certificate and would reject ' +
              'the MITM CA. Hosts still need to be reachable via ' +
              'allowedDomains; this list only changes how they are tunnelled.',
          ),
        extraCaCertPaths: z
          .array(z.string().min(1))
          .optional()
          .describe(
            'Paths to PEM CA certificate files appended to the trust bundle ' +
              'the sandboxed child is pointed at, after the MITM CA and the ' +
              "host's regular roots. Use for site-local roots (e.g. an " +
              'internal mTLS CA) presented by excluded/passthrough hosts, so ' +
              'the child can verify them itself. Only the CERTIFICATE blocks ' +
              'of each file are copied; files that are missing, unreadable, ' +
              'or contain no PEM CERTIFICATE block are skipped (with a debug ' +
              'log), so paths that exist on only some hosts are safe to list.',
          ),
        maxTunnels: z
          .number()
          .int()
          .min(1)
          .optional()
          .describe(
            'Maximum concurrent TLS-terminated CONNECT tunnels (default: 256). Excess CONNECTs receive 503.',
          ),
        handshakeTimeoutMs: z
          .number()
          .int()
          .min(100)
          .optional()
          .describe(
            'Timeout in milliseconds for client and upstream TLS handshakes (default: 30000).',
          ),
      })
      .strict()
      .refine(o => !o.caCertPath === !o.caKeyPath, {
        message: 'caCertPath and caKeyPath must be provided together',
      })
      .optional()
      .describe(
        '[EXPERIMENTAL] Enable in-process TLS termination so HTTPS ' +
          'request/response bodies are visible to SRT. Provide a CA cert+key, ' +
          'or omit both to have SRT generate an ephemeral one.',
      ),
    parentProxy: ParentProxyConfigSchema.optional().describe(
      "Upstream HTTP proxy for outbound connections. When set, SRT's proxy " +
        'tunnels non-mitmProxy traffic through this parent instead of ' +
        'connecting directly. Falls back to HTTP_PROXY/HTTPS_PROXY/NO_PROXY ' +
        'env vars if unset.',
    ),
  })
  .strict()

/**
 * Filesystem configuration schema for validation
 */
export const FilesystemConfigSchema = z
  .object({
    disabled: z
      .boolean()
      .optional()
      .describe(
        'Disable all filesystem policy enforcement. When true, no read or write rules are emitted: ' +
          'denyRead/allowRead/allowWrite/denyWrite and built-in mandatory .git write protections are ignored. ' +
          'Use only when the sandboxed process is trusted with full host filesystem access. ' +
          'Network and credential-env restrictions still apply. On Linux, /dev is still replaced by the bwrap minimal devtmpfs.',
      ),
    denyRead: z
      .array(FilesystemPathEntrySchema)
      .describe('Paths denied for reading'),
    allowRead: z
      .array(FilesystemPathEntrySchema)
      .optional()
      .describe(
        'Paths to re-allow reading within denied regions (takes precedence over denyRead). ' +
          'Use with denyRead to deny a broad region then allow back specific subdirectories.',
      ),
    allowWrite: z
      .array(FilesystemPathEntrySchema)
      .describe('Paths allowed for writing'),
    denyWrite: z
      .array(FilesystemPathEntrySchema)
      .describe('Paths denied for writing (takes precedence over allowWrite)'),
    allowGitConfig: z
      .boolean()
      .optional()
      .describe(
        'Allow writes to .git/config files (default: false). Enables git remote/config updates while keeping .git/hooks write-protected.',
      ),
    allowDevices: z
      .array(devicePathSchema)
      .optional()
      .describe(
        'Linux only: Explicit /dev device paths or globs to expose via bwrap --dev-bind ' +
          '(e.g., ["/dev/dri", "/dev/video*"]). Ignored on macOS.',
      ),
  })
  .strict()

/**
 * Git configuration schema (cross-platform). Injected via
 * `GIT_CONFIG_COUNT` / `GIT_CONFIG_KEY_<n>` / `GIT_CONFIG_VALUE_<n>` env vars.
 */
export const GitConfigSchema = z
  .object({
    safeDirectories: z
      .array(z.string().min(1))
      .default([])
      .describe(
        'Directories to mark as Git safe.directory inside the sandbox (use "*" for all).',
      ),
  })
  .strict()

/**
 * Platform-agnostic capability flags resolved into concrete OS sandbox rules.
 * All capabilities default to false (default-deny).
 */
export const CapabilitiesConfigSchema = z
  .object({
    display: z
      .boolean()
      .optional()
      .describe(
        'Allow GUI display output (Wayland/X11 + GPU on Linux; WindowServer on macOS).',
      ),
    gpu: z
      .boolean()
      .optional()
      .describe(
        'Allow hardware GPU access without full display (/dev/dri, /dev/kfd, /dev/nvidia* on Linux; Metal/IOKit on macOS).',
      ),
    audioPlayback: z
      .boolean()
      .optional()
      .describe(
        'Allow audio playback (PipeWire/PulseAudio on Linux; CoreAudio on macOS).',
      ),
    audioCapture: z
      .boolean()
      .optional()
      .describe('Allow microphone / audio recording.'),
    videoCapture: z
      .boolean()
      .optional()
      .describe(
        'Allow webcam / video capture (/dev/video* on Linux; device-camera on macOS).',
      ),
    desktopPortals: z
      .boolean()
      .optional()
      .describe('Allow desktop portal / session D-Bus IPC (Linux).'),
    clipboard: z
      .boolean()
      .optional()
      .describe(
        'Allow clipboard access (implied by display on Linux; pasteboard on macOS).',
      ),
    pty: z
      .boolean()
      .optional()
      .describe(
        'Allow interactive pseudo-terminal (PTY) operations (TUI & CLI apps).',
      ),
  })
  .strict()

/**
 * Configuration schema for ignoring specific sandbox violations
 * Maps command patterns to filesystem paths to ignore violations for.
 */
export const IgnoreViolationsConfigSchema = z
  .record(z.string(), z.array(z.string()))
  .describe(
    'Map of command patterns to filesystem paths to ignore violations for. Use "*" to match all commands',
  )

/**
 * Seccomp configuration schema (Linux only)
 */
const SeccompConfigSchema = z
  .object({
    applyPath: binaryPathSchema
      .optional()
      .describe('Path to the apply-seccomp binary (must be absolute)'),
    argv0: z
      .string()
      .optional()
      .describe(
        'Invoke apply-seccomp as a multicall binary that dispatches on the ' +
          'ARGV0 environment variable. When set, applyPath is used verbatim ' +
          '(no existence check) and the invocation inside bwrap is prefixed ' +
          'with ARGV0=<this value>. The caller is responsible for ensuring ' +
          'applyPath resolves inside the bwrap namespace and that the target ' +
          'binary implements the apply-seccomp interface when ARGV0 matches.',
      ),
  })
  .strict()

/**
 * Telemetry configuration schema
 */
export const TelemetryConfigSchema = z
  .object({
    filesystem: z
      .boolean()
      .optional()
      .describe(
        'Emit filesystem violation telemetry events (default: true). ' +
          'When false, filesystem violation events are suppressed on both ' +
          'Linux (the seccomp file observer is not started) and macOS ' +
          '(`file-*` Seatbelt log events are dropped); network and session ' +
          'events are unaffected. Fixed at initialize().',
      ),
  })
  .strict()

/**
 * Main configuration schema for Sandbox Runtime validation
 */
export const SandboxRuntimeConfigSchema = z
  .object({
    network: NetworkConfigSchema.describe('Network restrictions configuration'),
    filesystem: FilesystemConfigSchema.describe(
      'Filesystem restrictions configuration',
    ),
    credentials: CredentialsConfigSchema.optional().describe(
      'Credential handling configuration. Only the explicitly declared files ' +
        'and environment variables are restricted.',
    ),
    ignoreViolations: IgnoreViolationsConfigSchema.optional().describe(
      'Optional configuration for ignoring specific violations',
    ),
    telemetry: TelemetryConfigSchema.optional().describe(
      'Telemetry configuration (fixed at initialize()).',
    ),
    enableWeakerNestedSandbox: z
      .boolean()
      .optional()
      .describe('Enable weaker nested sandbox mode (for Docker environments)'),
    enableWeakerNetworkIsolation: z
      .boolean()
      .optional()
      .describe(
        'Enable weaker network isolation to allow access to com.apple.trustd.agent (macOS only). ' +
          'This is needed for Go programs (gh, gcloud, terraform, kubectl, etc.) to verify TLS certificates ' +
          'when using httpProxyPort with a MITM proxy and custom CA. Enabling this opens a potential data ' +
          'exfiltration vector through the trustd service. Only enable if you need Go TLS verification.',
      ),
    allowAppleEvents: z
      .boolean()
      .optional()
      .describe(
        'Allow sending Apple Events and Launch Services open requests from the sandbox (macOS only). ' +
          'Needed for open, osascript, and anything that opens URLs or scripts other apps via AppleScript. ' +
          'This removes code-execution isolation: sandboxed commands can launch other applications ' +
          'unsandboxed with no user prompt (launched apps are not subject to the sandbox filesystem or ' +
          'network restrictions), and can script running apps subject to TCC automation consent. ' +
          'Default: false.',
      ),
    allowProcessSignals: z
      .boolean()
      .optional()
      .describe(
        'Allow signaling processes outside the current sandbox (macOS only). ' +
          'Useful for stopping a dev server started by an earlier sandboxed command. ' +
          'Normal OS signal permissions still apply, but this also allows signaling ' +
          'unrelated processes owned by the user. Only enable from trusted configuration. ' +
          'Default: false.',
      ),
    allowPty: z
      .boolean()
      .optional()
      .describe('Allow pseudo-terminal (pty) operations (macOS only)'),
    allowBrowserProcess: z
      .boolean()
      .optional()
      .describe(
        'Allow browser process operations (macOS only). Grants the additional Mach IPC, ' +
          'Mach bootstrap registration, and IOKit permissions that Chromium-based browsers ' +
          'need to launch and run inside the sandbox. Required for tools like agent-browser ' +
          'that spawn a Chrome/Chromium subprocess. Without this, Chrome will crash on startup ' +
          'due to denied Mach service lookups and bootstrap registrations.',
      ),
    capabilities: CapabilitiesConfigSchema.optional().describe(
      'Platform-agnostic capability toggles resolved into OS-specific filesystem, device, socket, and Mach IPC rules.',
    ),
    git: GitConfigSchema.optional().describe(
      'Git configuration injected into the sandbox environment (e.g., safeDirectories).',
    ),
    mandatoryDenySearchDepth: z
      .number()
      .int()
      .min(0)
      .max(10)
      .optional()
      .describe(
        'Maximum directory depth below cwd to scan for nested .git directories on Linux (default: 3).',
      ),
    seccomp: SeccompConfigSchema.optional().describe(
      'Custom seccomp binary paths (Linux only).',
    ),
    bwrapPath: binaryPathSchema
      .optional()
      .describe(
        'Linux only: absolute path to the bwrap (bubblewrap) binary. ' +
          'When set, this path is used directly instead of resolving "bwrap" via PATH.',
      ),
    socatPath: binaryPathSchema
      .optional()
      .describe(
        'Linux only: absolute path to the socat binary. ' +
          'When set, this path is used directly instead of resolving "socat" via PATH.',
      ),
    // Windows support was removed. A legacy top-level `windows` block from an
    // older config is dropped with a warning instead of failing strict
    // validation — it never carried restrictions, so stripping it cannot
    // weaken a policy. Every other unknown key still fails loudly.
    windows: z.unknown().optional(),
  })
  // Fail loudly on unknown keys at every level (same policy as
  // CredentialsConfigSchema): a typo in a security rule — "denyread", a
  // trailing space in "deniedDomains " — must be a config error, not a
  // silently stripped restriction.
  .strict()
  .superRefine((cfg, ctx) => {
    if (cfg.network.tlsTerminate && cfg.network.mitmProxy) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['network', 'tlsTerminate'],
        message:
          'network.tlsTerminate and network.mitmProxy are mutually exclusive',
      })
    }

    if (cfg.network.disabled) {
      const incompatible: [
        (
          | 'tlsTerminate'
          | 'mitmProxy'
          | 'filterRequest'
          | 'httpProxyPort'
          | 'socksProxyPort'
        ),
        string,
      ][] = [
        [
          'tlsTerminate',
          'network.tlsTerminate cannot be used when network.disabled is true (no proxy runs to terminate TLS).',
        ],
        [
          'mitmProxy',
          'network.mitmProxy cannot be used when network.disabled is true (no proxy runs to route through the MITM proxy).',
        ],
        [
          'filterRequest',
          'network.filterRequest cannot be used when network.disabled is true (no proxy runs to inspect requests).',
        ],
        [
          'httpProxyPort',
          'network.httpProxyPort cannot be used when network.disabled is true.',
        ],
        [
          'socksProxyPort',
          'network.socksProxyPort cannot be used when network.disabled is true.',
        ],
      ]
      for (const [key, message] of incompatible) {
        if (cfg.network[key] !== undefined) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: ['network', key],
            message,
          })
        }
      }
    }

    const creds = cfg.credentials
    if (!creds) return

    // Every per-entry injectHosts pattern must be reachable via
    // allowedDomains — semantic (wildcard-aware) coverage, not literal
    // string membership, so `injectHosts: ['api.github.com']` is accepted
    // when `allowedDomains: ['*.github.com']`.
    const allowed = cfg.network.allowedDomains
    const checkSubset = (
      hosts: readonly string[],
      path: (string | number)[],
    ) => {
      for (const [i, host] of hosts.entries()) {
        if (!isInjectHostCoveredByAllowedDomains(host, allowed)) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path: [...path, i],
            message:
              `injectHosts entry "${host}" is not reachable via ` +
              `network.allowedDomains — add "${host}" (or a covering ` +
              `wildcard) to allowedDomains, or remove it from injectHosts.`,
          })
        }
      }
    }

    // Per-credential checks. Substitution is gated per sentinel; an entry
    // with no injectHosts defaults to network.allowedDomains (every
    // reachable host), so absence is fine. An *explicit* empty list is
    // rejected — "mask but never inject" is self-contradictory and almost
    // certainly a config mistake. Applies to both env vars and files.
    const hasMasked = hasMaskedCredentials(creds)
    const checkMaskedEntry = (
      entry: { mode: string; injectHosts?: string[] },
      path: (string | number)[],
    ) => {
      if (entry.mode !== 'mask') return
      if (cfg.network.disabled) return
      if (entry.injectHosts) {
        checkSubset(entry.injectHosts, [...path, 'injectHosts'])
      }
      // Credential substitution only runs on the TLS-terminated path, so a
      // host covered by tlsTerminate.excludeDomains can never receive the
      // real value — the upstream sees the placeholder. Reject the
      // spellings that are *entirely* self-contradictory:
      //   - an explicit injectHosts entry whose every concrete host is
      //     excluded (isInjectHostCoveredByAllowedDomains is the generic
      //     "pattern fully covered by pattern list" predicate);
      //   - no injectHosts (= every allowedDomain) while excludeDomains
      //     covers all of allowedDomains, i.e. injection could never
      //     happen anywhere.
      // A *partial* overlap is legitimate (excluded hosts simply don't get
      // the credential) and is reported at runtime instead.
      const exclude = cfg.network.tlsTerminate?.excludeDomains
      if (exclude?.length) {
        if (entry.injectHosts) {
          for (const [i, host] of entry.injectHosts.entries()) {
            if (isInjectHostCoveredByAllowedDomains(host, exclude)) {
              ctx.addIssue({
                code: z.ZodIssueCode.custom,
                path: [...path, 'injectHosts', i],
                message:
                  `injectHosts entry "${host}" is entirely covered by ` +
                  `network.tlsTerminate.excludeDomains. Credential ` +
                  `injection only runs on TLS-terminated connections, so ` +
                  `this host would receive the placeholder instead of the ` +
                  `credential. Remove it from one of the two lists.`,
              })
            }
          }
        } else if (
          allowed.length > 0 &&
          allowed.every(p => isInjectHostCoveredByAllowedDomains(p, exclude))
        ) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            path,
            message:
              `This masked credential has no injectHosts, so it defaults ` +
              `to network.allowedDomains — but ` +
              `network.tlsTerminate.excludeDomains covers every allowed ` +
              `domain, so it could never be injected anywhere. Credential ` +
              `injection only runs on TLS-terminated connections.`,
          })
        }
      }
      if (entry.injectHosts !== undefined && entry.injectHosts.length === 0) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path,
          message:
            `injectHosts is explicitly empty — the credential would be ` +
            `masked but never injected. Omit injectHosts to default to ` +
            `network.allowedDomains, or list the intended hosts.`,
        })
      }
    }
    const checkMaskClaims = (
      entry: { maskClaims?: readonly string[]; decode?: string },
      path: (string | number)[],
    ) => {
      if (entry.maskClaims !== undefined && entry.decode === undefined) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: [...path, 'maskClaims'],
          message:
            `maskClaims requires decode — it names claims inside the ` +
            `decoded payload. Set decode (e.g. "jwt"), or remove ` +
            `maskClaims to mask the whole value.`,
        })
      }
      if (entry.maskClaims !== undefined && entry.maskClaims.length === 0) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: [...path, 'maskClaims'],
          message:
            `maskClaims is explicitly empty — no claim would ever be ` +
            `masked. Omit maskClaims to mask the whole token, or list ` +
            `the claims to protect.`,
        })
      }
    }
    for (const [idx, v] of (creds.envVars ?? []).entries()) {
      checkMaskedEntry(v, ['credentials', 'envVars', idx])
      checkMaskClaims(v, ['credentials', 'envVars', idx])
    }
    for (const [idx, f] of (creds.files ?? []).entries()) {
      checkMaskedEntry(f, ['credentials', 'files', idx])
      checkMaskClaims(f, ['credentials', 'files', idx])
      // Whole-file masking replaces one file's bytes with one sentinel;
      // a directory has no single content to mask. The hard check is at
      // runtime (stat after path normalization) — this catches the obvious
      // syntactic case (trailing slash) early with a clearer error.
      if (f.mode === 'mask' && f.path.endsWith('/')) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['credentials', 'files', idx, 'path'],
          message:
            `Credential mode "mask" applies to a single file, not a ` +
            `directory. Use mode "deny" for "${f.path}", or point at the ` +
            `credential file inside it.`,
        })
      }
    }

    // Masked credentials require a running proxy to substitute sentinels on
    // egress (and TLS termination by default so the real value is only sent to
    // a cert-verified upstream).
    if (hasMasked && cfg.network.disabled) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['credentials'],
        message:
          'Credential masking (mode: "mask") cannot be used when ' +
          'network.disabled is true (no proxy runs to substitute sentinels). ' +
          'Use mode: "deny" or enable network isolation.',
      })
    } else if (
      hasMasked &&
      cfg.network.tlsTerminate === undefined &&
      !creds.allowPlaintextInject
    ) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['credentials'],
        message:
          'Credential masking requires network.tlsTerminate so substitution ' +
          'runs only over a verified TLS connection. Enable tlsTerminate, or ' +
          'set credentials.allowPlaintextInject to opt out (not recommended).',
      })
    }
  })
  .transform(({ windows, ...rest }) => {
    if (windows !== undefined) {
      console.warn(
        'Ignoring legacy "windows" configuration block: Windows support was removed.',
      )
    }
    return rest
  })

// Export inferred types
export type ParentProxyConfig = z.infer<typeof ParentProxyConfigSchema>
export type FilesystemPathEntry = z.infer<typeof FilesystemPathEntrySchema>
export type NetworkConfig = z.infer<typeof NetworkConfigSchema>
export type FilesystemConfig = z.infer<typeof FilesystemConfigSchema>
export type GitConfig = z.infer<typeof GitConfigSchema>
export type CredentialMode = z.infer<typeof credentialModeSchema>
export type CredentialFileConfig = z.infer<typeof CredentialFileConfigSchema>
export type CredentialEnvVarConfig = z.infer<
  typeof CredentialEnvVarConfigSchema
>
export type AwsPairConfig = z.infer<typeof AwsPairConfigSchema>
export type Sigv4Config = z.infer<typeof Sigv4ConfigSchema>
export type CredentialsConfig = z.infer<typeof CredentialsConfigSchema>
export type IgnoreViolationsConfig = z.infer<
  typeof IgnoreViolationsConfigSchema
>
export type TelemetryConfig = z.infer<typeof TelemetryConfigSchema>
export type SeccompConfig = z.infer<typeof SeccompConfigSchema>
export type CapabilitiesConfig = z.infer<typeof CapabilitiesConfigSchema>
export type SandboxRuntimeConfig = z.infer<typeof SandboxRuntimeConfigSchema>

/**
 * True when any credential entry uses mode "mask" — masked entries need a
 * running proxy to substitute sentinels on egress. Single source of this
 * question for the schema, the manager (per-call configs), and callers that
 * must fail closed.
 */
export function hasMaskedCredentials(
  credentials: CredentialsConfig | undefined,
): boolean {
  if (!credentials) return false
  return (
    (credentials.envVars ?? []).some(v => v.mode === 'mask') ||
    (credentials.files ?? []).some(f => f.mode === 'mask')
  )
}
