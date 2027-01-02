/**
 * Credential file masking (Linux).
 *
 * For a `credentials.files` entry with `mode: "mask"`, srt reads the real
 * file content on the host, registers one or more sentinels in the
 * {@link SentinelRegistry}, and writes a fake file (sentinel-substituted)
 * to a manager-owned temp directory. The Linux sandbox then `--ro-bind`s
 * the fake over the real path, so the sandboxed process reads the
 * sentinel(s). The proxy substitution from env-var masking already scans
 * every header for any registered sentinel, so a tool that does
 * `Authorization: Bearer $(cat <maskedFile>)` reaches the upstream with
 * the real bytes — no proxy changes required.
 *
 * Without `extract`, masking is **whole-file**: one sentinel replaces the
 * entire content. With `extract`, masking is **structured**: a regex picks
 * out the credential value(s) and only those spans are replaced, so a tool
 * that parses the file (JSON/YAML/.netrc) still sees valid syntax. See
 * {@link extractAndSubstitute} and {@link CredentialFileConfigSchema}.
 *
 * On macOS, SBPL cannot redirect reads, so masked files degrade to
 * `mode: "deny"` (see macos-sandbox-utils.ts).
 */

import { randomUUID } from 'node:crypto'
import * as fs from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { logForDebugging } from '../utils/debug.js'
import { extractAndSubstitute } from './credential-extract.js'
import { handleCredentialExtractionFailure } from './credential-extraction-failure.js'
import { isWholeValueMask } from './credential-mask-env.js'
import { normalizePathForSandbox } from './sandbox-utils.js'
import {
  JWT_DEFAULT_EXTRACT_PATTERN,
  maskJwtClaims,
  mintFakeJwt,
  verifyJwt,
} from './credential-decode.js'
import type { CredentialFileConfig } from './sandbox-config.js'
import type { SentinelRegistry } from './credential-sentinel.js'

/**
 * Sentinel-registry key prefix for masked files. Keeps file keys disjoint
 * from env-var names so a credential file at path `GH_TOKEN` cannot collide
 * with the env var `GH_TOKEN`.
 */
const FILE_KEY_PREFIX = 'file:'

/** One masked file's bind mapping for the platform builder. */
export interface MaskedFileBind {
  /** Resolved (tilde-expanded, realpath'd) host path of the real file. */
  realPath: string
  /** Path to the fake file containing the sentinel. */
  fakePath: string
}

/**
 * Manager-owned temp dir holding the fake files.
 *
 * INVARIANT: this directory must never be writable from inside the sandbox.
 * The Linux layer enforces this by emitting `--ro-bind <dirPath> <dirPath>`
 * after every other filesystem mount (see generateFilesystemArgs), so the
 * store stays read-only even if a caller's allowWrite covers os.tmpdir() or
 * the host's $TMPDIR points under a default-writable path. If the sandbox
 * could write here it could replace a fake's content (the bind exposes the
 * source file) or plant a symlink for a later host-side write() to follow.
 */
export class MaskedFileStore {
  private dir: string | undefined
  private readonly byKey = new Map<string, string>()
  /** Bumped on dispose() so buildMaskedFileBinds' cache can tell its entries are stale. */
  private generation = 0

  /**
   * Write `sentinel` to a fake file for `key` and return its path.
   * Idempotent on `key`: a repeat call rewrites the same fake (so a
   * changed sentinel after re-register propagates) instead of leaking a
   * new file per wrapWithSandbox() call.
   */
  write(key: string, sentinel: string): string {
    if (this.dir === undefined) {
      this.dir = fs.mkdtempSync(join(tmpdir(), MASKED_FILE_STORE_PREFIX))
    }
    let fakePath = this.byKey.get(key)
    if (fakePath === undefined) {
      fakePath = join(this.dir, `${this.byKey.size}.fake`)
      this.byKey.set(key, fakePath)
    }
    // Atomic temp-write + rename so concurrent wrapWithSandbox() calls never
    // observe ENOENT while another bwrap process opens fakePath, and symlinks
    // are replaced without being followed. 0600: owner rw so the rewrite on
    // each call succeeds; the bind into the sandbox is --ro-bind so the
    // sandboxed process sees it read-only regardless of the host mode.
    const tmpPath = `${fakePath}.${randomUUID()}.tmp`
    fs.writeFileSync(tmpPath, sentinel, { mode: 0o600 })
    fs.renameSync(tmpPath, fakePath)
    return fakePath
  }

  /** Remove the temp dir and every fake file in it. Idempotent. */
  dispose(): void {
    if (this.dir !== undefined) {
      try {
        fs.rmSync(this.dir, { recursive: true, force: true })
      } catch (err) {
        logForDebugging(`MaskedFileStore cleanup failed: ${err}`, {
          level: 'error',
        })
      }
    }
    this.dir = undefined
    this.byKey.clear()
    this.generation++
  }

  /** Monotonic counter bumped by dispose(); used to invalidate the build cache. */
  get storeGeneration(): number {
    return this.generation
  }

  /** Whether a fake for `key` is currently stored (used by the build cache). */
  has(key: string): boolean {
    return this.byKey.has(key)
  }

  /** Temp dir path, or undefined if no fake has been written yet. */
  get dirPath(): string | undefined {
    return this.dir
  }
}

/** Result of {@link buildMaskedFileBinds}. */
export interface MaskedFileBuildResult {
  binds: MaskedFileBind[]
  /**
   * Resolved paths of `mode: "mask"` entries that degraded to deny at
   * runtime — populated when `extract` matches nothing (or, with
   * `decode`, no candidate verifies) and the entry's `onExtractNoMatch`
   * is `"deny"`. Callers union these into the read-deny set so the
   * credential file is unreadable rather than exposed.
   */
  degradeToDenyPaths: string[]
}

interface FileBuildCacheEntry {
  generation: number
  mtimeMs: number
  ctimeMs: number
  size: number
  fingerprint: string
  /** Registry names this entry registered (structured entries use
   * "file:<path>#<i>", never the plain file key). */
  names: string[]
  bind: MaskedFileBind
}

// Per-store cache so repeated wraps (getCredentialRestrictions runs per
// wrapWithSandbox) skip re-reading/re-extracting unchanged files. Keyed by
// the store so dispose() (generation bump) invalidates every entry.
const buildCache = new WeakMap<
  MaskedFileStore,
  Map<string, FileBuildCacheEntry>
>()

function fileFingerprint(
  f: CredentialFileConfig,
  hosts: readonly string[],
): string {
  return JSON.stringify([
    f.mode,
    f.extract ?? null,
    f.decode ?? null,
    f.maskClaims ?? null,
    f.maskDuplicates ?? false,
    f.onExtractNoMatch ?? null,
    hosts,
  ])
}

/**
 * For each `mode: "mask"` file entry: resolve the path, read the real
 * content, build the fake content (whole-file or structured per `extract`),
 * register sentinels in `registry`, write the fake via `store`, and return
 * the bind list plus any entries that degraded to deny.
 *
 * Whole-file mode (no `extract`): one sentinel keyed `file:<path>` whose
 * real value is the entire file content; the fake file *is* the sentinel.
 *
 * Structured mode (`extract` and/or `decode` set): one sentinel per
 * distinct captured value, keyed `file:<path>#<i>`; the fake file is the
 * real content with each captured span replaced by its sentinel. With
 * `decode: "jwt"`, candidates come from the explicit `extract` pattern or
 * the built-in JWT pattern, each candidate must pass {@link verifyJwt}
 * before it is masked (failed candidates are left untouched), and the
 * sentinel is a JWT-shaped fake ({@link mintFakeJwt}) registered via
 * `registerWithSentinel`. With `maskClaims`, masking goes one level
 * deeper: each named top-level payload claim present with a string value
 * gets its own sentinel and the token is rebuilt around the modified
 * payload ({@link maskJwtClaims}); BOTH mappings are registered — the
 * whole fake token → the whole real token (a tool sending the token as a
 * bearer credential) and each claim sentinel → the real claim value (a
 * tool extracting the claim and sending it alone) — under the same
 * injectHosts. Named claims absent or non-string in a token are skipped
 * with a debug log (portable-config posture, like a missing file). If the
 * regex matches nothing — or, with decode, no candidate verifies, or with
 * `maskClaims`, no named claim matches in any verified token — the
 * entry's `onExtractNoMatch` decides:
 * - `"warn"` (default): skip the entry with a loud stderr warning —
 *   fail-open, the file stays readable via the root mount;
 * - `"deny"`: push the path to `degradeToDenyPaths` — fail-closed, the
 *   file becomes unreadable inside the sandbox;
 * - `"error"`: throw, so nothing runs until the config is fixed.
 * With `maskDuplicates`, verbatim occurrences of each captured value
 * outside the matched spans are also replaced (see {@link ExtractOptions}).
 * Composed with `decode`, the duplicate pass covers only captures that
 * passed verification — a duplicate is the same value, so it inherits the
 * verified capture's sentinel without re-verification; unverified
 * candidates (left untouched by the decode gate) never mask duplicates.
 *
 * Entries whose path does not exist, is unreadable, or resolves to a
 * directory are skipped with a debug log — same posture as a masked env
 * var that's unset on the host: nothing to protect, and surfacing a hard
 * error would make a portable config brittle across machines.
 *
 * The directory check is the authoritative one (the schema only catches a
 * trailing slash); whole-file masking has no meaning for a directory.
 */

export function buildMaskedFileBinds(
  files: readonly CredentialFileConfig[],
  allowedDomains: readonly string[],
  registry: SentinelRegistry,
  store: MaskedFileStore,
): MaskedFileBuildResult {
  const binds: MaskedFileBind[] = []
  const degradeToDenyPaths: string[] = []
  for (const f of files) {
    if (f.mode !== 'mask') continue
    const realPath = normalizePathForSandbox(f.path)
    // Registry names this entry registers; cached so the hit check can
    // verify they are all still registered (structured entries never use
    // the plain file key).
    const registeredNames: string[] = []

    let content: string
    // Any failure in the try below `continue`s, so stat is assigned by the
    // time control reaches the cache-store at the end of the loop body.
    let stat: ReturnType<typeof fs.statSync>
    const injectHosts = f.injectHosts ?? allowedDomains
    const fingerprint = fileFingerprint(f, injectHosts)
    try {
      stat = fs.statSync(realPath)
      if (!stat.isFile()) {
        logForDebugging(
          `[credential-mask] Skipping masked file entry that is not a regular file: ${f.path} — use mode "deny" for directories or special files.`,
          { level: 'warn' },
        )
        continue
      }
      // Cache hit: file unchanged since a previous wrap and the sentinel is
      // still registered — reuse the bind without re-reading or re-extracting.
      const perStore = buildCache.get(store)
      const cached = perStore?.get(realPath)
      if (
        cached &&
        cached.generation === store.storeGeneration &&
        cached.mtimeMs === stat.mtimeMs &&
        cached.ctimeMs === stat.ctimeMs &&
        cached.size === stat.size &&
        cached.fingerprint === fingerprint &&
        store.has(FILE_KEY_PREFIX + realPath) &&
        cached.names.every(name => registry.hasName(name)) &&
        fs.existsSync(cached.bind.fakePath)
      ) {
        binds.push(cached.bind)
        continue
      }
      // Read as bytes first: a utf8 read silently maps invalid sequences
      // to U+FFFD, so the sentinel would round-trip to corrupted bytes at
      // the proxy. Compare round-tripped bytes so equal-length corruptions
      // (e.g. 3 invalid bytes -> 3-byte U+FFFD) are caught too.
      const raw = fs.readFileSync(realPath)
      content = raw.toString('utf8')
      if (!raw.equals(Buffer.from(content, 'utf8'))) {
        // Fail closed: the operator declared this file as a credential, so
        // degrade to denyRead rather than leaving binary secrets readable.
        const msg =
          `[sandbox-runtime] WARNING: credentials.files entry "${f.path}" ` +
          `contains non-UTF-8 content (binary credential files cannot be ` +
          `masked) — degrading to mode "deny".`
        console.warn(msg)
        logForDebugging(msg, { level: 'warn' })
        degradeToDenyPaths.push(realPath)
        continue
      }
    } catch (err) {
      logForDebugging(
        `[credential-mask] Skipping masked file (unreadable on host): ` +
          `${f.path} — ${(err as Error).message}`,
      )
      continue
    }

    const key = FILE_KEY_PREFIX + realPath

    let fakeContent: string
    if (isWholeValueMask(f)) {
      // Whole-file: keep trailing line endings outside the sentinel so tools
      // doing `$(cat file)` or HTTP header injection do not embed \r/\n into
      // outgoing HTTP header values.
      const trailingMatch = content.match(/(\r?\n)+$/)
      const trailing = trailingMatch ? trailingMatch[0] : ''
      const body = trailing ? content.slice(0, -trailing.length) : content
      if (body.length > 0) {
        registeredNames.push(key)
        fakeContent = registry.register(key, body, injectHosts) + trailing
      } else {
        registeredNames.push(key)
        fakeContent = registry.register(key, content, injectHosts)
      }
    } else {
      // An explicit extract pattern wins; decode without one falls back to
      // the built-in JWT pattern so authors don't hand-write it.
      const pattern = f.extract ?? JWT_DEFAULT_EXTRACT_PATTERN
      const hasExplicitExtract = f.extract !== undefined
      let maskedCount = 0
      let unverifiedCount = 0
      const extracted = extractAndSubstitute(
        content,
        pattern,
        (cap, i) => {
          // Decode-verification: a regex match that is not actually a JWT
          // (the default pattern over-matches by design) is left untouched —
          // returning the capture replaces the span with itself. When an
          // explicit extract pattern was supplied, count unverified spans so
          // partial matches do not silently expose real secrets.
          if (f.decode === 'jwt' && !verifyJwt(cap)) {
            if (hasExplicitExtract) unverifiedCount++
            return cap
          }
          const name = `${key}#${i}`
          if (f.decode === 'jwt' && f.maskClaims?.length) {
            // Claim-level masking: sentinels go INSIDE the payload; the
            // rebuilt fake token is itself registered as a sentinel for
            // the whole real token, so both the bearer path (token sent
            // verbatim) and the extracted-claim path substitute on egress.
            const masked = maskJwtClaims(cap, f.maskClaims, (claim, real) => {
              const claimName = `${key}#jwt${i}.${claim}`
              registeredNames.push(claimName)
              return registry.register(claimName, real, injectHosts)
            })
            if (masked === null) {
              // A verified JWT none of whose named claims are present as
              // strings: nothing to mask in THIS token — leave it as-is;
              // if no token matches any claim, onExtractNoMatch applies.
              if (hasExplicitExtract) unverifiedCount++
              logForDebugging(
                `[credential-mask] ${f.path}: verified JWT candidate has ` +
                  `none of maskClaims ${JSON.stringify(f.maskClaims)} as ` +
                  `string claims — left unmasked.`,
              )
              return cap
            }
            const skipped = f.maskClaims.filter(
              c => !masked.claimSentinels.has(c),
            )
            if (skipped.length > 0) {
              logForDebugging(
                `[credential-mask] ${f.path}: maskClaims ` +
                  `${JSON.stringify(skipped)} absent or non-string in a ` +
                  `verified JWT — skipped.`,
              )
            }
            maskedCount++
            registeredNames.push(name)
            return registry.registerWithSentinel(
              name,
              masked.fakeToken,
              cap,
              injectHosts,
            )
          }
          maskedCount++
          registeredNames.push(name)
          // For decode the fake must keep the token's shape: a JWT-shaped
          // sentinel keeps client-side parsers (segment count, payload
          // decode, exp checks) working inside the sandbox.
          return f.decode === 'jwt'
            ? registry.registerWithSentinel(
                name,
                mintFakeJwt(randomUUID()),
                cap,
                injectHosts,
              )
            : registry.register(name, cap, injectHosts)
        },
        { maskDuplicates: f.maskDuplicates ?? false },
      )
      if (extracted === null || maskedCount === 0) {
        // Nothing was masked — either the pattern matched nothing or, with
        // decode, no candidate survived verification. Both are the same
        // "masking cannot apply" condition, so both route through the
        // entry's onExtractNoMatch policy.
        const cause =
          f.decode === 'jwt'
            ? f.maskClaims?.length
              ? `decode "jwt" with pattern "${pattern}" that matched no ` +
                `verified JWT with maskable claims (maskClaims: ` +
                `${JSON.stringify(f.maskClaims)})`
              : `decode "jwt" with pattern "${pattern}" that matched no ` +
                `verified JWT`
            : `extract pattern "${pattern}" that matched nothing`
        handleFileExtractionFailure(f, realPath, cause, degradeToDenyPaths)
        continue
      }
      if (unverifiedCount > 0) {
        const cause =
          `extract "${pattern}" matched ${unverifiedCount} span(s) that ` +
          `did not verify as a JWT`
        const policy = f.onExtractNoMatch ?? 'warn'
        if (policy !== 'warn') {
          const prefix = `${key}#`
          registry.prune(k => !k.startsWith(prefix))
        }
        handleFileExtractionFailure(
          f,
          realPath,
          cause,
          degradeToDenyPaths,
          'Those spans are passed through UNMASKED (real values visible inside the sandbox).',
        )
        if (policy !== 'warn') continue
      }
      fakeContent = extracted.fakeContent
    }

    const fakePath = store.write(key, fakeContent)
    const bind = { realPath, fakePath }
    binds.push(bind)
    let perStore = buildCache.get(store)
    if (!perStore) {
      perStore = new Map()
      buildCache.set(store, perStore)
    }
    perStore.set(realPath, {
      generation: store.storeGeneration,
      mtimeMs: stat.mtimeMs,
      ctimeMs: stat.ctimeMs,
      size: stat.size,
      fingerprint,
      names: registeredNames,
      bind,
    })
  }
  return { binds, degradeToDenyPaths }
}

export const MASKED_FILE_STORE_PREFIX = 'srt-credmask-'

function handleFileExtractionFailure(
  f: CredentialFileConfig,
  realPath: string,
  cause: string,
  degradeToDenyPaths: string[],
  effect?: string,
): void {
  handleCredentialExtractionFailure({
    kind: 'files',
    label: f.path,
    onNoMatch: f.onExtractNoMatch,
    cause,
    onDeny: () => degradeToDenyPaths.push(realPath),
    ...(effect !== undefined ? { effect } : {}),
  })
}
