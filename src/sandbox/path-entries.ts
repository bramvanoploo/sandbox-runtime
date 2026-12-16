/**
 * How an entry of `denyRead`, `allowRead`, `allowWrite` or `denyWrite` is
 * interpreted: as a glob pattern when spelled as a string containing glob
 * characters, or strictly as a literal path when marked `{ path, literal: true }`.
 *
 * A string entry containing `*`, `?`, `[` or `]` that ALSO exists on disk as
 * an actual filename/directory (e.g. `[WIP] project`) is additionally read as
 * that literal path so legitimate bracketed directory names continue to work.
 */
import * as fs from 'node:fs'
import * as path from 'node:path'
import type {
  FsReadRestrictionConfig,
  FsWriteRestrictionConfig,
} from './sandbox-schemas.js'
import {
  containsGlobChars,
  expandTilde,
  isAbsenceErrno,
  markedLiteralPath,
  removeTrailingGlobSuffix,
} from './sandbox-utils.js'

export type FilesystemPathEntry = string | { path: string; literal: true }

export interface SplitPathEntries {
  spelled: string[]
  marked: string[]
}

/** Split a list of path entries into raw string spellings and marked literal paths. */
export function splitPathEntries(
  entries: readonly FilesystemPathEntry[] | undefined,
): SplitPathEntries {
  const spelled: string[] = []
  const marked: string[] = []
  for (const entry of entries ?? []) {
    if (typeof entry === 'string') {
      spelled.push(entry)
    } else {
      marked.push(markedLiteralPath(entry))
    }
  }
  return { spelled, marked }
}

/** Return only the string spellings from a path-entry list. */
export function spelledOf(
  entries: readonly FilesystemPathEntry[] | undefined,
): string[] {
  return splitPathEntries(entries).spelled
}

function spelledAbsolute(spelling: string): string {
  const expanded = expandTilde(spelling)
  const absolute =
    expanded === spelling && !path.isAbsolute(spelling)
      ? path.resolve(process.cwd(), spelling)
      : expanded
  const normalized = path.normalize(absolute)
  return normalized.length > 1 ? normalized.replace(/\/+$/, '') : normalized
}

function mayBeThere(p: string): boolean {
  try {
    fs.lstatSync(p)
    return true
  } catch (err) {
    return !isAbsenceErrno(err)
  }
}

function isThereUnlinked(p: string): boolean {
  try {
    return !fs.lstatSync(p).isSymbolicLink()
  } catch {
    return false
  }
}

function restIsUnlinked(
  from: number,
  to: number,
  prefix: (i: number) => string,
): boolean {
  for (let i = from + 1; i <= to; i++) {
    try {
      if (fs.lstatSync(prefix(i)).isSymbolicLink()) return false
    } catch (err) {
      return isAbsenceErrno(err)
    }
  }
  return true
}

/**
 * Whether a string spelling containing glob characters also names an actual
 * literal path on disk (e.g. `/tmp/[WIP] project` or `/tmp/[WIP] project/.env`).
 */
export function hasNameReading(
  spelling: string,
  kind: 'allow' | 'deny',
): boolean {
  const stripped = removeTrailingGlobSuffix(spelling)
  if (!containsGlobChars(stripped)) return false

  const spelled = spelledAbsolute(stripped)
  const parts = spelled.split('/')
  const globAt = parts.flatMap((part, i) =>
    containsGlobChars(part) ? [i] : [],
  )
  const first = globAt[0]
  const last = globAt[globAt.length - 1]
  if (first === undefined || last === undefined) return false

  const prefix = (i: number): string => parts.slice(0, i + 1).join('/') || '/'
  const isThere = kind === 'deny' ? mayBeThere : isThereUnlinked
  let reach = first - 1
  while (reach < last && isThere(prefix(reach + 1))) reach++
  return (
    reach === last &&
    (kind === 'deny' || restIsUnlinked(last, parts.length - 1, prefix))
  )
}

/** Extract optional literal-only lists for `FsReadRestrictionConfig`. */
export function literalReadLists(
  denyRead: readonly FilesystemPathEntry[] | undefined,
  allowRead: readonly FilesystemPathEntry[] | undefined,
): Pick<FsReadRestrictionConfig, 'literalDenyOnly' | 'literalAllowWithinDeny'> {
  const literalDenyOnly = splitPathEntries(denyRead).marked
  const literalAllowWithinDeny = splitPathEntries(allowRead).marked
  return {
    ...(literalDenyOnly.length > 0 ? { literalDenyOnly } : {}),
    ...(literalAllowWithinDeny.length > 0 ? { literalAllowWithinDeny } : {}),
  }
}

/** Extract optional literal-only lists for `FsWriteRestrictionConfig`. */
export function literalWriteLists(
  allowWrite: readonly FilesystemPathEntry[] | undefined,
  denyWrite: readonly FilesystemPathEntry[] | undefined,
): Pick<
  FsWriteRestrictionConfig,
  'literalAllowOnly' | 'literalDenyWithinAllow'
> {
  const literalAllowOnly = splitPathEntries(allowWrite).marked
  const literalDenyWithinAllow = splitPathEntries(denyWrite).marked
  return {
    ...(literalAllowOnly.length > 0 ? { literalAllowOnly } : {}),
    ...(literalDenyWithinAllow.length > 0 ? { literalDenyWithinAllow } : {}),
  }
}

/**
 * Every write root a write config allows — both string `allowOnly` entries
 * and explicitly marked `literalAllowOnly` entries.
 */
export function writeRootsOf(
  config: Pick<FsWriteRestrictionConfig, 'allowOnly' | 'literalAllowOnly'>,
): string[] {
  return [...(config.allowOnly || []), ...(config.literalAllowOnly ?? [])]
}

/**
 * Fold literal lists into `denyOnly`/`allowWithinDeny` for backends where
 * every path is already treated as a literal name (Linux bwrap).
 */
export function readNamesOf(
  config: FsReadRestrictionConfig | undefined,
): FsReadRestrictionConfig | undefined {
  if (!config) return config
  const { literalDenyOnly, literalAllowWithinDeny, ...rest } = config
  return {
    ...rest,
    denyOnly: [...(config.denyOnly || []), ...(literalDenyOnly ?? [])],
    ...(config.allowWithinDeny || literalAllowWithinDeny
      ? {
          allowWithinDeny: [
            ...(config.allowWithinDeny ?? []),
            ...(literalAllowWithinDeny ?? []),
          ],
        }
      : {}),
  }
}

/**
 * Fold literal lists into `allowOnly`/`denyWithinAllow` for Linux bwrap.
 * Any string in `allowOnly` with glob characters is dropped unless it names
 * an existing literal path on disk (preventing `/home/*\/../.ssh` path tricks).
 */
export function writeNamesOf(
  config: FsWriteRestrictionConfig | undefined,
): FsWriteRestrictionConfig | undefined {
  if (!config) return config
  const { literalAllowOnly, literalDenyWithinAllow, ...rest } = config
  return {
    ...rest,
    allowOnly: writeRootsOf({
      allowOnly: (config.allowOnly || []).filter(
        p => !containsGlobChars(p) || hasNameReading(p, 'allow'),
      ),
      literalAllowOnly,
    }),
    denyWithinAllow: [
      ...(config.denyWithinAllow || []),
      ...(literalDenyWithinAllow ?? []),
    ],
  }
}
