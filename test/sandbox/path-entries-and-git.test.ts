import { describe, test, expect, afterEach, spyOn } from 'bun:test'
import { spawnSync } from 'node:child_process'
import * as fs from 'fs'
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { SandboxRuntimeConfigSchema } from '../../src/sandbox/sandbox-config.js'
import {
  literalReadLists,
  literalWriteLists,
  splitPathEntries,
  writeRootsOf,
} from '../../src/sandbox/path-entries.js'
import {
  buildPosixGitSafeDirEnv,
  gitSafeDirEnv,
  normalizePathForSandbox,
} from '../../src/sandbox/sandbox-utils.js'
import {
  cleanupBwrapMountPoints,
  linuxGetGitMandatoryDenyPaths,
} from '../../src/sandbox/linux-sandbox-utils.js'
import { wrapCommandWithSandboxMacOS } from '../../src/sandbox/macos-sandbox-utils.js'
import { createSandboxManager } from '../../src/sandbox/sandbox-manager.js'
import { resolveCapabilities } from '../../src/sandbox/resolve-capabilities.js'
import { isLinux, isMacOS } from '../helpers/platform.js'

// Seatbelt rules carry canonical (realpath) paths; /tmp is a symlink on macOS.
const TMP_REAL = fs.realpathSync('/tmp')

const scratchDirs: string[] = []
function makeScratch(prefix = 'srt-path-git-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  scratchDirs.push(dir)
  return dir
}

afterEach(() => {
  cleanupBwrapMountPoints({ force: true })
  for (const dir of scratchDirs.splice(0)) {
    rmSync(dir, { recursive: true, force: true })
  }
})

describe('FilesystemPathEntry ({ path, literal: true })', () => {
  test('schema accepts string and { path, literal: true }, rejects malformed literal objects', () => {
    const base = {
      network: { allowedDomains: [], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    }
    expect(
      SandboxRuntimeConfigSchema.safeParse({
        ...base,
        filesystem: {
          denyRead: [{ path: '/tmp/[secret]', literal: true }],
          allowRead: [{ path: '/tmp/[secret]/ok', literal: true }],
          allowWrite: [{ path: '/tmp/[WIP] project', literal: true }],
          denyWrite: [{ path: '/tmp/[WIP] project/*.key', literal: true }],
        },
      }).success,
    ).toBe(true)

    expect(
      SandboxRuntimeConfigSchema.safeParse({
        ...base,
        filesystem: {
          ...base.filesystem,
          allowWrite: [{ path: '/tmp/foo', literal: false }],
        },
      }).success,
    ).toBe(false)

    expect(
      SandboxRuntimeConfigSchema.safeParse({
        ...base,
        filesystem: {
          ...base.filesystem,
          allowWrite: [{ path: '/tmp/foo', literal: true, extra: 1 }],
        },
      }).success,
    ).toBe(false)
  })

  test('path-entries helpers separate spelled vs marked entries and compute writeRootsOf', () => {
    const entries = ['/tmp/a', { path: '/tmp/[id]', literal: true as const }]
    expect(splitPathEntries(entries)).toEqual({
      spelled: ['/tmp/a'],
      marked: ['/tmp/[id]'],
    })
    expect(literalReadLists(entries, undefined)).toEqual({
      literalDenyOnly: ['/tmp/[id]'],
    })
    expect(literalWriteLists(entries, undefined)).toEqual({
      literalAllowOnly: ['/tmp/[id]'],
    })
    expect(
      writeRootsOf({
        allowOnly: ['/tmp/a'],
        literalAllowOnly: ['/tmp/[id]'],
      }),
    ).toEqual(['/tmp/a', '/tmp/[id]'])
  })

  test.if(isLinux)(
    'Linux bwrap allows writing to { path, literal: true } with glob chars and masks literal denyRead without glob warnings',
    async () => {
      const root = makeScratch('srt-literal-linux-')
      const bracketDir = join(root, '[WIP]-project')
      const secretFile = join(bracketDir, '*token*.txt')
      const outFile = join(bracketDir, 'out.txt')
      mkdirSync(bracketDir, { recursive: true })
      writeFileSync(secretFile, 'TOP_SECRET')

      const mgr = createSandboxManager()
      await mgr.initialize({
        network: { allowedDomains: [], deniedDomains: [] },
        filesystem: {
          denyRead: [{ path: secretFile, literal: true }],
          allowWrite: [{ path: bracketDir, literal: true }],
          denyWrite: [],
        },
      })
      try {
        // Marked literal paths never produce glob warnings
        expect(mgr.getLinuxGlobPatternWarnings()).toEqual([])

        const writeCmd = await mgr.wrapWithSandbox(
          `printf ok > '${outFile}' && cat '${secretFile}'`,
        )
        const res = spawnSync(writeCmd, { shell: true, encoding: 'utf8' })
        expect(readFileSync(outFile, 'utf8')).toBe('ok')
        // Reading the literally-denied `*token*.txt` returns empty (/dev/null) or fails
        expect(res.stdout).not.toContain('TOP_SECRET')
      } finally {
        await mgr.reset()
      }
    },
  )

  test('macOS Seatbelt profile emits (subpath ...) rather than (regex ...) for marked literal paths across all read/write lists and honors allowGitConfig', () => {
    const wrappedDefault = wrapCommandWithSandboxMacOS({
      command: 'true',
      needsNetworkRestriction: false,
      readConfig: {
        denyOnly: [],
        literalDenyOnly: ['/tmp/[secret]/file*'],
        literalAllowWithinDeny: ['/tmp/[secret]/file*/ok'],
      },
      writeConfig: {
        allowOnly: [],
        denyWithinAllow: [],
        literalAllowOnly: ['/tmp/[WIP]'],
        literalDenyWithinAllow: ['/tmp/[WIP]/*.key'],
      },
    })
    expect(wrappedDefault).toContain(`(subpath "${TMP_REAL}/[WIP]")`)
    expect(wrappedDefault).toContain(`(subpath "${TMP_REAL}/[WIP]/*.key")`)
    expect(wrappedDefault).toContain(`(subpath "${TMP_REAL}/[secret]/file*")`)
    expect(wrappedDefault).toContain(
      `(subpath "${TMP_REAL}/[secret]/file*/ok")`,
    )
    expect(wrappedDefault).toContain('[gG][iI][tT]/[hH][oO][oO][kK][sS]')
    expect(wrappedDefault).toContain('[gG][iI][tT]/[cC][oO][nN][fF][iI][gG]')

    const wrappedAllowGitCfg = wrapCommandWithSandboxMacOS({
      command: 'true',
      needsNetworkRestriction: false,
      readConfig: undefined,
      writeConfig: { allowOnly: ['.'], denyWithinAllow: [] },
      allowGitConfig: true,
    })
    expect(wrappedAllowGitCfg).toContain('[gG][iI][tT]/[hH][oO][oO][kK][sS]')
    expect(wrappedAllowGitCfg).not.toContain(
      '[gG][iI][tT]/[cC][oO][nN][fF][iI][gG]',
    )
  })

  test.if(isLinux)(
    'Linux bwrap supports literal allowRead under denyRead and literal denyWrite under allowWrite, plus getFsReadConfig/getFsWriteConfig/resolveCapabilities',
    async () => {
      const root = makeScratch('srt-literal-all-')
      const deniedParent = join(root, '[denied]')
      const allowedChild = join(deniedParent, '[ok].txt')
      const writeDir = join(root, '[write]')
      const protectedFile = join(writeDir, '[lock]*.txt')
      mkdirSync(deniedParent, { recursive: true })
      mkdirSync(writeDir, { recursive: true })
      writeFileSync(allowedChild, 'VISIBLE')
      writeFileSync(protectedFile, 'LOCKED')

      const cfg = {
        network: { allowedDomains: [], deniedDomains: [] },
        filesystem: {
          denyRead: [{ path: deniedParent, literal: true as const }],
          allowRead: [{ path: allowedChild, literal: true as const }],
          allowWrite: [{ path: writeDir, literal: true as const }],
          denyWrite: [{ path: protectedFile, literal: true as const }],
        },
      }
      // resolveCapabilities preserves literal entries cleanly
      const resolved = resolveCapabilities({
        ...cfg,
        network: { ...cfg.network, allowAllUnixSockets: true },
      })
      expect(resolved.config.filesystem.allowWrite).toContainEqual({
        path: writeDir,
        literal: true,
      })

      const mgr = createSandboxManager()
      await mgr.initialize(cfg)
      try {
        expect(mgr.getFsReadConfig().literalDenyOnly).toEqual([deniedParent])
        expect(mgr.getFsReadConfig().literalAllowWithinDeny).toEqual([
          allowedChild,
        ])
        expect(mgr.getFsWriteConfig().literalAllowOnly).toEqual([writeDir])
        expect(mgr.getFsWriteConfig().literalDenyWithinAllow).toEqual([
          protectedFile,
        ])

        const readCmd = await mgr.wrapWithSandbox(`cat '${allowedChild}'`)
        const readRes = spawnSync(readCmd, { shell: true, encoding: 'utf8' })
        expect(readRes.status).toBe(0)
        expect(readRes.stdout).toBe('VISIBLE')

        const writeCmd = await mgr.wrapWithSandbox(
          `printf hack > '${protectedFile}'`,
        )
        const writeRes = spawnSync(writeCmd, { shell: true, encoding: 'utf8' })
        expect(writeRes.status).not.toBe(0)
        expect(readFileSync(protectedFile, 'utf8')).toBe('LOCKED')
      } finally {
        await mgr.reset()
      }
    },
  )
})

describe('Built-in .git protections & git.safeDirectories', () => {
  test('linuxGetGitMandatoryDenyPaths finds cwd and nested .git directories, skips worktree .git files, respects allowGitConfig & depth', () => {
    const root = makeScratch('srt-git-scan-')
    mkdirSync(join(root, '.git', 'hooks'), { recursive: true })
    mkdirSync(join(root, 'sub', '.git', 'hooks'), { recursive: true })
    mkdirSync(join(root, 'a', 'b', 'c', '.git', 'hooks'), { recursive: true })
    mkdirSync(join(root, 'worktree'), { recursive: true })
    writeFileSync(join(root, 'worktree', '.git'), 'gitdir: /elsewhere')

    const defaultDenies = linuxGetGitMandatoryDenyPaths(false, 2, root)
    expect(defaultDenies).toContain(join(root, '.git', 'hooks'))
    expect(defaultDenies).toContain(join(root, '.git', 'config'))
    expect(defaultDenies).toContain(join(root, 'sub', '.git', 'hooks'))
    expect(defaultDenies).toContain(join(root, 'sub', '.git', 'config'))
    // Depth 3 exceeds maxDepth 2
    expect(defaultDenies).not.toContain(
      join(root, 'a', 'b', 'c', '.git', 'hooks'),
    )
    // Worktree .git pointer file itself IS protected (not worktree/.git/hooks)
    expect(defaultDenies).toContain(join(root, 'worktree', '.git'))
    expect(defaultDenies).not.toContain(join(root, 'worktree', '.git', 'hooks'))

    const allowCfgDenies = linuxGetGitMandatoryDenyPaths(true, 2, root)
    expect(allowCfgDenies).toContain(join(root, '.git', 'hooks'))
    expect(allowCfgDenies).not.toContain(join(root, '.git', 'config'))
  })

  test('linuxGetGitMandatoryDenyPaths protects worktree gitdir/commondir, submodules, parent monorepo, and sibling extraRoots', () => {
    const base = makeScratch('srt-git-full-')
    const repo = join(base, 'monorepo')
    const pkg = join(repo, 'packages', 'web')
    mkdirSync(join(repo, '.git', 'hooks'), { recursive: true })
    mkdirSync(join(repo, '.git', 'modules', 'submod', 'hooks'), {
      recursive: true,
    })
    mkdirSync(join(repo, '.git', 'worktrees', 'wt1'), { recursive: true })
    writeFileSync(
      join(repo, '.git', 'worktrees', 'wt1', 'commondir'),
      '../..\n',
    )
    mkdirSync(pkg, { recursive: true })

    const wt = join(base, 'wt-checkout')
    mkdirSync(wt, { recursive: true })
    writeFileSync(
      join(wt, '.git'),
      `gitdir: ${join(repo, '.git', 'worktrees', 'wt1')}\n`,
    )

    const sibling = join(base, 'sibling-repo')
    mkdirSync(join(sibling, '.git', 'hooks'), { recursive: true })

    // Running from monorepo/packages/web with extraRoots [wt, sibling]
    const denies = linuxGetGitMandatoryDenyPaths(false, 2, pkg, [wt, sibling])
    expect(denies).toContain(join(repo, '.git', 'hooks'))
    expect(denies).toContain(join(repo, '.git', 'config'))
    expect(denies).toContain(join(repo, '.git', 'modules', 'submod', 'hooks'))
    expect(denies).toContain(join(repo, '.git', 'modules', 'submod', 'config'))
    expect(denies).toContain(join(wt, '.git'))
    expect(denies).toContain(join(repo, '.git', 'worktrees', 'wt1', 'hooks'))
    expect(denies).toContain(join(sibling, '.git', 'hooks'))
  })

  test('macOS Seatbelt mandatory git rules escape glob chars in cwd, block nested mv .git, match APFS case-insensitively, protect worktree .git files, and allow git init in empty dirs', () => {
    const base = makeScratch('srt-mac-git-')
    const bracketed = join(base, '[WIP] project')
    mkdirSync(join(bracketed, '.git', 'hooks'), { recursive: true })
    mkdirSync(join(bracketed, 'wt'), { recursive: true })
    writeFileSync(join(bracketed, 'wt', '.git'), 'gitdir: /nowhere\n')
    const origCwd = process.cwd()
    process.chdir(bracketed)
    try {
      const cmd = wrapCommandWithSandboxMacOS({
        command: 'echo ok',
        needsNetworkRestriction: false,
        readConfig: { denyOnly: ['/tmp/secret'] },
        writeConfig: {
          allowOnly: ['/tmp/*', bracketed],
          literalAllowOnly: ['/tmp/*', bracketed],
          denyWithinAllow: [],
        },
      })
      // Glob chars in cwd are escaped (\\[WIP\\] -> \\\\[WIP\\\\] after escapePath), never a char class [WIP]
      expect(cmd).toContain('\\\\[WIP\\\\]')
      // Case-insensitive APFS matching for .git/hooks and .git/config
      expect(cmd).toContain('[gG][iI][tT]/[hH][oO][oO][kK][sS]')
      expect(cmd).toContain('[gG][iI][tT]/[cC][oO][nN][fF][iI][gG]')
      // Nested .git unlink blocked (prevents mv sub/.git sub/.git_evil)
      expect(cmd).toContain('deny file-write-unlink')
      expect(cmd).toContain('/.+/\\\\.[gG][iI][tT]$')
      // Worktree .git file gets full file-write* deny
      expect(cmd).toContain('/wt/\\\\.[gG][iI][tT]$')
      // Overlapping glob + literal allowWrite still re-emits move-blocking for denyRead /tmp/secret
      expect(cmd).toContain(`(subpath "${TMP_REAL}/secret")`)
    } finally {
      process.chdir(origCwd)
    }

    // Empty dir (no .git): must NOT deny file-write-create on cwd/.git so git init works
    const emptyDir = join(base, 'fresh-empty')
    mkdirSync(emptyDir, { recursive: true })
    process.chdir(emptyDir)
    try {
      const cmd = wrapCommandWithSandboxMacOS({
        command: 'git init',
        needsNetworkRestriction: false,
        writeConfig: { allowOnly: [emptyDir], denyWithinAllow: [] },
      })
      expect(cmd).not.toContain(`^${emptyDir}/\\\\.[gG][iI][tT]$`)
    } finally {
      process.chdir(origCwd)
    }
  })

  test('normalizePathForSandbox walks ancestors on ENOTDIR (path beneath a regular file)', () => {
    const base = makeScratch('srt-enotdir-')
    const gitFile = join(base, '.git')
    writeFileSync(gitFile, 'gitdir: /elsewhere')

    // Simulate macOS /tmp -> /private/tmp alias resolution when realpathSync
    // throws ENOTDIR on `<file>/hooks` and resolves on the ancestor `<file>`.
    const origRealpath = fs.realpathSync
    const seen: string[] = []
    const spy = spyOn(fs, 'realpathSync').mockImplementation(((
      p: fs.PathLike,
    ) => {
      seen.push(String(p))
      if (String(p) === join(gitFile, 'hooks')) {
        const err = new Error('not a directory') as NodeJS.ErrnoException
        err.code = 'ENOTDIR'
        throw err
      }
      if (String(p) === gitFile) {
        return `/private${gitFile}`
      }
      return origRealpath(p)
    }) as typeof fs.realpathSync)
    try {
      const normalized = normalizePathForSandbox(join(gitFile, 'hooks'), {
        literal: true,
      })
      expect(seen).toContain(join(gitFile, 'hooks'))
      expect(seen).toContain(gitFile)
      expect(normalized).toBe(`/private${join(gitFile, 'hooks')}`)
    } finally {
      spy.mockRestore()
    }
  })

  test.if(isLinux)(
    'Linux SandboxManager preserves existing plain-string bracketed paths in denyRead/denyWrite/allowWrite',
    async () => {
      const base = makeScratch('srt-plain-bracket-')
      const dir = join(base, '[WIP] project')
      const secretRead = join(dir, 'secret.txt')
      const lockedWrite = join(dir, '.env')
      mkdirSync(dir, { recursive: true })
      writeFileSync(secretRead, 'TOP_SECRET')
      writeFileSync(lockedWrite, 'ORIG_ENV')

      const mgr = createSandboxManager()
      await mgr.initialize({
        network: { allowedDomains: [], deniedDomains: [] },
        filesystem: {
          denyRead: [secretRead],
          allowWrite: [dir],
          denyWrite: [lockedWrite],
        },
      })
      try {
        const readRes = spawnSync(
          await mgr.wrapWithSandbox(`cat '${secretRead}'`),
          { shell: true, encoding: 'utf8' },
        )
        expect(readRes.status).not.toBe(0)

        const writeRes = spawnSync(
          await mgr.wrapWithSandbox(`printf HACK > '${lockedWrite}'`),
          { shell: true, encoding: 'utf8' },
        )
        expect(writeRes.status).not.toBe(0)
        expect(readFileSync(lockedWrite, 'utf8')).toBe('ORIG_ENV')
      } finally {
        await mgr.reset()
      }
    },
  )

  test('resolveCapabilities wraps host paths containing glob chars as literal entries', () => {
    const resolved = resolveCapabilities(
      {
        network: { allowedDomains: [], deniedDomains: [] },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
        capabilities: { display: true },
      },
      {
        platform: 'linux',
        isWsl: false,
        wslVersion: null,
        isWslg: false,
        linux: {
          displayServer: 'wayland',
          waylandSocket: '/tmp/xdg-[weird]/wayland-0',
          audioDaemon: 'none',
          hasGpu: false,
          gpuDevices: [],
          hasPty: false,
          hasXdgPortal: false,
          hasClipboard: false,
        },
      },
    )
    expect(resolved.config.filesystem.allowWrite).toContainEqual({
      path: '/tmp/xdg-[weird]/wayland-0',
      literal: true,
    })
    expect(resolved.config.filesystem.allowRead).toContainEqual({
      path: '/tmp/xdg-[weird]/wayland-0',
      literal: true,
    })
  })

  test('linuxGetGitMandatoryDenyPaths protects symlinked .git and config.worktree unconditionally', () => {
    const root = makeScratch('srt-symlink-git-')
    const realGitDir = join(root, 'real-gitdir')
    const repoDir = join(root, 'repo')
    mkdirSync(join(realGitDir, 'hooks'), { recursive: true })
    mkdirSync(repoDir, { recursive: true })
    fs.symlinkSync(realGitDir, join(repoDir, '.git'))

    const denied = linuxGetGitMandatoryDenyPaths(false, 2, repoDir, [repoDir])
    const realGitDirCanon = fs.realpathSync(realGitDir)
    expect(denied).toContain(join(repoDir, '.git'))
    expect(denied).toContain(join(realGitDirCanon, 'hooks'))
    expect(denied).toContain(join(realGitDirCanon, 'config'))
    expect(denied).toContain(join(realGitDirCanon, 'config.worktree'))
  })

  test.if(isMacOS)(
    'macOS Seatbelt protects symlinked .git, config.worktree, and nested .git under /tmp',
    () => {
      const root = makeScratch('srt-mac-symlink-git-')
      const realGitDir = join(root, 'real-gitdir')
      const repoDir = join(root, 'repo')
      mkdirSync(join(realGitDir, 'hooks'), { recursive: true })
      mkdirSync(repoDir, { recursive: true })
      fs.symlinkSync(realGitDir, join(repoDir, '.git'))

      const cmd = wrapCommandWithSandboxMacOS({
        command: 'true',
        needsNetworkRestriction: false,
        allowGitConfig: false,
        readConfig: undefined,
        writeConfig: {
          allowOnly: [repoDir, '/tmp'],
          denyWithinAllow: [],
        },
      })
      expect(cmd).toMatch(
        /\[cC\]\[oO\]\[nN\]\[fF\]\[iI\]\[gG\]\\\\?\.\[wW\]\[oO\]\[rR\]\[kK\]\[tT\]\[rR\]\[eE\]\[eE\]/,
      )
      expect(cmd).toContain(
        fs.realpathSync(realGitDir).replace(/[.*+?^${}()|[\]\\]/g, '\\$&'),
      )
      expect(cmd).toContain('/private/tmp')
    },
  )

  test('buildPosixGitSafeDirEnv appends past valid contiguous GIT_CONFIG entries without gaps or reviving disabled keys', () => {
    const env = buildPosixGitSafeDirEnv(['/repo/a', '*'], {
      GIT_CONFIG_COUNT: '2',
      GIT_CONFIG_KEY_0: 'user.name',
      GIT_CONFIG_VALUE_0: 'test',
      GIT_CONFIG_KEY_1: 'user.email',
      GIT_CONFIG_VALUE_1: 'test@example.com',
    })
    expect(env).toEqual({
      GIT_CONFIG_COUNT: '4',
      GIT_CONFIG_KEY_2: 'safe.directory',
      GIT_CONFIG_VALUE_2: '/repo/a',
      GIT_CONFIG_KEY_3: 'safe.directory',
      GIT_CONFIG_VALUE_3: '*',
    })

    // GIT_CONFIG_COUNT=0 disables stale GIT_CONFIG_KEY_0; must start at 0 (never revive slot 0)
    expect(
      buildPosixGitSafeDirEnv(['/repo/a'], {
        GIT_CONFIG_COUNT: '0',
        GIT_CONFIG_KEY_0: 'core.sshCommand',
        GIT_CONFIG_VALUE_0: 'evil',
      }),
    ).toEqual({
      GIT_CONFIG_COUNT: '1',
      GIT_CONFIG_KEY_0: 'safe.directory',
      GIT_CONFIG_VALUE_0: '/repo/a',
    })

    // Trailing garbage in GIT_CONFIG_COUNT or sparse GIT_CONFIG_KEY_2 must not create gaps
    expect(
      buildPosixGitSafeDirEnv(['/repo/a'], {
        GIT_CONFIG_COUNT: '2abc',
        GIT_CONFIG_KEY_2: 'user.name',
      }),
    ).toEqual({
      GIT_CONFIG_COUNT: '1',
      GIT_CONFIG_KEY_0: 'safe.directory',
      GIT_CONFIG_VALUE_0: '/repo/a',
    })
  })

  test('buildPosixGitSafeDirEnv scans contiguous GIT_CONFIG_KEY_* when COUNT is absent or unparseable', () => {
    expect(
      buildPosixGitSafeDirEnv(['/repo/a'], {
        GIT_CONFIG_KEY_0: 'user.name',
        GIT_CONFIG_VALUE_0: 'test',
      }),
    ).toEqual({
      GIT_CONFIG_COUNT: '2',
      GIT_CONFIG_KEY_1: 'safe.directory',
      GIT_CONFIG_VALUE_1: '/repo/a',
    })
    expect(
      buildPosixGitSafeDirEnv(['/repo/a'], {
        GIT_CONFIG_COUNT: 'nope',
      }).GIT_CONFIG_KEY_0,
    ).toBe('safe.directory')
  })

  test('gitSafeDirEnv numbers past setEnvVars GIT_CONFIG_* and ignores unsetEnvVars', () => {
    expect(
      gitSafeDirEnv(['/repo/a'], {
        GIT_CONFIG_COUNT: '1',
        GIT_CONFIG_KEY_0: 'user.name',
        GIT_CONFIG_VALUE_0: 'test',
      }),
    ).toEqual({
      GIT_CONFIG_COUNT: '2',
      GIT_CONFIG_KEY_0: 'user.name',
      GIT_CONFIG_VALUE_0: 'test',
      GIT_CONFIG_KEY_1: 'safe.directory',
      GIT_CONFIG_VALUE_1: '/repo/a',
    })
    const prevKey = process.env.GIT_CONFIG_KEY_0
    const prevCount = process.env.GIT_CONFIG_COUNT
    process.env.GIT_CONFIG_COUNT = '1'
    process.env.GIT_CONFIG_KEY_0 = 'user.name'
    try {
      expect(
        gitSafeDirEnv(['/repo/a'], undefined, ['GIT_CONFIG_KEY_0']),
      ).toEqual({
        GIT_CONFIG_COUNT: '1',
        GIT_CONFIG_KEY_0: 'safe.directory',
        GIT_CONFIG_VALUE_0: '/repo/a',
      })
    } finally {
      if (prevKey === undefined) delete process.env.GIT_CONFIG_KEY_0
      else process.env.GIT_CONFIG_KEY_0 = prevKey
      if (prevCount === undefined) delete process.env.GIT_CONFIG_COUNT
      else process.env.GIT_CONFIG_COUNT = prevCount
    }
  })

  test.if(isLinux)(
    'git.safeDirectories is injected into sandboxed Linux commands',
    async () => {
      const mgr = createSandboxManager()
      await mgr.initialize({
        network: { allowedDomains: [], deniedDomains: [] },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
        git: { safeDirectories: ['/tmp/my-repo', '*'] },
      })
      try {
        const cmd = await mgr.wrapWithSandbox(
          'printf "%s|%s|%s" "$GIT_CONFIG_COUNT" "$GIT_CONFIG_KEY_0" "$GIT_CONFIG_VALUE_1"',
        )
        const res = spawnSync(cmd, {
          shell: true,
          encoding: 'utf8',
          env: { PATH: process.env.PATH },
        })
        expect(res.status).toBe(0)
        expect(res.stdout).toBe('2|safe.directory|*')
      } finally {
        await mgr.reset()
      }
    },
  )

  test.if(isLinux)(
    'SandboxManager enforces nested .git protections, allowGitConfig, mandatoryDenySearchDepth, worktree .git files, and filesystem.disabled E2E',
    async () => {
      const root = makeScratch('srt-git-e2e-')
      const origCwd = process.cwd()
      mkdirSync(join(root, 'sub', '.git', 'hooks'), { recursive: true })
      writeFileSync(join(root, 'sub', '.git', 'config'), 'ORIG_CFG')
      writeFileSync(
        join(root, 'sub', '.git', 'hooks', 'pre-commit'),
        'ORIG_HOOK',
      )
      mkdirSync(join(root, 'wt'), { recursive: true })
      writeFileSync(join(root, 'wt', '.git'), 'gitdir: /nowhere')

      process.chdir(root)
      try {
        const mgr = createSandboxManager()
        await mgr.initialize({
          network: { allowedDomains: [], deniedDomains: [] },
          filesystem: { denyRead: [], allowWrite: [root], denyWrite: [] },
        })
        try {
          // Default: nested sub/.git/config and sub/.git/hooks/pre-commit are blocked; worktree .git file doesn't break bwrap
          const rCfg = spawnSync(
            await mgr.wrapWithSandbox(
              `printf BAD > '${join(root, 'sub/.git/config')}'`,
            ),
            { shell: true, encoding: 'utf8' },
          )
          expect(rCfg.status).not.toBe(0)
          expect(readFileSync(join(root, 'sub/.git/config'), 'utf8')).toBe(
            'ORIG_CFG',
          )

          const rHook = spawnSync(
            await mgr.wrapWithSandbox(
              `printf BAD > '${join(root, 'sub/.git/hooks/pre-commit')}'`,
            ),
            { shell: true, encoding: 'utf8' },
          )
          expect(rHook.status).not.toBe(0)
          expect(
            readFileSync(join(root, 'sub/.git/hooks/pre-commit'), 'utf8'),
          ).toBe('ORIG_HOOK')

          // allowGitConfig: true lets sub/.git/config be written while hooks stay blocked
          mgr.updateConfig({
            network: { allowedDomains: [], deniedDomains: [] },
            filesystem: {
              denyRead: [],
              allowWrite: [root],
              denyWrite: [],
              allowGitConfig: true,
            },
          })
          const rCfgAllowed = spawnSync(
            await mgr.wrapWithSandbox(
              `printf OK_CFG > '${join(root, 'sub/.git/config')}'`,
            ),
            { shell: true, encoding: 'utf8' },
          )
          expect(rCfgAllowed.status).toBe(0)
          expect(readFileSync(join(root, 'sub/.git/config'), 'utf8')).toBe(
            'OK_CFG',
          )

          const rHookStillBlocked = spawnSync(
            await mgr.wrapWithSandbox(
              `printf BAD > '${join(root, 'sub/.git/hooks/pre-commit')}'`,
            ),
            { shell: true, encoding: 'utf8' },
          )
          expect(rHookStillBlocked.status).not.toBe(0)

          // mandatoryDenySearchDepth: 0 skips nested sub/.git
          writeFileSync(join(root, 'sub/.git/config'), 'ORIG_CFG')
          mgr.updateConfig({
            network: { allowedDomains: [], deniedDomains: [] },
            filesystem: { denyRead: [], allowWrite: [root], denyWrite: [] },
            mandatoryDenySearchDepth: 0,
          })
          const rDepth0 = spawnSync(
            await mgr.wrapWithSandbox(
              `printf DEPTH0 > '${join(root, 'sub/.git/config')}'`,
            ),
            { shell: true, encoding: 'utf8' },
          )
          expect(rDepth0.status).toBe(0)
          expect(readFileSync(join(root, 'sub/.git/config'), 'utf8')).toBe(
            'DEPTH0',
          )

          // filesystem.disabled: true bypasses mandatory .git/hooks denies
          mgr.updateConfig({
            network: { allowedDomains: [], deniedDomains: [] },
            filesystem: {
              disabled: true,
              denyRead: [],
              allowWrite: [],
              denyWrite: [],
            },
          })
          const rDisabled = spawnSync(
            await mgr.wrapWithSandbox(
              `printf DISABLED > '${join(root, 'sub/.git/hooks/pre-commit')}'`,
            ),
            { shell: true, encoding: 'utf8' },
          )
          expect(rDisabled.status).toBe(0)
          expect(
            readFileSync(join(root, 'sub/.git/hooks/pre-commit'), 'utf8'),
          ).toBe('DISABLED')
        } finally {
          await mgr.reset()
        }
      } finally {
        process.chdir(origCwd)
      }
    },
  )
})
