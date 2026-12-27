import { describe, it, expect } from 'bun:test'
import { spawnSync } from 'node:child_process'
import { existsSync, unlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { whichSync } from '../../src/utils/which.js'
import { getApplySeccompBinaryPath } from '../../src/sandbox/generate-seccomp-filter.js'
import {
  wrapCommandWithSandboxLinux,
  checkLinuxDependencies,
} from '../../src/sandbox/linux-sandbox-utils.js'
import { isLinux } from '../helpers/platform.js'

describe.if(isLinux)('Linux Sandbox Dependencies', () => {
  it('checkLinuxDependencies reports no errors with bwrap + socat + apply-seccomp', () => {
    const depCheck = checkLinuxDependencies()
    expect(depCheck).toHaveProperty('errors')
    expect(depCheck).toHaveProperty('warnings')

    if (depCheck.errors.length === 0) {
      expect(whichSync('bwrap')).not.toBeNull()
      expect(whichSync('socat')).not.toBeNull()
    }
  })
})

describe.if(isLinux)('Apply Seccomp Binary', () => {
  it('resolves the built apply-seccomp binary on x64/arm64', () => {
    const arch = process.arch
    if (arch !== 'x64' && arch !== 'arm64') {
      expect(getApplySeccompBinaryPath()).toBeNull()
      return
    }

    const binaryPath = getApplySeccompBinaryPath()
    expect(binaryPath).toBeTruthy()
    expect(existsSync(binaryPath!)).toBe(true)
    expect(binaryPath).toContain('vendor/seccomp')
  })

  it('prefers an explicit valid path over the default', () => {
    const real = getApplySeccompBinaryPath()
    if (!real) return
    expect(getApplySeccompBinaryPath(real)).toBe(real)
  })

  it('falls back to the default when an explicit path does not exist', () => {
    const result = getApplySeccompBinaryPath('/tmp/nonexistent-apply-seccomp')
    const arch = process.arch
    if (arch === 'x64' || arch === 'arm64') {
      expect(result).toBeTruthy()
      expect(result).toContain('vendor/seccomp')
    } else {
      expect(result).toBeNull()
    }
  })
})

describe.if(isLinux)('Sandbox Integration', () => {
  it('wraps filesystem-restricted commands with bwrap', async () => {
    if (checkLinuxDependencies().errors.length > 0) return

    const wrappedCommand = await wrapCommandWithSandboxLinux({
      command: 'ls /',
      needsNetworkRestriction: false,
      writeConfig: { allowOnly: ['/tmp'], denyWithinAllow: [] },
    })

    expect(wrappedCommand).toBeTruthy()
    expect(wrappedCommand).toContain('bwrap')
  })

  it('threads a custom apply-seccomp path through seccompConfig', async () => {
    if (checkLinuxDependencies().errors.length > 0) return

    const real = getApplySeccompBinaryPath()
    if (!real) return

    const wrappedCommand = await wrapCommandWithSandboxLinux({
      command: 'echo test',
      needsNetworkRestriction: false,
      writeConfig: { allowOnly: ['/tmp'], denyWithinAllow: [] },
      seccompConfig: { applyPath: real },
    })

    expect(wrappedCommand).toContain(real)
  })

  it('argv0 mode: builds ARGV0 prefix and uses applyPath verbatim', async () => {
    if (checkLinuxDependencies().errors.length > 0) return

    const wrappedCommand = await wrapCommandWithSandboxLinux({
      command: 'echo test',
      needsNetworkRestriction: false,
      writeConfig: { allowOnly: ['/tmp'], denyWithinAllow: [] },
      seccompConfig: { argv0: 'apply-seccomp', applyPath: '/proc/self/fd/3' },
    })

    expect(wrappedCommand).toContain('ARGV0=apply-seccomp /proc/self/fd/3 ')
    expect(wrappedCommand).not.toContain('vendor/seccomp')
  })

  it('argv0 mode: shell-quotes argv0 and applyPath', async () => {
    if (checkLinuxDependencies().errors.length > 0) return

    const wrappedCommand = await wrapCommandWithSandboxLinux({
      command: 'echo test',
      needsNetworkRestriction: false,
      writeConfig: { allowOnly: ['/tmp'], denyWithinAllow: [] },
      seccompConfig: { argv0: 'x; rm -rf /', applyPath: '/path with space' },
    })

    // Assert the values flow into the prefix, not the quoter's exact
    // serialization: the inner prefix is later quoted AGAIN into the outer
    // bwrap argv string, which re-escapes the inner quotes. The child's
    // argv is what matters and is covered by the round-trip tests in
    // test/utils/shell-quote.test.ts.
    expect(wrappedCommand).toContain('ARGV0=')
    expect(wrappedCommand).toContain('x; rm -rf /')
    expect(wrappedCommand).toContain('/path with space')
  })

  it('argv0 mode: rejects argv0 without applyPath', () => {
    if (checkLinuxDependencies().errors.length > 0) return

    expect(
      wrapCommandWithSandboxLinux({
        command: 'echo test',
        needsNetworkRestriction: false,
        writeConfig: { allowOnly: ['/tmp'], denyWithinAllow: [] },
        seccompConfig: { argv0: 'apply-seccomp' },
      }),
    ).rejects.toThrow('seccompConfig.argv0 requires seccompConfig.applyPath')
  })
})

describe.if(isLinux)('AF_UNIX socketpair Filtering', () => {
  it('blocks socketpair(AF_UNIX, SOCK_DGRAM) with EPERM while allowing SOCK_STREAM', () => {
    const applySeccomp = getApplySeccompBinaryPath()
    expect(applySeccomp).toBeTruthy()

    const script = [
      'import errno, socket',
      'def attempt(label, kind):',
      '    try:',
      '        a, b = socket.socketpair(socket.AF_UNIX, kind)',
      '        a.close()',
      '        b.close()',
      '        print(label + "=OK")',
      '    except OSError as e:',
      '        print(label + "=" + errno.errorcode.get(e.errno, str(e.errno)))',
      'attempt("DGRAM", socket.SOCK_DGRAM)',
      'attempt("DGRAM_FLAGS", socket.SOCK_DGRAM | socket.SOCK_NONBLOCK | socket.SOCK_CLOEXEC)',
      'attempt("RAW", socket.SOCK_RAW)',
      'attempt("STREAM", socket.SOCK_STREAM)',
      'attempt("STREAM_FLAGS", socket.SOCK_STREAM | socket.SOCK_NONBLOCK | socket.SOCK_CLOEXEC)',
      'attempt("SEQPACKET", socket.SOCK_SEQPACKET)',
    ].join('\n')

    const r = spawnSync(applySeccomp!, ['python3', '-c', script], {
      encoding: 'utf8',
      timeout: 10000,
    })

    expect(r.status).toBe(0)
    expect(r.stdout).toContain('DGRAM=EPERM')
    expect(r.stdout).toContain('DGRAM_FLAGS=EPERM')
    expect(r.stdout).toContain('RAW=EPERM')
    expect(r.stdout).toContain('STREAM=OK')
    expect(r.stdout).toContain('STREAM_FLAGS=OK')
    expect(r.stdout).toContain('SEQPACKET=OK')
  })
})

describe.if(isLinux)('allowAllUnixSockets allow-unix mode', () => {
  it('runs apply-seccomp with SRT_ALLOW_UNIX and binds the observe socket', async () => {
    if (checkLinuxDependencies().errors.length > 0) return
    const applySeccomp = getApplySeccompBinaryPath()
    if (!applySeccomp) return

    // The observe bind only needs the path to exist at wrap time; the
    // connection happens at run time. A plain temp file is enough.
    const observePath = join(tmpdir(), `srt-observe-test-${Date.now()}.sock`)
    writeFileSync(observePath, '')
    try {
      const wrappedCommand = await wrapCommandWithSandboxLinux({
        command: 'echo test',
        needsNetworkRestriction: false,
        writeConfig: { allowOnly: ['/tmp'], denyWithinAllow: [] },
        allowAllUnixSockets: true,
        observeSocketPath: observePath,
      })

      // apply-seccomp must run even with AF_UNIX allowed...
      expect(wrappedCommand).toContain(applySeccomp)
      // ...with the vsock-only filter selected (AF_UNIX allowed)...
      expect(wrappedCommand).toContain('SRT_ALLOW_UNIX')
      // ...and the observer wired to the violation monitor.
      expect(wrappedCommand).toContain('SRT_OBSERVE_SOCK')
    } finally {
      unlinkSync(observePath)
    }
  })
})

describe.if(isLinux)('allowAllUnixSockets allow-unix mode (binary)', () => {
  const script = [
    'import errno, socket',
    'try:',
    '    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)',
    '    a.close(); b.close()',
    '    print("DGRAM=OK")',
    'except OSError as e:',
    '    print("DGRAM=" + errno.errorcode.get(e.errno, str(e.errno)))',
    'try:',
    '    s = socket.socket(getattr(socket, "AF_VSOCK", 40), socket.SOCK_STREAM)',
    '    s.close()',
    '    print("VSOCK=OK")',
    'except OSError as e:',
    '    print("VSOCK=" + errno.errorcode.get(e.errno, str(e.errno)))',
  ].join('\n')

  it('SRT_ALLOW_UNIX=1 installs the vsock-only filter so AF_UNIX works and AF_VSOCK is blocked; unset blocks both', () => {
    const applySeccomp = getApplySeccompBinaryPath()
    expect(applySeccomp).toBeTruthy()

    const withFlag = spawnSync(applySeccomp!, ['python3', '-c', script], {
      encoding: 'utf8',
      timeout: 10000,
      env: { ...process.env, SRT_ALLOW_UNIX: '1' },
    })
    expect(withFlag.status).toBe(0)
    expect(withFlag.stdout).toContain('DGRAM=OK')
    expect(withFlag.stdout).toContain('VSOCK=EPERM')

    const cleanEnv = { ...process.env }
    delete cleanEnv.SRT_ALLOW_UNIX
    const withoutFlag = spawnSync(applySeccomp!, ['python3', '-c', script], {
      encoding: 'utf8',
      timeout: 10000,
      env: cleanEnv,
    })
    expect(withoutFlag.status).toBe(0)
    expect(withoutFlag.stdout).toContain('DGRAM=EPERM')
    expect(withoutFlag.stdout).toContain('VSOCK=EPERM')
  })
})
