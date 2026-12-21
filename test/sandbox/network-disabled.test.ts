import {
  describe,
  it,
  expect,
  beforeAll,
  afterAll,
  afterEach,
  spyOn,
} from 'bun:test'
import { spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { createServer, type AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import {
  SandboxRuntimeConfigSchema,
  type SandboxRuntimeConfig,
} from '../../src/sandbox/sandbox-config.js'
import { SandboxManager } from '../../src/sandbox/sandbox-manager.js'
import { checkLinuxDependencies } from '../../src/sandbox/linux-sandbox-utils.js'
import { wrapCommandWithSandboxMacOS } from '../../src/sandbox/macos-sandbox-utils.js'
import * as which from '../../src/utils/which.js'
import * as seccomp from '../../src/sandbox/generate-seccomp-filter.js'
import { isLinux, isSupportedPlatform } from '../helpers/platform.js'
import { spawnAsync } from '../helpers/spawn.js'

const minimalFs = {
  denyRead: [],
  allowWrite: [],
  denyWrite: [],
}

describe('network.disabled schema validation', () => {
  it('accepts network.disabled: true with empty domain lists', () => {
    const result = SandboxRuntimeConfigSchema.safeParse({
      network: {
        disabled: true,
        allowedDomains: [],
        deniedDomains: [],
      },
      filesystem: minimalFs,
    })
    expect(result.success).toBe(true)
    if (result.success) {
      expect(result.data.network.disabled).toBe(true)
    }
  })

  it('accepts network.disabled: true alongside non-empty filter lists and parentProxy (ignored at runtime)', () => {
    const result = SandboxRuntimeConfigSchema.safeParse({
      network: {
        disabled: true,
        allowedDomains: ['example.com'],
        deniedDomains: ['evil.com'],
        allowedPorts: [443],
        deniedPorts: [25],
        parentProxy: { http: 'http://proxy.internal:3128' },
      },
      filesystem: minimalFs,
    })
    expect(result.success).toBe(true)
  })

  it('accepts network.disabled: true with credentials mode "deny" and capabilities', () => {
    const result = SandboxRuntimeConfigSchema.safeParse({
      network: {
        disabled: true,
        allowedDomains: [],
        deniedDomains: [],
      },
      filesystem: {
        ...minimalFs,
        allowDevices: ['/dev/dri'],
      },
      capabilities: {
        display: true,
        gpu: true,
        audioPlayback: true,
      },
      credentials: {
        files: [{ path: '~/.ssh', mode: 'deny' }],
        envVars: [{ name: 'GITHUB_TOKEN', mode: 'deny' }],
      },
    })
    expect(result.success).toBe(true)
  })

  it('rejects network.disabled: true with masked env credential (even with allowPlaintextInject)', () => {
    const result = SandboxRuntimeConfigSchema.safeParse({
      network: {
        disabled: true,
        allowedDomains: ['api.github.com'],
        deniedDomains: [],
      },
      filesystem: minimalFs,
      credentials: {
        allowPlaintextInject: true,
        envVars: [{ name: 'GITHUB_TOKEN', mode: 'mask' }],
      },
    })
    expect(result.success).toBe(false)
    if (!result.success) {
      expect(
        result.error.issues.some(i =>
          i.message.includes('network.disabled is true'),
        ),
      ).toBe(true)
    }
  })

  it('rejects network.disabled: true with masked file credential', () => {
    const result = SandboxRuntimeConfigSchema.safeParse({
      network: {
        disabled: true,
        allowedDomains: ['api.github.com'],
        deniedDomains: [],
      },
      filesystem: minimalFs,
      credentials: {
        allowPlaintextInject: true,
        files: [{ path: '/tmp/secret-token', mode: 'mask' }],
      },
    })
    expect(result.success).toBe(false)
    if (!result.success) {
      expect(
        result.error.issues.some(i =>
          i.message.includes('network.disabled is true'),
        ),
      ).toBe(true)
    }
  })

  it('rejects network.disabled: true with tlsTerminate', () => {
    const result = SandboxRuntimeConfigSchema.safeParse({
      network: {
        disabled: true,
        allowedDomains: [],
        deniedDomains: [],
        tlsTerminate: {},
      },
      filesystem: minimalFs,
    })
    expect(result.success).toBe(false)
    if (!result.success) {
      expect(
        result.error.issues.some(
          i =>
            i.path.join('.') === 'network.tlsTerminate' &&
            i.message.includes('network.disabled is true'),
        ),
      ).toBe(true)
    }
  })

  it('rejects network.disabled: true with mitmProxy', () => {
    const result = SandboxRuntimeConfigSchema.safeParse({
      network: {
        disabled: true,
        allowedDomains: [],
        deniedDomains: [],
        mitmProxy: {
          socketPath: '/tmp/mitm.sock',
          domains: ['example.com'],
        },
      },
      filesystem: minimalFs,
    })
    expect(result.success).toBe(false)
    if (!result.success) {
      expect(
        result.error.issues.some(
          i =>
            i.path.join('.') === 'network.mitmProxy' &&
            i.message.includes('network.disabled is true'),
        ),
      ).toBe(true)
    }
  })

  it('rejects network.disabled: true with filterRequest', () => {
    const result = SandboxRuntimeConfigSchema.safeParse({
      network: {
        disabled: true,
        allowedDomains: [],
        deniedDomains: [],
        filterRequest: () => ({ action: 'allow' }),
      },
      filesystem: minimalFs,
    })
    expect(result.success).toBe(false)
    if (!result.success) {
      expect(
        result.error.issues.some(
          i =>
            i.path.join('.') === 'network.filterRequest' &&
            i.message.includes('network.disabled is true'),
        ),
      ).toBe(true)
    }
  })

  it('rejects network.disabled: true with httpProxyPort or socksProxyPort', () => {
    for (const field of ['httpProxyPort', 'socksProxyPort'] as const) {
      const result = SandboxRuntimeConfigSchema.safeParse({
        network: {
          disabled: true,
          allowedDomains: [],
          deniedDomains: [],
          [field]: 8080,
        },
        filesystem: minimalFs,
      })
      expect(result.success).toBe(false)
      if (!result.success) {
        expect(
          result.error.issues.some(
            i =>
              i.path.join('.') === `network.${field}` &&
              i.message.includes('network.disabled is true'),
          ),
        ).toBe(true)
      }
    }
  })
})

describe('checkLinuxDependencies with networkDisabled', () => {
  it('does not require socat when networkDisabled is true, but still requires bwrap', () => {
    const whichSpy = spyOn(which, 'whichSync').mockImplementation(
      (bin: string) => (bin === 'socat' ? null : `/usr/bin/${bin}`),
    )
    const applySpy = spyOn(
      seccomp,
      'getApplySeccompBinaryPath',
    ).mockReturnValue('/path/to/apply-seccomp')
    try {
      const withoutDisabled = checkLinuxDependencies({
        enableWeakerNestedSandbox: true,
      })
      expect(withoutDisabled.errors).toContain('socat not installed')

      const withDisabled = checkLinuxDependencies({
        networkDisabled: true,
        enableWeakerNestedSandbox: true,
      })
      expect(withDisabled.errors).toEqual([])

      const withDisabledMissingExplicitSocat = checkLinuxDependencies({
        networkDisabled: true,
        socatPath: '/no/such/socat',
        enableWeakerNestedSandbox: true,
      })
      expect(withDisabledMissingExplicitSocat.errors).toEqual([])

      whichSpy.mockReturnValue(null)
      const missingBwrap = checkLinuxDependencies({
        networkDisabled: true,
        enableWeakerNestedSandbox: true,
      })
      expect(missingBwrap.errors).toContain('bubblewrap (bwrap) not installed')
      expect(missingBwrap.errors).not.toContain('socat not installed')
    } finally {
      whichSpy.mockRestore()
      applySpy.mockRestore()
    }
  })
})

describe('macOS Seatbelt generation with network.disabled semantics', () => {
  it('allows network directly while preserving filesystem, device, Mach, and credential-deny rules', () => {
    const wrapped = wrapCommandWithSandboxMacOS({
      command: 'echo ok',
      needsNetworkRestriction: false,
      httpProxyPort: undefined,
      socksProxyPort: undefined,
      readConfig: {
        denyOnly: ['/Users/alice/.ssh'],
        allowWithinDeny: [],
      },
      writeConfig: {
        allowOnly: ['/tmp/work'],
        denyWithinAllow: ['/tmp/work/readonly'],
      },
      unsetEnvVars: ['SECRET_API_KEY'],
      allowMachLookup: ['com.apple.windowserver.active'],
      allowGpu: true,
      allowAudioCapture: true,
      binShell: '/bin/sh',
    })

    expect(wrapped).toContain('/usr/bin/sandbox-exec')
    expect(wrapped).toContain('(allow network*)')
    // No proxy env vars
    expect(wrapped).not.toContain('HTTP_PROXY=')
    expect(wrapped).not.toContain('HTTPS_PROXY=')
    expect(wrapped).not.toContain('ALL_PROXY=')
    expect(wrapped).not.toContain('NO_PROXY=')
    expect(wrapped).not.toContain('JAVA_TOOL_OPTIONS=')
    // Filesystem, device, Mach, and credential deny rules remain intact
    expect(wrapped).toContain('(deny file-read*')
    expect(wrapped).toContain('/Users/alice/.ssh')
    expect(wrapped).toContain('(allow file-write*')
    expect(wrapped).toContain('/tmp/work')
    expect(wrapped).toContain('(deny file-write*')
    expect(wrapped).toContain('/tmp/work/readonly')
    expect(wrapped).toContain('com.apple.windowserver.active')
    expect(wrapped).toContain('(allow device-microphone)')
    // GPU is granted as a blanket iokit-open domain (vendor-specific classes
    // broke AMD/Intel), so assert the domain rule rather than a class name.
    expect(wrapped).toContain('(allow iokit-open)')
    expect(wrapped).toContain('-u SECRET_API_KEY')
    expect(wrapped).toContain('SANDBOX_RUNTIME=1')
    expect(wrapped).toContain('TMPDIR=')
    // AF_UNIX socket creation stays denied unless explicitly allowed
    expect(wrapped).not.toContain(
      '(allow system-socket (socket-domain AF_UNIX))',
    )
  })

  it('allows AF_UNIX system-socket when allowAllUnixSockets is enabled with network disabled', () => {
    const wrapped = wrapCommandWithSandboxMacOS({
      command: 'echo ok',
      needsNetworkRestriction: false,
      allowAllUnixSockets: true,
      readConfig: { denyOnly: ['/Users/alice/.ssh'] },
      writeConfig: { allowOnly: ['/tmp/work'], denyWithinAllow: [] },
      binShell: '/bin/sh',
    })

    expect(wrapped).toContain('(allow network*)')
    expect(wrapped).toContain('(allow system-socket (socket-domain AF_UNIX))')
  })
})

describe.if(isSupportedPlatform)('network.disabled runtime lifecycle', () => {
  const TEST_DIR = mkdtempSync(join(tmpdir(), 'srt-net-disabled-'))
  const ALLOWED_WRITE_DIR = join(TEST_DIR, 'writable')
  const DENIED_WRITE_DIR = join(TEST_DIR, 'readonly')
  const DENIED_READ_FILE = join(TEST_DIR, 'secret.txt')
  const CRED_DENY_FILE = join(TEST_DIR, 'cred.key')

  const makeConfig = (
    overrides?: Partial<SandboxRuntimeConfig>,
  ): SandboxRuntimeConfig => ({
    network: {
      disabled: true,
      allowedDomains: [],
      deniedDomains: [],
      ...(overrides?.network ?? {}),
    },
    filesystem: {
      denyRead: [DENIED_READ_FILE],
      allowWrite: [ALLOWED_WRITE_DIR],
      denyWrite: [],
      ...(overrides?.filesystem ?? {}),
    },
    ...(overrides?.credentials ? { credentials: overrides.credentials } : {}),
  })

  beforeAll(() => {
    mkdirSync(ALLOWED_WRITE_DIR, { recursive: true })
    mkdirSync(DENIED_WRITE_DIR, { recursive: true })
    writeFileSync(DENIED_READ_FILE, 'top-secret')
    writeFileSync(CRED_DENY_FILE, 'private-key-material')
  })

  afterEach(async () => {
    await SandboxManager.reset()
  })

  afterAll(() => {
    if (existsSync(TEST_DIR)) {
      rmSync(TEST_DIR, { recursive: true, force: true })
    }
  })

  it('does not start local proxies, auth tokens, or Linux socat bridges when network.disabled is true', async () => {
    await SandboxManager.initialize(makeConfig())

    expect(SandboxManager.isSandboxingEnabled()).toBe(true)
    expect(SandboxManager.getProxyPort()).toBeUndefined()
    expect(SandboxManager.getSocksProxyPort()).toBeUndefined()
    expect(SandboxManager.getProxyAuthToken()).toBeUndefined()
    expect(SandboxManager.getLinuxHttpSocketPath()).toBeUndefined()
    expect(SandboxManager.getLinuxSocksSocketPath()).toBeUndefined()
    expect(SandboxManager.getNetworkRestrictionConfig()).toEqual({})
    expect(await SandboxManager.waitForNetworkInitialization()).toBe(false)
  })

  it('updateConfig rejects toggling network.disabled in either direction', async () => {
    // 1. Initialized with network.disabled: true -> cannot flip to false
    await SandboxManager.initialize(makeConfig())
    expect(() =>
      SandboxManager.updateConfig({
        network: {
          disabled: false,
          allowedDomains: ['example.com'],
          deniedDomains: [],
        },
        filesystem: minimalFs,
      }),
    ).toThrow(/network\.disabled cannot change after initialize/)
    expect(SandboxManager.getConfig()?.network.disabled).toBe(true)

    // Keeping network.disabled: true while updating filesystem succeeds
    SandboxManager.updateConfig(
      makeConfig({
        filesystem: {
          denyRead: [DENIED_READ_FILE],
          allowWrite: [ALLOWED_WRITE_DIR, DENIED_WRITE_DIR],
          denyWrite: [],
        },
      }),
    )
    expect(SandboxManager.getConfig()?.filesystem.allowWrite).toContain(
      DENIED_WRITE_DIR,
    )

    // 2. Initialized with network.disabled: false -> cannot flip to true
    await SandboxManager.reset()
    await SandboxManager.initialize({
      network: { allowedDomains: ['example.com'], deniedDomains: [] },
      filesystem: minimalFs,
    })
    expect(() =>
      SandboxManager.updateConfig({
        network: {
          disabled: true,
          allowedDomains: [],
          deniedDomains: [],
        },
        filesystem: minimalFs,
      }),
    ).toThrow(/network\.disabled cannot change after initialize/)
    expect(SandboxManager.getConfig()?.network.disabled).toBeUndefined()
  })

  it('rejects per-call network restriction override when manager initialized with network.disabled: true', async () => {
    await SandboxManager.initialize(makeConfig())

    // eslint-disable-next-line @typescript-eslint/await-thenable -- bun:test types .rejects.toThrow() as void; the await is required at runtime
    await expect(
      SandboxManager.wrapWithSandbox('echo hi', undefined, {
        network: {
          allowedDomains: ['example.com'],
          deniedDomains: [],
        },
      }),
    ).rejects.toThrow(/not initialized/)
  })

  it('rejects per-call network.disabled: true when masked credentials are active', async () => {
    await SandboxManager.initialize({
      network: {
        allowedDomains: ['api.github.com'],
        deniedDomains: [],
        tlsTerminate: {},
      },
      filesystem: minimalFs,
      credentials: {
        envVars: [{ name: 'TEST_MASKED_VAR', mode: 'mask' }],
      },
    })

    // eslint-disable-next-line @typescript-eslint/await-thenable -- bun:test types .rejects.toThrow() as void; the await is required at runtime
    await expect(
      SandboxManager.wrapWithSandbox('echo hi', undefined, {
        network: {
          disabled: true,
          allowedDomains: [],
          deniedDomains: [],
        },
      }),
    ).rejects.toThrow(/masked credentials/)
  })

  it.if(isLinux)(
    'Linux wrapWithSandbox omits --unshare-net and proxy env vars while keeping FS, credential deny, and seccomp intact',
    async () => {
      await SandboxManager.initialize(
        makeConfig({
          credentials: {
            files: [{ path: CRED_DENY_FILE, mode: 'deny' }],
            envVars: [{ name: 'SRT_TEST_DENIED_SECRET', mode: 'deny' }],
          },
        }),
      )

      const wrapped = await SandboxManager.wrapWithSandbox('echo ok')

      // Network isolation & proxy plumbing omitted
      expect(wrapped).toContain('bwrap')
      expect(wrapped).not.toContain('--unshare-net')
      expect(wrapped).not.toContain('HTTP_PROXY')
      expect(wrapped).not.toContain('HTTPS_PROXY')
      expect(wrapped).not.toContain('ALL_PROXY')
      expect(wrapped).not.toContain('NO_PROXY')
      expect(wrapped).not.toContain('socat')
      expect(wrapped).not.toContain('.sock')

      // Filesystem, namespace, credential deny, seccomp, and base env preserved
      expect(wrapped).toContain('--ro-bind / /')
      expect(wrapped).toContain(
        `--bind ${ALLOWED_WRITE_DIR} ${ALLOWED_WRITE_DIR}`,
      )
      expect(wrapped).toContain(`--ro-bind /dev/null ${DENIED_READ_FILE}`)
      expect(wrapped).toContain(`--ro-bind /dev/null ${CRED_DENY_FILE}`)
      expect(wrapped).toContain('--unsetenv SRT_TEST_DENIED_SECRET')
      expect(wrapped).toContain('--unshare-pid')
      expect(wrapped).toContain('--unshare-ipc')
      expect(wrapped).toContain('--unshare-user')
      expect(wrapped).toContain('--cap-drop ALL')
      expect(wrapped).toContain('apply-seccomp')
      expect(wrapped).toContain('--setenv SANDBOX_RUNTIME 1')
      expect(wrapped).toContain('--setenv TMPDIR ')
    },
  )

  it.if(isLinux)(
    'Linux execution allows direct TCP while enforcing filesystem, credential deny, and seccomp',
    async () => {
      // Spin up a local TCP echo server on 127.0.0.1 to prove direct network
      // connectivity works without --unshare-net or any proxy.
      const server = createServer(socket => {
        socket.end('DIRECT_TCP_OK')
      })
      await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
      const port = (server.address() as AddressInfo).port

      try {
        await SandboxManager.initialize(
          makeConfig({
            credentials: {
              files: [{ path: CRED_DENY_FILE, mode: 'deny' }],
              envVars: [{ name: 'SRT_TEST_DENIED_SECRET', mode: 'deny' }],
            },
          }),
        )

        // 1. Direct TCP connects and proxy env vars are absent
        const tcpCmd = await SandboxManager.wrapWithSandbox(
          `python3 -c "import os, socket; s = socket.create_connection(('127.0.0.1', ${port}), 2); print(s.recv(64).decode()); print('PROXY=' + str(os.environ.get('HTTP_PROXY'))); print('SECRET=' + str(os.environ.get('SRT_TEST_DENIED_SECRET')))"`,
        )
        const tcpRes = await spawnAsync(tcpCmd, {
          shell: true,
          encoding: 'utf8',
          timeout: 10000,
          env: {
            ...process.env,
            SRT_TEST_DENIED_SECRET: 'should-be-unset',
          },
        })
        expect(tcpRes.status).toBe(0)
        expect(tcpRes.stdout).toContain('DIRECT_TCP_OK')
        expect(tcpRes.stdout).toContain('PROXY=None')
        expect(tcpRes.stdout).toContain('SECRET=None')

        // 2. Writes inside allowWrite succeed; writes outside fail
        const okFile = join(ALLOWED_WRITE_DIR, 'ok.txt')
        const blockedFile = join(DENIED_WRITE_DIR, 'blocked.txt')
        const writeOkCmd = await SandboxManager.wrapWithSandbox(
          `printf hi > ${okFile}`,
        )
        expect(
          spawnSync(writeOkCmd, { shell: true, timeout: 10000 }).status,
        ).toBe(0)
        expect(readFileSync(okFile, 'utf8')).toBe('hi')

        const writeBlockedCmd = await SandboxManager.wrapWithSandbox(
          `printf no > ${blockedFile}`,
        )
        expect(
          spawnSync(writeBlockedCmd, { shell: true, timeout: 10000 }).status,
        ).not.toBe(0)
        expect(existsSync(blockedFile)).toBe(false)

        // 3. denyRead and credentials.files (mode: 'deny') cannot be read
        const readDenyCmd = await SandboxManager.wrapWithSandbox(
          `cat ${DENIED_READ_FILE} ${CRED_DENY_FILE}`,
        )
        const readRes = spawnSync(readDenyCmd, {
          shell: true,
          encoding: 'utf8',
          timeout: 10000,
        })
        expect(readRes.stdout).not.toContain('top-secret')
        expect(readRes.stdout).not.toContain('private-key-material')
        expect(readRes.stdout).toBe('')

        // 4. apply-seccomp still blocks AF_UNIX socket creation
        const unixCmd = await SandboxManager.wrapWithSandbox(
          `python3 -c "import socket; socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)"`,
        )
        const unixRes = spawnSync(unixCmd, {
          shell: true,
          encoding: 'utf8',
          timeout: 10000,
        })
        expect(unixRes.status).not.toBe(0)
      } finally {
        await new Promise<void>(resolve => server.close(() => resolve()))
      }
    },
  )

  it.if(isLinux)(
    'per-call customConfig.network.disabled: true bypasses --unshare-net and proxy env vars on a network-restricted manager',
    async () => {
      await SandboxManager.initialize({
        network: { allowedDomains: ['example.com'], deniedDomains: [] },
        filesystem: {
          denyRead: [DENIED_READ_FILE],
          allowWrite: [ALLOWED_WRITE_DIR],
          denyWrite: [],
        },
      })

      const restricted = await SandboxManager.wrapWithSandbox('echo ok')
      expect(restricted).toContain('--unshare-net')
      expect(restricted).toContain('HTTP_PROXY')

      const openNet = await SandboxManager.wrapWithSandbox(
        'echo ok',
        undefined,
        {
          network: {
            disabled: true,
            allowedDomains: [],
            deniedDomains: [],
          },
        },
      )
      expect(openNet).not.toContain('--unshare-net')
      expect(openNet).not.toContain('HTTP_PROXY')
      expect(openNet).toContain('--ro-bind / /')
      expect(openNet).toContain(`--ro-bind /dev/null ${DENIED_READ_FILE}`)
    },
  )

  it.if(isLinux)(
    'CLI fails closed when --ask-network is combined with network.disabled: true',
    () => {
      const settingsPath = join(TEST_DIR, 'net-disabled-settings.json')
      writeFileSync(
        settingsPath,
        JSON.stringify({
          network: {
            disabled: true,
            allowedDomains: [],
            deniedDomains: [],
          },
          filesystem: minimalFs,
        }),
      )

      const res = spawnSync(
        'bun',
        [
          'run',
          join(process.cwd(), 'src', 'cli.ts'),
          '--settings',
          settingsPath,
          '--events-fd',
          '3',
          '--control-fd',
          '4',
          '--ask-network',
          '-c',
          'echo should-not-run',
        ],
        { encoding: 'utf8', timeout: 10000 },
      )
      expect(res.status).toBe(1)
      expect(res.stderr).toContain(
        '--ask-network cannot be used when network.disabled is true',
      )
    },
  )
})
