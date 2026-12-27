import { describe, test, expect } from 'bun:test'
import { TelemetryConfigSchema } from '../src/index.js'
import { SandboxRuntimeConfigSchema } from '../src/sandbox/sandbox-config.js'

describe('Config Validation', () => {
  test('should validate a valid minimal config', () => {
    const config = {
      network: {
        allowedDomains: [],
        deniedDomains: [],
      },
      filesystem: {
        denyRead: [],
        allowWrite: [],
        denyWrite: [],
      },
    }

    const result = SandboxRuntimeConfigSchema.safeParse(config)
    expect(result.success).toBe(true)
  })

  test('drops a legacy top-level windows block with a warning', () => {
    const captureWarn = (fn: () => void): string[] => {
      const warnings: string[] = []
      const originalWarn = console.warn
      console.warn = (message?: unknown) => {
        warnings.push(String(message))
      }
      try {
        fn()
      } finally {
        console.warn = originalWarn
      }
      return warnings
    }

    const base = {
      network: { allowedDomains: [], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    }

    const definedWarnings = captureWarn(() => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        windows: { someRemovedKey: true },
      })
      expect(result.success).toBe(true)
      if (result.success) {
        expect((result.data as Record<string, unknown>).windows).toBeUndefined()
      }
    })
    expect(definedWarnings.join('\n')).toContain('windows')

    const undefinedWarnings = captureWarn(() => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        windows: undefined,
      })
      expect(result.success).toBe(true)
      if (result.success) {
        expect((result.data as Record<string, unknown>).windows).toBeUndefined()
      }
    })
    expect(undefinedWarnings).toEqual([])

    const invalidWarnings = captureWarn(() => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        network: 'invalid',
        filesystem: base.filesystem,
        windows: { someRemovedKey: true },
      })
      expect(result.success).toBe(false)
    })
    expect(invalidWarnings).toEqual([])
  })

  test('should validate a config with valid domains', () => {
    const config = {
      network: {
        allowedDomains: ['example.com', '*.github.com', 'localhost'],
        deniedDomains: ['evil.com'],
        allowUnauthenticatedSocksProxy: true,
      },
      filesystem: {
        denyRead: [],
        allowWrite: [],
        denyWrite: [],
      },
    }

    const result = SandboxRuntimeConfigSchema.safeParse(config)
    expect(result.success).toBe(true)
  })

  test('should accept valid allowedPorts/deniedPorts and omit them by default', () => {
    const base = {
      network: { allowedDomains: ['example.com'], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    }

    // Unset = all ports allowed (backwards compatible).
    expect(SandboxRuntimeConfigSchema.safeParse(base).success).toBe(true)
    // Explicit list and explicit empty (block-all) are both valid.
    expect(
      SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: { ...base.network, allowedPorts: [80, 443] },
      }).success,
    ).toBe(true)
    expect(
      SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: { ...base.network, allowedPorts: [] },
      }).success,
    ).toBe(true)
    // deniedPorts: explicit list and explicit empty (deny nothing) valid.
    expect(
      SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: { ...base.network, deniedPorts: [25] },
      }).success,
    ).toBe(true)
    expect(
      SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: { ...base.network, deniedPorts: [] },
      }).success,
    ).toBe(true)
  })

  test('should reject out-of-range or non-integer port lists', () => {
    const base = {
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    }
    for (const ports of [[0], [65536], [80.5], ['80'], [-1]]) {
      for (const field of ['allowedPorts', 'deniedPorts'] as const) {
        const result = SandboxRuntimeConfigSchema.safeParse({
          ...base,
          network: { allowedDomains: [], deniedDomains: [], [field]: ports },
        })
        expect(result.success).toBe(false)
      }
    }
  })

  test('should reject invalid domain patterns', () => {
    const config = {
      network: {
        allowedDomains: ['not-a-domain'],
        deniedDomains: [],
      },
      filesystem: {
        denyRead: [],
        allowWrite: [],
        denyWrite: [],
      },
    }

    const result = SandboxRuntimeConfigSchema.safeParse(config)
    expect(result.success).toBe(false)
  })

  test('should reject domain with protocol', () => {
    const config = {
      network: {
        allowedDomains: ['https://example.com'],
        deniedDomains: [],
      },
      filesystem: {
        denyRead: [],
        allowWrite: [],
        denyWrite: [],
      },
    }

    const result = SandboxRuntimeConfigSchema.safeParse(config)
    expect(result.success).toBe(false)
  })

  test('should reject empty filesystem paths', () => {
    const config = {
      network: {
        allowedDomains: [],
        deniedDomains: [],
      },
      filesystem: {
        denyRead: [''],
        allowWrite: [],
        denyWrite: [],
      },
    }

    const result = SandboxRuntimeConfigSchema.safeParse(config)
    expect(result.success).toBe(false)
  })

  test('should validate config with optional fields', () => {
    const config = {
      network: {
        allowedDomains: ['example.com'],
        deniedDomains: [],
        allowUnixSockets: ['/var/run/docker.sock'],
        allowAllUnixSockets: false,
        allowLocalBinding: true,
      },
      filesystem: {
        denyRead: ['/etc/shadow'],
        allowWrite: ['/tmp'],
        denyWrite: ['/etc'],
      },
      ignoreViolations: {
        '*': ['/usr/bin'],
        'git push': ['/usr/bin/nc'],
      },
      enableWeakerNestedSandbox: true,
      enableWeakerNetworkIsolation: false,
    }

    const result = SandboxRuntimeConfigSchema.safeParse(config)
    expect(result.success).toBe(true)
  })

  test('should reject missing required fields', () => {
    const config = {
      network: {
        allowedDomains: [],
      },
      filesystem: {
        denyRead: [],
      },
    }

    const result = SandboxRuntimeConfigSchema.safeParse(config)
    expect(result.success).toBe(false)
  })

  test('should validate wildcard domains correctly', () => {
    const validWildcards = ['*.example.com', '*.github.io', '*.co.uk']

    const invalidWildcards = [
      '*example.com', // Missing dot after asterisk
      '*.com', // No subdomain
      '*.', // Invalid format
    ]

    for (const domain of validWildcards) {
      const config = {
        network: { allowedDomains: [domain], deniedDomains: [] },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      }
      const result = SandboxRuntimeConfigSchema.safeParse(config)
      expect(result.success).toBe(true)
    }

    for (const domain of invalidWildcards) {
      const config = {
        network: { allowedDomains: [domain], deniedDomains: [] },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      }
      const result = SandboxRuntimeConfigSchema.safeParse(config)
      expect(result.success).toBe(false)
    }
  })

  test('should validate config with enableWeakerNetworkIsolation', () => {
    const config = {
      network: {
        allowedDomains: ['example.com'],
        deniedDomains: [],
      },
      filesystem: {
        denyRead: [],
        allowWrite: [],
        denyWrite: [],
      },
      enableWeakerNetworkIsolation: true,
    }

    const result = SandboxRuntimeConfigSchema.safeParse(config)
    expect(result.success).toBe(true)
    if (result.success) {
      expect(result.data.enableWeakerNetworkIsolation).toBe(true)
    }
  })

  test('should validate config with allowAppleEvents', () => {
    const config = {
      network: {
        allowedDomains: ['example.com'],
        deniedDomains: [],
      },
      filesystem: {
        denyRead: [],
        allowWrite: [],
        denyWrite: [],
      },
      allowAppleEvents: true,
    }

    const result = SandboxRuntimeConfigSchema.safeParse(config)
    expect(result.success).toBe(true)
    if (result.success) {
      expect(result.data.allowAppleEvents).toBe(true)
    }
  })

  test('should accept valid allowMachLookup entries', () => {
    const config = {
      network: {
        allowedDomains: [],
        deniedDomains: [],
        allowMachLookup: [
          '2BUA8C4S2C.com.1password.*',
          'com.apple.CoreSimulator.CoreSimulatorService',
          '*',
        ],
      },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    }

    const result = SandboxRuntimeConfigSchema.safeParse(config)
    expect(result.success).toBe(true)
  })

  test.each(['com.*.foo', 'com.example.**'])(
    'should reject allowMachLookup entry with non-trailing wildcard: %s',
    entry => {
      const config = {
        network: {
          allowedDomains: [],
          deniedDomains: [],
          allowMachLookup: [entry],
        },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      }

      const result = SandboxRuntimeConfigSchema.safeParse(config)
      expect(result.success).toBe(false)
    },
  )

  describe('bwrapPath / socatPath', () => {
    const base = {
      network: { allowedDomains: [], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    }

    test('accepts absolute paths', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        bwrapPath: '/usr/local/bin/bwrap',
        socatPath: '/opt/tools/socat',
      })
      expect(result.success).toBe(true)
    })

    test('rejects relative bwrapPath', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        bwrapPath: 'bwrap',
      })
      expect(result.success).toBe(false)
      if (!result.success) {
        expect(result.error.issues[0]?.message).toContain('must be absolute')
      }
    })

    test('rejects relative socatPath', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        socatPath: './bin/socat',
      })
      expect(result.success).toBe(false)
    })

    test('rejects empty bwrapPath', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        bwrapPath: '',
      })
      expect(result.success).toBe(false)
    })
  })

  describe('credentials', () => {
    const base = {
      network: { allowedDomains: [], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    }

    test('is optional — config without it validates and stays undefined', () => {
      const result = SandboxRuntimeConfigSchema.safeParse(base)
      expect(result.success).toBe(true)
      if (result.success) {
        expect(result.data.credentials).toBeUndefined()
      }
    })

    test('accepts file and env var entries with deny mode', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        credentials: {
          files: [
            { path: '~/.netrc', mode: 'deny' },
            { path: '~/.aws', mode: 'deny' },
          ],
          envVars: [
            { name: 'AWS_SECRET_ACCESS_KEY', mode: 'deny' },
            { name: 'GH_TOKEN', mode: 'deny' },
          ],
        },
      })
      expect(result.success).toBe(true)
      if (result.success) {
        expect(result.data.credentials?.files).toHaveLength(2)
        expect(result.data.credentials?.envVars).toHaveLength(2)
      }
    })

    test('rejects mode "allow" — no longer a valid mode', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        credentials: {
          files: [{ path: '~/.aws', mode: 'allow' }],
        },
      })
      expect(result.success).toBe(false)
    })

    test('accepts an empty credentials object', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        credentials: {},
      })
      expect(result.success).toBe(true)
    })

    test('accepts mode "mask" for files when tlsTerminate is enabled', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          files: [{ path: '~/.config/gh/token', mode: 'mask' }],
        },
      })
      expect(result.success).toBe(true)
    })

    test('rejects mode "mask" for files without tlsTerminate', () => {
      // Same TLS-or-allowPlaintextInject gate as for env vars — the
      // substitution path is identical.
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: { allowedDomains: ['api.github.com'], deniedDomains: [] },
        credentials: {
          files: [{ path: '~/.config/gh/token', mode: 'mask' }],
        },
      })
      expect(result.success).toBe(false)
      if (!result.success) {
        const messages = result.error.issues.map(i => i.message).join('\n')
        expect(messages).toContain('tlsTerminate')
      }
    })

    test('accepts a masked file with per-entry injectHosts', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          files: [
            {
              path: '~/.config/gh/token',
              mode: 'mask',
              injectHosts: ['api.github.com'],
            },
          ],
        },
      })
      expect(result.success).toBe(true)
    })

    test('rejects a masked file whose per-entry injectHosts is explicitly empty', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          files: [
            { path: '~/.config/gh/token', mode: 'mask', injectHosts: [] },
          ],
        },
      })
      expect(result.success).toBe(false)
      if (!result.success) {
        const messages = result.error.issues.map(i => i.message).join('\n')
        expect(messages).toContain('masked but never injected')
      }
    })

    test('rejects per-entry file injectHosts not reachable via allowedDomains', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          files: [
            {
              path: '~/.npmrc-token',
              mode: 'mask',
              injectHosts: ['registry.npmjs.org'],
            },
          ],
        },
      })
      expect(result.success).toBe(false)
      if (!result.success) {
        const issue = result.error.issues.find(i =>
          i.path.join('.').startsWith('credentials.files.0.injectHosts'),
        )
        expect(issue?.message).toContain('registry.npmjs.org')
        expect(issue?.message).toContain('network.allowedDomains')
      }
    })

    test('accepts a masked file with an extract regex', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          files: [
            {
              path: '~/.config/gh/hosts.yml',
              mode: 'mask',
              extract: 'oauth_token:\\s*(\\S+)',
            },
          ],
        },
      })
      expect(result.success).toBe(true)
    })

    test('rejects an extract value that is not a valid regex', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          files: [
            { path: '~/.config/gh/hosts.yml', mode: 'mask', extract: '(' },
          ],
        },
      })
      expect(result.success).toBe(false)
      if (!result.success) {
        const issue = result.error.issues.find(
          i => i.path.join('.') === 'credentials.files.0.extract',
        )
        expect(issue?.message).toContain('not a valid regular expression')
      }
    })

    test('rejects an extract regex with no capturing group', () => {
      // Group 1 is the contract for "what to mask"; a pattern without
      // one would mask nothing and is almost certainly a mistake.
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          files: [
            {
              path: '~/.config/gh/hosts.yml',
              mode: 'mask',
              extract: 'oauth_token:\\s*\\S+',
            },
          ],
        },
      })
      expect(result.success).toBe(false)
      if (!result.success) {
        const issue = result.error.issues.find(
          i => i.path.join('.') === 'credentials.files.0.extract',
        )
        expect(issue?.message).toContain('capturing group')
      }
    })

    test('a non-capturing group does not satisfy the extract group requirement', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          files: [
            { path: '~/.netrc', mode: 'mask', extract: 'password (?:\\S+)' },
          ],
        },
      })
      expect(result.success).toBe(false)
    })

    test('extract on a deny-mode entry is accepted (ignored)', () => {
      // Mirrors the injectHosts-on-deny precedent: harmless, so no error.
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: { allowedDomains: ['api.github.com'], deniedDomains: [] },
        credentials: {
          files: [
            { path: '~/.netrc', mode: 'deny', extract: 'password (\\S+)' },
          ],
        },
      })
      expect(result.success).toBe(true)
    })

    test('accepts a masked file with decode "jwt" and no extract', () => {
      // extract is optional with decode — the built-in JWT pattern is used.
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          files: [
            { path: '~/.config/app/credentials', mode: 'mask', decode: 'jwt' },
          ],
        },
      })
      expect(result.success).toBe(true)
    })

    test('accepts decode combined with an explicit extract pattern', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          files: [
            {
              path: '~/.config/app/credentials',
              mode: 'mask',
              extract: 'id_token:\\s*(\\S+)',
              decode: 'jwt',
            },
          ],
        },
      })
      expect(result.success).toBe(true)
    })

    test('rejects an unknown decode encoding', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: { allowedDomains: ['api.github.com'], deniedDomains: [] },
        credentials: {
          files: [
            {
              path: '~/.config/app/credentials',
              mode: 'mask',
              decode: 'base64',
            },
          ],
        },
      })
      expect(result.success).toBe(false)
      if (!result.success) {
        const issue = result.error.issues.find(
          i => i.path.join('.') === 'credentials.files.0.decode',
        )
        expect(issue).toBeDefined()
      }
    })

    test('decode on a deny-mode entry is accepted (ignored)', () => {
      // Mirrors the extract/injectHosts-on-deny precedent.
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: { allowedDomains: ['api.github.com'], deniedDomains: [] },
        credentials: {
          files: [
            { path: '~/.config/app/credentials', mode: 'deny', decode: 'jwt' },
          ],
        },
      })
      expect(result.success).toBe(true)
    })

    test('accepts maskClaims alongside decode "jwt"', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          files: [
            {
              path: '~/.config/app/credentials',
              mode: 'mask',
              decode: 'jwt',
              maskClaims: ['api_key', 'secret'],
            },
          ],
        },
      })
      expect(result.success).toBe(true)
      if (result.success) {
        expect(result.data.credentials?.files?.[0]?.maskClaims).toEqual([
          'api_key',
          'secret',
        ])
      }
    })

    test('rejects maskClaims without decode', () => {
      // maskClaims names fields inside a decoded payload; without decode
      // there is nothing to look inside.
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          files: [
            {
              path: '~/.config/app/credentials',
              mode: 'mask',
              maskClaims: ['api_key'],
            },
          ],
        },
      })
      expect(result.success).toBe(false)
      if (!result.success) {
        const issue = result.error.issues.find(
          i => i.path.join('.') === 'credentials.files.0.maskClaims',
        )
        expect(issue?.message).toContain('requires decode')
      }
    })

    test('rejects an explicitly empty maskClaims', () => {
      // Same posture as an explicitly empty injectHosts.
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          files: [
            {
              path: '~/.config/app/credentials',
              mode: 'mask',
              decode: 'jwt',
              maskClaims: [],
            },
          ],
        },
      })
      expect(result.success).toBe(false)
      if (!result.success) {
        const messages = result.error.issues.map(i => i.message).join('\n')
        expect(messages).toContain('explicitly empty')
      }
    })

    test('rejects an empty string in maskClaims', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          files: [
            {
              path: '~/.config/app/credentials',
              mode: 'mask',
              decode: 'jwt',
              maskClaims: [''],
            },
          ],
        },
      })
      expect(result.success).toBe(false)
    })

    test('maskClaims with decode on a deny-mode entry is accepted (ignored)', () => {
      // Mirrors the decode-on-deny precedent: mode "deny" ignores masking
      // options; the decode requirement is structural, not mode-dependent.
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: { allowedDomains: ['api.github.com'], deniedDomains: [] },
        credentials: {
          files: [
            {
              path: '~/.config/app/credentials',
              mode: 'deny',
              decode: 'jwt',
              maskClaims: ['api_key'],
            },
          ],
        },
      })
      expect(result.success).toBe(true)
    })

    test.each(['warn', 'deny', 'error'] as const)(
      'accepts onExtractNoMatch: "%s"',
      onExtractNoMatch => {
        const result = SandboxRuntimeConfigSchema.safeParse({
          ...base,
          network: {
            allowedDomains: ['api.github.com'],
            deniedDomains: [],
            tlsTerminate: {},
          },
          credentials: {
            files: [
              {
                path: '~/.config/gh/hosts.yml',
                mode: 'mask',
                extract: 'oauth_token:\\s*(\\S+)',
                onExtractNoMatch,
              },
            ],
          },
        })
        expect(result.success).toBe(true)
      },
    )

    test('rejects an invalid onExtractNoMatch value', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          files: [
            {
              path: '~/.config/gh/hosts.yml',
              mode: 'mask',
              extract: 'oauth_token:\\s*(\\S+)',
              onExtractNoMatch: 'ignore',
            },
          ],
        },
      })
      expect(result.success).toBe(false)
      if (!result.success) {
        const issue = result.error.issues.find(
          i => i.path.join('.') === 'credentials.files.0.onExtractNoMatch',
        )
        expect(issue).toBeDefined()
      }
    })

    test('accepts maskDuplicates alongside extract', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          files: [
            {
              path: '~/.config/gh/hosts.yml',
              mode: 'mask',
              extract: 'oauth_token:\\s*(\\S+)',
              maskDuplicates: true,
            },
          ],
        },
      })
      expect(result.success).toBe(true)
      if (result.success) {
        expect(result.data.credentials?.files?.[0]?.maskDuplicates).toBe(true)
      }
    })

    test('maskDuplicates without extract is accepted (ignored)', () => {
      // Mirrors the injectHosts-on-deny precedent: harmless, so no error.
      // Whole-file masking already replaces all content, so the option
      // has nothing to add.
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          files: [
            { path: '~/.config/gh/token', mode: 'mask', maskDuplicates: true },
          ],
        },
      })
      expect(result.success).toBe(true)
    })

    test('maskDuplicates on a deny-mode entry is accepted (ignored)', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: { allowedDomains: ['api.github.com'], deniedDomains: [] },
        credentials: {
          files: [{ path: '~/.netrc', mode: 'deny', maskDuplicates: true }],
        },
      })
      expect(result.success).toBe(true)
    })

    test('rejects a non-boolean maskDuplicates', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          files: [
            {
              path: '~/.netrc',
              mode: 'mask',
              extract: 'password (\\S+)',
              maskDuplicates: 'yes',
            },
          ],
        },
      })
      expect(result.success).toBe(false)
      if (!result.success) {
        const issue = result.error.issues.find(
          i => i.path.join('.') === 'credentials.files.0.maskDuplicates',
        )
        expect(issue).toBeDefined()
      }
    })

    test('accepts a masked env var with an extract regex', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['db.example.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          envVars: [
            {
              name: 'DATABASE_URL',
              mode: 'mask',
              extract: '://[^:]+:([^@]+)@',
            },
          ],
        },
      })
      expect(result.success).toBe(true)
    })

    test('rejects an env extract value that is not a valid regex', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['db.example.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          envVars: [{ name: 'DATABASE_URL', mode: 'mask', extract: '(' }],
        },
      })
      expect(result.success).toBe(false)
      if (!result.success) {
        const issue = result.error.issues.find(
          i => i.path.join('.') === 'credentials.envVars.0.extract',
        )
        expect(issue?.message).toContain('not a valid regular expression')
      }
    })

    test('rejects an env extract regex with no capturing group', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['db.example.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          envVars: [
            { name: 'DATABASE_URL', mode: 'mask', extract: '://\\S+@' },
          ],
        },
      })
      expect(result.success).toBe(false)
      if (!result.success) {
        const issue = result.error.issues.find(
          i => i.path.join('.') === 'credentials.envVars.0.extract',
        )
        expect(issue?.message).toContain('capturing group')
      }
    })

    test('extract on a deny-mode env var is accepted (ignored)', () => {
      // Mirrors the files precedent (and injectHosts-on-deny): harmless,
      // so no error.
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: { allowedDomains: ['db.example.com'], deniedDomains: [] },
        credentials: {
          envVars: [
            { name: 'DATABASE_URL', mode: 'deny', extract: ':([^@]+)@' },
          ],
        },
      })
      expect(result.success).toBe(true)
    })

    test.each(['warn', 'deny', 'error'] as const)(
      'accepts onExtractNoMatch: "%s" on an env var',
      onExtractNoMatch => {
        const result = SandboxRuntimeConfigSchema.safeParse({
          ...base,
          network: {
            allowedDomains: ['db.example.com'],
            deniedDomains: [],
            tlsTerminate: {},
          },
          credentials: {
            envVars: [
              {
                name: 'DATABASE_URL',
                mode: 'mask',
                extract: '://[^:]+:([^@]+)@',
                onExtractNoMatch,
              },
            ],
          },
        })
        expect(result.success).toBe(true)
      },
    )

    test('rejects an invalid onExtractNoMatch value on an env var', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['db.example.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          envVars: [
            {
              name: 'DATABASE_URL',
              mode: 'mask',
              extract: '://[^:]+:([^@]+)@',
              onExtractNoMatch: 'ignore',
            },
          ],
        },
      })
      expect(result.success).toBe(false)
      if (!result.success) {
        const issue = result.error.issues.find(
          i => i.path.join('.') === 'credentials.envVars.0.onExtractNoMatch',
        )
        expect(issue).toBeDefined()
      }
    })

    test('rejects mode "mask" on a directory path (trailing slash)', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          files: [{ path: '~/.aws/', mode: 'mask' }],
        },
      })
      expect(result.success).toBe(false)
      if (!result.success) {
        const issue = result.error.issues.find(
          i => i.path.join('.') === 'credentials.files.0.path',
        )
        expect(issue?.message).toContain('single file')
        expect(issue?.message).toContain('directory')
      }
    })

    test('accepts mode "mask" for env vars when tlsTerminate is enabled', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          envVars: [{ name: 'GH_TOKEN', mode: 'mask' }],
        },
      })
      expect(result.success).toBe(true)
    })

    test('rejects mode "mask" for env vars without tlsTerminate', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: { allowedDomains: ['api.github.com'], deniedDomains: [] },
        credentials: {
          envVars: [{ name: 'GH_TOKEN', mode: 'mask' }],
        },
      })
      expect(result.success).toBe(false)
      if (!result.success) {
        const messages = result.error.issues.map(i => i.message).join('\n')
        expect(messages).toContain('tlsTerminate')
        expect(messages).toContain('allowPlaintextInject')
      }
    })

    test('allowPlaintextInject permits mask without tlsTerminate', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: { allowedDomains: ['api.github.com'], deniedDomains: [] },
        credentials: {
          envVars: [{ name: 'GH_TOKEN', mode: 'mask' }],
          allowPlaintextInject: true,
        },
      })
      expect(result.success).toBe(true)
    })

    test('accepts a masked env var with no injectHosts (defaults to allowedDomains)', () => {
      // No per-entry injectHosts — the credential defaults to
      // network.allowedDomains (injection at every reachable host).
      // injectHosts is an optional narrowing.
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          envVars: [{ name: 'GH_TOKEN', mode: 'mask' }],
        },
      })
      expect(result.success).toBe(true)
    })

    test('rejects a masked env var whose per-entry injectHosts is explicitly empty', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          envVars: [{ name: 'GH_TOKEN', mode: 'mask', injectHosts: [] }],
        },
      })
      // An explicit empty list would mean "mask but never inject", which
      // is self-contradictory.
      expect(result.success).toBe(false)
      if (!result.success) {
        const messages = result.error.issues.map(i => i.message).join('\n')
        expect(messages).toContain('explicitly empty')
        expect(messages).toContain('masked but never injected')
      }
    })

    test('rejects block-level credentials.injectHosts (removed key)', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          envVars: [{ name: 'GH_TOKEN', mode: 'mask' }],
          injectHosts: ['api.github.com'],
        },
      })
      // The block-level default no longer exists; the schema is strict so
      // a stale config fails rather than silently widening the credential
      // to every allowedDomain.
      expect(result.success).toBe(false)
      if (!result.success) {
        const issue = result.error.issues.find(
          i => i.path.join('.') === 'credentials',
        )
        expect(issue?.message).toContain('injectHosts')
      }
    })

    test('accepts a masked env var with per-entry injectHosts', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['registry.npmjs.org'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          envVars: [
            {
              name: 'NPM_TOKEN',
              mode: 'mask',
              injectHosts: ['registry.npmjs.org'],
            },
          ],
        },
      })
      expect(result.success).toBe(true)
    })

    test('rejects per-entry injectHosts not reachable via allowedDomains', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          envVars: [
            {
              name: 'NPM_TOKEN',
              mode: 'mask',
              injectHosts: ['registry.npmjs.org'],
            },
          ],
        },
      })
      expect(result.success).toBe(false)
      if (!result.success) {
        const issue = result.error.issues.find(i =>
          i.path.join('.').startsWith('credentials.envVars.0.injectHosts'),
        )
        expect(issue?.message).toContain('registry.npmjs.org')
        expect(issue?.message).toContain('network.allowedDomains')
      }
    })

    test('rejects overly-broad wildcards in per-entry injectHosts', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: { ...base.network, tlsTerminate: {} },
        credentials: {
          envVars: [{ name: 'GH_TOKEN', mode: 'mask', injectHosts: ['*.com'] }],
        },
      })
      expect(result.success).toBe(false)
    })

    test('injectHosts on a deny-mode entry is accepted (ignored)', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: { allowedDomains: ['api.github.com'], deniedDomains: [] },
        credentials: {
          envVars: [
            { name: 'GH_TOKEN', mode: 'deny', injectHosts: ['api.github.com'] },
          ],
        },
      })
      expect(result.success).toBe(true)
    })

    test('accepts a masked env var with decode "jwt"', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          envVars: [{ name: 'CI_JOB_JWT', mode: 'mask', decode: 'jwt' }],
        },
      })
      expect(result.success).toBe(true)
    })

    test('rejects an unknown decode encoding on an env var entry', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          envVars: [{ name: 'CI_JOB_JWT', mode: 'mask', decode: 'base64' }],
        },
      })
      expect(result.success).toBe(false)
      if (!result.success) {
        const issue = result.error.issues.find(
          i => i.path.join('.') === 'credentials.envVars.0.decode',
        )
        expect(issue).toBeDefined()
      }
    })

    test('decode on a deny-mode env var entry is accepted (ignored)', () => {
      // Mirrors the extract/injectHosts-on-deny precedent: harmless, so
      // no error.
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: { allowedDomains: ['api.github.com'], deniedDomains: [] },
        credentials: {
          envVars: [{ name: 'CI_JOB_JWT', mode: 'deny', decode: 'jwt' }],
        },
      })
      expect(result.success).toBe(true)
    })

    test('accepts maskClaims alongside decode "jwt" on an env var', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          envVars: [
            {
              name: 'CI_JOB_JWT',
              mode: 'mask',
              decode: 'jwt',
              maskClaims: ['api_key', 'secret'],
            },
          ],
        },
      })
      expect(result.success).toBe(true)
      if (result.success) {
        expect(result.data.credentials?.envVars?.[0]?.maskClaims).toEqual([
          'api_key',
          'secret',
        ])
      }
    })

    test('rejects maskClaims without decode on an env var', () => {
      // maskClaims names fields inside a decoded payload; without decode
      // there is nothing to look inside.
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          envVars: [
            { name: 'CI_JOB_JWT', mode: 'mask', maskClaims: ['api_key'] },
          ],
        },
      })
      expect(result.success).toBe(false)
      if (!result.success) {
        const issue = result.error.issues.find(
          i => i.path.join('.') === 'credentials.envVars.0.maskClaims',
        )
        expect(issue?.message).toContain('requires decode')
      }
    })

    test('rejects an explicitly empty maskClaims on an env var', () => {
      // Same posture as an explicitly empty injectHosts.
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          envVars: [
            {
              name: 'CI_JOB_JWT',
              mode: 'mask',
              decode: 'jwt',
              maskClaims: [],
            },
          ],
        },
      })
      expect(result.success).toBe(false)
      if (!result.success) {
        const messages = result.error.issues.map(i => i.message).join('\n')
        expect(messages).toContain('explicitly empty')
      }
    })

    test('rejects an empty string in maskClaims on an env var', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          envVars: [
            {
              name: 'CI_JOB_JWT',
              mode: 'mask',
              decode: 'jwt',
              maskClaims: [''],
            },
          ],
        },
      })
      expect(result.success).toBe(false)
    })

    test('maskClaims with decode on a deny-mode env var entry is accepted (ignored)', () => {
      // Mirrors the decode-on-deny precedent: mode "deny" ignores masking
      // options; the decode requirement is structural, not mode-dependent.
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: { allowedDomains: ['api.github.com'], deniedDomains: [] },
        credentials: {
          envVars: [
            {
              name: 'CI_JOB_JWT',
              mode: 'deny',
              decode: 'jwt',
              maskClaims: ['api_key'],
            },
          ],
        },
      })
      expect(result.success).toBe(true)
    })

    test('accepts per-entry injectHosts that are a subset of allowedDomains', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com', 'github.com', '*.amazonaws.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          envVars: [
            {
              name: 'GH_TOKEN',
              mode: 'mask',
              injectHosts: ['api.github.com', '*.amazonaws.com'],
            },
          ],
        },
      })
      expect(result.success).toBe(true)
    })

    test('accepts an exact injectHost covered by a wildcard allowedDomain', () => {
      // The injectHosts ⊆ allowedDomains check is semantic coverage, not
      // literal string membership — api.github.com is reachable via
      // *.github.com, so this must validate.
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['*.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          envVars: [
            {
              name: 'GH_TOKEN',
              mode: 'mask',
              injectHosts: ['api.github.com'],
            },
          ],
        },
      })
      expect(result.success).toBe(true)
    })

    test('accepts a wildcard injectHost covered by a broader allowed wildcard', () => {
      // Every host under *.api.github.com is also under *.github.com.
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['*.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          envVars: [
            {
              name: 'GH_TOKEN',
              mode: 'mask',
              injectHosts: ['*.api.github.com'],
            },
          ],
        },
      })
      expect(result.success).toBe(true)
    })

    test('rejects a wildcard injectHost not covered by an exact allowedDomain', () => {
      // *.github.com would inject at gist.github.com, which is not
      // reachable when allowedDomains only contains api.github.com.
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['api.github.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          envVars: [
            {
              name: 'GH_TOKEN',
              mode: 'mask',
              injectHosts: ['*.github.com'],
            },
          ],
        },
      })
      expect(result.success).toBe(false)
      if (!result.success) {
        const issue = result.error.issues.find(i =>
          i.path.join('.').startsWith('credentials.envVars.0.injectHosts'),
        )
        expect(issue?.message).toContain('*.github.com')
        expect(issue?.message).toContain('not reachable')
      }
    })

    test('rejects an exact injectHost not covered by an unrelated wildcard', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          allowedDomains: ['*.example.com'],
          deniedDomains: [],
          tlsTerminate: {},
        },
        credentials: {
          envVars: [
            {
              name: 'GH_TOKEN',
              mode: 'mask',
              injectHosts: ['api.github.com'],
            },
          ],
        },
      })
      expect(result.success).toBe(false)
      if (!result.success) {
        const issue = result.error.issues.find(i =>
          i.path.join('.').startsWith('credentials.envVars.0.injectHosts'),
        )
        expect(issue?.message).toContain('api.github.com')
        expect(issue?.message).toContain('not reachable')
      }
    })

    test('rejects unknown modes', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        credentials: {
          files: [{ path: '~/.netrc', mode: 'block' }],
        },
      })
      expect(result.success).toBe(false)
    })

    test('rejects empty file paths', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        credentials: {
          files: [{ path: '', mode: 'deny' }],
        },
      })
      expect(result.success).toBe(false)
    })

    test.each(['', 'FOO=BAR', 'FOO BAR', '--bind', '-u', '1FOO', 'FOO.BAR'])(
      'rejects invalid env var name: %j',
      name => {
        const result = SandboxRuntimeConfigSchema.safeParse({
          ...base,
          credentials: {
            envVars: [{ name, mode: 'deny' }],
          },
        })
        expect(result.success).toBe(false)
      },
    )

    test.each(['_FOO', 'FOO_BAR2'])('accepts valid env var name: %j', name => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        credentials: {
          envVars: [{ name, mode: 'deny' }],
        },
      })
      expect(result.success).toBe(true)
    })
  })

  describe('network.tlsTerminate', () => {
    const base = {
      network: { allowedDomains: [], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    }

    test('is optional — config without it validates', () => {
      expect(SandboxRuntimeConfigSchema.safeParse(base).success).toBe(true)
    })

    test('accepts caCertPath + caKeyPath', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          ...base.network,
          tlsTerminate: { caCertPath: '/etc/ca.crt', caKeyPath: '/etc/ca.key' },
        },
      })
      expect(result.success).toBe(true)
    })

    test('rejects when caKeyPath is missing', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          ...base.network,
          tlsTerminate: { caCertPath: '/etc/ca.crt' },
        },
      })
      expect(result.success).toBe(false)
    })

    test('rejects empty caCertPath', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          ...base.network,
          tlsTerminate: { caCertPath: '', caKeyPath: '/etc/ca.key' },
        },
      })
      expect(result.success).toBe(false)
    })

    describe('excludeDomains', () => {
      test('accepts exact and wildcard patterns', () => {
        const result = SandboxRuntimeConfigSchema.safeParse({
          ...base,
          network: {
            allowedDomains: ['*.mtls.example.com', 'pinned.example.com'],
            deniedDomains: [],
            tlsTerminate: {
              excludeDomains: ['*.mtls.example.com', 'pinned.example.com'],
            },
          },
        })
        expect(result.success).toBe(true)
      })

      test('rejects invalid domain patterns', () => {
        const result = SandboxRuntimeConfigSchema.safeParse({
          ...base,
          network: {
            ...base.network,
            tlsTerminate: { excludeDomains: ['https://example.com'] },
          },
        })
        expect(result.success).toBe(false)
      })

      test('rejects a bare "*" (would silently disable termination)', () => {
        const result = SandboxRuntimeConfigSchema.safeParse({
          ...base,
          network: {
            ...base.network,
            tlsTerminate: { excludeDomains: ['*'] },
          },
        })
        expect(result.success).toBe(false)
      })

      test('rejects a masked credential whose explicit injectHosts entry is fully covered by excludeDomains', () => {
        // Injection only happens on the terminated path, so an injectHost
        // that can never be terminated can never receive the credential —
        // the upstream would get the placeholder.
        const result = SandboxRuntimeConfigSchema.safeParse({
          ...base,
          network: {
            allowedDomains: ['*.example.com'],
            deniedDomains: [],
            tlsTerminate: { excludeDomains: ['*.internal.example.com'] },
          },
          credentials: {
            envVars: [
              {
                name: 'TOKEN',
                mode: 'mask',
                injectHosts: ['api.internal.example.com'],
              },
            ],
          },
        })
        expect(result.success).toBe(false)
        if (!result.success) {
          const issue = result.error.issues.find(i =>
            i.path.join('.').startsWith('credentials.envVars.0.injectHosts'),
          )
          expect(issue?.message).toContain('excludeDomains')
          expect(issue?.message).toContain('api.internal.example.com')
        }
      })

      test('accepts an explicit wildcard injectHosts that merely overlaps excludeDomains', () => {
        // Only mtls.example.com is opaque-tunnelled; every other
        // *.example.com host still gets the credential. Not a
        // contradiction — must not be rejected.
        const result = SandboxRuntimeConfigSchema.safeParse({
          ...base,
          network: {
            allowedDomains: ['*.example.com'],
            deniedDomains: [],
            tlsTerminate: { excludeDomains: ['mtls.example.com'] },
          },
          credentials: {
            envVars: [
              { name: 'TOKEN', mode: 'mask', injectHosts: ['*.example.com'] },
            ],
          },
        })
        expect(result.success).toBe(true)
      })

      test('rejects a masked credential with default injectHosts when excludeDomains covers every allowed domain', () => {
        // Effective injectHosts = allowedDomains, all of which are excluded
        // from termination: the credential could never be injected anywhere.
        const result = SandboxRuntimeConfigSchema.safeParse({
          ...base,
          network: {
            allowedDomains: ['*.example.com', 'pinned.example.net'],
            deniedDomains: [],
            tlsTerminate: {
              excludeDomains: ['*.example.com', 'pinned.example.net'],
            },
          },
          credentials: {
            envVars: [{ name: 'TOKEN', mode: 'mask' }],
          },
        })
        expect(result.success).toBe(false)
        if (!result.success) {
          const messages = result.error.issues.map(i => i.message).join('\n')
          expect(messages).toContain('never be injected')
        }
      })

      test('a masked credential with default (absent) injectHosts coexists with a partial excludeDomains', () => {
        // Default injectHosts = allowedDomains. Excluded hosts simply do not
        // get the credential; that is not an error.
        const result = SandboxRuntimeConfigSchema.safeParse({
          ...base,
          network: {
            allowedDomains: ['*.example.com'],
            deniedDomains: [],
            tlsTerminate: { excludeDomains: ['mtls.example.com'] },
          },
          credentials: {
            envVars: [{ name: 'TOKEN', mode: 'mask' }],
          },
        })
        expect(result.success).toBe(true)
      })

      test('explicit injectHosts disjoint from excludeDomains is accepted', () => {
        const result = SandboxRuntimeConfigSchema.safeParse({
          ...base,
          network: {
            allowedDomains: ['*.example.com'],
            deniedDomains: [],
            tlsTerminate: { excludeDomains: ['mtls.example.com'] },
          },
          credentials: {
            envVars: [
              { name: 'TOKEN', mode: 'mask', injectHosts: ['api.example.com'] },
            ],
          },
        })
        expect(result.success).toBe(true)
      })
    })

    describe('extraCaCertPaths', () => {
      test('accepts a list of paths and round-trips it', () => {
        const result = SandboxRuntimeConfigSchema.safeParse({
          ...base,
          network: {
            ...base.network,
            tlsTerminate: {
              extraCaCertPaths: ['/etc/site-local-roots.pem', '/etc/extra.pem'],
            },
          },
        })
        expect(result.success).toBe(true)
        if (result.success) {
          expect(result.data.network.tlsTerminate?.extraCaCertPaths).toEqual([
            '/etc/site-local-roots.pem',
            '/etc/extra.pem',
          ])
        }
      })

      test('is optional', () => {
        const result = SandboxRuntimeConfigSchema.safeParse({
          ...base,
          network: { ...base.network, tlsTerminate: {} },
        })
        expect(result.success).toBe(true)
        if (result.success) {
          expect(
            result.data.network.tlsTerminate?.extraCaCertPaths,
          ).toBeUndefined()
        }
      })

      test('rejects an empty path', () => {
        const result = SandboxRuntimeConfigSchema.safeParse({
          ...base,
          network: {
            ...base.network,
            tlsTerminate: { extraCaCertPaths: [''] },
          },
        })
        expect(result.success).toBe(false)
      })
    })
  })

  describe('audit hardening schema regressions', () => {
    const base = {
      network: { allowedDomains: ['api.example.com'], deniedDomains: [] },
      filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
    }

    test('accepts deny-mode credential even if unreachable injectHosts is present', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        credentials: {
          envVars: [
            {
              name: 'TOKEN',
              mode: 'deny',
              injectHosts: ['unreachable.other.test'],
            },
          ],
        },
      })
      expect(result.success).toBe(true)
    })

    test('rejects tlsTerminate and mitmProxy set together', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        ...base,
        network: {
          ...base.network,
          tlsTerminate: {},
          mitmProxy: {
            socketPath: '/tmp/mitm.sock',
            domains: ['api.example.com'],
          },
        },
      })
      expect(result.success).toBe(false)
    })

    test('rejects wildcard *.* domain pattern and non-http(s) parentProxy', () => {
      expect(
        SandboxRuntimeConfigSchema.safeParse({
          ...base,
          network: { allowedDomains: ['*.*'], deniedDomains: [] },
        }).success,
      ).toBe(false)

      expect(
        SandboxRuntimeConfigSchema.safeParse({
          ...base,
          network: {
            ...base.network,
            parentProxy: { http: 'socks5://127.0.0.1:1080' },
          },
        }).success,
      ).toBe(false)
    })

    test('rejects unknown keys in nested blocks and relative applyPath', () => {
      // Strict schemas: a typo'd key fails loudly instead of being silently
      // dropped — an ignored `denyReads` would quietly widen what the
      // sandbox may read.
      expect(
        SandboxRuntimeConfigSchema.safeParse({
          ...base,
          filesystem: { denyReads: ['/etc'], allowWrite: [], denyWrite: [] },
        }).success,
      ).toBe(false)

      expect(
        SandboxRuntimeConfigSchema.safeParse({
          ...base,
          network: { ...base.network, allowDomains: ['evil.example.com'] },
        }).success,
      ).toBe(false)

      expect(
        SandboxRuntimeConfigSchema.safeParse({
          ...base,
          network: {
            ...base.network,
            parentProxy: { sockPath: '/tmp/p.sock' },
          },
        }).success,
      ).toBe(false)

      expect(
        SandboxRuntimeConfigSchema.safeParse({
          ...base,
          seccomp: { applyPath: 'node_modules/srt/bin/apply-seccomp' },
        }).success,
      ).toBe(false)

      // Control: the same blocks with valid keys still parse.
      expect(
        SandboxRuntimeConfigSchema.safeParse({
          ...base,
          network: {
            ...base.network,
            parentProxy: { http: 'http://127.0.0.1:3128' },
          },
          seccomp: { applyPath: '/usr/local/bin/apply-seccomp' },
        }).success,
      ).toBe(true)
    })
  })

  describe('host:port and IPv4/IPv6 network rules', () => {
    const baseFs = { denyRead: [], allowWrite: [], denyWrite: [] }

    test('accepts domain:port, wildcard:port, localhost:port, IPv4/IPv6, and *:port in deniedDomains', () => {
      const result = SandboxRuntimeConfigSchema.safeParse({
        network: {
          allowedDomains: [
            'api.openai.com:443',
            '*.anthropic.com:443',
            'localhost:11434',
            '127.0.0.1',
            '127.0.0.1:8080',
            '::1',
            '[::1]:8080',
          ],
          deniedDomains: ['*:25', '127.0.0.1:9000', '[::1]:9000'],
        },
        filesystem: baseFs,
      })
      expect(result.success).toBe(true)
    })

    test('rejects *:port in allowedDomains, invalid ports, unbracketed IPv6+port, and numeric pseudo-domains', () => {
      const invalidAllowed = [
        '*',
        '*:443',
        'example.com:0',
        'example.com:65536',
        'example.com:080',
        'example.com:abc',
        '2001:db8:1:2:3:4:5:6:8080',
        '[::1%eth0]:8080',
        '999.999.999.999',
      ]
      for (const rule of invalidAllowed) {
        expect(
          SandboxRuntimeConfigSchema.safeParse({
            network: { allowedDomains: [rule], deniedDomains: [] },
            filesystem: baseFs,
          }).success,
        ).toBe(false)
      }
    })

    test('rejects :port on host-only fields (injectHosts, mitmProxy.domains, tlsTerminate.excludeDomains)', () => {
      expect(
        SandboxRuntimeConfigSchema.safeParse({
          network: {
            allowedDomains: ['api.github.com:443'],
            deniedDomains: [],
            mitmProxy: {
              socketPath: '/tmp/mitm.sock',
              domains: ['api.github.com:443'],
            },
          },
          filesystem: baseFs,
        }).success,
      ).toBe(false)

      expect(
        SandboxRuntimeConfigSchema.safeParse({
          network: {
            allowedDomains: ['api.github.com:443'],
            deniedDomains: [],
            tlsTerminate: {
              excludeDomains: ['api.github.com:443'],
            },
          },
          filesystem: baseFs,
        }).success,
      ).toBe(false)

      expect(
        SandboxRuntimeConfigSchema.safeParse({
          network: {
            allowedDomains: ['api.github.com:443'],
            deniedDomains: [],
          },
          filesystem: baseFs,
          credentials: {
            envVars: [
              {
                name: 'GH_TOKEN',
                mode: 'mask',
                injectHosts: ['api.github.com:443'],
              },
            ],
          },
        }).success,
      ).toBe(false)
    })

    test('accepts credential injectHosts covered by host:port in allowedDomains', () => {
      expect(
        SandboxRuntimeConfigSchema.safeParse({
          network: {
            allowedDomains: ['api.github.com:443'],
            deniedDomains: [],
            tlsTerminate: {},
          },
          filesystem: baseFs,
          credentials: {
            envVars: [
              {
                name: 'GH_TOKEN',
                mode: 'mask',
                injectHosts: ['api.github.com'],
              },
            ],
          },
        }).success,
      ).toBe(true)
    })
  })

  describe('filesystem.allowDevices and capabilities', () => {
    const baseNet = { allowedDomains: [], deniedDomains: [] }

    test('accepts valid /dev device paths and targeted globs', () => {
      expect(
        SandboxRuntimeConfigSchema.safeParse({
          network: baseNet,
          filesystem: {
            denyRead: [],
            allowWrite: [],
            denyWrite: [],
            allowDevices: [
              '/dev/dri',
              '/dev/video*',
              '/dev/video?',
              '/dev/dri/renderD*',
              '/dev/dri/card[0-9]',
              '/dev/dri/*',
            ],
          },
        }).success,
      ).toBe(true)
    })

    test('rejects invalid device paths, catch-alls, traversal, and non-/dev paths', () => {
      const invalid = [
        '/dev',
        '/dev/',
        '/dev/*',
        '/dev/**',
        '/dev/../etc/passwd',
        '/etc/passwd',
        '/dev/dri ',
        // Redundant separators and `.` segments normalize back to a catch-all.
        '/dev//*',
        '/dev/./*',
        // Wildcards at more than one level, inline globstars, and catch-alls are rejected.
        '/dev/*/*',
        '/dev/**/*',
        '/dev/dri/**',
        '/dev/d**',
        '/dev/?*',
        '/dev/??',
        '/dev/dri/?/?',
      ]
      for (const dev of invalid) {
        expect(
          SandboxRuntimeConfigSchema.safeParse({
            network: baseNet,
            filesystem: {
              denyRead: [],
              allowWrite: [],
              denyWrite: [],
              allowDevices: [dev],
            },
          }).success,
        ).toBe(false)
      }
    })

    test('accepts valid capabilities flags and rejects unknown keys or non-booleans', () => {
      expect(
        SandboxRuntimeConfigSchema.safeParse({
          network: baseNet,
          filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
          capabilities: {
            display: true,
            gpu: false,
            audioPlayback: true,
            audioCapture: false,
            videoCapture: true,
            desktopPortals: false,
            clipboard: true,
            pty: true,
          },
        }).success,
      ).toBe(true)

      expect(
        SandboxRuntimeConfigSchema.safeParse({
          network: baseNet,
          filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
          capabilities: { unknownCap: true },
        }).success,
      ).toBe(false)

      expect(
        SandboxRuntimeConfigSchema.safeParse({
          network: baseNet,
          filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
          capabilities: { display: 'yes' },
        }).success,
      ).toBe(false)

      expect(
        SandboxRuntimeConfigSchema.safeParse({
          network: baseNet,
          filesystem: {
            denyRead: [],
            allowWrite: [],
            denyWrite: [],
            allowDevices: ['/dev/dri\x00'],
          },
        }).success,
      ).toBe(false)
    })

    test('rejects invalid deniedDomains patterns and full excludeDomains coverage with :port', () => {
      for (const bad of [
        'example.com:0',
        'not-a-domain',
        'https://example.com',
      ]) {
        expect(
          SandboxRuntimeConfigSchema.safeParse({
            network: { allowedDomains: [], deniedDomains: [bad] },
            filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
          }).success,
        ).toBe(false)
      }

      expect(
        SandboxRuntimeConfigSchema.safeParse({
          network: {
            allowedDomains: ['api.github.com:443'],
            deniedDomains: [],
            tlsTerminate: { excludeDomains: ['api.github.com'] },
          },
          filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
          credentials: {
            envVars: [{ name: 'GH_TOKEN', mode: 'mask' }],
          },
        }).success,
      ).toBe(false)
    })

    test('validates Tier 1 & Tier 2 network, filesystem, git, and credential options strictly', () => {
      const valid = SandboxRuntimeConfigSchema.safeParse({
        network: {
          allowedDomains: ['api.example.com'],
          deniedDomains: ['blocked.example.com'],
          deniedDomainReasons: {
            'blocked.example.com': 'Policy violation',
          },
          deniedResolvedAddresses: ['10.0.0.0/8', 'fc00::/7'],
          allowPlaintextHeaderSet: true,
          stripResponseHeaders: ['Set-Cookie', 'X-Debug-Info'],
          refuseOpaqueTunnels: true,
          requireHostMatch: true,
          ambiguousRequestTarget: 'refuse',
          tlsTerminate: {
            maxTunnels: 64,
            handshakeTimeoutMs: 5000,
          },
        },
        filesystem: {
          denyRead: [{ path: '/tmp/[secret]', literal: true }],
          allowRead: [{ path: '/tmp/[secret]/pub', literal: true }],
          allowWrite: [{ path: '/tmp/[work]', literal: true }],
          denyWrite: [{ path: '/tmp/[work]/.env', literal: true }],
          allowGitConfig: true,
        },
        git: { safeDirectories: ['/repo', '*'] },
        mandatoryDenySearchDepth: 4,
        credentials: {
          envVars: [
            { name: 'MY_AKID', mode: 'mask' },
            { name: 'MY_SECRET', mode: 'mask' },
          ],
          awsPairs: [
            {
              accessKeyIdVar: 'MY_AKID',
              secretAccessKeyVar: 'MY_SECRET',
              sessionTokenVar: 'MY_TOKEN',
            },
          ],
          sigv4: {
            streaming: 'deny',
            presigned: 'passthrough',
            sigv4a: 'deny',
          },
        },
      })
      expect(valid.success).toBe(true)

      const base = {
        network: { allowedDomains: ['api.example.com'], deniedDomains: [] },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      }

      // Invalid stripResponseHeaders token
      expect(
        SandboxRuntimeConfigSchema.safeParse({
          ...base,
          network: { ...base.network, stripResponseHeaders: ['Bad Header:'] },
        }).success,
      ).toBe(false)

      // Invalid ambiguousRequestTarget enum
      expect(
        SandboxRuntimeConfigSchema.safeParse({
          ...base,
          network: { ...base.network, ambiguousRequestTarget: 'ignore' },
        }).success,
      ).toBe(false)

      // Invalid tlsTerminate bounds
      expect(
        SandboxRuntimeConfigSchema.safeParse({
          ...base,
          network: { ...base.network, tlsTerminate: { maxTunnels: 0 } },
        }).success,
      ).toBe(false)
      expect(
        SandboxRuntimeConfigSchema.safeParse({
          ...base,
          network: {
            ...base.network,
            tlsTerminate: { handshakeTimeoutMs: 50 },
          },
        }).success,
      ).toBe(false)

      // Invalid mandatoryDenySearchDepth bounds
      expect(
        SandboxRuntimeConfigSchema.safeParse({
          ...base,
          mandatoryDenySearchDepth: -1,
        }).success,
      ).toBe(false)
      expect(
        SandboxRuntimeConfigSchema.safeParse({
          ...base,
          mandatoryDenySearchDepth: 11,
        }).success,
      ).toBe(false)

      // Strict unknown-key checks on git, awsPairs, sigv4
      expect(
        SandboxRuntimeConfigSchema.safeParse({
          ...base,
          git: { safeDirectories: [], unknownKey: true },
        }).success,
      ).toBe(false)
      expect(
        SandboxRuntimeConfigSchema.safeParse({
          ...base,
          credentials: {
            awsPairs: [
              {
                accessKeyIdVar: 'A',
                secretAccessKeyVar: 'B',
                extra: 'nope',
              },
            ],
          },
        }).success,
      ).toBe(false)
      expect(
        SandboxRuntimeConfigSchema.safeParse({
          ...base,
          credentials: { sigv4: { streaming: 'allow' } },
        }).success,
      ).toBe(false)

      // AwsPairConfigSchema enforces valid POSIX env var names
      expect(
        SandboxRuntimeConfigSchema.safeParse({
          ...base,
          credentials: {
            awsPairs: [
              {
                accessKeyIdVar: 'BAD=NAME',
                secretAccessKeyVar: 'AWS_SECRET_ACCESS_KEY',
              },
            ],
          },
        }).success,
      ).toBe(false)
    })

    test('validates telemetry configuration and enforces strict schema', () => {
      const base = {
        network: { allowedDomains: [], deniedDomains: [] },
        filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
      }

      expect(SandboxRuntimeConfigSchema.safeParse(base).success).toBe(true)
      expect(
        SandboxRuntimeConfigSchema.safeParse({ ...base, telemetry: {} })
          .success,
      ).toBe(true)
      expect(
        SandboxRuntimeConfigSchema.safeParse({
          ...base,
          telemetry: { filesystem: true },
        }).success,
      ).toBe(true)
      expect(
        SandboxRuntimeConfigSchema.safeParse({
          ...base,
          telemetry: { filesystem: false },
        }).success,
      ).toBe(true)

      expect(TelemetryConfigSchema.safeParse({}).success).toBe(true)
      expect(
        TelemetryConfigSchema.safeParse({ filesystem: true }).success,
      ).toBe(true)

      for (const badValue of ['false', 0, null]) {
        expect(
          SandboxRuntimeConfigSchema.safeParse({
            ...base,
            telemetry: { filesystem: badValue },
          }).success,
        ).toBe(false)
      }

      expect(
        SandboxRuntimeConfigSchema.safeParse({
          ...base,
          telemetry: { filesystem: true, network: false },
        }).success,
      ).toBe(false)
    })
  })
})
