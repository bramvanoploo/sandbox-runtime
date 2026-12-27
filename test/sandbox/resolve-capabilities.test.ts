import { describe, expect, test } from 'bun:test'
import * as fs from 'node:fs'
import * as net from 'node:net'
import * as os from 'node:os'
import * as path from 'node:path'
import {
  detectHostEnvironment,
  resolveCapabilities,
  type HostEnvironmentInfo,
} from '../../src/sandbox/resolve-capabilities.js'
import type { SandboxRuntimeConfig } from '../../src/sandbox/sandbox-config.js'
import { createSandboxManager } from '../../src/sandbox/sandbox-manager.js'
import { wrapCommandWithSandboxLinux } from '../../src/sandbox/linux-sandbox-utils.js'
import { wrapCommandWithSandboxMacOS } from '../../src/sandbox/macos-sandbox-utils.js'
import { isLinux } from '../helpers/platform.js'
import { spawnAsync } from '../helpers/spawn.js'

const baseConfig = (
  overrides: Partial<SandboxRuntimeConfig> = {},
): SandboxRuntimeConfig => ({
  network: {
    allowedDomains: ['api.openai.com:443'],
    deniedDomains: [],
    ...(overrides.network ?? {}),
  },
  filesystem: {
    denyRead: ['~/.ssh'],
    allowWrite: ['~/Projects'],
    denyWrite: ['.env'],
    ...(overrides.filesystem ?? {}),
  },
  ...(overrides.capabilities ? { capabilities: overrides.capabilities } : {}),
  ...(overrides.allowPty !== undefined ? { allowPty: overrides.allowPty } : {}),
})

const linuxXWaylandEnv: HostEnvironmentInfo = {
  platform: 'linux',
  linux: {
    displayServer: 'xwayland',
    waylandSocket: '/run/user/1000/wayland-0',
    x11Socket: '/tmp/.X11-unix/X0',
    x11SocketDir: '/tmp/.X11-unix',
    xauthorityPath: '/home/user/.Xauthority',
    audioDaemon: 'pipewire',
    pipewireSocket: '/run/user/1000/pipewire-0',
    pulseSocket: '/run/user/1000/pulse/native',
    pulseCookiePath: '/home/user/.config/pulse/cookie',
    dbusSessionSocket: '/run/user/1000/bus',
    hasDri: true,
    gpuDevices: ['/dev/dri', '/dev/kfd'],
    videoDevices: ['/dev/video0', '/dev/video1'],
    xdgRuntimeDir: '/run/user/1000',
    sshAuthSock: '/tmp/ssh-agent.sock',
    usernsRestricted: false,
  },
}

describe('resolveCapabilities', () => {
  test('returns cloned config unchanged when capabilities is unset or all false', () => {
    const filterFn = async () => ({ allow: true }) as const
    const cfg = baseConfig({
      network: {
        allowedDomains: ['example.com'],
        deniedDomains: [],
        filterRequest: filterFn,
      },
      capabilities: { display: false, audioPlayback: false },
    })
    const res = resolveCapabilities(cfg, linuxXWaylandEnv)
    expect(res.warnings).toEqual([])
    expect(res.envPassthrough).toEqual([])
    expect(res.config.network.allowAllUnixSockets).toBeUndefined()
    expect(res.config.network.filterRequest).toBe(filterFn)
    expect(res.config.filesystem.allowDevices).toBeUndefined()
  })

  test('Linux display: binds Wayland/X11 sockets, ro-binds Xauthority, adds GPU/DRI devices, and blocks sensitive sockets', () => {
    const res = resolveCapabilities(
      baseConfig({ capabilities: { display: true } }),
      linuxXWaylandEnv,
    )
    expect(res.warnings).toEqual([])
    expect(res.config.network.allowAllUnixSockets).toBe(true)
    expect(res.config.filesystem.allowRead).toContain(
      '/run/user/1000/wayland-0',
    )
    expect(res.config.filesystem.allowWrite).toContain(
      '/run/user/1000/wayland-0',
    )
    expect(res.config.filesystem.allowRead).toContain('/tmp/.X11-unix/X0')
    expect(res.config.filesystem.allowWrite).toContain('/tmp/.X11-unix/X0')
    // Xauthority must be read-only (never writable)
    expect(res.config.filesystem.allowRead).toContain('/home/user/.Xauthority')
    expect(res.config.filesystem.allowWrite).not.toContain(
      '/home/user/.Xauthority',
    )
    expect(res.config.filesystem.allowDevices).toEqual(['/dev/dri', '/dev/kfd'])
    expect(res.envPassthrough).toEqual(
      expect.arrayContaining(['WAYLAND_DISPLAY', 'DISPLAY', 'XAUTHORITY']),
    )

    // Sensitive sockets and non-capability $XDG_RUNTIME_DIR entries must be masked
    expect(res.config.filesystem.denyRead).toEqual(
      expect.arrayContaining([
        '/run/user/1000',
        '/var/run/docker.sock',
        '/run/docker.sock',
        '/run/dbus/system_bus_socket',
        '/tmp/ssh-agent.sock',
      ]),
    )
    expect(res.config.filesystem.denyRead).not.toContain('/tmp/.X11-unix')

    // Fallback when hasDri is true and gpuDevices is empty
    const driFallback = resolveCapabilities(
      baseConfig({ capabilities: { display: true } }),
      {
        ...linuxXWaylandEnv,
        linux: { ...linuxXWaylandEnv.linux!, gpuDevices: [], hasDri: true },
      },
    )
    expect(driFallback.config.filesystem.allowDevices).toEqual(['/dev/dri'])
  })

  test('Linux guardrail respects user-explicitly-allowed sensitive sockets', () => {
    const res = resolveCapabilities(
      baseConfig({
        filesystem: {
          denyRead: [],
          allowRead: ['/tmp/ssh-agent.sock'],
          allowWrite: [],
          denyWrite: [],
        },
        capabilities: { display: true },
      }),
      linuxXWaylandEnv,
    )
    expect(res.config.filesystem.denyRead).not.toContain('/tmp/ssh-agent.sock')
    expect(res.config.filesystem.denyRead).toEqual(
      expect.arrayContaining([
        '/run/user/1000',
        '/var/run/docker.sock',
        '/run/docker.sock',
        '/run/dbus/system_bus_socket',
      ]),
    )
  })

  test('Linux guardrail arms when the user set allowAllUnixSockets without a capability elevation', () => {
    const res = resolveCapabilities(
      baseConfig({
        network: {
          allowedDomains: [],
          deniedDomains: [],
          allowAllUnixSockets: true,
        },
        capabilities: { gpu: true },
      }),
      linuxXWaylandEnv,
    )
    expect(res.config.filesystem.denyRead).toEqual(
      expect.arrayContaining([
        '/var/run/docker.sock',
        '/run/docker.sock',
        '/run/dbus/system_bus_socket',
        '/run/user/1000/systemd',
        '/run/user/1000/bus',
        '/run/user/1000/keyring',
        '/run/user/1000/podman/podman.sock',
        '/run/user/1000/gnupg',
        '/tmp/ssh-agent.sock',
      ]),
    )
    expect(res.config.filesystem.denyRead).not.toContain('/run/user/1000')

    const noCaps = resolveCapabilities(
      baseConfig({
        network: {
          allowedDomains: [],
          deniedDomains: [],
          allowAllUnixSockets: true,
        },
      }),
      linuxXWaylandEnv,
    )
    expect(noCaps.config.filesystem.denyRead).toEqual(
      expect.arrayContaining([
        '/var/run/docker.sock',
        '/run/docker.sock',
        '/tmp/ssh-agent.sock',
      ]),
    )
    expect(noCaps.config.filesystem.allowRead).toBeUndefined()
    expect(noCaps.config.filesystem.allowDevices).toBeUndefined()

    const allFalseCaps = resolveCapabilities(
      baseConfig({
        network: {
          allowedDomains: [],
          deniedDomains: [],
          allowAllUnixSockets: true,
        },
        capabilities: { display: false, gpu: false },
      }),
      linuxXWaylandEnv,
    )
    expect(allFalseCaps.config.filesystem.denyRead).toContain(
      '/var/run/docker.sock',
    )
  })

  test.if(isLinux)(
    'Linux guardrail exempts symlinked/aliased sensitive sockets when explicitly allowed',
    () => {
      const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'srt-sock-alias-'))
      try {
        const realDir = path.join(tmp, 'run')
        const linkDir = path.join(tmp, 'var-run')
        fs.mkdirSync(realDir)
        fs.symlinkSync(realDir, linkDir)
        const realSsh = path.join(realDir, 'ssh-agent.sock')
        const linkSsh = path.join(linkDir, 'ssh-agent.sock')
        fs.writeFileSync(realSsh, '')

        // Allowing realSsh exempts linkSsh (and vice versa)
        const envWithLink: HostEnvironmentInfo = {
          ...linuxXWaylandEnv,
          linux: { ...linuxXWaylandEnv.linux!, sshAuthSock: linkSsh },
        }
        const allowRealRes = resolveCapabilities(
          baseConfig({
            filesystem: {
              denyRead: [],
              allowRead: [realSsh],
              allowWrite: [],
              denyWrite: [],
            },
            capabilities: { display: true },
          }),
          envWithLink,
        )
        expect(allowRealRes.config.filesystem.denyRead).not.toContain(linkSsh)

        // On Linux /var/run -> /run, allowing /run/docker.sock exempts /var/run/docker.sock too
        const allowRunDocker = resolveCapabilities(
          baseConfig({
            filesystem: {
              denyRead: [],
              allowRead: ['/run/docker.sock'],
              allowWrite: [],
              denyWrite: [],
            },
            capabilities: { display: true },
          }),
          linuxXWaylandEnv,
        )
        expect(allowRunDocker.config.filesystem.denyRead).not.toContain(
          '/run/docker.sock',
        )
        if (
          fs.existsSync('/var/run') &&
          fs.realpathSync('/var/run') === '/run'
        ) {
          expect(allowRunDocker.config.filesystem.denyRead).not.toContain(
            '/var/run/docker.sock',
          )
        }
      } finally {
        fs.rmSync(tmp, { recursive: true, force: true })
      }
    },
  )

  test('Linux audioPlayback without audioCapture emits non-separable warning; both together do not', () => {
    const playbackOnly = resolveCapabilities(
      baseConfig({ capabilities: { audioPlayback: true } }),
      linuxXWaylandEnv,
    )
    expect(playbackOnly.config.network.allowAllUnixSockets).toBe(true)
    expect(playbackOnly.config.filesystem.allowRead).toContain(
      '/run/user/1000/pipewire-0',
    )
    expect(playbackOnly.config.filesystem.allowRead).toContain(
      '/run/user/1000/pulse/native',
    )
    expect(playbackOnly.config.filesystem.allowRead).toContain(
      '/home/user/.config/pulse/cookie',
    )
    expect(playbackOnly.config.filesystem.allowWrite).not.toContain(
      '/home/user/.config/pulse/cookie',
    )
    expect(playbackOnly.warnings.map(w => w.code)).toContain(
      'linux-audio-capture-not-separable',
    )

    const both = resolveCapabilities(
      baseConfig({ capabilities: { audioPlayback: true, audioCapture: true } }),
      linuxXWaylandEnv,
    )
    expect(both.warnings).toEqual([])
  })

  test('Linux videoCapture and gpu add devices without elevating allowAllUnixSockets', () => {
    const res = resolveCapabilities(
      baseConfig({ capabilities: { videoCapture: true, gpu: true } }),
      linuxXWaylandEnv,
    )
    expect(res.warnings).toEqual([])
    expect(res.config.network.allowAllUnixSockets).toBeUndefined()
    expect(res.config.filesystem.allowDevices).toEqual([
      '/dev/dri',
      '/dev/kfd',
      '/dev/video0',
      '/dev/video1',
    ])
  })

  test('Linux desktopPortals binds session D-Bus socket and emits broad-ipc warning', () => {
    const res = resolveCapabilities(
      baseConfig({ capabilities: { desktopPortals: true } }),
      linuxXWaylandEnv,
    )
    expect(res.config.network.allowAllUnixSockets).toBe(true)
    expect(res.config.filesystem.allowRead).toContain('/run/user/1000/bus')
    expect(res.config.filesystem.allowWrite).toContain('/run/user/1000/bus')
    expect(res.warnings.map(w => w.code)).toContain('linux-dbus-broad-ipc')
  })

  test('Linux desktopPortals warns instead of silently no-oping without a session D-Bus socket', () => {
    const res = resolveCapabilities(
      baseConfig({ capabilities: { desktopPortals: true } }),
      {
        ...linuxXWaylandEnv,
        linux: { ...linuxXWaylandEnv.linux!, dbusSessionSocket: undefined },
      },
    )
    expect(res.warnings.map(w => w.code)).toContain('missing-dbus-session')
    expect(res.config.network.allowAllUnixSockets).toBeUndefined()
  })

  test('Linux emits missing-* warnings when host lacks requested display/audio/video/gpu', () => {
    const headlessEnv: HostEnvironmentInfo = {
      platform: 'linux',
      linux: {
        displayServer: 'none',
        audioDaemon: 'none',
        hasDri: false,
        gpuDevices: [],
        videoDevices: [],
      },
    }
    const res = resolveCapabilities(
      baseConfig({
        capabilities: {
          display: true,
          audioPlayback: true,
          videoCapture: true,
          gpu: true,
        },
      }),
      headlessEnv,
    )
    expect(res.warnings.map(w => w.code)).toEqual([
      'missing-display-server',
      'missing-gpu-devices',
      'missing-audio-daemon',
      'missing-video-devices',
    ])
    expect(res.config.network.allowAllUnixSockets).toBeUndefined()
  })

  test('macOS separates audioPlayback from audioCapture and sets video/gpu/pty rules', () => {
    const macEnv: HostEnvironmentInfo = { platform: 'macos' }

    const playbackOnly = resolveCapabilities(
      baseConfig({ capabilities: { audioPlayback: true } }),
      macEnv,
    )
    expect(playbackOnly.warnings).toEqual([])
    expect(playbackOnly.macosDevices.allowAudioCapture).toBe(false)
    expect(playbackOnly.config.network.allowMachLookup).toEqual(
      expect.arrayContaining([
        'com.apple.audio.coreaudiod',
        'com.apple.audio.audiohald',
      ]),
    )

    const captureOnly = resolveCapabilities(
      baseConfig({ capabilities: { audioCapture: true } }),
      macEnv,
    )
    expect(captureOnly.macosDevices.allowAudioCapture).toBe(true)
    expect(captureOnly.config.network.allowMachLookup).toEqual(
      expect.arrayContaining([
        'com.apple.audio.coreaudiod',
        'com.apple.audio.audiohald',
        'com.apple.tccd',
      ]),
    )

    const videoOnly = resolveCapabilities(
      baseConfig({ capabilities: { videoCapture: true } }),
      macEnv,
    )
    expect(videoOnly.macosDevices.allowVideoCapture).toBe(true)
    expect(videoOnly.config.network.allowMachLookup).toEqual(
      expect.arrayContaining(['com.apple.cmio.VDCAssistant', 'com.apple.tccd']),
    )

    const displayOnly = resolveCapabilities(
      baseConfig({ capabilities: { display: true } }),
      macEnv,
    )
    expect(displayOnly.config.network.allowMachLookup).toContain(
      'com.apple.windowserver.active',
    )
    expect(displayOnly.config.network.allowMachLookup).not.toContain(
      'com.apple.pasteboard.1',
    )

    const fullMac = resolveCapabilities(
      baseConfig({
        capabilities: {
          display: true,
          gpu: true,
          audioPlayback: true,
          audioCapture: true,
          videoCapture: true,
          clipboard: true,
          pty: true,
        },
      }),
      macEnv,
    )
    expect(fullMac.macosDevices).toEqual({
      allowAudioCapture: true,
      allowVideoCapture: true,
      allowGpu: true,
      allowAllMach: true,
    })
    expect(fullMac.config.allowPty).toBe(true)
    expect(fullMac.config.network.allowMachLookup).toEqual(
      expect.arrayContaining([
        'com.apple.windowserver.active',
        'com.apple.pasteboard.1',
        'com.apple.audio.coreaudiod',
        'com.apple.audio.audiohald',
        'com.apple.tccd',
        'com.apple.cmio.VDCAssistant',
      ]),
    )
  })

  test('WSL2 / WSLg binds /dev/dxg, /mnt/wslg sockets, symlink aliases, and blocks /run/WSL interop', () => {
    const wslgEnv: HostEnvironmentInfo = {
      platform: 'linux',
      linux: {
        wslVersion: '2',
        wslInterop: '/run/WSL/123_interop',
        displayServer: 'xwayland',
        waylandSocket: '/mnt/wslg/runtime-dir/wayland-0',
        waylandSocketAlias: '/run/user/1000/wayland-0',
        x11Socket: '/mnt/wslg/.X11-unix/X0',
        x11SocketAlias: '/tmp/.X11-unix/X0',
        audioDaemon: 'pulseaudio',
        pulseSocket: '/mnt/wslg/PulseServer',
        pulseSocketAlias: '/run/user/1000/pulse/native',
        hasDri: false,
        gpuDevices: ['/dev/dxg'],
        videoDevices: [],
      },
    }
    const res = resolveCapabilities(
      baseConfig({
        capabilities: {
          display: true,
          gpu: true,
          audioPlayback: true,
          audioCapture: true,
        },
      }),
      wslgEnv,
    )
    expect(res.warnings).toEqual([])
    expect(res.config.network.allowAllUnixSockets).toBe(true)
    expect(res.config.filesystem.allowDevices).toEqual(['/dev/dxg'])
    expect(res.config.filesystem.allowRead).toEqual(
      expect.arrayContaining([
        '/mnt/wslg/runtime-dir/wayland-0',
        '/run/user/1000/wayland-0',
        '/mnt/wslg/.X11-unix/X0',
        '/tmp/.X11-unix/X0',
        '/mnt/wslg/PulseServer',
        '/run/user/1000/pulse/native',
      ]),
    )
    expect(res.config.filesystem.allowWrite).toEqual(
      expect.arrayContaining([
        '/mnt/wslg/runtime-dir/wayland-0',
        '/mnt/wslg/.X11-unix/X0',
        '/mnt/wslg/PulseServer',
      ]),
    )
    expect(res.config.filesystem.denyRead).toEqual(
      expect.arrayContaining(['/run/WSL', '/run/WSL/123_interop']),
    )
  })

  test('Linux ALSA fallback, audioCapture-only warning, and missing D-Bus handling', () => {
    const alsaEnv: HostEnvironmentInfo = {
      platform: 'linux',
      linux: {
        displayServer: 'none',
        audioDaemon: 'alsa',
        hasDri: false,
        gpuDevices: [],
        videoDevices: [],
      },
    }
    const alsaRes = resolveCapabilities(
      baseConfig({ capabilities: { audioPlayback: true } }),
      alsaEnv,
    )
    expect(alsaRes.config.network.allowAllUnixSockets).toBeUndefined()
    expect(alsaRes.config.filesystem.allowDevices).toEqual(['/dev/snd'])
    expect(alsaRes.warnings).toEqual([])

    const captureOnlyRes = resolveCapabilities(
      baseConfig({ capabilities: { audioCapture: true } }),
      linuxXWaylandEnv,
    )
    expect(captureOnlyRes.warnings.map(w => w.code)).toContain(
      'linux-audio-capture-not-separable',
    )

    const noDbusRes = resolveCapabilities(
      baseConfig({ capabilities: { desktopPortals: true } }),
      alsaEnv,
    )
    expect(noDbusRes.warnings.map(w => w.code)).toEqual([
      'missing-dbus-session',
    ])
    expect(noDbusRes.config.network.allowAllUnixSockets).toBeUndefined()
  })

  test('macOS display + clipboard keeps audio/video capture disabled', () => {
    const res = resolveCapabilities(
      baseConfig({ capabilities: { display: true, clipboard: true } }),
      { platform: 'macos' },
    )
    expect(res.macosDevices).toEqual({
      allowAudioCapture: false,
      allowVideoCapture: false,
      allowGpu: true,
      allowAllMach: true,
    })
    expect(res.config.network.allowMachLookup).toContain(
      'com.apple.windowserver.active',
    )
    expect(res.config.network.allowMachLookup).toContain(
      'com.apple.pasteboard.1',
    )
  })

  test.if(isLinux)(
    'detectHostEnvironment resolves symlinked Wayland, Pulse, D-Bus, and Xauthority paths',
    () => {
      const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'srt-host-env-'))
      const realWayland = path.join(tmp, 'real-wayland-0')
      const linkWayland = path.join(tmp, 'wayland-link')
      const realPulse = path.join(tmp, 'real-pulse')
      const linkPulse = path.join(tmp, 'pulse-link')
      const realDbus = path.join(tmp, 'real-dbus')
      const linkDbus = path.join(tmp, 'dbus-link')
      const xauth = path.join(tmp, 'Xauthority')
      fs.writeFileSync(realWayland, '')
      fs.symlinkSync(realWayland, linkWayland)
      fs.writeFileSync(realPulse, '')
      fs.symlinkSync(realPulse, linkPulse)
      fs.writeFileSync(realDbus, '')
      fs.symlinkSync(realDbus, linkDbus)
      fs.writeFileSync(xauth, '')

      const keys = [
        'XDG_RUNTIME_DIR',
        'WAYLAND_DISPLAY',
        'PULSE_SERVER',
        'DBUS_SESSION_BUS_ADDRESS',
        'XAUTHORITY',
      ] as const
      const saved = Object.fromEntries(keys.map(k => [k, process.env[k]]))

      try {
        process.env.XDG_RUNTIME_DIR = tmp
        process.env.WAYLAND_DISPLAY = 'wayland-link'
        process.env.PULSE_SERVER = `unix:${linkPulse}`
        process.env.DBUS_SESSION_BUS_ADDRESS = `unix:path=${encodeURIComponent(linkDbus)}`
        process.env.XAUTHORITY = xauth

        const env = detectHostEnvironment()
        expect(env.platform).toBe('linux')
        expect(env.linux?.waylandSocket).toBe(fs.realpathSync(realWayland))
        expect(env.linux?.waylandSocketAlias).toBe(linkWayland)
        expect(env.linux?.pulseSocket).toBe(fs.realpathSync(realPulse))
        expect(env.linux?.pulseSocketAlias).toBe(linkPulse)
        expect(env.linux?.dbusSessionSocket).toBe(fs.realpathSync(realDbus))
        expect(env.linux?.xauthorityPath).toBe(xauth)

        // Bare absolute PULSE_SERVER path (without unix: prefix, common on WSLg)
        process.env.PULSE_SERVER = linkPulse
        const barePulseEnv = detectHostEnvironment()
        expect(barePulseEnv.linux?.pulseSocket).toBe(fs.realpathSync(realPulse))
        expect(barePulseEnv.linux?.pulseSocketAlias).toBe(linkPulse)
      } finally {
        for (const k of keys) {
          if (saved[k] === undefined) {
            delete process.env[k]
          } else {
            process.env[k] = saved[k]
          }
        }
        fs.rmSync(tmp, { recursive: true, force: true })
      }
    },
  )

  test.if(isLinux)(
    'SandboxManager wires capabilities, disabled-fs allowDevices, and checkDependencies overrideConfig',
    async () => {
      const mgr = createSandboxManager()
      expect(
        mgr.checkDependencies({
          ...baseConfig(),
          bwrapPath: '/nonexistent/srt-bwrap-test',
        }).errors[0],
      ).toContain('not executable')

      await mgr.initialize({
        network: { allowedDomains: [], deniedDomains: [] },
        filesystem: {
          denyRead: [],
          allowWrite: ['/tmp'],
          denyWrite: [],
          disabled: true,
          allowDevices: ['/dev/urandom'],
        },
      })
      try {
        const disabledFsWrapped = await mgr.wrapWithSandbox('echo hi')
        expect(disabledFsWrapped).toContain(
          '--dev-bind /dev/urandom /dev/urandom',
        )

        const perCallCapsWrapped = await mgr.wrapWithSandbox(
          'echo hi',
          undefined,
          {
            filesystem: {
              denyRead: [],
              allowWrite: ['/tmp'],
              denyWrite: [],
              allowDevices: ['/dev/zero'],
            },
            capabilities: { pty: true },
          },
        )
        expect(perCallCapsWrapped).toContain('--dev-bind /dev/zero /dev/zero')
        expect(perCallCapsWrapped).not.toContain('/dev/urandom')
      } finally {
        await mgr.reset()
      }

      // Per-call customConfig replaces session filesystem without leaking allowDevices or allowRead when capabilities are active
      const replaceMgr = createSandboxManager()
      await replaceMgr.initialize({
        network: { allowedDomains: [], deniedDomains: [] },
        filesystem: {
          denyRead: ['/tmp'],
          allowRead: ['/tmp/allowed-session'],
          allowWrite: ['/tmp'],
          denyWrite: [],
          allowDevices: ['/dev/urandom'],
        },
        capabilities: { pty: true },
      })
      try {
        const tightened = await replaceMgr.wrapWithSandbox('true', undefined, {
          filesystem: {
            denyRead: [],
            allowWrite: ['/tmp'],
            denyWrite: [],
          },
        })
        expect(tightened).not.toContain('/dev/urandom')
        expect(tightened).not.toContain('/tmp/allowed-session')
      } finally {
        await replaceMgr.reset()
      }

      // Direct allowAllUnixSockets: true without capabilities still runs guardrail
      const directUnixMgr = createSandboxManager()
      await directUnixMgr.initialize({
        network: {
          allowedDomains: [],
          deniedDomains: [],
          allowAllUnixSockets: true,
        },
        filesystem: {
          denyRead: [],
          allowWrite: ['/tmp'],
          denyWrite: [],
        },
      })
      try {
        const tmpSsh = fs.mkdtempSync(path.join(os.tmpdir(), 'srt-guardrail-'))
        const sshSock = path.join(tmpSsh, 'agent.sock')
        fs.writeFileSync(sshSock, '')
        const prevSsh = process.env.SSH_AUTH_SOCK
        process.env.SSH_AUTH_SOCK = sshSock
        try {
          const wrapped = await directUnixMgr.wrapWithSandbox('true')
          expect(wrapped).toContain(sshSock)
        } finally {
          if (prevSsh === undefined) delete process.env.SSH_AUTH_SOCK
          else process.env.SSH_AUTH_SOCK = prevSsh
          fs.rmSync(tmpSsh, { recursive: true, force: true })
        }
      } finally {
        await directUnixMgr.reset()
      }
    },
  )

  test.if(isLinux)(
    'Linux violation monitor does not emit false violations when opening allowed /dev devices O_RDWR',
    async () => {
      const mgr = createSandboxManager()
      await mgr.initialize(
        {
          network: { allowedDomains: [], deniedDomains: [] },
          filesystem: {
            denyRead: [],
            allowWrite: ['/tmp'],
            denyWrite: [],
            allowDevices: ['/dev/zero'],
          },
        },
        undefined,
        true,
      )
      try {
        const wrapped = await mgr.wrapWithSandbox(
          `node -e "const fs = require('fs'); fs.closeSync(fs.openSync('/dev/zero', 'r+'))"`,
        )
        const res = await spawnAsync(wrapped, {
          shell: true,
          encoding: 'utf8',
          timeout: 10_000,
        })
        expect(res.status).toBe(0)
        const fsViolations = mgr
          .getSandboxViolationStore()
          .getViolations()
          .filter(v => v.kind === 'filesystem' && v.path === '/dev/zero')
        expect(fsViolations).toEqual([])
      } finally {
        await mgr.reset()
      }
    },
  )

  test.if(isLinux)(
    'telemetry.filesystem: false suppresses file events while the default emits them',
    async () => {
      const filesystem = { denyRead: [], allowWrite: ['/tmp'], denyWrite: [] }
      // /dev/zero is not a default-allowed write path, so an O_RDWR open is a
      // filesystem violation when the observer is wired.
      const writeCmd = `node -e "const f=require('fs'); f.closeSync(f.openSync('/dev/zero','r+'))"`

      const on = createSandboxManager()
      await on.initialize(
        { network: { allowedDomains: [], deniedDomains: [] }, filesystem },
        undefined,
        true,
      )
      try {
        const res = await spawnAsync(await on.wrapWithSandbox(writeCmd), {
          shell: true,
          encoding: 'utf8',
          timeout: 10_000,
        })
        expect(res.status).toBe(0)
        const onFs = on
          .getSandboxViolationStore()
          .getViolations()
          .filter(v => v.kind === 'filesystem')
        expect(onFs.length).toBeGreaterThan(0)
      } finally {
        await on.reset()
      }

      const off = createSandboxManager()
      await off.initialize(
        {
          network: { allowedDomains: [], deniedDomains: [] },
          filesystem,
          telemetry: { filesystem: false },
        },
        undefined,
        true,
      )
      try {
        const res = await spawnAsync(await off.wrapWithSandbox(writeCmd), {
          shell: true,
          encoding: 'utf8',
          timeout: 10_000,
        })
        expect(res.status).toBe(0)
        const offFs = off
          .getSandboxViolationStore()
          .getViolations()
          .filter(v => v.kind === 'filesystem')
        expect(offFs).toEqual([])
      } finally {
        await off.reset()
      }
    },
  )

  test.if(isLinux)(
    'bwrap allows AF_UNIX connect over a WSLg-style symlinked socket path under denyRead',
    async () => {
      const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'srt-wslg-sim-'))
      const targetDir = path.join(tmp, 'mnt-wslg')
      const linkDir = path.join(tmp, 'x11-unix')
      fs.mkdirSync(targetDir)
      const targetSock = path.join(targetDir, 'X0')
      const linkSock = path.join(linkDir, 'X0')
      fs.symlinkSync(targetDir, linkDir)

      const srv = net.createServer(c => c.end('WSLG_SOCK_OK'))
      await new Promise<void>(resolve =>
        srv.listen(targetSock, () => resolve()),
      )
      try {
        const wrapped = await wrapCommandWithSandboxLinux({
          command: `node -e 'const net=require("node:net");const c=net.connect(process.argv[1]);c.on("data",d=>{process.stdout.write(d);c.end()});c.on("error",e=>{console.error(e);process.exit(1)})' ${JSON.stringify(linkSock)}`,
          needsNetworkRestriction: false,
          readConfig: {
            denyOnly: [tmp],
            allowWithinDeny: [targetSock, linkSock],
          },
          writeConfig: { allowOnly: [], denyWithinAllow: [] },
          allowAllUnixSockets: true,
        })
        const res = await spawnAsync(wrapped, {
          shell: true,
          encoding: 'utf8',
          timeout: 10_000,
        })
        expect(res.status).toBe(0)
        expect(res.stdout).toBe('WSLG_SOCK_OK')
      } finally {
        await new Promise<void>(resolve => srv.close(() => resolve()))
        fs.rmSync(tmp, { recursive: true, force: true })
      }
    },
  )

  test('Linux audioPlayback masks $XDG_RUNTIME_DIR, X11 socket dir, and system bus while allowing PipeWire/Pulse', () => {
    const res = resolveCapabilities(
      baseConfig({ capabilities: { audioPlayback: true } }),
      linuxXWaylandEnv,
    )
    expect(res.config.filesystem.allowRead).toEqual(
      expect.arrayContaining([
        '/run/user/1000/pipewire-0',
        '/run/user/1000/pulse/native',
      ]),
    )
    expect(res.config.filesystem.allowWrite).toEqual(
      expect.arrayContaining([
        '/run/user/1000/pipewire-0',
        '/run/user/1000/pulse/native',
      ]),
    )
    expect(res.config.filesystem.denyRead).toEqual(
      expect.arrayContaining([
        '/run/user/1000',
        '/tmp/.X11-unix',
        '/run/dbus/system_bus_socket',
        '/var/run/docker.sock',
        '/run/docker.sock',
        '/tmp/ssh-agent.sock',
      ]),
    )
  })

  test('Linux explicit allowRead on $XDG_RUNTIME_DIR disables whole-dir mask and denies high-risk subpaths instead', () => {
    const res = resolveCapabilities(
      baseConfig({
        capabilities: { display: true },
        filesystem: {
          denyRead: [],
          allowRead: ['/run/user/1000'],
          allowWrite: [],
          denyWrite: [],
        },
      }),
      linuxXWaylandEnv,
    )
    expect(res.config.filesystem.denyRead).not.toContain('/run/user/1000')
    expect(res.config.filesystem.denyRead).toEqual(
      expect.arrayContaining([
        '/run/user/1000/systemd',
        '/run/user/1000/bus',
        '/run/user/1000/keyring',
        '/run/user/1000/gnupg',
        '/run/user/1000/podman/podman.sock',
        '/run/dbus/system_bus_socket',
      ]),
    )
  })

  test.if(isLinux)(
    'bwrap with capability display: true allows Wayland socket while hiding systemd, dbus, and PipeWire in XDG_RUNTIME_DIR',
    async () => {
      const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'srt-xdg-iso-'))
      const xdg = path.join(tmp, 'xdg')
      const systemdDir = path.join(xdg, 'systemd')
      fs.mkdirSync(systemdDir, { recursive: true })

      const waylandSock = path.join(xdg, 'wayland-0')
      const systemdSock = path.join(systemdDir, 'private')
      const busSock = path.join(xdg, 'bus')
      const pipewireSock = path.join(xdg, 'pipewire-0')

      const waylandSrv = net.createServer(c => c.end('WAYLAND_OK'))
      const systemdSrv = net.createServer(c => c.end('SYSTEMD_OK'))
      const busSrv = net.createServer(c => c.end('BUS_OK'))
      const pipewireSrv = net.createServer(c => c.end('PIPEWIRE_OK'))

      await Promise.all([
        new Promise<void>(r => waylandSrv.listen(waylandSock, () => r())),
        new Promise<void>(r => systemdSrv.listen(systemdSock, () => r())),
        new Promise<void>(r => busSrv.listen(busSock, () => r())),
        new Promise<void>(r => pipewireSrv.listen(pipewireSock, () => r())),
      ])

      try {
        const env: HostEnvironmentInfo = {
          platform: 'linux',
          linux: {
            displayServer: 'wayland',
            waylandSocket: waylandSock,
            audioDaemon: 'pipewire',
            pipewireSocket: pipewireSock,
            dbusSessionSocket: busSock,
            hasDri: false,
            gpuDevices: [],
            videoDevices: [],
            xdgRuntimeDir: xdg,
            usernsRestricted: false,
          },
        }
        const resolved = resolveCapabilities(
          baseConfig({
            capabilities: { display: true },
            filesystem: {
              denyRead: [],
              allowWrite: [],
              denyWrite: [],
            },
          }),
          env,
        )

        const script =
          'const net=require("node:net");Promise.all(process.argv.slice(1).map(p=>new Promise(res=>{const c=net.connect(p);let d="";c.on("data",b=>d+=b);c.on("end",()=>res({p,ok:true,d}));c.on("error",e=>res({p,ok:false,code:e.code}))}))).then(r=>console.log(JSON.stringify(r)))'
        const wrapped = await wrapCommandWithSandboxLinux({
          command: `node -e '${script}' ${JSON.stringify(waylandSock)} ${JSON.stringify(systemdSock)} ${JSON.stringify(busSock)} ${JSON.stringify(pipewireSock)}`,
          needsNetworkRestriction: false,
          readConfig: {
            denyOnly: resolved.config.filesystem.denyRead,
            allowWithinDeny: resolved.config.filesystem.allowRead ?? [],
          },
          writeConfig: {
            allowOnly: resolved.config.filesystem.allowWrite,
            denyWithinAllow: resolved.config.filesystem.denyWrite,
          },
          allowAllUnixSockets: resolved.config.network.allowAllUnixSockets,
        })
        const res = await spawnAsync(wrapped, {
          shell: true,
          encoding: 'utf8',
          timeout: 10_000,
        })
        expect(res.status).toBe(0)
        const results = JSON.parse(res.stdout.trim()) as Array<{
          p: string
          ok: boolean
          d?: string
          code?: string
        }>
        expect(results).toEqual([
          { p: waylandSock, ok: true, d: 'WAYLAND_OK' },
          { p: systemdSock, ok: false, code: 'ENOENT' },
          { p: busSock, ok: false, code: 'ENOENT' },
          { p: pipewireSock, ok: false, code: 'ENOENT' },
        ])
      } finally {
        await Promise.all([
          new Promise<void>(r => waylandSrv.close(() => r())),
          new Promise<void>(r => systemdSrv.close(() => r())),
          new Promise<void>(r => busSrv.close(() => r())),
          new Promise<void>(r => pipewireSrv.close(() => r())),
        ])
        fs.rmSync(tmp, { recursive: true, force: true })
      }
    },
  )
})

describe('macOS Seatbelt device directives', () => {
  test('emits device-microphone, device-camera, and IOKit GPU rules only when enabled', () => {
    const baseWrapped = wrapCommandWithSandboxMacOS({
      command: 'echo hi',
      needsNetworkRestriction: true,
      readConfig: { denyOnly: [] },
      writeConfig: { allowOnly: [], denyWithinAllow: [] },
    })
    expect(baseWrapped).not.toContain('device-microphone')
    expect(baseWrapped).not.toContain('device-camera')
    expect(baseWrapped).not.toContain('AGXDeviceUserClient')

    const enabledWrapped = wrapCommandWithSandboxMacOS({
      command: 'echo hi',
      needsNetworkRestriction: true,
      readConfig: { denyOnly: [] },
      writeConfig: { allowOnly: [], denyWithinAllow: [] },
      allowAudioCapture: true,
      allowVideoCapture: true,
      allowGpu: true,
    })
    expect(enabledWrapped).toContain('(allow device-microphone)')
    expect(enabledWrapped).toContain('(allow device-camera)')
    expect(enabledWrapped).toContain('(allow iokit-open)')
  })
})
