import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import { getPlatform, getWslVersion, type Platform } from '../utils/platform.js'
import type { SandboxRuntimeConfig } from './sandbox-config.js'
import {
  containsGlobChars,
  expandGlobPattern,
  expandTilde,
} from './sandbox-utils.js'
import type { FilesystemPathEntry } from './path-entries.js'

export interface LinuxHostEnvironment {
  displayServer: 'wayland' | 'x11' | 'xwayland' | 'none'
  waylandSocket?: string
  waylandSocketAlias?: string
  x11Socket?: string
  x11SocketAlias?: string
  x11SocketDir?: string
  xauthorityPath?: string
  audioDaemon: 'pipewire' | 'pulseaudio' | 'alsa' | 'none'
  pipewireSocket?: string
  pulseSocket?: string
  pulseSocketAlias?: string
  pulseCookiePath?: string
  dbusSessionSocket?: string
  hasDri: boolean
  gpuDevices: string[]
  videoDevices: string[]
  xdgRuntimeDir?: string
  sshAuthSock?: string
  usernsRestricted?: boolean
  wslVersion?: string
  wslInterop?: string
}

export interface HostEnvironmentInfo {
  platform: Platform
  linux?: LinuxHostEnvironment
}

export type CapabilityWarningCode =
  | 'linux-audio-capture-not-separable'
  | 'linux-dbus-broad-ipc'
  | 'missing-display-server'
  | 'missing-audio-daemon'
  | 'missing-video-devices'
  | 'missing-gpu-devices'
  | 'missing-dbus-session'

export interface CapabilityResolutionWarning {
  code: CapabilityWarningCode
  message: string
}

export interface MacOSDeviceFlags {
  allowAudioCapture: boolean
  allowVideoCapture: boolean
  allowGpu: boolean
  /** GUI app (display): grant all Mach ops — services vary by OS/hardware. */
  allowAllMach: boolean
}

export interface ResolvedCapabilities {
  config: SandboxRuntimeConfig
  warnings: CapabilityResolutionWarning[]
  envPassthrough: string[]
  macosDevices: MacOSDeviceFlags
}

function addUnique<T>(arr: T[], value: T): void {
  if (!arr.includes(value)) {
    arr.push(value)
  }
}

/**
 * Append a concrete host-discovered filesystem path, wrapping it as
 * `{ path, literal: true }` when it contains glob metacharacters so Linux
 * glob stripping/expansion and macOS regex compilation never misinterpret it.
 */
function addUniquePath(arr: FilesystemPathEntry[], value: string): void {
  const entry: FilesystemPathEntry = containsGlobChars(value)
    ? { path: value, literal: true }
    : value
  const alreadyPresent = arr.some(existing =>
    typeof existing === 'string'
      ? existing === value && typeof entry === 'string'
      : existing.path === value && typeof entry !== 'string',
  )
  if (!alreadyPresent) {
    arr.push(entry)
  }
}

function cloneConfigPreservingFns(
  cfg: SandboxRuntimeConfig,
): SandboxRuntimeConfig {
  const { filterRequest, ...restNetwork } = cfg.network
  const cloned: SandboxRuntimeConfig = structuredClone({
    ...cfg,
    network: restNetwork,
  })
  cloned.network.filterRequest = filterRequest
  return cloned
}

function resolveExistingPath(
  candidate: string | undefined,
): string | undefined {
  if (!candidate || !fs.existsSync(candidate)) return undefined
  try {
    return fs.realpathSync(candidate)
  } catch {
    return candidate
  }
}

function resolveWithParentRealpath(candidate: string): string | undefined {
  const direct = resolveExistingPath(candidate)
  if (direct) return direct
  const parentReal = resolveExistingPath(path.dirname(candidate))
  return parentReal
    ? path.join(parentReal, path.basename(candidate))
    : undefined
}

function parseDbusUnixSocket(address: string | undefined): string | undefined {
  if (!address) return undefined
  for (const entry of address.split(';')) {
    const trimmed = entry.trim()
    if (!trimmed.startsWith('unix:')) continue
    const params = trimmed.slice(5).split(',')
    for (const param of params) {
      const eqIdx = param.indexOf('=')
      if (eqIdx === -1) continue
      const key = param.slice(0, eqIdx)
      const val = param.slice(eqIdx + 1)
      if (key === 'path' && val) {
        try {
          const decoded = decodeURIComponent(val)
          const resolved = resolveExistingPath(decoded)
          if (resolved) return resolved
        } catch {
          const resolved = resolveExistingPath(val)
          if (resolved) return resolved
        }
      }
    }
  }
  return undefined
}

function detectPulseSocket(xdgRuntimeDir?: string): {
  socket?: string
  alias?: string
} {
  const resolveCandidate = (
    candidate: string,
  ): { socket?: string; alias?: string } | undefined => {
    const resolved = resolveExistingPath(candidate)
    if (!resolved) return undefined
    return resolved !== candidate
      ? { socket: resolved, alias: candidate }
      : { socket: resolved }
  }

  const pulseServer = process.env.PULSE_SERVER
  if (pulseServer) {
    const candidate = pulseServer.startsWith('unix:')
      ? pulseServer.slice(5)
      : pulseServer.startsWith('/')
        ? pulseServer
        : undefined
    if (candidate) {
      const hit = resolveCandidate(candidate)
      if (hit) return hit
    }
  }
  if (xdgRuntimeDir) {
    const hit = resolveCandidate(path.join(xdgRuntimeDir, 'pulse', 'native'))
    if (hit) return hit
  }
  return {}
}

function readUsernsRestricted(): boolean | undefined {
  try {
    const content = fs.readFileSync(
      '/proc/sys/kernel/apparmor_restrict_unprivileged_userns',
      'utf8',
    )
    return content.trim() === '1'
  } catch {
    return undefined
  }
}

/**
 * Inspect the active host environment (display server, audio daemon, desktop
 * sockets, GPU/video devices, and Ubuntu AppArmor userns state on Linux).
 */
// Environment variables that affect detection. The cache key is a snapshot
// of exactly these, so changing any of them forces a fresh probe.
const HOST_ENV_VARS = [
  'HOME',
  'XDG_RUNTIME_DIR',
  'WAYLAND_DISPLAY',
  'PULSE_SERVER',
  'DBUS_SESSION_BUS_ADDRESS',
  'WSL_INTEROP',
  'SSH_AUTH_SOCK',
  'DISPLAY',
  'XAUTHORITY',
  'XDG_SESSION_TYPE',
] as const

function hostEnvSnapshot(): Record<string, string | undefined> {
  const snapshot: Record<string, string | undefined> = {}
  for (const name of HOST_ENV_VARS) snapshot[name] = process.env[name]
  return snapshot
}

// Cache keyed on the environment inputs that affect detection, so repeated
// manager initializations don't re-probe the filesystem while tests (and
// callers) that change those variables still get a fresh probe. Note this
// only accounts for environment inputs: filesystem state (sockets, devices)
// is not part of the key, so a probe can go stale if the host environment
// changes underneath an unchanged environment.
let hostEnvCache: { key: string; info: HostEnvironmentInfo } | undefined

export function detectHostEnvironment(): HostEnvironmentInfo {
  const platform = getPlatform()
  if (platform !== 'linux') {
    return { platform }
  }
  const cacheKey = JSON.stringify(hostEnvSnapshot())
  if (hostEnvCache?.key === cacheKey) {
    return hostEnvCache.info
  }
  const info = detectHostEnvironmentUncached()
  hostEnvCache = { key: cacheKey, info }
  return info
}

function detectHostEnvironmentUncached(): HostEnvironmentInfo {
  // Only called from detectHostEnvironment, which has already established
  // the platform is linux.
  const platform = getPlatform()

  const home = process.env.HOME || os.homedir()
  const xdgRuntimeDir = process.env.XDG_RUNTIME_DIR || undefined
  const wslVersion = getWslVersion()

  const waylandDisplay = process.env.WAYLAND_DISPLAY
  let waylandSocket: string | undefined
  let waylandSocketAlias: string | undefined
  if (waylandDisplay) {
    const candidate = path.isAbsolute(waylandDisplay)
      ? waylandDisplay
      : xdgRuntimeDir
        ? path.join(xdgRuntimeDir, waylandDisplay)
        : undefined
    waylandSocket = resolveExistingPath(candidate)
    if (waylandSocket && candidate && waylandSocket !== candidate) {
      waylandSocketAlias = candidate
    }
    if (!waylandSocket && wslVersion && !path.isAbsolute(waylandDisplay)) {
      waylandSocket = resolveExistingPath(
        path.join('/mnt/wslg/runtime-dir', waylandDisplay),
      )
    }
  }

  const displayEnv = process.env.DISPLAY
  let x11Socket: string | undefined
  let x11SocketAlias: string | undefined
  if (displayEnv) {
    const m = /^:(\d+)(?:\.\d+)?$/.exec(displayEnv.trim())
    if (m) {
      const x11Candidate = `/tmp/.X11-unix/X${m[1]}`
      x11Socket = resolveExistingPath(x11Candidate)
      if (x11Socket && x11Socket !== x11Candidate) {
        x11SocketAlias = x11Candidate
      }
      if (!x11Socket && wslVersion) {
        x11Socket = resolveExistingPath(`/mnt/wslg/.X11-unix/X${m[1]}`)
      }
    }
  }
  const x11SocketDir = resolveExistingPath('/tmp/.X11-unix')

  const displayServer: LinuxHostEnvironment['displayServer'] =
    waylandSocket && x11Socket
      ? 'xwayland'
      : waylandSocket
        ? 'wayland'
        : x11Socket
          ? 'x11'
          : 'none'

  const xauthCandidate =
    process.env.XAUTHORITY || path.join(home, '.Xauthority')
  const xauthorityPath = fs.existsSync(xauthCandidate)
    ? xauthCandidate
    : undefined

  const pipewireSocket = resolveExistingPath(
    xdgRuntimeDir ? path.join(xdgRuntimeDir, 'pipewire-0') : undefined,
  )
  const pulse = detectPulseSocket(xdgRuntimeDir)
  let pulseSocket = pulse.socket
  let pulseSocketAlias = pulse.alias
  if (!pulseSocket && wslVersion) {
    pulseSocket = resolveExistingPath('/mnt/wslg/PulseServer')
    pulseSocketAlias = undefined
  }

  const audioDaemon: LinuxHostEnvironment['audioDaemon'] = pipewireSocket
    ? 'pipewire'
    : pulseSocket
      ? 'pulseaudio'
      : fs.existsSync('/dev/snd')
        ? 'alsa'
        : 'none'

  const pulseCookieCandidate = path.join(home, '.config', 'pulse', 'cookie')
  const pulseCookiePath = fs.existsSync(pulseCookieCandidate)
    ? pulseCookieCandidate
    : undefined

  let dbusSessionSocket = parseDbusUnixSocket(
    process.env.DBUS_SESSION_BUS_ADDRESS,
  )
  if (!dbusSessionSocket && xdgRuntimeDir) {
    dbusSessionSocket = resolveExistingPath(path.join(xdgRuntimeDir, 'bus'))
  }

  const hasDri = fs.existsSync('/dev/dri')
  const gpuDevices: string[] = []
  for (const dev of ['/dev/dri', '/dev/kfd', '/dev/dxg']) {
    if (fs.existsSync(dev)) addUnique(gpuDevices, dev)
  }
  for (const dev of expandGlobPattern('/dev/nvidia*').sort()) {
    addUnique(gpuDevices, dev)
  }

  const videoDevices = expandGlobPattern('/dev/video*').sort()
  const sshAuthSock = process.env.SSH_AUTH_SOCK || undefined
  const usernsRestricted = readUsernsRestricted()
  const wslInterop = process.env.WSL_INTEROP || undefined

  return {
    platform,
    linux: {
      displayServer,
      waylandSocket,
      ...(waylandSocketAlias ? { waylandSocketAlias } : {}),
      x11Socket,
      ...(x11SocketAlias ? { x11SocketAlias } : {}),
      x11SocketDir,
      xauthorityPath,
      audioDaemon,
      pipewireSocket,
      pulseSocket,
      ...(pulseSocketAlias ? { pulseSocketAlias } : {}),
      pulseCookiePath,
      dbusSessionSocket,
      hasDri,
      gpuDevices,
      videoDevices,
      xdgRuntimeDir,
      sshAuthSock,
      usernsRestricted,
      ...(wslVersion ? { wslVersion } : {}),
      ...(wslInterop ? { wslInterop } : {}),
    },
  }
}

const MACOS_DISPLAY_MACH_SERVICES = [
  'com.apple.windowserver.active',
  'com.apple.CARenderServer',
  'com.apple.dock.server',
  'com.apple.tccd',
  'com.apple.coreservices.appleevents',
  'com.apple.CoreDisplay.master',
  'com.apple.iohideventsystem',
] as const

// Metal shader compilation + GPU services. Every Metal app on macOS talks to
// these; without them shader compilation fails (XPC_ERROR_CONNECTION_INVALID)
// and GPU-accelerated apps exit. Generic — not vendor/app specific.
const MACOS_GPU_MACH_SERVICES = [
  'com.apple.MTLCompilerService',
  'com.apple.hiservices-xpcservice',
] as const

const MACOS_AUDIO_PLAYBACK_MACH_SERVICES = [
  'com.apple.audio.coreaudiod',
  'com.apple.audio.audiohald',
  'com.apple.audio.AudioComponentRegistrar',
  'com.apple.audio.systemsoundserver',
] as const

const MACOS_AUDIO_CAPTURE_MACH_SERVICES = [
  'com.apple.audio.coreaudiod',
  'com.apple.audio.audiohald',
  'com.apple.audio.AudioComponentRegistrar',
  'com.apple.tccd',
] as const

const MACOS_VIDEO_CAPTURE_MACH_SERVICES = [
  'com.apple.cmio.registerassistantservice',
  'com.apple.cmio.VDCAssistant',
  'com.apple.cmio.AVCAssistant',
  'com.apple.tccd',
] as const

/**
 * Resolve high-level `capabilities` into concrete `SandboxRuntimeConfig` rules
 * for the active (or supplied) host environment, returning warnings for any
 * missing host facilities or Linux platform caveats.
 */
export function resolveCapabilities(
  runtimeConfig: SandboxRuntimeConfig,
  env?: HostEnvironmentInfo,
): ResolvedCapabilities {
  const config = cloneConfigPreservingFns(runtimeConfig)
  const warnings: CapabilityResolutionWarning[] = []
  const envPassthrough: string[] = []
  const macosDevices: MacOSDeviceFlags = {
    allowAudioCapture: false,
    allowVideoCapture: false,
    allowGpu: false,
    allowAllMach: false,
  }

  const caps = config.capabilities
  const hasActiveCaps = Boolean(caps && Object.values(caps).some(Boolean))
  const needsDirectUnixGuardrail = Boolean(config.network.allowAllUnixSockets)
  if (!hasActiveCaps && !needsDirectUnixGuardrail) {
    return { config, warnings, envPassthrough, macosDevices }
  }

  const hostEnv = env ?? detectHostEnvironment()

  if (hostEnv.platform === 'linux') {
    const linux = hostEnv.linux
    if (!linux) {
      return { config, warnings, envPassthrough, macosDevices }
    }

    const addAllowRead = (value: string) =>
      addUniquePath((config.filesystem.allowRead ??= []), value)
    const addAllowWrite = (value: string) =>
      addUniquePath(config.filesystem.allowWrite, value)
    const addDenyRead = (value: string) =>
      addUniquePath(config.filesystem.denyRead, value)
    const addAllowDevice = (value: string) =>
      addUnique((config.filesystem.allowDevices ??= []), value)

    const userExplicitAllows = new Set<string>()
    for (const rawEntry of [
      ...(runtimeConfig.filesystem.allowRead ?? []),
      ...runtimeConfig.filesystem.allowWrite,
      ...(runtimeConfig.network.allowUnixSockets ?? []),
    ]) {
      const rawAllow = typeof rawEntry === 'string' ? rawEntry : rawEntry.path
      userExplicitAllows.add(rawAllow)
      const expanded = expandTilde(rawAllow).replace(/\/+$/, '') || '/'
      userExplicitAllows.add(expanded)
      const resolved = resolveWithParentRealpath(expanded)
      if (resolved) userExplicitAllows.add(resolved)
    }

    const isExplicitlyAllowed = (target: string): boolean => {
      const normalized = target.replace(/\/+$/, '') || '/'
      const resolved = resolveWithParentRealpath(normalized)
      return (
        userExplicitAllows.has(target) ||
        userExplicitAllows.has(normalized) ||
        (resolved !== undefined && userExplicitAllows.has(resolved))
      )
    }

    let capElevatedUnixSockets = false
    const elevateUnixSockets = () => {
      capElevatedUnixSockets = true
      config.network.allowAllUnixSockets = true
    }

    if (caps?.display) {
      if (linux.displayServer === 'none') {
        warnings.push({
          code: 'missing-display-server',
          message:
            'capabilities.display is enabled, but no active Wayland or X11 display socket was detected.',
        })
      } else {
        elevateUnixSockets()
        if (linux.waylandSocket) {
          addAllowRead(linux.waylandSocket)
          addAllowWrite(linux.waylandSocket)
          if (linux.waylandSocketAlias) {
            addAllowRead(linux.waylandSocketAlias)
          }
          addUnique(envPassthrough, 'WAYLAND_DISPLAY')
          addUnique(envPassthrough, 'XDG_RUNTIME_DIR')
          addUnique(envPassthrough, 'XDG_SESSION_TYPE')
        }
        if (linux.x11Socket) {
          addAllowRead(linux.x11Socket)
          addAllowWrite(linux.x11Socket)
          if (linux.x11SocketAlias) {
            addAllowRead(linux.x11SocketAlias)
          }
          addUnique(envPassthrough, 'DISPLAY')
        }
        if (linux.xauthorityPath) {
          addAllowRead(linux.xauthorityPath)
          addUnique(envPassthrough, 'XAUTHORITY')
        }
        if (linux.gpuDevices.length > 0) {
          for (const dev of linux.gpuDevices) {
            addAllowDevice(dev)
          }
        } else if (linux.hasDri) {
          addAllowDevice('/dev/dri')
        }
      }
    }

    if (caps?.gpu) {
      if (linux.gpuDevices.length > 0) {
        for (const dev of linux.gpuDevices) {
          addAllowDevice(dev)
        }
      } else {
        warnings.push({
          code: 'missing-gpu-devices',
          message:
            'capabilities.gpu is enabled, but no GPU device nodes (/dev/dri, /dev/kfd, /dev/nvidia*) were found.',
        })
      }
    }

    if (caps?.audioPlayback || caps?.audioCapture) {
      if (linux.audioDaemon === 'none') {
        warnings.push({
          code: 'missing-audio-daemon',
          message:
            'Audio capability is enabled, but no PipeWire, PulseAudio, or ALSA (/dev/snd) device was detected.',
        })
      } else if (linux.audioDaemon === 'alsa') {
        addAllowDevice('/dev/snd')
      } else {
        elevateUnixSockets()
        if (linux.pulseSocket) {
          addAllowRead(linux.pulseSocket)
          addAllowWrite(linux.pulseSocket)
          if (linux.pulseSocketAlias) {
            addAllowRead(linux.pulseSocketAlias)
          }
        }
        if (linux.pipewireSocket) {
          addAllowRead(linux.pipewireSocket)
          addAllowWrite(linux.pipewireSocket)
        }
        if (linux.pulseCookiePath) {
          addAllowRead(linux.pulseCookiePath)
        }
        addUnique(envPassthrough, 'XDG_RUNTIME_DIR')
        addUnique(envPassthrough, 'PULSE_SERVER')

        if (Boolean(caps?.audioPlayback) !== Boolean(caps?.audioCapture)) {
          warnings.push({
            code: 'linux-audio-capture-not-separable',
            message:
              'On Linux, PipeWire/PulseAudio exposes playback and capture over the same Unix socket; enabling either grants access to both unless restricted by portal/daemon permissions.',
          })
        }
      }
    }

    if (caps?.videoCapture) {
      if (linux.videoDevices.length > 0) {
        for (const dev of linux.videoDevices) {
          addAllowDevice(dev)
        }
      } else {
        warnings.push({
          code: 'missing-video-devices',
          message:
            'capabilities.videoCapture is enabled, but no /dev/video* devices were found.',
        })
      }
    }

    if (caps?.desktopPortals) {
      if (!linux.dbusSessionSocket) {
        warnings.push({
          code: 'missing-dbus-session',
          message:
            'capabilities.desktopPortals is enabled, but no session D-Bus socket was found (DBUS_SESSION_BUS_ADDRESS or $XDG_RUNTIME_DIR/bus).',
        })
      } else {
        elevateUnixSockets()
        addAllowRead(linux.dbusSessionSocket)
        addAllowWrite(linux.dbusSessionSocket)
        addUnique(envPassthrough, 'DBUS_SESSION_BUS_ADDRESS')
        warnings.push({
          code: 'linux-dbus-broad-ipc',
          message:
            'capabilities.desktopPortals exposes the session D-Bus socket directly, which permits broad desktop IPC beyond portals.',
        })
      }
    }

    // Security guardrail: whenever the seccomp AF_UNIX block is lifted — by a
    // capability or by the user setting allowAllUnixSockets directly — protect
    // sensitive host sockets unless explicitly allowed.
    if (config.network.allowAllUnixSockets) {
      const xdgDir = linux.xdgRuntimeDir?.replace(/\/+$/, '')
      const isUnderXdg = (target: string): boolean => {
        if (!xdgDir) return false
        const normalized = target.replace(/\/+$/, '')
        return normalized === xdgDir || normalized.startsWith(`${xdgDir}/`)
      }

      let xdgRuntimeDirMasked = false
      if (capElevatedUnixSockets && xdgDir && !isExplicitlyAllowed(xdgDir)) {
        addDenyRead(xdgDir)
        xdgRuntimeDirMasked = true
      }

      const sensitiveSockets = [
        '/var/run/docker.sock',
        '/run/docker.sock',
        '/run/dbus/system_bus_socket',
      ]
      if (xdgDir && !xdgRuntimeDirMasked) {
        sensitiveSockets.push(
          path.join(xdgDir, 'systemd'),
          path.join(xdgDir, 'podman/podman.sock'),
          path.join(xdgDir, 'gnupg'),
          path.join(xdgDir, 'keyring'),
        )
        if (!caps?.desktopPortals) {
          sensitiveSockets.push(path.join(xdgDir, 'bus'))
        }
      }
      if (
        !caps?.desktopPortals &&
        linux.dbusSessionSocket &&
        (!xdgRuntimeDirMasked || !isUnderXdg(linux.dbusSessionSocket))
      ) {
        sensitiveSockets.push(linux.dbusSessionSocket)
      }
      if (capElevatedUnixSockets && !caps?.display && linux.x11SocketDir) {
        sensitiveSockets.push(linux.x11SocketDir)
      }
      if (
        linux.sshAuthSock &&
        (!xdgRuntimeDirMasked || !isUnderXdg(linux.sshAuthSock))
      ) {
        sensitiveSockets.push(linux.sshAuthSock)
      }
      if (linux.wslVersion || fs.existsSync('/run/WSL')) {
        sensitiveSockets.push('/run/WSL')
      }
      if (linux.wslInterop) {
        sensitiveSockets.push(linux.wslInterop)
      }
      for (const sock of sensitiveSockets) {
        if (!isExplicitlyAllowed(sock)) {
          addDenyRead(sock)
        }
      }
    }

    return { config, warnings, envPassthrough, macosDevices }
  }

  if (hostEnv.platform === 'macos') {
    if (!hasActiveCaps || !caps) {
      return { config, warnings, envPassthrough, macosDevices }
    }
    const allowMachLookup = (config.network.allowMachLookup ??= [])

    if (caps.display) {
      for (const svc of MACOS_DISPLAY_MACH_SERVICES) {
        addUnique(allowMachLookup, svc)
      }
      for (const svc of MACOS_GPU_MACH_SERVICES) {
        addUnique(allowMachLookup, svc)
      }
      // GUI apps need window server, window manager, dock, input methods, etc.
      // These vary by macOS version/hardware — blanket mach, as for browsers.
      macosDevices.allowAllMach = true
      macosDevices.allowGpu = true
    }

    if (caps.gpu) {
      for (const svc of MACOS_GPU_MACH_SERVICES) {
        addUnique(allowMachLookup, svc)
      }
      macosDevices.allowGpu = true
    }

    if (caps.audioPlayback) {
      for (const svc of MACOS_AUDIO_PLAYBACK_MACH_SERVICES) {
        addUnique(allowMachLookup, svc)
      }
    }

    if (caps.audioCapture) {
      for (const svc of MACOS_AUDIO_CAPTURE_MACH_SERVICES) {
        addUnique(allowMachLookup, svc)
      }
      macosDevices.allowAudioCapture = true
    }

    if (caps.videoCapture) {
      for (const svc of MACOS_VIDEO_CAPTURE_MACH_SERVICES) {
        addUnique(allowMachLookup, svc)
      }
      macosDevices.allowVideoCapture = true
    }

    if (caps.clipboard) {
      addUnique(allowMachLookup, 'com.apple.pasteboard.1')
    }

    if (caps.pty) {
      config.allowPty = true
    }

    return { config, warnings, envPassthrough, macosDevices }
  }

  return { config, warnings, envPassthrough, macosDevices }
}
