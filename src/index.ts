// Library exports
export {
  SandboxManager,
  createSandboxManager,
  SandboxInitializeConflictError,
  type ISandboxManager,
  type WrapWithSandboxOptions,
  type NetworkAllowedSource,
  type NetworkAllowedEvent,
  type NetworkAllowedCallback,
} from './sandbox/sandbox-manager.js'
export {
  SandboxViolationStore,
  sanitizeDenialReason,
  MAX_DENIAL_REASON_LENGTH,
} from './sandbox/sandbox-violation-store.js'
export type {
  SandboxViolationCallback,
  SandboxViolationEvent,
  SandboxViolationKind,
  NetworkDenialReason,
} from './sandbox/sandbox-violation-store.js'

// Configuration types and schemas
export type {
  SandboxRuntimeConfig,
  NetworkConfig,
  FilesystemConfig,
  FilesystemPathEntry,
  GitConfig,
  CapabilitiesConfig,
  CredentialsConfig,
  CredentialFileConfig,
  CredentialEnvVarConfig,
  AwsPairConfig,
  Sigv4Config,
  CredentialMode,
  IgnoreViolationsConfig,
  TelemetryConfig,
} from './sandbox/sandbox-config.js'

export {
  SandboxRuntimeConfigSchema,
  NetworkConfigSchema,
  FilesystemConfigSchema,
  FilesystemPathEntrySchema,
  GitConfigSchema,
  CapabilitiesConfigSchema,
  CredentialsConfigSchema,
  AwsPairConfigSchema,
  Sigv4ConfigSchema,
  IgnoreViolationsConfigSchema,
  TelemetryConfigSchema,
} from './sandbox/sandbox-config.js'

// Capability resolution & host environment detection
export {
  detectHostEnvironment,
  resolveCapabilities,
  type HostEnvironmentInfo,
  type LinuxHostEnvironment,
  type CapabilityWarningCode,
  type CapabilityResolutionWarning,
  type MacOSDeviceFlags,
  type ResolvedCapabilities,
} from './sandbox/resolve-capabilities.js'

// Network rule parsing & resolved-address guard
export {
  parseNetworkPattern,
  matchesNetworkRule,
  type ParsedNetworkPattern,
} from './sandbox/domain-pattern.js'
export {
  ResolvedAddressDeniedError,
  isResolvedAddressDenied,
} from './sandbox/resolved-address-guard.js'

// Schema types and utilities
export type {
  SandboxAskCallback,
  SandboxAskDecision,
  FsReadRestrictionConfig,
  FsWriteRestrictionConfig,
  CredentialRestrictionConfig,
  NetworkRestrictionConfig,
  NetworkHostPattern,
} from './sandbox/sandbox-schemas.js'

// Per-request filter
export type {
  FilterRequestCallback,
  RequestDecision,
  MutateForwardedHeaders,
  AmbiguousRequestTargetMode,
} from './sandbox/request-filter.js'

// Platform-specific utilities
export { type SandboxDependencyCheck } from './sandbox/linux-sandbox-utils.js'

// Utility functions
export { getDefaultWritePaths } from './sandbox/sandbox-utils.js'
export { writeRootsOf } from './sandbox/path-entries.js'

// Platform utilities
export { getWslVersion } from './utils/platform.js'
export type { Platform } from './utils/platform.js'
