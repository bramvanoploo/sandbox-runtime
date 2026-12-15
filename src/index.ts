// Library exports
export {
  SandboxManager,
  createSandboxManager,
  type ISandboxManager,
} from './sandbox/sandbox-manager.js'
export { SandboxViolationStore } from './sandbox/sandbox-violation-store.js'
export type {
  SandboxViolationEvent,
  SandboxViolationKind,
  NetworkDenialReason,
} from './sandbox/sandbox-violation-store.js'

// Configuration types and schemas
export type {
  SandboxRuntimeConfig,
  NetworkConfig,
  FilesystemConfig,
  CapabilitiesConfig,
  CredentialsConfig,
  CredentialFileConfig,
  CredentialEnvVarConfig,
  CredentialMode,
  IgnoreViolationsConfig,
} from './sandbox/sandbox-config.js'

export {
  SandboxRuntimeConfigSchema,
  NetworkConfigSchema,
  FilesystemConfigSchema,
  CapabilitiesConfigSchema,
  CredentialsConfigSchema,
  IgnoreViolationsConfigSchema,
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

// Network rule parsing
export {
  parseNetworkPattern,
  matchesNetworkRule,
  type ParsedNetworkPattern,
} from './sandbox/domain-pattern.js'

// Schema types and utilities
export type {
  SandboxAskCallback,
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
} from './sandbox/request-filter.js'

// Platform-specific utilities
export { type SandboxDependencyCheck } from './sandbox/linux-sandbox-utils.js'

// Utility functions
export { getDefaultWritePaths } from './sandbox/sandbox-utils.js'

// Platform utilities
export { getWslVersion } from './utils/platform.js'
export type { Platform } from './utils/platform.js'
