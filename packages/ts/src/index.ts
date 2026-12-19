export {
  compileAllowlistRule,
  compileSecretRule,
  loadBuiltinRulesSpec,
  validateRulesSpec,
  type AllowlistRuleSpec,
  type CompiledAllowlistRule,
  type CompiledSecretRule,
  type RuleConfidence,
  type RulesSpecV1,
  type SecretRuleSpec,
} from './rules.js';

export {
  redactText,
  scanText,
  scanValue,
  shannonEntropy,
  type RedactTextResult,
  type ScanTextResult,
  type ScanValueResult,
  type SecretActionMode,
  type SecretMatch,
  type SecretScanOptions,
  type ValueSecretFinding,
} from './secrets.js';

export {
  checkPath,
  DEFAULT_DENY_GLOBS,
  globToRegExp,
  hasActivePathPolicy,
  inspectValuePaths,
  resolvePathSymlinkSafe,
  SymlinkLoopError,
  type PathCheckResult,
  type PathDenyReason,
  type PathPolicyOptions,
  type PathViolationFinding,
} from './paths.js';

export {
  checkToolPolicy,
  createBlockedJsonRpcError,
  createViolationEvent,
  emitViolation,
  enforceResponseSize,
  MCP_CORDON_BLOCKED_CODE,
  resolveEffectivePathOptions,
  resolveEffectiveSecretOptions,
  toolGlobToRegExp,
  type GuardOptions,
  type OversizeCheckResult,
  type ToolPolicyCheckResult,
  type ToolPolicyOptions,
  type ViolationAction,
  type ViolationCategory,
  type ViolationDirection,
  type ViolationEvent,
} from './policy.js';

export {
  createMessageGuard,
  guardTransport,
  type InboundDecision,
  type JsonRpcId,
  type JsonRpcMessageLike,
  type JsonRpcPayload,
  type McpTransportLike,
  type MessageGuardEngine,
} from './transport.js';

export {
  guardTool,
  McpCordonError,
  type GuardToolOptions,
} from './tool.js';

export {
  checkIpAddress,
  checkOutboundUrl,
  DEFAULT_ALLOWED_PROTOCOLS,
  DEFAULT_MAX_REDIRECTS,
  parseCidr,
  parseIpAddress,
  validateRedirectChain,
  validateRedirectHop,
  validateResolvedAddresses,
  type IpBlockCategory,
  type IpCheckOptions,
  type IpCheckResult,
  type OutboundUrlCheckResult,
  type OutboundUrlDenyReason,
  type OutboundUrlPolicy,
  type ParsedCidr,
  type ParsedIpAddress,
  type RedirectChainCheckResult,
  type RedirectHopCheckOptions,
  type RedirectHopInput,
} from './egress.js';

export {
  DEFAULT_MAX_DOWNLOAD_BYTES,
  detectMagicFileType,
  inspectDownload,
  type DownloadInspectionInput,
  type DownloadInspectionResult,
  type DownloadPolicyOptions,
  type DownloadReason,
  type DownloadVerdict,
  type MagicFileType,
} from './downloads.js';

export {
  compilePromptInjectionRule,
  escapeBoundaryDelimiters,
  loadBuiltinInjectionRulesSpec,
  scanPromptInjection,
  validateInjectionRulesSpec,
  wrapUntrustedContent,
  type CompiledPromptInjectionRule,
  type InjectionRiskLevel,
  type InjectionRulesSpecV1,
  type InjectionSeverity,
  type PromptInjectionCategory,
  type PromptInjectionMatch,
  type PromptInjectionRuleSpec,
  type PromptInjectionScanOptions,
  type PromptInjectionScanResult,
  type UntrustedContentEnvelope,
  type UntrustedEnvelopeOptions,
  type UntrustedSourceKind,
} from './untrusted.js';
