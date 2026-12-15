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
