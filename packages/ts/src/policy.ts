import type { OutboundUrlPolicy } from './egress.js';
import type { LaneIsolationPolicyOptions } from './lanes.js';
import type { PathPolicyOptions } from './paths.js';
import { resolveRecoveryHint, sanitizePublicRuleId } from './recovery.js';
import {
  redactText,
  scanText,
  type SecretScanOptions,
} from './secrets.js';
import {
  extractWrappedUntrustedBody,
  hasInvisibleCharacters,
  scanPromptInjection,
  UNTRUSTED_ENVELOPE_HEADER,
  wrapUntrustedContent,
  type InjectionRiskLevel,
  type PromptInjectionMatch,
  type PromptInjectionScanOptions,
  type UntrustedSourceKind,
} from './untrusted.js';

export const MCP_CORDON_BLOCKED_CODE = -32001;

export type ViolationCategory =
  | 'secret'
  | 'path'
  | 'project'
  | 'tool'
  | 'size'
  | 'egress'
  | 'download'
  | 'injection'
  | 'lane';
export type ViolationDirection = 'inbound' | 'outbound' | 'error';
export type ViolationAction = 'blocked' | 'redacted' | 'truncated' | 'audited';

/**
 * Zero-secret telemetry event emitted whenever mcp-cordon detects or enforces a policy rule.
 * Strictly never contains raw secret strings or matched credential material.
 */
export interface ViolationEvent {
  ruleId: string;
  category: ViolationCategory;
  direction: ViolationDirection;
  action: ViolationAction;
  method?: string;
  toolName?: string;
  fieldPath?: string;
  matchCount: number;
  timestamp: string;
  recoveryHint?: string;
}

export type UntrustedGuardMode = 'frame' | 'block-high' | 'audit';

export interface UntrustedGuardOptions {
  /**
   * Enable outbound untrusted content framing/scanning.
   * Defaults to `true` when an options object is supplied; set `false` to disable.
   */
  enabled?: boolean;
  /** Provenance sourceKind passed to `wrapUntrustedContent`. Defaults to `'mcp_tool'`. */
  sourceKind?: UntrustedSourceKind;
  /** Glob patterns of tool names exempt from untrusted framing/scanning. */
  trustedTools?: string[];
  /**
   * Enforcement mode:
   * - `'frame'` (default): wrap untrusted text in provenance delimiters and emit `injection` telemetry if flagged.
   * - `'block-high'`: block with JSON-RPC `-32001` when `riskLevel === 'high'`; otherwise frame.
   * - `'audit'`: scan and emit `injection` telemetry without wrapping or blocking.
   */
  mode?: UntrustedGuardMode;
  /** XML-like delimiter tag name. Defaults to `'untrusted_data'`. */
  boundaryTag?: string;
  /** Strip invisible bidi/zero-width/tag characters before framing. Defaults to `true`. */
  stripInvisibleChars?: boolean;
  /** Redact detected secrets inside wrapped untrusted text. Defaults to `false`. */
  redactSecrets?: boolean;
  /** Optional prompt-injection scan options forwarded to `wrapUntrustedContent` / `scanPromptInjection`. */
  injectionOptions?: PromptInjectionScanOptions;
}

/**
 * Per-tool capability contract declared under `tools.contracts[pattern]`.
 *
 * Precedence rules:
 * 1. `tools.deny` > `tools.allow` > `tools.contracts` (allow/deny always runs first).
 * 2. Within `tools.contracts`, exact tool-name matches take precedence over glob patterns (`*`, `?`).
 *    Among matching globs, higher specificity wins: more literal (non-wildcard) characters,
 *    then fewer wildcards, then longer pattern length, then lexicographically earlier pattern.
 *    Fields merge from least-specific to most-specific match, and an explicit `false` disables that field.
 * 3. Contract fields (`paths`, `egress`, `untrustedOutput`, `maxResponseBytes`, `onOversize`)
 *    override global `GuardOptions` defaults for the matched tool. `untrustedOutput` on a contract
 *    also overrides global `untrusted.trustedTools`.
 * 4. When `allowedArgKeys` is declared (including `[]`), unknown top-level argument keys or
 *    non-object argument payloads fail closed with `ruleId: 'unknown_arg_key'`.
 */
export interface ToolContract {
  /** Explicit allowlist of permitted top-level argument keys (fail-closed when declared). */
  allowedArgKeys?: string[];
  /** Per-tool path confinement override (`false` disables path checks for this tool). */
  paths?: PathPolicyOptions | false;
  /** Per-tool outbound URL / SSRF policy override (`false` disables egress checks for this tool). */
  egress?: OutboundUrlPolicy | false;
  /**
   * Per-tool untrusted-output override:
   * - `true`: force-enable framing for this tool (inherits global untrusted settings/defaults, overrides `trustedTools`).
   * - `false`: disable untrusted framing/scanning for this tool.
   * - `UntrustedGuardOptions`: override settings for this tool (overrides `trustedTools`).
   */
  untrustedOutput?: boolean | UntrustedGuardOptions;
  /** Per-tool outbound response byte cap override (overrides `tools.maxResponseBytes`). */
  maxResponseBytes?: number;
  /** Per-tool oversize action override (overrides `tools.onOversize`). */
  onOversize?: 'truncate' | 'block';
}

export interface ToolPolicyOptions {
  /** Allowlist of permitted tool names or glob patterns (e.g. ['read_*', 'search']). */
  allow?: string[];
  /** Denylist of blocked tool names or glob patterns (e.g. ['delete_*', 'exec']). Always takes precedence over allow. */
  deny?: string[];
  /** Maximum serialized UTF-8 byte length of outbound tool/resource result payloads. */
  maxResponseBytes?: number;
  /** Action to take when a response exceeds maxResponseBytes. Defaults to 'truncate'. */
  onOversize?: 'truncate' | 'block';
  /** Per-tool capability contracts keyed by exact tool name or glob pattern (`*`, `?`). */
  contracts?: Record<string, ToolContract>;
}

export interface GuardOptions {
  /** Secret scanning & redaction configuration. Defaults to `{ mode: 'redact' }`. Set `false` to disable. */
  secrets?: SecretScanOptions | false;
  /** Path confinement, deny globs, and excluded projects. Defaults to `{ useDefaultDenyGlobs: true }`. Set `false` to disable. */
  paths?: PathPolicyOptions | false;
  /** Shorthand for `paths.excludeProjects` (merged if both are provided). */
  excludeProjects?: string[];
  /** Tool allow/deny, capability contracts, and outbound response size caps. */
  tools?: ToolPolicyOptions;
  /** Opt-in inbound outbound-URL / SSRF validation policy. Unset or `false` disables egress checks. */
  egress?: OutboundUrlPolicy | false;
  /** Opt-in outbound untrusted content framing & prompt-injection detection policy. Unset or `false` disables it. */
  untrusted?: UntrustedGuardOptions | false;
  /** Fail-closed repo-lane & sink isolation policy. */
  lanes?: LaneIsolationPolicyOptions;
  /** Telemetry callback invoked on every security finding or enforcement action. */
  onViolation?: (event: ViolationEvent) => void;
}

export interface AllowedArgKeysCheckResult {
  allowed: boolean;
  unknownKeys: string[];
  invalidShape?: boolean;
  recoveryHint?: string;
}

export interface ToolPolicyCheckResult {
  allowed: boolean;
  ruleId?: string;
  recoveryHint?: string;
}

export interface OversizeCheckResult<T = unknown> {
  exceeded: boolean;
  action?: 'truncated' | 'blocked';
  byteLength: number;
  payload: T;
}

/**
 * Compiles a tool-name glob (supporting `*` and `?`, including newlines via `/s`) into a ReDoS-safe RegExp.
 */
export function toolGlobToRegExp(pattern: string): RegExp {
  // Collapse consecutive `*` wildcards to prevent exponential backtracking.
  const collapsed = pattern.replace(/\*+/g, '*');
  let regex = '^';
  for (let i = 0; i < collapsed.length; i++) {
    const ch = collapsed[i]!;
    if (ch === '*') {
      regex += '.*';
    } else if (ch === '?') {
      regex += '.';
    } else if (/[.+^${}()|[\]\\]/.test(ch)) {
      regex += '\\' + ch;
    } else {
      regex += ch;
    }
  }
  regex += '$';
  return new RegExp(regex, 's');
}

/**
 * Checks whether a tool name is permitted by the configured allow/deny policy.
 * `deny` always takes precedence over `allow`.
 */
export function checkToolPolicy(
  toolName: string,
  policy?: ToolPolicyOptions
): ToolPolicyCheckResult {
  if (!policy) {
    return { allowed: true };
  }

  if (policy.deny && policy.deny.length > 0) {
    for (const pattern of policy.deny) {
      if (toolGlobToRegExp(pattern).test(toolName)) {
        const ruleId = `tool_denied:${pattern}`;
        return {
          allowed: false,
          ruleId,
          recoveryHint: resolveRecoveryHint({
            category: 'tool',
            reason: 'tool_denied',
            ruleId,
          }),
        };
      }
    }
  }

  if (policy.allow && policy.allow.length > 0) {
    const allowed = policy.allow.some((pattern) =>
      toolGlobToRegExp(pattern).test(toolName)
    );
    if (!allowed) {
      return {
        allowed: false,
        ruleId: 'tool_not_in_allowlist',
        recoveryHint: resolveRecoveryHint({
          category: 'tool',
          reason: 'tool_not_in_allowlist',
          ruleId: 'tool_not_in_allowlist',
        }),
      };
    }
  }

  return { allowed: true };
}

export function createViolationEvent(
  event: Omit<ViolationEvent, 'timestamp'>
): ViolationEvent {
  const recoveryHint =
    event.recoveryHint ??
    (event.action === 'blocked'
      ? resolveRecoveryHint({
          category: event.category,
          ruleId: event.ruleId,
        })
      : undefined);
  return {
    ...event,
    ...(recoveryHint !== undefined ? { recoveryHint } : {}),
    timestamp: new Date().toISOString(),
  };
}

export function emitViolation(
  options: GuardOptions | undefined,
  event: Omit<ViolationEvent, 'timestamp'>
): ViolationEvent {
  let sanitizedEvent = event;
  if (event.fieldPath !== undefined && event.fieldPath.length > 0) {
    const secretOpts = options ? resolveEffectiveSecretOptions(options) : undefined;
    const safeFieldPath = redactText(event.fieldPath, secretOpts).text;
    if (safeFieldPath !== event.fieldPath) {
      sanitizedEvent = {
        ...event,
        fieldPath: safeFieldPath,
      };
    }
  }
  const fullEvent = createViolationEvent(sanitizedEvent);
  if (options?.onViolation) {
    try {
      options.onViolation(fullEvent);
    } catch {
      // Never let a user telemetry callback crash or bypass enforcement.
    }
  }
  return fullEvent;
}

export function createBlockedJsonRpcError(
  ruleId: string,
  data?: unknown,
  category?: ViolationCategory
): {
  code: number;
  message: string;
  data?: unknown;
} {
  const recoveryHint = resolveRecoveryHint({ category, ruleId });
  let enrichedData: unknown;
  if (data === undefined) {
    enrichedData = { recoveryHint };
  } else if (data !== null && typeof data === 'object' && !Array.isArray(data)) {
    const rec = data as Record<string, unknown>;
    enrichedData =
      typeof rec.recoveryHint === 'string' && rec.recoveryHint.trim().length > 0
        ? rec
        : { ...rec, recoveryHint };
  } else {
    enrichedData = data;
  }
  return {
    code: MCP_CORDON_BLOCKED_CODE,
    message: `Blocked by mcp-cordon policy (rule: ${sanitizePublicRuleId(ruleId)})`,
    data: enrichedData,
  };
}

export function resolveEffectivePathOptions(
  options?: GuardOptions
): PathPolicyOptions | undefined {
  if (options?.paths === false) {
    if (options.excludeProjects && options.excludeProjects.length > 0) {
      return {
        useDefaultDenyGlobs: false,
        excludeProjects: [...options.excludeProjects],
      };
    }
    return undefined;
  }

  const base: PathPolicyOptions = options?.paths
    ? { ...options.paths }
    : { useDefaultDenyGlobs: true };

  if (options?.excludeProjects && options.excludeProjects.length > 0) {
    base.excludeProjects = [
      ...(base.excludeProjects ?? []),
      ...options.excludeProjects,
    ];
  }

  return base;
}

export function resolveEffectiveSecretOptions(
  options?: GuardOptions
): SecretScanOptions | undefined {
  if (options?.secrets === false) {
    return undefined;
  }
  return {
    mode: 'redact',
    ...(options?.secrets ?? {}),
  };
}

export function resolveEffectiveEgressOptions(
  options?: GuardOptions
): OutboundUrlPolicy | undefined {
  if (!options?.egress) {
    return undefined;
  }
  return options.egress;
}

const VALID_UNTRUSTED_MODES = new Set<string>(['frame', 'block-high', 'audit']);
const VALID_UNTRUSTED_BOUNDARY_TAG_RE = /^[a-z][a-z0-9_-]{0,63}$/i;

function validateUntrustedOptions(opts: UntrustedGuardOptions): void {
  const mode = opts.mode ?? 'frame';
  if (!VALID_UNTRUSTED_MODES.has(mode)) {
    throw new Error(
      `mcp-cordon: invalid untrusted mode "${String(mode)}". Expected 'frame', 'block-high', or 'audit'.`
    );
  }
  const tag = opts.boundaryTag ?? 'untrusted_data';
  if (typeof tag !== 'string' || !VALID_UNTRUSTED_BOUNDARY_TAG_RE.test(tag)) {
    throw new Error(
      `mcp-cordon: invalid boundaryTag "${String(tag)}" (expected alphanumeric/underscore/hyphen).`
    );
  }
}

export function resolveEffectiveUntrustedOptions(
  options?: GuardOptions
): UntrustedGuardOptions | undefined {
  if (!options?.untrusted) {
    return undefined;
  }
  if (options.untrusted.enabled === false) {
    return undefined;
  }
  const resolved: UntrustedGuardOptions = {
    enabled: true,
    mode: 'frame',
    boundaryTag: 'untrusted_data',
    stripInvisibleChars: true,
    redactSecrets: false,
    ...options.untrusted,
  };
  validateUntrustedOptions(resolved);
  return resolved;
}

export function isToolTrusted(
  toolName: string | undefined,
  untrusted?: UntrustedGuardOptions
): boolean {
  if (!toolName || !untrusted?.trustedTools || untrusted.trustedTools.length === 0) {
    return false;
  }
  return untrusted.trustedTools.some((pattern) =>
    toolGlobToRegExp(pattern).test(toolName)
  );
}

interface ContractMatchEntry {
  pattern: string;
  isExact: boolean;
  literalCount: number;
  wildcardCount: number;
  contract: ToolContract;
}

function compareContractSpecificityAsc(
  a: ContractMatchEntry,
  b: ContractMatchEntry
): number {
  if (a.isExact !== b.isExact) {
    return a.isExact ? 1 : -1;
  }
  if (a.literalCount !== b.literalCount) {
    return a.literalCount - b.literalCount;
  }
  if (a.wildcardCount !== b.wildcardCount) {
    return b.wildcardCount - a.wildcardCount;
  }
  // Lexicographically earlier (by code point) pattern has higher precedence -> sorts later.
  return a.pattern < b.pattern ? 1 : a.pattern > b.pattern ? -1 : 0;
}

function dedupeStrings(
  ...lists: ReadonlyArray<readonly string[] | undefined>
): string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  for (const list of lists) {
    if (!list) continue;
    for (const item of list) {
      if (!seen.has(item)) {
        seen.add(item);
        out.push(item);
      }
    }
  }
  return out;
}

function mergeLayeredPathPolicy(
  broader: PathPolicyOptions | false | undefined,
  narrower: PathPolicyOptions | false
): PathPolicyOptions | false {
  if (broader === undefined || broader === false) {
    return narrower;
  }
  const broaderUseDefaults = broader.useDefaultDenyGlobs ?? true;
  const broaderDenyGlobs = broader.denyGlobs ?? [];
  const broaderExclude = broader.excludeProjects ?? [];

  if (narrower === false) {
    if (
      !broaderUseDefaults &&
      broaderDenyGlobs.length === 0 &&
      broaderExclude.length === 0
    ) {
      return false;
    }
    return {
      useDefaultDenyGlobs: broaderUseDefaults,
      ...(broaderDenyGlobs.length > 0 ? { denyGlobs: [...broaderDenyGlobs] } : {}),
      ...(broaderExclude.length > 0 ? { excludeProjects: [...broaderExclude] } : {}),
    };
  }

  const denyGlobs = dedupeStrings(broaderDenyGlobs, narrower.denyGlobs);
  const excludeProjects = dedupeStrings(broaderExclude, narrower.excludeProjects);
  const useDefaultDenyGlobs =
    broaderUseDefaults || (narrower.useDefaultDenyGlobs ?? true);

  return {
    ...broader,
    ...narrower,
    useDefaultDenyGlobs,
    ...(denyGlobs.length > 0 ? { denyGlobs } : {}),
    ...(excludeProjects.length > 0 ? { excludeProjects } : {}),
  };
}

function mergeLayeredEgressPolicy(
  broader: OutboundUrlPolicy | false | undefined,
  narrower: OutboundUrlPolicy | false
): OutboundUrlPolicy | false {
  if (narrower === false || broader === undefined || broader === false) {
    return narrower;
  }
  const blockedHosts = dedupeStrings(broader.blockedHosts, narrower.blockedHosts);
  const blockedCidrs = dedupeStrings(broader.blockedCidrs, narrower.blockedCidrs);
  const allowPrivateNetworks =
    Boolean(broader.allowPrivateNetworks) && Boolean(narrower.allowPrivateNetworks);

  return {
    ...narrower,
    ...(blockedHosts.length > 0 ? { blockedHosts } : {}),
    ...(blockedCidrs.length > 0 ? { blockedCidrs } : {}),
    allowPrivateNetworks,
  };
}

/**
 * Resolves the effective merged `ToolContract` for `toolName` from `policy.contracts`.
 *
 * Precedence: exact tool name > more-specific glob (more literal chars > fewer wildcards >
 * lexicographically earlier pattern by Unicode code point). Matched contracts merge from
 * least-specific to most-specific while preserving deny lists (`denyGlobs`, `excludeProjects`,
 * `useDefaultDenyGlobs`, `blockedHosts`, `blockedCidrs`) and never loosening `allowPrivateNetworks`.
 */
export function resolveToolContract(
  toolName: string,
  policy?: ToolPolicyOptions
): ToolContract | undefined {
  const contracts = policy?.contracts;
  if (!contracts || !toolName) {
    return undefined;
  }

  const matched: ContractMatchEntry[] = [];
  for (const [pattern, contract] of Object.entries(contracts)) {
    if (!contract) continue;
    const hasWildcard = pattern.includes('*') || pattern.includes('?');
    if (!hasWildcard) {
      if (pattern === toolName) {
        matched.push({
          pattern,
          isExact: true,
          literalCount: pattern.length,
          wildcardCount: 0,
          contract,
        });
      }
    } else if (toolGlobToRegExp(pattern).test(toolName)) {
      let wildcardCount = 0;
      for (let i = 0; i < pattern.length; i++) {
        const ch = pattern[i]!;
        if (ch === '*' || ch === '?') {
          wildcardCount++;
        }
      }
      matched.push({
        pattern,
        isExact: false,
        literalCount: pattern.length - wildcardCount,
        wildcardCount,
        contract,
      });
    }
  }

  if (matched.length === 0) {
    return undefined;
  }
  if (matched.length === 1) {
    return matched[0]!.contract;
  }

  matched.sort(compareContractSpecificityAsc);

  const merged: ToolContract = {};
  for (const entry of matched) {
    const c = entry.contract;
    if (c.allowedArgKeys !== undefined) {
      merged.allowedArgKeys = c.allowedArgKeys;
    }
    if (c.paths !== undefined) {
      merged.paths = mergeLayeredPathPolicy(merged.paths, c.paths);
    }
    if (c.egress !== undefined) {
      merged.egress = mergeLayeredEgressPolicy(merged.egress, c.egress);
    }
    if (c.untrustedOutput !== undefined) {
      merged.untrustedOutput = c.untrustedOutput;
    }
    if (c.maxResponseBytes !== undefined) {
      merged.maxResponseBytes = c.maxResponseBytes;
    }
    if (c.onOversize !== undefined) {
      merged.onOversize = c.onOversize;
    }
  }
  return merged;
}

export function resolveEffectivePathOptionsForTool(
  options: GuardOptions | undefined,
  contract: ToolContract | undefined,
  globalPathOptions: PathPolicyOptions | undefined
): PathPolicyOptions | undefined {
  if (!contract || contract.paths === undefined) {
    return globalPathOptions;
  }

  const globalUseDefaults =
    globalPathOptions !== undefined
      ? (globalPathOptions.useDefaultDenyGlobs ?? true)
      : false;
  const globalDenyGlobs = globalPathOptions?.denyGlobs ?? [];
  const globalExcludeProjects = dedupeStrings(
    globalPathOptions?.excludeProjects,
    options?.excludeProjects
  );

  // Never loosen global deny rules (denyGlobs, excludeProjects, useDefaultDenyGlobs) even when contract.paths === false.
  if (contract.paths === false) {
    if (
      !globalUseDefaults &&
      globalDenyGlobs.length === 0 &&
      globalExcludeProjects.length === 0
    ) {
      return undefined;
    }
    return {
      useDefaultDenyGlobs: globalUseDefaults,
      ...(globalDenyGlobs.length > 0 ? { denyGlobs: [...globalDenyGlobs] } : {}),
      ...(globalExcludeProjects.length > 0
        ? { excludeProjects: [...globalExcludeProjects] }
        : {}),
      ...(globalPathOptions?.baseDir !== undefined
        ? { baseDir: globalPathOptions.baseDir }
        : {}),
      ...(globalPathOptions?.maxDepth !== undefined
        ? { maxDepth: globalPathOptions.maxDepth }
        : {}),
      ...(globalPathOptions?.maxPathLength !== undefined
        ? { maxPathLength: globalPathOptions.maxPathLength }
        : {}),
    };
  }

  const denyGlobs = dedupeStrings(globalDenyGlobs, contract.paths.denyGlobs);
  const excludeProjects = dedupeStrings(
    globalExcludeProjects,
    contract.paths.excludeProjects
  );
  const useDefaultDenyGlobs =
    globalUseDefaults || (contract.paths.useDefaultDenyGlobs ?? true);

  return {
    ...(globalPathOptions?.baseDir !== undefined
      ? { baseDir: globalPathOptions.baseDir }
      : {}),
    ...(globalPathOptions?.maxDepth !== undefined
      ? { maxDepth: globalPathOptions.maxDepth }
      : {}),
    ...(globalPathOptions?.maxPathLength !== undefined
      ? { maxPathLength: globalPathOptions.maxPathLength }
      : {}),
    ...contract.paths,
    useDefaultDenyGlobs,
    ...(denyGlobs.length > 0 ? { denyGlobs } : {}),
    ...(excludeProjects.length > 0 ? { excludeProjects } : {}),
  };
}

export function resolveEffectiveEgressOptionsForTool(
  contract: ToolContract | undefined,
  globalEgressOptions: OutboundUrlPolicy | undefined
): OutboundUrlPolicy | undefined {
  if (!contract || contract.egress === undefined) {
    return globalEgressOptions;
  }
  if (contract.egress === false) {
    return undefined;
  }
  if (!globalEgressOptions) {
    return contract.egress;
  }

  // Never loosen global deny rules (blockedHosts, blockedCidrs, blockSensitiveTlds)
  // or SSRF private-network blocking.
  const blockedHosts = dedupeStrings(
    globalEgressOptions.blockedHosts,
    contract.egress.blockedHosts
  );
  const blockedCidrs = dedupeStrings(
    globalEgressOptions.blockedCidrs,
    contract.egress.blockedCidrs
  );
  const allowPrivateNetworks =
    Boolean(globalEgressOptions.allowPrivateNetworks) &&
    Boolean(contract.egress.allowPrivateNetworks);
  const blockSensitiveTlds =
    Boolean(globalEgressOptions.blockSensitiveTlds) ||
    Boolean(contract.egress.blockSensitiveTlds);

  return {
    ...contract.egress,
    ...(blockedHosts.length > 0 ? { blockedHosts } : {}),
    ...(blockedCidrs.length > 0 ? { blockedCidrs } : {}),
    allowPrivateNetworks,
    blockSensitiveTlds,
  };
}

export function resolveEffectiveUntrustedOptionsForTool(
  toolName: string | undefined,
  options: GuardOptions | undefined,
  contract: ToolContract | undefined,
  globalUntrustedOptions: UntrustedGuardOptions | undefined
): UntrustedGuardOptions | undefined {
  const globalRaw =
    options?.untrusted && typeof options.untrusted === 'object'
      ? options.untrusted
      : undefined;

  if (contract && contract.untrustedOutput !== undefined) {
    if (contract.untrustedOutput === false) {
      return undefined;
    }
    if (contract.untrustedOutput === true) {
      const resolved: UntrustedGuardOptions = {
        mode: 'frame',
        boundaryTag: 'untrusted_data',
        stripInvisibleChars: true,
        redactSecrets: false,
        ...(globalRaw ?? {}),
        enabled: true,
        // Contract untrustedOutput: true explicitly overrides global trustedTools.
        trustedTools: undefined,
      };
      validateUntrustedOptions(resolved);
      return resolved;
    }
    if (contract.untrustedOutput.enabled === false) {
      return undefined;
    }
    const resolved: UntrustedGuardOptions = {
      mode: 'frame',
      boundaryTag: 'untrusted_data',
      stripInvisibleChars: true,
      redactSecrets: false,
      ...(globalRaw ?? {}),
      ...contract.untrustedOutput,
      enabled: true,
      // Explicit per-tool contract overrides global trustedTools unless contract specifies its own.
      trustedTools: contract.untrustedOutput.trustedTools,
    };
    validateUntrustedOptions(resolved);
    if (isToolTrusted(toolName, resolved)) {
      return undefined;
    }
    return resolved;
  }

  if (!globalUntrustedOptions) {
    return undefined;
  }
  if (isToolTrusted(toolName, globalUntrustedOptions)) {
    return undefined;
  }
  return globalUntrustedOptions;
}

/**
 * Validates top-level argument keys against a tool contract's `allowedArgKeys` allowlist.
 * Fails closed on unknown keys or non-object argument payloads.
 */
export function checkAllowedArgKeys(
  args: unknown,
  allowedArgKeys: readonly string[]
): AllowedArgKeysCheckResult {
  if (args === undefined) {
    return { allowed: true, unknownKeys: [] };
  }
  if (args === null || typeof args !== 'object' || Array.isArray(args)) {
    return {
      allowed: false,
      unknownKeys: [],
      invalidShape: true,
      recoveryHint: resolveRecoveryHint({
        category: 'tool',
        reason: 'unknown_arg_key',
        ruleId: 'unknown_arg_key',
      }),
    };
  }
  const allowedSet = new Set(allowedArgKeys);
  const unknownKeys: string[] = [];
  for (const key of Object.keys(args as Record<string, unknown>)) {
    if (!allowedSet.has(key)) {
      unknownKeys.push(key);
    }
  }
  if (unknownKeys.length > 0) {
    return {
      allowed: false,
      unknownKeys,
      recoveryHint: resolveRecoveryHint({
        category: 'tool',
        reason: 'unknown_arg_key',
        ruleId: 'unknown_arg_key',
      }),
    };
  }
  return { allowed: true, unknownKeys: [] };
}

export interface UntrustedApplyResult<T = unknown> {
  blocked: boolean;
  ruleId?: string;
  blockCategory?: ViolationCategory;
  payload: T;
  modified: boolean;
}

function riskLevelRank(level: InjectionRiskLevel | undefined): number {
  switch (level) {
    case 'high':
      return 3;
    case 'medium':
      return 2;
    case 'low':
      return 1;
    default:
      return 0;
  }
}

function defaultResourceSourceKind(uri: string | undefined): UntrustedSourceKind {
  if (uri && /^https?:\/\//i.test(uri.trim())) {
    return 'web';
  }
  return 'file';
}

function emitInjectionFindings(
  options: GuardOptions | undefined,
  matches: readonly PromptInjectionMatch[],
  action: 'blocked' | 'audited',
  context: { method?: string; toolName?: string; fieldPath?: string }
): void {
  if (matches.length === 0) {
    emitViolation(options, {
      ruleId: 'pi_high_risk_injection',
      category: 'injection',
      direction: 'outbound',
      action,
      method: context.method,
      toolName: context.toolName,
      fieldPath: context.fieldPath || undefined,
      matchCount: 1,
    });
    return;
  }
  const countsByRule = new Map<string, number>();
  for (const m of matches) {
    countsByRule.set(m.ruleId, (countsByRule.get(m.ruleId) ?? 0) + 1);
  }
  for (const [ruleId, matchCount] of countsByRule.entries()) {
    emitViolation(options, {
      ruleId,
      category: 'injection',
      direction: 'outbound',
      action,
      method: context.method,
      toolName: context.toolName,
      fieldPath: context.fieldPath || undefined,
      matchCount,
    });
  }
}

function emitReassembledSecretFindings(
  options: GuardOptions | undefined,
  matches: ReadonlyArray<{ ruleId: string }>,
  action: 'blocked' | 'redacted' | 'audited',
  context: { method?: string; toolName?: string; fieldPath?: string }
): void {
  const countsByRule = new Map<string, number>();
  for (const m of matches) {
    countsByRule.set(m.ruleId, (countsByRule.get(m.ruleId) ?? 0) + 1);
  }
  for (const [ruleId, matchCount] of countsByRule.entries()) {
    emitViolation(options, {
      ruleId,
      category: 'secret',
      direction: 'outbound',
      action,
      method: context.method,
      toolName: context.toolName,
      fieldPath: context.fieldPath || undefined,
      matchCount,
    });
  }
}

function firstHighInjectionRuleId(
  matches: readonly PromptInjectionMatch[]
): string {
  for (const m of matches) {
    if (m.severity === 'high') {
      return m.ruleId;
    }
  }
  return matches[0]?.ruleId ?? 'pi_high_risk_injection';
}

/**
 * Applies opt-in untrusted content framing, prompt-injection scanning, spoof-resistant
 * double-wrap avoidance, reassembled-secret scrubbing, EmbeddedResource + structuredContent
 * handling, and `block-high` enforcement to outbound MCP `tools/call` and `resources/read` payloads.
 */
export function applyUntrustedOutputPolicy<T>(
  payload: T,
  untrustedOpts: UntrustedGuardOptions,
  options: GuardOptions | undefined,
  secretOptions: SecretScanOptions | undefined,
  context: {
    method?: string;
    toolName?: string;
    resourceUri?: string;
    allowPlainString?: boolean;
  }
): UntrustedApplyResult<T> {
  validateUntrustedOptions(untrustedOpts);
  const mode = untrustedOpts.mode ?? 'frame';
  const boundaryTag = untrustedOpts.boundaryTag ?? 'untrusted_data';
  const explicitSourceKind = untrustedOpts.sourceKind;
  const stripInvisibleChars = untrustedOpts.stripInvisibleChars ?? true;
  const redactSecrets = untrustedOpts.redactSecrets ?? false;
  const injectionOptions = untrustedOpts.injectionOptions;

  type ProcessTextResult =
    | { blocked: true; ruleId: string; blockCategory: ViolationCategory }
    | { blocked: false; text: string; changed: boolean };

  function processText(
    text: string,
    origin: string,
    fieldPath: string,
    itemSourceKind: UntrustedSourceKind
  ): ProcessTextResult {
    const extracted = extractWrappedUntrustedBody(text, boundaryTag, injectionOptions);
    if (extracted.wrapped) {
      const body = extracted.body ?? '';
      const bodyScan = scanPromptInjection(body, injectionOptions);
      const hasBodyInvisible = stripInvisibleChars && hasInvisibleCharacters(body);
      const hasBodySecret = redactSecrets && scanText(text, secretOptions).matched;
      const riskDowngraded =
        riskLevelRank(bodyScan.riskLevel) > riskLevelRank(extracted.declaredRisk);

      if (!hasBodyInvisible && !hasBodySecret && !riskDowngraded) {
        const isHigh =
          bodyScan.riskLevel === 'high' || extracted.declaredRisk === 'high';
        if (mode === 'block-high' && isHigh) {
          const highMatches = bodyScan.matches.filter((m) => m.severity === 'high');
          emitInjectionFindings(
            options,
            highMatches.length > 0 ? highMatches : bodyScan.matches,
            'blocked',
            { method: context.method, toolName: context.toolName, fieldPath }
          );
          return {
            blocked: true,
            ruleId: firstHighInjectionRuleId(bodyScan.matches),
            blockCategory: 'injection',
          };
        }
        if (bodyScan.flagged) {
          emitInjectionFindings(options, bodyScan.matches, 'audited', {
            method: context.method,
            toolName: context.toolName,
            fieldPath,
          });
        }
        return { blocked: false, text, changed: false };
      }
      // Forged/stale envelope (contains invisible chars, unredacted secrets, or downgraded risk) ->
      // fall through to full scanning & re-wrapping/sanitization.
    }

    if (mode === 'audit') {
      const scan = scanPromptInjection(text, injectionOptions);
      if (scan.flagged) {
        emitInjectionFindings(options, scan.matches, 'audited', {
          method: context.method,
          toolName: context.toolName,
          fieldPath,
        });
      }
      return { blocked: false, text, changed: false };
    }

    let env = wrapUntrustedContent(text, {
      sourceKind: itemSourceKind,
      origin,
      boundaryTag,
      scanInjection: true,
      injectionOptions,
      stripInvisibleChars,
      redactSecrets,
      secretOptions,
    });

    if (mode === 'block-high' && env.injectionScan.riskLevel === 'high') {
      const highMatches = env.injectionScan.matches.filter(
        (m) => m.severity === 'high'
      );
      emitInjectionFindings(
        options,
        highMatches.length > 0 ? highMatches : env.injectionScan.matches,
        'blocked',
        { method: context.method, toolName: context.toolName, fieldPath }
      );
      return {
        blocked: true,
        ruleId: firstHighInjectionRuleId(env.injectionScan.matches),
        blockCategory: 'injection',
      };
    }

    // NB4: If stripInvisibleChars stripped chars (e.g. zero-width split secret "sk-\u200bproj-..."),
    // re-run secret scanning/redaction when global secretOptions is active so secrets cannot reassemble.
    if (env.invisibleCharsStripped && !redactSecrets && secretOptions) {
      const reScan = scanText(env.sanitizedContent, secretOptions);
      if (reScan.matched) {
        const secMode = secretOptions.mode ?? 'redact';
        if (secMode === 'block') {
          emitReassembledSecretFindings(options, reScan.matches, 'blocked', {
            method: context.method,
            toolName: context.toolName,
            fieldPath,
          });
          return {
            blocked: true,
            ruleId: reScan.matches[0]?.ruleId ?? 'secret_detected',
            blockCategory: 'secret',
          };
        }
        if (secMode === 'redact') {
          emitReassembledSecretFindings(options, reScan.matches, 'redacted', {
            method: context.method,
            toolName: context.toolName,
            fieldPath,
          });
          env = wrapUntrustedContent(text, {
            sourceKind: itemSourceKind,
            origin,
            boundaryTag,
            scanInjection: true,
            injectionOptions,
            stripInvisibleChars,
            redactSecrets: true,
            secretOptions,
          });
        } else {
          emitReassembledSecretFindings(options, reScan.matches, 'audited', {
            method: context.method,
            toolName: context.toolName,
            fieldPath,
          });
        }
      }
    }

    if (env.injectionScan.flagged) {
      emitInjectionFindings(options, env.injectionScan.matches, 'audited', {
        method: context.method,
        toolName: context.toolName,
        fieldPath,
      });
    }

    return { blocked: false, text: env.framedText, changed: true };
  }

  function processStructuredNode(
    node: unknown,
    origin: string,
    fieldPath: string,
    itemSourceKind: UntrustedSourceKind,
    active: WeakSet<object>,
    memo: WeakMap<object, { value: unknown; changed: boolean }>,
    depth: number
  ):
    | { blocked: true; ruleId: string; blockCategory: ViolationCategory }
    | { blocked: false; value: unknown; changed: boolean } {
    if (depth > 64) {
      emitViolation(options, {
        ruleId: 'untrusted_max_depth_exceeded',
        category: 'injection',
        direction: 'outbound',
        action: mode === 'audit' ? 'audited' : 'blocked',
        method: context.method,
        toolName: context.toolName,
        fieldPath: fieldPath || undefined,
        matchCount: 1,
      });
      if (mode === 'audit') {
        return { blocked: false, value: node, changed: false };
      }
      return {
        blocked: true,
        ruleId: 'untrusted_max_depth_exceeded',
        blockCategory: 'injection',
      };
    }
    if (typeof node === 'string') {
      const res = processText(node, origin, fieldPath, itemSourceKind);
      if (res.blocked) return res;
      return { blocked: false, value: res.text, changed: res.changed };
    }
    if (node === null || typeof node !== 'object') {
      return { blocked: false, value: node, changed: false };
    }
    if (active.has(node)) {
      return { blocked: false, value: node, changed: false };
    }
    const cached = memo.get(node);
    if (cached !== undefined) {
      return { blocked: false, value: cached.value, changed: cached.changed };
    }

    active.add(node);
    try {
      if (Array.isArray(node)) {
        let changed = false;
        const out = node.slice();
        for (let i = 0; i < node.length; i++) {
          const res = processStructuredNode(
            node[i],
            origin,
            `${fieldPath}[${i}]`,
            itemSourceKind,
            active,
            memo,
            depth + 1
          );
          if (res.blocked) return res;
          if (res.changed) {
            changed = true;
            out[i] = res.value;
          }
        }
        const entry = { value: changed ? out : node, changed };
        memo.set(node, entry);
        return { blocked: false, value: entry.value, changed: entry.changed };
      }

      let changed = false;
      const rec = node as Record<string, unknown>;
      const out: Record<string, unknown> = { ...rec };
      for (const [k, v] of Object.entries(rec)) {
        const res = processStructuredNode(
          v,
          origin,
          `${fieldPath}.${k}`,
          itemSourceKind,
          active,
          memo,
          depth + 1
        );
        if (res.blocked) return res;
        if (res.changed) {
          changed = true;
          out[k] = res.value;
        }
      }
      const entry = { value: changed ? out : node, changed };
      memo.set(node, entry);
      return { blocked: false, value: entry.value, changed: entry.changed };
    } finally {
      active.delete(node);
    }
  }

  // Case 1: MCP CallToolResult-shaped payload (`content: [...]` and/or `structuredContent`)
  if (
    isPlainRecord(payload) &&
    (Array.isArray(payload.content) || payload.structuredContent !== undefined) &&
    (!context.method || context.method === 'tools/call')
  ) {
    const origin = context.toolName ? `mcp_tool:${context.toolName}` : 'mcp_tool';
    const toolSourceKind = explicitSourceKind ?? 'mcp_tool';
    let modified = false;
    let updatedPayload: Record<string, unknown> = payload;

    if (Array.isArray(payload.content)) {
      const items = payload.content as unknown[];
      let contentModified = false;
      const newContent = items.slice();

      for (let i = 0; i < items.length; i++) {
        const item = items[i];
        if (isPlainRecord(item) && item.type === 'text' && typeof item.text === 'string') {
          const res = processText(
            item.text,
            origin,
            `content[${i}].text`,
            toolSourceKind
          );
          if (res.blocked) {
            return {
              blocked: true,
              ruleId: res.ruleId,
              blockCategory: res.blockCategory,
              payload,
              modified: false,
            };
          }
          if (res.changed) {
            contentModified = true;
            newContent[i] = { ...item, text: res.text };
          }
        } else if (
          isPlainRecord(item) &&
          item.type === 'resource' &&
          isPlainRecord(item.resource) &&
          typeof item.resource.text === 'string'
        ) {
          const resUri =
            typeof item.resource.uri === 'string' && item.resource.uri.length > 0
              ? item.resource.uri
              : undefined;
          const resOrigin = resUri ?? origin;
          const resSourceKind =
            explicitSourceKind ?? defaultResourceSourceKind(resUri);
          const res = processText(
            item.resource.text,
            resOrigin,
            `content[${i}].resource.text`,
            resSourceKind
          );
          if (res.blocked) {
            return {
              blocked: true,
              ruleId: res.ruleId,
              blockCategory: res.blockCategory,
              payload,
              modified: false,
            };
          }
          if (res.changed) {
            contentModified = true;
            newContent[i] = {
              ...item,
              resource: { ...item.resource, text: res.text },
            };
          }
        }
      }

      if (contentModified) {
        modified = true;
        updatedPayload = { ...updatedPayload, content: newContent };
      }
    }

    if (payload.structuredContent !== undefined) {
      const scRes = processStructuredNode(
        payload.structuredContent,
        origin,
        'structuredContent',
        toolSourceKind,
        new WeakSet<object>(),
        new WeakMap<object, { value: unknown; changed: boolean }>(),
        1
      );
      if (scRes.blocked) {
        return {
          blocked: true,
          ruleId: scRes.ruleId,
          blockCategory: scRes.blockCategory,
          payload,
          modified: false,
        };
      }
      if (scRes.changed) {
        modified = true;
        updatedPayload = { ...updatedPayload, structuredContent: scRes.value };
      }
    }

    return {
      blocked: false,
      payload: (modified ? updatedPayload : payload) as T,
      modified,
    };
  }

  // Case 2: MCP ReadResourceResult-shaped payload (`contents: [...]`)
  if (
    isPlainRecord(payload) &&
    Array.isArray(payload.contents) &&
    (!context.method || context.method === 'resources/read')
  ) {
    const items = payload.contents as unknown[];
    let modified = false;
    const newContents = items.slice();

    for (let i = 0; i < items.length; i++) {
      const item = items[i];
      if (isPlainRecord(item) && typeof item.text === 'string') {
        const resUri =
          typeof item.uri === 'string' && item.uri.length > 0
            ? item.uri
            : context.resourceUri;
        const origin = resUri ?? 'mcp_resource';
        const resSourceKind =
          explicitSourceKind ?? defaultResourceSourceKind(resUri);
        const res = processText(
          item.text,
          origin,
          `contents[${i}].text`,
          resSourceKind
        );
        if (res.blocked) {
          return {
            blocked: true,
            ruleId: res.ruleId,
            blockCategory: res.blockCategory,
            payload,
            modified: false,
          };
        }
        if (res.changed) {
          modified = true;
          newContents[i] = { ...item, text: res.text };
        }
      }
    }

    if (modified) {
      return {
        blocked: false,
        payload: { ...payload, contents: newContents } as T,
        modified: true,
      };
    }
    return { blocked: false, payload, modified: false };
  }

  // Case 3: Plain string return value (for `guardTool`)
  if (context.allowPlainString && typeof payload === 'string') {
    const origin = context.toolName ? `mcp_tool:${context.toolName}` : 'mcp_tool';
    const toolSourceKind = explicitSourceKind ?? 'mcp_tool';
    const res = processText(payload, origin, '', toolSourceKind);
    if (res.blocked) {
      return {
        blocked: true,
        ruleId: res.ruleId,
        blockCategory: res.blockCategory,
        payload,
        modified: false,
      };
    }
    return {
      blocked: false,
      payload: res.text as T,
      modified: res.changed,
    };
  }

  return { blocked: false, payload, modified: false };
}

function sliceSafeSurrogate(str: string, len: number): string {
  if (len <= 0) return '';
  let sliced = str.slice(0, len);
  const lastCode = sliced.charCodeAt(sliced.length - 1);
  if (lastCode >= 0xd800 && lastCode <= 0xdbff) {
    sliced = sliced.slice(0, -1);
  }
  return sliced;
}

function safeJsonByteLength(value: unknown): number {
  try {
    const serialized = JSON.stringify(value);
    return serialized ? Buffer.byteLength(serialized, 'utf8') : 0;
  } catch {
    return Number.MAX_SAFE_INTEGER;
  }
}

/**
 * Binary-searches the longest UTF-8 / surrogate-safe prefix of `sourceText`
 * such that `safeJsonByteLength(buildPayload(prefix)) <= maxBytes`.
 * Returns `null` if even the empty prefix exceeds `maxBytes`.
 */
function fitPrefixToJsonBytes(
  sourceText: string,
  maxBytes: number,
  buildPayload: (prefix: string) => unknown
): string | null {
  if (safeJsonByteLength(buildPayload('')) > maxBytes) {
    return null;
  }
  if (safeJsonByteLength(buildPayload(sourceText)) <= maxBytes) {
    return sourceText;
  }

  let low = 0;
  let high = sourceText.length;
  while (low < high) {
    const mid = Math.ceil((low + high) / 2);
    const candidate = sliceSafeSurrogate(sourceText, mid);
    if (safeJsonByteLength(buildPayload(candidate)) <= maxBytes) {
      low = mid;
    } else {
      high = mid - 1;
    }
  }
  return sliceSafeSurrogate(sourceText, low);
}

function isPlainRecord(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function splitFramedEnvelope(
  text: string,
  boundaryTag: string | undefined
): { openPrefix: string; body: string; closeSuffix: string } | null {
  if (!boundaryTag) return null;
  // Opening tag has already been scanned/constructed by applyUntrustedOutputPolicy; validate strict
  // canonical grammar & inner boundary delimiters without re-running injection scan on tool/origin name.
  const extracted = extractWrappedUntrustedBody(text, boundaryTag, undefined, true);
  if (
    !extracted.wrapped ||
    extracted.openTagLine === undefined ||
    extracted.body === undefined
  ) {
    return null;
  }
  return {
    openPrefix: `${UNTRUSTED_ENVELOPE_HEADER}\n${extracted.openTagLine}\n`,
    body: extracted.body,
    closeSuffix: `\n</${boundaryTag}>`,
  };
}

/**
 * Checks outbound response payload size against `maxResponseBytes` (measured as serialized UTF-8 JSON bytes)
 * and either signals a block or cleanly truncates MCP tool, resource, or prompt result payloads.
 * When `preserveBoundaryTag` is supplied, framed untrusted envelopes are truncated strictly inside
 * their `<boundaryTag ...>...</boundaryTag>` delimiters so boundaries remain intact.
 * Fails over to `action: 'blocked'` when the payload shape (or minimal closed envelope) cannot fit under `maxResponseBytes`.
 */
export function enforceResponseSize<T>(
  payload: T,
  maxResponseBytes: number | undefined,
  onOversize: 'truncate' | 'block' = 'truncate',
  preserveBoundaryTag?: string
): OversizeCheckResult<T> {
  if (maxResponseBytes === undefined || maxResponseBytes <= 0) {
    return {
      exceeded: false,
      byteLength: 0,
      payload,
    };
  }

  const byteLength = safeJsonByteLength(payload);
  if (byteLength <= maxResponseBytes) {
    return {
      exceeded: false,
      byteLength,
      payload,
    };
  }

  if (onOversize === 'block') {
    return {
      exceeded: true,
      action: 'blocked',
      byteLength,
      payload,
    };
  }

  const notice = `\n[TRUNCATED by mcp-cordon: response exceeded ${maxResponseBytes} bytes]`;
  const shortNotice = '[TRUNCATED by mcp-cordon]';

  // Case 1: MCP CallToolResult-shaped object with `content: [...]`
  if (isPlainRecord(payload) && Array.isArray(payload.content)) {
    const obj = payload;
    const items = obj.content as unknown[];

    const minimalBase: Record<string, unknown> =
      typeof obj.isError === 'boolean' ? { isError: obj.isError, content: [] } : { content: [] };
    let base: Record<string, unknown> = { ...obj, content: [] };
    delete base.structuredContent;

    // Pick marker and drop oversized top-level metadata (`_meta`, extra keys) if needed to fit.
    let marker = notice;
    if (
      safeJsonByteLength({ ...base, content: [{ type: 'text', text: notice.trimStart() }] }) >
      maxResponseBytes
    ) {
      if (
        safeJsonByteLength({ ...minimalBase, content: [{ type: 'text', text: notice.trimStart() }] }) <=
        maxResponseBytes
      ) {
        base = minimalBase;
      } else if (
        safeJsonByteLength({ ...base, content: [{ type: 'text', text: shortNotice }] }) <=
        maxResponseBytes
      ) {
        marker = shortNotice;
      } else if (
        safeJsonByteLength({ ...minimalBase, content: [{ type: 'text', text: shortNotice }] }) <=
        maxResponseBytes
      ) {
        base = minimalBase;
        marker = shortNotice;
      } else {
        return {
          exceeded: true,
          action: 'blocked',
          byteLength,
          payload,
        };
      }
    }

    const noticeItem = { type: 'text', text: marker.trimStart() };
    const truncatedContent: unknown[] = [];
    let appendedNotice = false;

    for (let idx = 0; idx < items.length; idx++) {
      const item = items[idx];
      const hasMore = idx < items.length - 1;

      if (isPlainRecord(item) && item.type === 'text' && typeof item.text === 'string') {
        const withFullAndRoom = hasMore
          ? { ...base, content: [...truncatedContent, item, noticeItem] }
          : { ...base, content: [...truncatedContent, item] };
        if (safeJsonByteLength(withFullAndRoom) <= maxResponseBytes) {
          truncatedContent.push({ ...item });
          continue;
        }

        // Try truncating text keeping item fields first, then stripping annotations/_meta if needed.
        const candidateBases: Array<Record<string, unknown>> = [
          { ...item },
          { type: 'text', text: '' },
        ];
        const framedParts = splitFramedEnvelope(item.text, preserveBoundaryTag);
        let fittedItem: Record<string, unknown> | null = null;

        if (framedParts) {
          const markers = marker === shortNotice ? [shortNotice] : [notice, shortNotice];
          outerFramed: for (const itemBase of candidateBases) {
            for (const m of markers) {
              const prefix = fitPrefixToJsonBytes(
                framedParts.body,
                maxResponseBytes,
                (p) => ({
                  ...base,
                  content: [
                    ...truncatedContent,
                    {
                      ...itemBase,
                      text: `${framedParts.openPrefix}${p}${m}${framedParts.closeSuffix}`,
                    },
                  ],
                })
              );
              if (prefix !== null) {
                fittedItem = {
                  ...itemBase,
                  text: `${framedParts.openPrefix}${prefix}${m}${framedParts.closeSuffix}`,
                };
                break outerFramed;
              }
            }
          }
          if (fittedItem) {
            truncatedContent.push(fittedItem);
            appendedNotice = true;
          } else {
            // Cannot fit minimal closed <boundaryTag>...</boundaryTag> envelope + notice -> fail closed.
            return {
              exceeded: true,
              action: 'blocked',
              byteLength,
              payload,
            };
          }
          break;
        }

        if (!framedParts && preserveBoundaryTag && item.text.startsWith(UNTRUSTED_ENVELOPE_HEADER)) {
          // Never raw-slice an unparseable envelope-prefixed payload when preserveBoundaryTag is active.
          return {
            exceeded: true,
            action: 'blocked',
            byteLength,
            payload,
          };
        }

        for (const itemBase of candidateBases) {
          const prefix = fitPrefixToJsonBytes(
            item.text,
            maxResponseBytes,
            (p) => ({
              ...base,
              content: [...truncatedContent, { ...itemBase, text: `${p}${marker}` }],
            })
          );
          if (prefix !== null) {
            fittedItem = { ...itemBase, text: `${prefix}${marker}` };
            break;
          }
        }

        if (fittedItem) {
          truncatedContent.push(fittedItem);
          appendedNotice = true;
        } else if (
          safeJsonByteLength({ ...base, content: [...truncatedContent, noticeItem] }) <=
          maxResponseBytes
        ) {
          truncatedContent.push(noticeItem);
          appendedNotice = true;
        }
        break;
      } else if (
        preserveBoundaryTag &&
        isPlainRecord(item) &&
        item.type === 'resource' &&
        isPlainRecord(item.resource) &&
        typeof item.resource.text === 'string'
      ) {
        const withFullAndRoom = hasMore
          ? { ...base, content: [...truncatedContent, item, noticeItem] }
          : { ...base, content: [...truncatedContent, item] };
        if (safeJsonByteLength(withFullAndRoom) <= maxResponseBytes) {
          truncatedContent.push({ ...item });
          continue;
        }
        const resObj = item.resource;
        const framedParts = splitFramedEnvelope(resObj.text as string, preserveBoundaryTag);
        if (framedParts) {
          const markers = marker === shortNotice ? [shortNotice] : [notice, shortNotice];
          let fittedRes: Record<string, unknown> | null = null;
          for (const m of markers) {
            const prefix = fitPrefixToJsonBytes(
              framedParts.body,
              maxResponseBytes,
              (p) => ({
                ...base,
                content: [
                  ...truncatedContent,
                  {
                    ...item,
                    resource: {
                      ...resObj,
                      text: `${framedParts.openPrefix}${p}${m}${framedParts.closeSuffix}`,
                    },
                  },
                ],
              })
            );
            if (prefix !== null) {
              fittedRes = {
                ...item,
                resource: {
                  ...resObj,
                  text: `${framedParts.openPrefix}${prefix}${m}${framedParts.closeSuffix}`,
                },
              };
              break;
            }
          }
          if (fittedRes) {
            truncatedContent.push(fittedRes);
            appendedNotice = true;
            break;
          }
          return {
            exceeded: true,
            action: 'blocked',
            byteLength,
            payload,
          };
        }
        if (
          !framedParts &&
          preserveBoundaryTag &&
          (resObj.text as string).startsWith(UNTRUSTED_ENVELOPE_HEADER)
        ) {
          return {
            exceeded: true,
            action: 'blocked',
            byteLength,
            payload,
          };
        }
        if (
          safeJsonByteLength({ ...base, content: [...truncatedContent, noticeItem] }) <=
          maxResponseBytes
        ) {
          truncatedContent.push(noticeItem);
          appendedNotice = true;
        }
        break;
      } else {
        const withItemAndNotice = {
          ...base,
          content: [...truncatedContent, item, noticeItem],
        };
        if (safeJsonByteLength(withItemAndNotice) <= maxResponseBytes) {
          truncatedContent.push(item);
        } else {
          if (
            safeJsonByteLength({ ...base, content: [...truncatedContent, noticeItem] }) <=
            maxResponseBytes
          ) {
            truncatedContent.push(noticeItem);
            appendedNotice = true;
          }
          break;
        }
      }
    }

    if (!appendedNotice) {
      while (
        truncatedContent.length > 0 &&
        safeJsonByteLength({ ...base, content: [...truncatedContent, noticeItem] }) >
          maxResponseBytes
      ) {
        truncatedContent.pop();
      }
      truncatedContent.push(noticeItem);
    }

    const resultObj: Record<string, unknown> = {
      ...base,
      content: truncatedContent,
    };

    if (safeJsonByteLength(resultObj) > maxResponseBytes) {
      return {
        exceeded: true,
        action: 'blocked',
        byteLength,
        payload,
      };
    }

    return {
      exceeded: true,
      action: 'truncated',
      byteLength,
      payload: resultObj as T,
    };
  }

  // Case 2: MCP ReadResourceResult-shaped object with `contents: [...]`
  if (isPlainRecord(payload) && Array.isArray(payload.contents)) {
    const obj = payload;
    const items = obj.contents as unknown[];

    const minimalBase: Record<string, unknown> = { contents: [] };
    let base: Record<string, unknown> = { ...obj, contents: [] };
    if (safeJsonByteLength(base) + Buffer.byteLength(shortNotice, 'utf8') + 32 > maxResponseBytes) {
      base = minimalBase;
    }

    const chooseMarker = (buildWithMarker: (m: string) => unknown): string | null => {
      if (safeJsonByteLength(buildWithMarker(notice)) <= maxResponseBytes) {
        return notice;
      }
      if (safeJsonByteLength(buildWithMarker(shortNotice)) <= maxResponseBytes) {
        return shortNotice;
      }
      return null;
    };

    const truncatedContents: unknown[] = [];

    for (let idx = 0; idx < items.length; idx++) {
      const item = items[idx];
      const hasMore = idx < items.length - 1;

      if (isPlainRecord(item) && typeof item.text === 'string') {
        const probeSize = safeJsonByteLength({
          ...base,
          contents: [...truncatedContents, item],
        });
        if (!hasMore && probeSize <= maxResponseBytes) {
          truncatedContents.push({ ...item });
          continue;
        }
        if (hasMore && probeSize + Buffer.byteLength(shortNotice, 'utf8') + 64 <= maxResponseBytes) {
          truncatedContents.push({ ...item });
          continue;
        }

        const cleanMinimalItem: Record<string, unknown> = {
          ...(typeof item.uri === 'string' ? { uri: item.uri } : {}),
          ...(typeof item.mimeType === 'string' ? { mimeType: item.mimeType } : {}),
          text: '',
        };
        const candidateBases: Array<Record<string, unknown>> = [
          { ...item },
          cleanMinimalItem,
        ];

        const framedParts = splitFramedEnvelope(item.text, preserveBoundaryTag);
        let fitted: Record<string, unknown> | null = null;
        if (framedParts) {
          outerFramedContents: for (const itemBase of candidateBases) {
            for (const m of [notice, shortNotice]) {
              const prefix = fitPrefixToJsonBytes(
                framedParts.body,
                maxResponseBytes,
                (p) => ({
                  ...base,
                  contents: [
                    ...truncatedContents,
                    {
                      ...itemBase,
                      text: `${framedParts.openPrefix}${p}${m}${framedParts.closeSuffix}`,
                    },
                  ],
                })
              );
              if (prefix !== null) {
                fitted = {
                  ...itemBase,
                  text: `${framedParts.openPrefix}${prefix}${m}${framedParts.closeSuffix}`,
                };
                break outerFramedContents;
              }
            }
          }
          if (fitted) {
            truncatedContents.push(fitted);
          } else {
            return {
              exceeded: true,
              action: 'blocked',
              byteLength,
              payload,
            };
          }
          break;
        }

        if (!framedParts && preserveBoundaryTag && item.text.startsWith(UNTRUSTED_ENVELOPE_HEADER)) {
          return {
            exceeded: true,
            action: 'blocked',
            byteLength,
            payload,
          };
        }

        for (const itemBase of candidateBases) {
          const chosenMarker = chooseMarker((m) => ({
            ...base,
            contents: [...truncatedContents, { ...itemBase, text: m }],
          }));
          if (!chosenMarker) continue;
          const prefix = fitPrefixToJsonBytes(
            item.text,
            maxResponseBytes,
            (p) => ({
              ...base,
              contents: [...truncatedContents, { ...itemBase, text: `${p}${chosenMarker}` }],
            })
          );
          if (prefix !== null) {
            fitted = { ...itemBase, text: `${prefix}${chosenMarker}` };
            break;
          }
        }
        if (fitted) {
          truncatedContents.push(fitted);
        }
        break;
      } else if (isPlainRecord(item) && typeof item.blob === 'string') {
        // Emit valid TextResourceContents (omit `blob` rather than mixing `blob` + `text`).
        const makeTextReplacement = (m: string): Record<string, unknown> => {
          const out: Record<string, unknown> = {};
          if (typeof item.uri === 'string') {
            out.uri = item.uri;
          }
          if (typeof item.mimeType === 'string') {
            out.mimeType = 'text/plain';
          }
          out.text = m.trimStart();
          return out;
        };
        const chosenMarker = chooseMarker((m) => ({
          ...base,
          contents: [...truncatedContents, makeTextReplacement(m)],
        }));
        if (chosenMarker) {
          truncatedContents.push(makeTextReplacement(chosenMarker));
        }
        break;
      } else {
        // Track exact JSON byte size for any other content item so we never overflow.
        if (
          safeJsonByteLength({ ...base, contents: [...truncatedContents, item] }) <=
          maxResponseBytes
        ) {
          truncatedContents.push(item);
        } else {
          break;
        }
      }
    }

    const resultObj: Record<string, unknown> = {
      ...base,
      contents: truncatedContents,
    };

    if (
      (items.length > 0 && truncatedContents.length === 0) ||
      safeJsonByteLength(resultObj) > maxResponseBytes
    ) {
      return {
        exceeded: true,
        action: 'blocked',
        byteLength,
        payload,
      };
    }

    return {
      exceeded: true,
      action: 'truncated',
      byteLength,
      payload: resultObj as T,
    };
  }

  // Case 3: MCP GetPromptResult-shaped object with `messages: [...]`
  if (isPlainRecord(payload) && Array.isArray(payload.messages)) {
    const obj = payload;
    const items = obj.messages as unknown[];

    const minimalBase: Record<string, unknown> = { messages: [] };
    let base: Record<string, unknown> = {
      ...(typeof obj.description === 'string' ? { description: obj.description } : {}),
      messages: [],
    };
    if (
      safeJsonByteLength({
        ...base,
        messages: [{ role: 'assistant', content: { type: 'text', text: shortNotice } }],
      }) > maxResponseBytes
    ) {
      base = minimalBase;
    }

    const truncatedMessages: unknown[] = [];

    for (let idx = 0; idx < items.length; idx++) {
      const msg = items[idx];
      const hasMore = idx < items.length - 1;

      const probeSize = safeJsonByteLength({
        ...base,
        messages: [...truncatedMessages, msg],
      });
      if (hasMore && probeSize + Buffer.byteLength(shortNotice, 'utf8') + 64 <= maxResponseBytes) {
        truncatedMessages.push(msg);
        continue;
      }

      const role = isPlainRecord(msg) && typeof msg.role === 'string' ? msg.role : 'assistant';
      if (
        isPlainRecord(msg) &&
        isPlainRecord(msg.content) &&
        msg.content.type === 'text' &&
        typeof msg.content.text === 'string'
      ) {
        const chosenMarker =
          safeJsonByteLength({
            ...base,
            messages: [...truncatedMessages, { role, content: { type: 'text', text: notice } }],
          }) <= maxResponseBytes
            ? notice
            : safeJsonByteLength({
                  ...base,
                  messages: [
                    ...truncatedMessages,
                    { role, content: { type: 'text', text: shortNotice } },
                  ],
                }) <= maxResponseBytes
              ? shortNotice
              : null;

        if (chosenMarker) {
          const prefix = fitPrefixToJsonBytes(
            msg.content.text,
            maxResponseBytes,
            (p) => ({
              ...base,
              messages: [
                ...truncatedMessages,
                { role, content: { type: 'text', text: `${p}${chosenMarker}` } },
              ],
            })
          );
          if (prefix !== null) {
            truncatedMessages.push({
              role,
              content: { type: 'text', text: `${prefix}${chosenMarker}` },
            });
          }
        }
        break;
      } else {
        const fallbackMsg = {
          role,
          content: { type: 'text', text: shortNotice },
        };
        if (
          safeJsonByteLength({ ...base, messages: [...truncatedMessages, fallbackMsg] }) <=
          maxResponseBytes
        ) {
          truncatedMessages.push(fallbackMsg);
        }
        break;
      }
    }

    const resultObj: Record<string, unknown> = {
      ...base,
      messages: truncatedMessages,
    };

    if (
      (items.length > 0 && truncatedMessages.length === 0) ||
      safeJsonByteLength(resultObj) > maxResponseBytes
    ) {
      return {
        exceeded: true,
        action: 'blocked',
        byteLength,
        payload,
      };
    }

    return {
      exceeded: true,
      action: 'truncated',
      byteLength,
      payload: resultObj as T,
    };
  }

  // Case 4: Plain string
  if (typeof payload === 'string') {
    const framedParts = splitFramedEnvelope(payload, preserveBoundaryTag);
    if (framedParts) {
      for (const marker of [notice, shortNotice]) {
        const prefix = fitPrefixToJsonBytes(
          framedParts.body,
          maxResponseBytes,
          (p) => `${framedParts.openPrefix}${p}${marker}${framedParts.closeSuffix}`
        );
        if (prefix !== null) {
          return {
            exceeded: true,
            action: 'truncated',
            byteLength,
            payload:
              `${framedParts.openPrefix}${prefix}${marker}${framedParts.closeSuffix}` as T,
          };
        }
      }
      return {
        exceeded: true,
        action: 'blocked',
        byteLength,
        payload,
      };
    }

    if (!framedParts && preserveBoundaryTag && payload.startsWith(UNTRUSTED_ENVELOPE_HEADER)) {
      return {
        exceeded: true,
        action: 'blocked',
        byteLength,
        payload,
      };
    }

    for (const marker of [notice, shortNotice]) {
      const prefix = fitPrefixToJsonBytes(
        payload,
        maxResponseBytes,
        (p) => `${p}${marker}`
      );
      if (prefix !== null) {
        return {
          exceeded: true,
          action: 'truncated',
          byteLength,
          payload: `${prefix}${marker}` as T,
        };
      }
    }
    return {
      exceeded: true,
      action: 'blocked',
      byteLength,
      payload,
    };
  }

  // Case 5: Unknown / non-truncatable MCP payload shape (e.g. completion/complete) -> fail over to block
  return {
    exceeded: true,
    action: 'blocked',
    byteLength,
    payload,
  };
}
