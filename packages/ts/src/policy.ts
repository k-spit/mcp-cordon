import type { OutboundUrlPolicy } from './egress.js';
import type { LaneIsolationPolicyOptions } from './lanes.js';
import type { PathPolicyOptions } from './paths.js';
import type { SecretScanOptions } from './secrets.js';
import {
  extractWrappedUntrustedBody,
  scanPromptInjection,
  wrapUntrustedContent,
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
}

export interface ToolPolicyCheckResult {
  allowed: boolean;
  ruleId?: string;
}

export interface OversizeCheckResult<T = unknown> {
  exceeded: boolean;
  action?: 'truncated' | 'blocked';
  byteLength: number;
  payload: T;
}

/**
 * Compiles a tool-name glob (supporting `*` and `?`) into a ReDoS-safe RegExp.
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
  return new RegExp(regex);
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
        return {
          allowed: false,
          ruleId: `tool_denied:${pattern}`,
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
      };
    }
  }

  return { allowed: true };
}

export function createViolationEvent(
  event: Omit<ViolationEvent, 'timestamp'>
): ViolationEvent {
  return {
    ...event,
    timestamp: new Date().toISOString(),
  };
}

export function emitViolation(
  options: GuardOptions | undefined,
  event: Omit<ViolationEvent, 'timestamp'>
): ViolationEvent {
  const fullEvent = createViolationEvent(event);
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
  data?: unknown
): {
  code: number;
  message: string;
  data?: unknown;
} {
  return data !== undefined
    ? {
        code: MCP_CORDON_BLOCKED_CODE,
        message: `Blocked by mcp-cordon policy (rule: ${ruleId})`,
        data,
      }
    : {
        code: MCP_CORDON_BLOCKED_CODE,
        message: `Blocked by mcp-cordon policy (rule: ${ruleId})`,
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

export function resolveEffectiveUntrustedOptions(
  options?: GuardOptions
): UntrustedGuardOptions | undefined {
  if (!options?.untrusted) {
    return undefined;
  }
  if (options.untrusted.enabled === false) {
    return undefined;
  }
  return {
    enabled: true,
    sourceKind: 'mcp_tool',
    mode: 'frame',
    boundaryTag: 'untrusted_data',
    stripInvisibleChars: true,
    redactSecrets: false,
    ...options.untrusted,
  };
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
  if (a.pattern.length !== b.pattern.length) {
    return a.pattern.length - b.pattern.length;
  }
  // Lexicographically earlier pattern has higher precedence -> comes later in ascending merge order.
  return b.pattern.localeCompare(a.pattern);
}

/**
 * Resolves the effective merged `ToolContract` for `toolName` from `policy.contracts`.
 *
 * Precedence: exact tool name > more-specific glob (more literal chars > fewer wildcards >
 * longer pattern > lexicographically earlier pattern). Matched contracts merge from least-specific
 * to most-specific so exact/more-specific fields override broader globs.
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
      merged.paths = c.paths;
    }
    if (c.egress !== undefined) {
      merged.egress = c.egress;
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
  if (contract.paths === false) {
    return undefined;
  }
  const base: PathPolicyOptions = {
    useDefaultDenyGlobs: true,
    ...contract.paths,
  };
  if (options?.excludeProjects && options.excludeProjects.length > 0) {
    base.excludeProjects = [
      ...(base.excludeProjects ?? []),
      ...options.excludeProjects,
    ];
  }
  return base;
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
  return contract.egress;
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
      return {
        sourceKind: 'mcp_tool',
        mode: 'frame',
        boundaryTag: 'untrusted_data',
        stripInvisibleChars: true,
        redactSecrets: false,
        ...(globalRaw ?? {}),
        enabled: true,
        // Contract untrustedOutput: true explicitly overrides trustedTools.
        trustedTools: undefined,
      };
    }
    if (contract.untrustedOutput.enabled === false) {
      return undefined;
    }
    return {
      sourceKind: 'mcp_tool',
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
    return { allowed: false, unknownKeys: [], invalidShape: true };
  }
  const allowedSet = new Set(allowedArgKeys);
  const unknownKeys: string[] = [];
  for (const key of Object.keys(args as Record<string, unknown>)) {
    if (!allowedSet.has(key)) {
      unknownKeys.push(key);
    }
  }
  if (unknownKeys.length > 0) {
    return { allowed: false, unknownKeys };
  }
  return { allowed: true, unknownKeys: [] };
}

export interface UntrustedApplyResult<T = unknown> {
  blocked: boolean;
  ruleId?: string;
  payload: T;
  modified: boolean;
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
 * Applies opt-in untrusted content framing, prompt-injection scanning, double-wrap avoidance,
 * and `block-high` enforcement to outbound MCP `tools/call` and `resources/read` payloads.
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
  const mode = untrustedOpts.mode ?? 'frame';
  const boundaryTag = untrustedOpts.boundaryTag ?? 'untrusted_data';
  const sourceKind = untrustedOpts.sourceKind ?? 'mcp_tool';
  const stripInvisibleChars = untrustedOpts.stripInvisibleChars ?? true;
  const redactSecrets = untrustedOpts.redactSecrets ?? false;
  const injectionOptions = untrustedOpts.injectionOptions;

  function processText(
    text: string,
    origin: string,
    fieldPath: string
  ): { blocked: true; ruleId: string } | { blocked: false; text: string; changed: boolean } {
    const extracted = extractWrappedUntrustedBody(text, boundaryTag);
    if (extracted.wrapped) {
      const bodyScan = scanPromptInjection(extracted.body ?? '', injectionOptions);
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
        return { blocked: true, ruleId: firstHighInjectionRuleId(bodyScan.matches) };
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

    const env = wrapUntrustedContent(text, {
      sourceKind,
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
      };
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

  // Case 1: MCP CallToolResult-shaped payload (`content: [...]`)
  if (
    isPlainRecord(payload) &&
    Array.isArray(payload.content) &&
    (!context.method || context.method === 'tools/call')
  ) {
    const origin = context.toolName ? `mcp_tool:${context.toolName}` : 'mcp_tool';
    const items = payload.content as unknown[];
    let modified = false;
    const newContent = items.slice();

    for (let i = 0; i < items.length; i++) {
      const item = items[i];
      if (isPlainRecord(item) && item.type === 'text' && typeof item.text === 'string') {
        const res = processText(item.text, origin, `content[${i}].text`);
        if (res.blocked) {
          return { blocked: true, ruleId: res.ruleId, payload, modified: false };
        }
        if (res.changed) {
          modified = true;
          newContent[i] = { ...item, text: res.text };
        }
      }
    }

    if (modified) {
      return {
        blocked: false,
        payload: { ...payload, content: newContent } as T,
        modified: true,
      };
    }
    return { blocked: false, payload, modified: false };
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
        const origin =
          typeof item.uri === 'string' && item.uri.length > 0
            ? item.uri
            : (context.resourceUri ?? 'mcp_resource');
        const res = processText(item.text, origin, `contents[${i}].text`);
        if (res.blocked) {
          return { blocked: true, ruleId: res.ruleId, payload, modified: false };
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
    const res = processText(payload, origin, '');
    if (res.blocked) {
      return { blocked: true, ruleId: res.ruleId, payload, modified: false };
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

/**
 * Checks outbound response payload size against `maxResponseBytes` (measured as serialized UTF-8 JSON bytes)
 * and either signals a block or cleanly truncates MCP tool, resource, or prompt result payloads.
 * Fails over to `action: 'blocked'` when the payload shape cannot fit validly under `maxResponseBytes`.
 */
export function enforceResponseSize<T>(
  payload: T,
  maxResponseBytes: number | undefined,
  onOversize: 'truncate' | 'block' = 'truncate'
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
        let fittedItem: Record<string, unknown> | null = null;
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

        let fitted: Record<string, unknown> | null = null;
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
