import { existsSync, lstatSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, normalize, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { resolvePathSymlinkSafe, SymlinkLoopError } from './paths.js';
import { MCP_CORDON_BLOCKED_CODE, toolGlobToRegExp } from './policy.js';
import { resolveRecoveryHint } from './recovery.js';
import { redactTextWithUnderscoreBoundaries } from './secrets.js';
import { parseJsonStrict, parseYamlStrict, YamlParseError } from './yaml.js';

export const MCP_CORDON_LANE_DENIED_EXIT_CODE = 3;

export type LaneDenyCode =
  | 'LANE_POLICY_INVALID_FAIL_CLOSED'
  | 'LANE_ISOLATION_DENIED'
  | 'LANE_UNRESOLVED_FAIL_CLOSED';

export interface LaneIsolationPolicyOptions {
  /**
   * Default target sink identifier (e.g. 'restricted-sink', 'memory-vault', 'external-llm').
   * Used by middleware (`guardTransport`, `guardTool`, `mcp-cordon wrap`) and as fallback in `checkLaneIsolation`.
   */
  sink?: string;

  /**
   * Sink identifiers subject to fail-closed repo-lane isolation (case-insensitive exact or `*`/`?` glob match).
   * Merged with `policyFilePath` and `MCP_CORDON_RESTRICTED_SINKS` when `useEnv !== false`.
   * When omitted across all immutable config sources, any checked sink is treated as restricted (fail-closed).
   * An explicit empty array (`[]`) fails closed (`LANE_POLICY_INVALID_FAIL_CLOSED`).
   */
  restrictedSinks?: string[];

  /**
   * Immutable path prefixes/roots ALWAYS denied for restricted sinks.
   * Always takes precedence over `allowedLaneRoots` and any `stackConfigPath` entries.
   * Merged with `policyFilePath` and `MCP_CORDON_DENY_ROOTS` when `useEnv !== false`.
   */
  deniedLaneRoots?: string[];

  /**
   * Immutable lane names ALWAYS denied for restricted sinks (e.g. ['work']).
   * Always takes precedence over `allowedLanes` and `stackConfigPath`.
   * Merged with `policyFilePath` and `MCP_CORDON_DENY_LANES` when `useEnv !== false`.
   */
  deniedLanes?: string[];

  /**
   * Explicitly permitted directory roots for restricted sinks (never overrides `deniedLaneRoots`).
   */
  allowedLaneRoots?: string[];

  /**
   * Explicitly permitted lane names (filters lanes loaded from `stackConfigPath` and validates explicit `lane` context).
   */
  allowedLanes?: string[];

  /**
   * Immutable git remote URLs or `*`/`?` glob patterns ALWAYS denied for restricted sinks.
   * Merged with `policyFilePath`, `MCP_CORDON_DENY_REMOTES`, and remotes discovered on `deniedLaneRoots`.
   */
  deniedRemotes?: string[];

  /**
   * Optional explicitly permitted git remote URLs or `*`/`?` glob patterns for git repositories.
   */
  allowedRemotes?: string[];

  /**
   * Optional path to a dedicated immutable policy JSON or YAML file.
   * Missing, unreadable, malformed, or schema-invalid files fail closed (`LANE_POLICY_INVALID_FAIL_CLOSED`).
   */
  policyFilePath?: string;

  /**
   * Optional path to an external lane/repo inventory file (e.g. `stack.yaml` or JSON/YAML).
   * Missing, unreadable, malformed, or schema-invalid files fail closed (`LANE_POLICY_INVALID_FAIL_CLOSED`).
   * Immutable `deniedLaneRoots`, `deniedLanes`, `restrictedSinks`, and `allowedLanes` always override `stackConfigPath`.
   */
  stackConfigPath?: string;

  /**
   * Require at least one verifiable path (or explicit allowed lane with no conflicting paths)
   * when targeting a restricted sink. Defaults to `true` (strict fail-closed).
   */
  requireContext?: boolean;

  /**
   * Whether to read environment variables (`MCP_CORDON_DENY_ROOTS`, `MCP_CORDON_DENY_LANES`,
   * `MCP_CORDON_RESTRICTED_SINKS`, `MCP_CORDON_LANE_POLICY_FILE`, `MCP_CORDON_STACK_CONFIG`).
   * Defaults to `true`.
   */
  useEnv?: boolean;

  /**
   * Optional explicit environment map (defaults to `process.env`).
   */
  env?: Record<string, string | undefined>;

  /**
   * Explicit absolute base directory used to anchor relative `cwd`/`repoPath`/`paths`
   * (never falls back to `process.cwd()` for request paths) and relative paths inside config files.
   */
  baseDir?: string;

  /**
   * Home directory used for `~/` expansion (defaults to `os.homedir()`).
   */
  homeDir?: string;

  /**
   * Whether `deniedRoots` matching is case-insensitive.
   * Defaults to `true` on `darwin`/`win32` and `false` on case-sensitive POSIX platforms.
   */
  caseInsensitivePaths?: boolean;

  /**
   * Maximum recursion depth when inspecting structured payloads. Defaults to 64 (fails closed if exceeded).
   */
  maxDepth?: number;

  /**
   * Optional map of tool name / glob pattern to target sink identifier for multi-sink MCP servers.
   */
  toolSinkMap?: Record<string, string>;

  /**
   * Optional callback to resolve the target sink dynamically per MCP request.
   */
  resolveSink?: (context: {
    method: string;
    toolName?: string;
    params?: Record<string, unknown>;
  }) => string | undefined;
}

export interface LaneCheckInput {
  /** Target sink identifier (falls back to `policy.sink` or policy file `sink`). */
  sink?: string;
  /** Explicit working directory context. */
  cwd?: string;
  /** Explicit repository root path context. */
  repoPath?: string;
  /** Optional explicit lane label (validated against deniedLanes/allowedLanes; never bypasses path checks). */
  lane?: string;
  /** Explicit paths to evaluate. */
  paths?: string[];
  /** Structured tool arguments, JSON object, array, or text payload to inspect for embedded paths. */
  payload?: unknown;
}

export interface LaneCheckResult {
  allowed: boolean;
  code?: LaneDenyCode;
  reason?: string;
  sink: string;
  restrictedSink: boolean;
  resolvedLane?: string;
  matchedPath?: string;
  evaluatedPaths?: string[];
  recoveryHint?: string;
}

export class LaneIsolationError extends Error {
  public readonly allowed = false as const;
  public readonly code: LaneDenyCode;
  public readonly rpcCode: number = MCP_CORDON_BLOCKED_CODE;
  public readonly reason: string;
  public readonly recoveryHint: string;
  public readonly sink: string;
  public readonly matchedPath?: string;
  public readonly result: LaneCheckResult;

  constructor(result: LaneCheckResult) {
    const code: LaneDenyCode = result.code ?? 'LANE_ISOLATION_DENIED';
    const reason = result.reason ?? 'Blocked by fail-closed repo-lane isolation policy';
    const recoveryHint =
      result.recoveryHint ??
      resolveRecoveryHint({ category: 'lane', reason: code, ruleId: code });
    super(`Blocked by mcp-cordon lane isolation (${code}): ${reason}`);
    this.name = 'LaneIsolationError';
    this.code = code;
    this.reason = reason;
    this.recoveryHint = recoveryHint;
    this.sink = result.sink;
    this.matchedPath = result.matchedPath;
    this.result = {
      ...result,
      allowed: false,
      code,
      reason,
      recoveryHint,
    };
  }
}

interface AllowedRootEntry {
  lane: string;
  resolvedRoot: string;
}

interface DeniedRootEntry {
  lexicalRoot: string;
  resolvedRoot: string;
  lane?: string;
}

interface ResolvedLanePolicy {
  restrictedSinks: string[] | undefined;
  deniedLanes: Set<string>;
  allowedLanes: Set<string> | undefined;
  deniedRoots: DeniedRootEntry[];
  allowedRoots: AllowedRootEntry[];
  deniedRemotes: string[];
  allowedRemotes: string[] | undefined;
  knownRootParents: Set<string>;
  requireContext: boolean;
  homeDir: string;
  explicitRequestBaseDir: string | undefined;
  caseInsensitiveDenied: boolean;
  maxDepth: number;
}

interface ExtractedCandidate {
  raw: string;
  source: string;
  strict: boolean;
  fieldPath?: string;
  baseDirOverride?: string;
  failClosedReason?: string;
}

const DEFAULT_MAX_DEPTH = 64;
const MAX_URI_DECODE_PASSES = 5;
const MAX_SANITIZED_PATH_LENGTH = 256;
const MAX_SINK_IDENTIFIER_LENGTH = 256;
const REDACTED_INVALID_SINK = '<invalid-sink>';
const UNICODE_CF_OR_SPACE_RE = /^[\p{Cf}\p{Zs}\p{Zl}\p{Zp}]$/u;

const PATH_LIKE_KEYS = new Set([
  'path',
  'paths',
  'file',
  'files',
  'filepath',
  'file_path',
  'filename',
  'file_name',
  'dir',
  'dirs',
  'directory',
  'folder',
  'root',
  'roots',
  'cwd',
  'workdir',
  'working_dir',
  'workingdir',
  'working_directory',
  'workingdirectory',
  'repo',
  'repopath',
  'repo_path',
  'repository',
  'workspace',
  'workspacepath',
  'workspace_path',
  'uri',
  'uris',
  'url',
  'urls',
  'location',
  'target',
  'source',
  'src',
  'dest',
  'destination',
  'inputpath',
  'input_path',
  'outputpath',
  'output_path',
]);

const PATH_KEY_SUFFIX_RE =
  /(?:path|paths|file|files|dir|dirs|directory|folder|uri|uris|root|roots|cwd|repo|repository|workspace|location)$/i;

const LANE_LIKE_KEYS = new Set([
  'lane',
  'repolane',
  'repo_lane',
  'worklane',
  'work_lane',
]);

const RECOGNIZED_STACK_KEYS = new Set([
  'lanes',
  'repos',
  'repositories',
  'projects',
  'allowedLaneRoots',
  'deniedLaneRoots',
  'allowedLanes',
  'deniedLanes',
  'allowedRemotes',
  'deniedRemotes',
]);

const RECOGNIZED_POLICY_KEYS = new Set([
  ...RECOGNIZED_STACK_KEYS,
  'sink',
  'restrictedSinks',
  'stackConfigPath',
  'requireContext',
]);

const ALLOWED_POLICY_KEYS = new Set([
  ...RECOGNIZED_POLICY_KEYS,
  'version',
  'metadata',
  'description',
]);

function isHexPair(str: string, idx: number, a: string, b: string): boolean {
  if (idx + 1 >= str.length) return false;
  return str[idx]!.toLowerCase() === a && str[idx + 1]!.toLowerCase() === b;
}

/**
 * Strictly O(N) monotonic scanner for percent-encoded path traversal/separator/null sequences
 * (`%(25)*(2f|5c|00)`, `.%(25)*2e`, `%(25)*2e.`, `%(25)*2e%(25)*2e`).
 */
function hasEncodedTraversal(input: string): boolean {
  let i = input.indexOf('%');
  while (i !== -1) {
    const start = i;
    let j = i + 1;
    while (j + 1 < input.length && input[j] === '2' && input[j + 1] === '5') {
      j += 2;
    }
    if (j + 1 < input.length) {
      if (
        isHexPair(input, j, '2', 'f') ||
        isHexPair(input, j, '5', 'c') ||
        isHexPair(input, j, '0', '0')
      ) {
        return true;
      }
      if (isHexPair(input, j, '2', 'e')) {
        const after = j + 2;
        if (start > 0 && input[start - 1] === '.') {
          return true;
        }
        if (after < input.length && input[after] === '.') {
          return true;
        }
        if (after < input.length && input[after] === '%') {
          let k = after + 1;
          while (k + 1 < input.length && input[k] === '2' && input[k + 1] === '5') {
            k += 2;
          }
          if (isHexPair(input, k, '2', 'e')) {
            return true;
          }
        }
      }
    }
    i = input.indexOf('%', j);
  }
  return false;
}

/**
 * Strictly O(N) monotonic scanner for forbidden percent-encodings in `file://` URIs
 * (`%(25)*(2e|2f|5c|00)`).
 */
function hasForbiddenFileUriEncoding(input: string): boolean {
  let i = input.indexOf('%');
  while (i !== -1) {
    let j = i + 1;
    while (j + 1 < input.length && input[j] === '2' && input[j + 1] === '5') {
      j += 2;
    }
    if (
      isHexPair(input, j, '2', 'e') ||
      isHexPair(input, j, '2', 'f') ||
      isHexPair(input, j, '5', 'c') ||
      isHexPair(input, j, '0', '0')
    ) {
      return true;
    }
    i = input.indexOf('%', j);
  }
  return false;
}

/**
 * Strictly O(N) monotonic scanner for percent-encoded null bytes (`%(25)*00`).
 */
function hasEncodedNullByte(input: string): boolean {
  let i = input.indexOf('%');
  while (i !== -1) {
    let j = i + 1;
    while (j + 1 < input.length && input[j] === '2' && input[j + 1] === '5') {
      j += 2;
    }
    if (isHexPair(input, j, '0', '0')) {
      return true;
    }
    i = input.indexOf('%', j);
  }
  return false;
}

/**
 * Checks whether `input` starts directly with a percent-encoded dot/separator/null sequence
 * (`%(25)*(2e|2f|5c|00)`) so leading `%` delimiter stripping never corrupts `%2e%2e%2f`.
 */
function startsWithForbiddenEncoding(input: string): boolean {
  if (input.length < 3 || input[0] !== '%') {
    return false;
  }
  let j = 1;
  while (j + 1 < input.length && input[j] === '2' && input[j + 1] === '5') {
    j += 2;
  }
  return (
    isHexPair(input, j, '2', 'e') ||
    isHexPair(input, j, '2', 'f') ||
    isHexPair(input, j, '5', 'c') ||
    isHexPair(input, j, '0', '0')
  );
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function isPathLikeKey(key: string): boolean {
  return PATH_LIKE_KEYS.has(key.toLowerCase()) || PATH_KEY_SUFFIX_RE.test(key);
}

function isLaneLikeKey(key: string): boolean {
  return LANE_LIKE_KEYS.has(key.toLowerCase());
}

/**
 * Sanitizes a path/lane/reason snippet for error output: removes control characters,
 * scrubs any embedded secret tokens, and caps length.
 */
function sanitizePathForOutput(raw: string): string {
  const noControls = raw.replace(/[\x00-\x1f\x7f]/g, ' ').trim();
  const redacted = redactTextWithUnderscoreBoundaries(noControls).text;
  if (redacted.length > MAX_SANITIZED_PATH_LENGTH) {
    return `${redacted.slice(0, MAX_SANITIZED_PATH_LENGTH - 3)}...`;
  }
  return redacted;
}

function stripTrailingSeparators(p: string): string {
  if (p === '/' || p === '\\' || /^[A-Za-z]:[\\/]$/.test(p)) {
    return p;
  }
  const stripped = p.replace(/[\\/]+$/, '');
  return stripped.length > 0 ? stripped : '/';
}

function isWindowsDrivePath(value: string): boolean {
  return /^[A-Za-z]:[\\/]/.test(value);
}

function isUncPath(value: string): boolean {
  return /^\\\\[^\\]/.test(value);
}

function parseEnvList(value: string | undefined, splitColons = false): string[] {
  if (!value) {
    return [];
  }
  const initial = value
    .split(/[,;\n\r]+/)
    .map((item) => item.trim())
    .filter((item) => item.length > 0);

  if (!splitColons) {
    return initial;
  }

  const out: string[] = [];
  for (const item of initial) {
    if (isWindowsDrivePath(item) || /^file:/i.test(item)) {
      out.push(item);
      continue;
    }
    if (item.includes(':')) {
      for (const part of item.split(':')) {
        const trimmed = part.trim();
        if (trimmed.length > 0) {
          out.push(trimmed);
        }
      }
    } else {
      out.push(item);
    }
  }
  return out;
}

function trimAsciiSpaces(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && value.charCodeAt(start) === 0x20) {
    start++;
  }
  while (end > start && value.charCodeAt(end - 1) === 0x20) {
    end--;
  }
  return start === 0 && end === value.length ? value : value.slice(start, end);
}

function sanitizeSinkForOutput(sink: string): string {
  const redacted = redactTextWithUnderscoreBoundaries(sink).text;
  return redacted === sink ? sink : REDACTED_INVALID_SINK;
}

function exceedsCodePointLimit(value: string, maxCodePoints: number): boolean {
  if (value.length <= maxCodePoints) {
    return false;
  }
  let count = 0;
  for (let i = 0; i < value.length; ) {
    const cp = value.codePointAt(i)!;
    i += cp > 0xffff ? 2 : 1;
    count++;
    if (count > maxCodePoints) {
      return true;
    }
  }
  return false;
}

/**
 * Returns true for any control, invisible/format (`Cf`), Unicode Tag-block (`U+E0000..U+E007F`),
 * Variation Selector (`U+FE00..U+FE0F`, `U+E0100..U+E01EF`), CGJ (`U+034F`), Default_Ignorable
 * fillers (`U+115F..U+1160`, `U+17B4..U+17B5`, `U+180B..U+180D`, `U+180F`, `U+2800`), lone
 * surrogate, or non-ASCII whitespace (including NBSP `U+00A0`) code point.
 * Plain ASCII space (`0x20`) is checked separately so leading/trailing ASCII spaces can be
 * trimmed while interior spaces are rejected.
 */
function isDisallowedSinkCodePoint(cp: number, ch: string): boolean {
  if (cp >= 0x21 && cp <= 0x7e) {
    return false;
  }
  if (cp === 0x20) {
    return false;
  }
  if (cp <= 0x1f || cp === 0x7f || (cp >= 0x80 && cp <= 0x9f)) {
    return true;
  }
  if (cp >= 0xd800 && cp <= 0xdfff) {
    return true;
  }
  if (
    cp === 0x00a0 ||
    cp === 0x00ad ||
    cp === 0x034f ||
    cp === 0x061c ||
    cp === 0x115f ||
    cp === 0x1160 ||
    cp === 0x1680 ||
    cp === 0x17b4 ||
    cp === 0x17b5 ||
    (cp >= 0x180b && cp <= 0x180f) ||
    (cp >= 0x2000 && cp <= 0x200f) ||
    (cp >= 0x2028 && cp <= 0x202f) ||
    (cp >= 0x205f && cp <= 0x206f) ||
    cp === 0x2800 ||
    cp === 0x3000 ||
    (cp >= 0xfe00 && cp <= 0xfe0f) ||
    cp === 0xfeff ||
    (cp >= 0xfff9 && cp <= 0xfffb) ||
    (cp >= 0xe0000 && cp <= 0xe007f) ||
    (cp >= 0xe0100 && cp <= 0xe01ef)
  ) {
    return true;
  }
  return UNICODE_CF_OR_SPACE_RE.test(ch);
}

function stripDisallowedAndSpacesLinear(input: string): string {
  let changed = false;
  for (let i = 0; i < input.length; ) {
    const cp = input.codePointAt(i)!;
    const step = cp > 0xffff ? 2 : 1;
    const ch = step === 1 ? input[i]! : input.slice(i, i + step);
    if (cp === 0x20 || isDisallowedSinkCodePoint(cp, ch)) {
      changed = true;
      break;
    }
    i += step;
  }
  if (!changed) {
    return input;
  }
  const parts: string[] = [];
  let segStart = 0;
  for (let i = 0; i < input.length; ) {
    const cp = input.codePointAt(i)!;
    const step = cp > 0xffff ? 2 : 1;
    const ch = step === 1 ? input[i]! : input.slice(i, i + step);
    if (cp === 0x20 || isDisallowedSinkCodePoint(cp, ch)) {
      if (i > segStart) {
        parts.push(input.slice(segStart, i));
      }
      segStart = i + step;
    }
    i += step;
  }
  if (segStart < input.length) {
    parts.push(input.slice(segStart));
  }
  return parts.join('');
}

/**
 * Strictly O(N) normalization for sink pattern matching: strips disallowed invisible/format/tag/
 * control/variation-selector/whitespace characters, applies NFKC, strips any newly introduced
 * whitespace/disallowed characters, and folds to lowercase.
 */
function normalizeSinkForPatternMatch(raw: string): string {
  if (typeof raw !== 'string' || raw.length === 0) {
    return '';
  }
  const stripped = stripDisallowedAndSpacesLinear(raw);
  if (stripped.length === 0) {
    return '';
  }
  const nfkc = stripped.normalize('NFKC');
  const clean = stripDisallowedAndSpacesLinear(nfkc);
  return clean.toLowerCase();
}

/**
 * Strictly linear-time O(N*M) wildcard matcher for `*` and `?` over Unicode code points
 * with zero regex backtracking.
 */
function matchGlobLinear(text: string, pattern: string): boolean {
  const tChars = Array.from(text);
  const pChars = Array.from(pattern);
  let ti = 0;
  let pi = 0;
  const tLen = tChars.length;
  const pLen = pChars.length;
  let starIdx = -1;
  let matchIdx = 0;

  while (ti < tLen) {
    if (pi < pLen && (pChars[pi] === '?' || pChars[pi] === tChars[ti])) {
      ti++;
      pi++;
    } else if (pi < pLen && pChars[pi] === '*') {
      starIdx = pi;
      matchIdx = ti;
      pi++;
    } else if (starIdx !== -1) {
      pi = starIdx + 1;
      matchIdx++;
      ti = matchIdx;
    } else {
      return false;
    }
  }

  while (pi < pLen && pChars[pi] === '*') {
    pi++;
  }
  return pi === pLen;
}

type SinkInspectionResult =
  | { ok: true; sink: string; normalized: string }
  | { ok: false; code: LaneDenyCode; reason: string; sinkForOutput: string };

/**
 * Validates a sink identifier fail-closed in strictly O(N) time with zero-echo diagnostics.
 * Leading/trailing plain ASCII spaces (`0x20`) are trimmed; interior whitespace, controls
 * (`C0`/`DEL`/`C1`), invisible/format (`Cf`), Unicode Tag-block (`U+E0000..U+E007F`),
 * Variation Selectors (`U+FE00..U+FE0F`, `U+E0100..U+E01EF`), CGJ (`U+034F`), non-ASCII
 * whitespace (including NBSP), NFKC-mutable confusables, and oversized inputs fail closed.
 */
function inspectSinkIdentifier(raw: unknown): SinkInspectionResult {
  if (typeof raw !== 'string') {
    return {
      ok: false,
      code: 'LANE_POLICY_INVALID_FAIL_CLOSED',
      reason: 'Target sink identifier must be a non-empty string',
      sinkForOutput: '',
    };
  }
  if (exceedsCodePointLimit(raw, MAX_SINK_IDENTIFIER_LENGTH)) {
    return {
      ok: false,
      code: 'LANE_ISOLATION_DENIED',
      reason: 'Target sink identifier exceeds maximum allowed length (fail-closed)',
      sinkForOutput: REDACTED_INVALID_SINK,
    };
  }
  const trimmed = trimAsciiSpaces(raw);
  if (trimmed.length === 0) {
    return {
      ok: false,
      code: 'LANE_POLICY_INVALID_FAIL_CLOSED',
      reason: 'Target sink identifier is missing or empty',
      sinkForOutput: '',
    };
  }
  for (let i = 0; i < trimmed.length; ) {
    const cp = trimmed.codePointAt(i)!;
    const step = cp > 0xffff ? 2 : 1;
    const ch = step === 1 ? trimmed[i]! : trimmed.slice(i, i + step);
    if (cp === 0x20) {
      return {
        ok: false,
        code: 'LANE_ISOLATION_DENIED',
        reason: 'Target sink identifier contains disallowed interior whitespace (fail-closed)',
        sinkForOutput: REDACTED_INVALID_SINK,
      };
    }
    if (isDisallowedSinkCodePoint(cp, ch)) {
      return {
        ok: false,
        code: 'LANE_ISOLATION_DENIED',
        reason:
          'Target sink identifier contains disallowed control, invisible, or whitespace characters (fail-closed)',
        sinkForOutput: REDACTED_INVALID_SINK,
      };
    }
    i += step;
  }
  const nfkc = trimmed.normalize('NFKC');
  if (nfkc !== trimmed) {
    return {
      ok: false,
      code: 'LANE_ISOLATION_DENIED',
      reason:
        'Target sink identifier contains NFKC-mutable or confusable Unicode characters (fail-closed)',
      sinkForOutput: REDACTED_INVALID_SINK,
    };
  }
  return {
    ok: true,
    sink: trimmed,
    normalized: trimmed.toLowerCase(),
  };
}

function parseEnvSinkList(value: string | undefined): string[] {
  if (!value) {
    return [];
  }
  const parts = value.split(/[,;\n\r]+/);
  const out: string[] = [];
  for (let i = 0; i < parts.length; i++) {
    const rawItem = parts[i]!;
    if (trimAsciiSpaces(rawItem).length === 0) {
      continue;
    }
    const check = inspectSinkIdentifier(rawItem);
    if (!check.ok) {
      throw new Error(
        `Invalid sink pattern in "MCP_CORDON_RESTRICTED_SINKS[${out.length}]": ${check.reason}`
      );
    }
    out.push(check.sink);
  }
  return out;
}

export function matchesSinkPattern(sink: string, patterns: readonly string[]): boolean {
  if (typeof sink !== 'string' || !Array.isArray(patterns)) {
    return false;
  }
  const normalizedSink = normalizeSinkForPatternMatch(sink);
  if (!normalizedSink) {
    return false;
  }
  for (const rawPattern of patterns) {
    if (typeof rawPattern !== 'string') continue;
    const pattern = normalizeSinkForPatternMatch(rawPattern);
    if (!pattern) continue;
    if (pattern === normalizedSink) {
      return true;
    }
    if (pattern.includes('*') || pattern.includes('?')) {
      if (matchGlobLinear(normalizedSink, pattern)) {
        return true;
      }
    }
  }
  return false;
}

function isInsideRoot(
  candidatePath: string,
  rootPath: string,
  caseInsensitive = false
): boolean {
  let cand = stripTrailingSeparators(candidatePath);
  let root = stripTrailingSeparators(rootPath);
  if (caseInsensitive) {
    cand = cand.toLowerCase();
    root = root.toLowerCase();
  }
  if (cand === root) {
    return true;
  }
  const rootWithSep = root.endsWith(sep) ? root : root + sep;
  return cand.startsWith(rootWithSep);
}

function expandTilde(
  inputPath: string,
  homeDir: string
): { ok: true; path: string } | { ok: false; reason: string } {
  if (inputPath === '~') {
    return { ok: true, path: homeDir };
  }
  if (inputPath.startsWith('~/') || inputPath.startsWith('~\\')) {
    return { ok: true, path: join(homeDir, inputPath.slice(2)) };
  }
  if (inputPath.startsWith('~')) {
    return { ok: false, reason: 'Unsupported tilde user expansion (fail-closed)' };
  }
  return { ok: true, path: inputPath };
}

function decodeUriRepeatedly(input: string): string {
  let current = input;
  for (let i = 0; i < MAX_URI_DECODE_PASSES; i++) {
    const decoded = decodeURIComponent(current);
    if (decoded === current) {
      break;
    }
    current = decoded;
  }
  return current;
}

type FileUriResolution =
  | { kind: 'not_file_uri' }
  | { kind: 'ok'; path: string }
  | { kind: 'error'; reason: string };

function parseStrictFileUri(input: string): FileUriResolution {
  const trimmed = input.trim();
  const stripped = trimmed.replace(/[\t\r\n]/g, '');
  if (!/^file:/i.test(stripped)) {
    return { kind: 'not_file_uri' };
  }
  if (/[\x00-\x1f]/.test(input)) {
    return { kind: 'error', reason: 'Control character in file:// URI' };
  }
  if (trimmed.includes('?') || trimmed.includes('#')) {
    return { kind: 'error', reason: 'Query or fragment not permitted in file:// URI' };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { kind: 'error', reason: 'Malformed file:// URI' };
  }

  if (parsed.search !== '' || parsed.hash !== '') {
    return { kind: 'error', reason: 'Query or fragment not permitted in file:// URI' };
  }

  // Extract raw un-collapsed URI path BEFORE WHATWG URL collapses `..` lexically,
  // so symlink-followed `deep-link/../secret.txt` reaches resolvePathSymlinkSafe intact.
  const afterScheme = trimmed.slice(5);
  let rawPathname: string;
  if (afterScheme.startsWith('//')) {
    const afterSlashes = afterScheme.slice(2);
    const firstSlash = afterSlashes.indexOf('/');
    if (firstSlash === -1) {
      return { kind: 'error', reason: 'Malformed file:// URI' };
    }
    const rawHost = afterSlashes.slice(0, firstSlash);
    if (rawHost !== '' && rawHost.toLowerCase() !== 'localhost') {
      return { kind: 'error', reason: 'Remote or unsupported file:// URI host' };
    }
    rawPathname = afterSlashes.slice(firstSlash);
  } else if (afterScheme.startsWith('/')) {
    rawPathname = afterScheme;
  } else {
    rawPathname = parsed.pathname;
  }

  if (
    hasForbiddenFileUriEncoding(rawPathname) ||
    hasForbiddenFileUriEncoding(parsed.pathname)
  ) {
    return {
      kind: 'error',
      reason: 'Encoded dot, separator, or null byte not permitted in file:// URI',
    };
  }

  let decodedOnce: string;
  try {
    const multiDecoded = decodeUriRepeatedly(rawPathname);
    if (multiDecoded.includes('\0')) {
      return { kind: 'error', reason: 'Null byte in file:// URI' };
    }
    if (hasForbiddenFileUriEncoding(multiDecoded)) {
      return {
        kind: 'error',
        reason: 'Nested percent-encoding not permitted in file:// URI',
      };
    }
    decodedOnce = decodeURIComponent(rawPathname);
  } catch {
    return { kind: 'error', reason: 'Malformed percent-encoding in file:// URI' };
  }

  try {
    // Validate platform host/drive rules via fileURLToPath(parsed), then construct un-collapsed fsPath.
    fileURLToPath(parsed);
    let fsPath: string;
    if (sep === '\\') {
      let winCandidate = decodedOnce;
      if (/^\/[A-Za-z]:\//.test(winCandidate)) {
        winCandidate = winCandidate.slice(1);
      }
      if (!isWindowsDrivePath(winCandidate)) {
        return { kind: 'error', reason: 'Remote or unsupported file:// URI host' };
      }
      fsPath = winCandidate.replace(/\//g, '\\');
    } else {
      if (rawPathname.includes('\\') || decodedOnce.includes('\\') || !decodedOnce.startsWith('/')) {
        return { kind: 'error', reason: 'Malformed file:// URI' };
      }
      fsPath = decodedOnce;
    }

    if (fsPath.includes('\0')) {
      return { kind: 'error', reason: 'Null byte in resolved file:// URI' };
    }
    if (hasEncodedTraversal(fsPath)) {
      return {
        kind: 'error',
        reason: 'Percent-encoded traversal sequence in resolved file:// URI',
      };
    }
    return { kind: 'ok', path: fsPath };
  } catch {
    return { kind: 'error', reason: 'Remote or unsupported file:// URI host' };
  }
}

function isNonFileUri(input: string): boolean {
  const trimmed = input.trim();
  if (isWindowsDrivePath(trimmed)) {
    return false;
  }
  return (
    /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^\s,;]+$/.test(trimmed) &&
    !/^file:/i.test(trimmed)
  );
}

function startsWithNonFileUriScheme(input: string): boolean {
  const trimmed = input.trim();
  if (isWindowsDrivePath(trimmed)) {
    return false;
  }
  return /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) && !/^file:/i.test(trimmed);
}

function hasDotDotSegment(value: string): boolean {
  return /(?:^|[\\/])\.\.(?:[\\/]|$)/.test(value);
}

export interface CanonicalizedLanePath {
  lexicalPath: string;
  resolvedPath: string;
}

type CanonicalizeOutcome =
  | { ok: true; value: CanonicalizedLanePath }
  | { ok: false; code: LaneDenyCode; reason: string };

type MultiCanonicalizeOutcome =
  | { ok: true; values: CanonicalizedLanePath[] }
  | { ok: false; code: LaneDenyCode; reason: string };

function canonicalizeSingleFsPath(
  fsPath: string,
  options?: { baseDir?: string; homeDir?: string }
): CanonicalizeOutcome {
  if (fsPath.includes('\0')) {
    return {
      ok: false,
      code: 'LANE_ISOLATION_DENIED',
      reason: 'Null byte detected in path',
    };
  }

  const effectiveHome = options?.homeDir ?? homedir();
  const tildeExpanded = expandTilde(fsPath, effectiveHome);
  if (!tildeExpanded.ok) {
    return {
      ok: false,
      code: 'LANE_ISOLATION_DENIED',
      reason: tildeExpanded.reason,
    };
  }
  const expandedFsPath = tildeExpanded.path;

  let lexicalPath: string;
  let resolvedBaseDir: string | undefined;

  if (isAbsolute(expandedFsPath)) {
    lexicalPath = stripTrailingSeparators(normalize(expandedFsPath));
  } else {
    if (!options?.baseDir) {
      return {
        ok: false,
        code: 'LANE_UNRESOLVED_FAIL_CLOSED',
        reason: 'Relative path provided without verifiable absolute cwd/baseDir context',
      };
    }
    const expandedBase = expandTilde(options.baseDir, effectiveHome);
    if (!expandedBase.ok) {
      return {
        ok: false,
        code: 'LANE_ISOLATION_DENIED',
        reason: expandedBase.reason,
      };
    }
    if (!isAbsolute(expandedBase.path)) {
      return {
        ok: false,
        code: 'LANE_UNRESOLVED_FAIL_CLOSED',
        reason: 'Relative baseDir cannot anchor relative paths safely (explicit absolute baseDir required)',
      };
    }
    resolvedBaseDir = stripTrailingSeparators(expandedBase.path);
    lexicalPath = stripTrailingSeparators(resolve(resolvedBaseDir, expandedFsPath));
  }

  try {
    // Pass RAW expandedFsPath (NOT lexically normalized) so resolvePathSymlinkSafe
    // resolves symlinks component-by-component BEFORE collapsing `..`!
    const rawResolved = resolvePathSymlinkSafe(expandedFsPath, resolvedBaseDir);
    const resolvedPath = stripTrailingSeparators(rawResolved);
    return {
      ok: true,
      value: {
        lexicalPath,
        resolvedPath,
      },
    };
  } catch (err) {
    if (
      err instanceof SymlinkLoopError ||
      (err as NodeJS.ErrnoException)?.code === 'ELOOP'
    ) {
      return {
        ok: false,
        code: 'LANE_ISOLATION_DENIED',
        reason: 'Symlink loop or maximum symlink depth exceeded',
      };
    }
    return {
      ok: false,
      code: 'LANE_ISOLATION_DENIED',
      reason: 'Failed to canonicalize path safely',
    };
  }
}

/**
 * Expands a single candidate string into all security-relevant canonical path forms:
 * - Raw form (for non-URL-decoding tools)
 * - Percent-decoded form (when encoded traversal/separators are present — BOTH raw and decoded are checked!)
 * - Slash-normalized form (when backslashes appear on POSIX — BOTH raw and normalized are checked!)
 * - Fails closed on Windows drive/UNC paths on POSIX (while also checking their POSIX-normalized root against deniedRoots)
 */
function canonicalizeLanePathVariants(
  inputPath: string,
  options?: { baseDir?: string; homeDir?: string; deniedRoots?: DeniedRootEntry[]; caseInsensitiveDenied?: boolean }
): MultiCanonicalizeOutcome {
  if (typeof inputPath !== 'string' || inputPath.trim().length === 0) {
    return {
      ok: false,
      code: 'LANE_UNRESOLVED_FAIL_CLOSED',
      reason: 'Empty path cannot be resolved to an allowed lane',
    };
  }

  if (inputPath.includes('\0') || hasEncodedNullByte(inputPath)) {
    return {
      ok: false,
      code: 'LANE_ISOLATION_DENIED',
      reason: 'Null byte detected in path',
    };
  }

  const trimmed = inputPath.trim();
  const fileUri = parseStrictFileUri(trimmed);
  if (fileUri.kind === 'error') {
    return {
      ok: false,
      code: 'LANE_ISOLATION_DENIED',
      reason: fileUri.reason,
    };
  }

  const baseFsPath = fileUri.kind === 'ok' ? fileUri.path : trimmed;
  const fsVariants: string[] = [baseFsPath];

  // If percent-encoded traversal/separators appear (including mixed .%2e / %2e.),
  // evaluate BOTH the raw path AND the decoded path (never overwrite raw!).
  if (hasEncodedTraversal(baseFsPath)) {
    let decoded: string;
    try {
      decoded = decodeUriRepeatedly(baseFsPath);
    } catch {
      return {
        ok: false,
        code: 'LANE_ISOLATION_DENIED',
        reason: 'Malformed percent-encoding in path',
      };
    }
    if (decoded.includes('\0') || hasEncodedTraversal(decoded)) {
      return {
        ok: false,
        code: 'LANE_ISOLATION_DENIED',
        reason: 'Malformed or nested percent-encoded path traversal',
      };
    }
    if (decoded !== baseFsPath) {
      fsVariants.push(decoded);
    }
  }

  // Cross-platform hardening on POSIX: never treat Windows drive/UNC paths as harmless relative filenames,
  // and also evaluate backslash-to-slash normalized variants so `..\..\work\secret.ts` is caught.
  if (sep === '/') {
    const expandedVariants: string[] = [];
    for (const variant of fsVariants) {
      if (isWindowsDrivePath(variant) || isUncPath(variant)) {
        // Check if stripping drive letter / UNC prefix matches a denied root to give the sharpest error code.
        const posixShadow = isWindowsDrivePath(variant)
          ? stripTrailingSeparators(normalize(variant.slice(2).replace(/\\/g, '/')))
          : stripTrailingSeparators(normalize(variant.replace(/\\/g, '/')));
        const hitsDenied = (options?.deniedRoots ?? []).some(
          (d) =>
            isInsideRoot(posixShadow, d.resolvedRoot, options?.caseInsensitiveDenied) ||
            isInsideRoot(posixShadow, d.lexicalRoot, options?.caseInsensitiveDenied)
        );
        return {
          ok: false,
          code: hitsDenied ? 'LANE_ISOLATION_DENIED' : 'LANE_UNRESOLVED_FAIL_CLOSED',
          reason: hitsDenied
            ? 'Cross-platform Windows/UNC path references a denied lane root'
            : 'Windows drive or UNC path cannot be resolved into a POSIX allowed lane (fail-closed)',
        };
      }

      expandedVariants.push(variant);
      if (variant.includes('\\ ')) {
        const unescapedSpaces = variant.replace(/\\ /g, ' ');
        if (unescapedSpaces !== variant) {
          expandedVariants.push(unescapedSpaces);
          // Only slash-normalize remaining non-space backslashes so POSIX `\ ` is never exploded into `/ `.
          if (unescapedSpaces.includes('\\')) {
            const unescapedSlash = unescapedSpaces.replace(/\\/g, '/');
            if (unescapedSlash !== unescapedSpaces) {
              expandedVariants.push(unescapedSlash);
            }
          }
        }
      } else if (variant.includes('\\')) {
        const slashNormalized = variant.replace(/\\/g, '/');
        if (slashNormalized !== variant) {
          expandedVariants.push(slashNormalized);
        }
      }
    }
    fsVariants.length = 0;
    fsVariants.push(...expandedVariants);
  }

  const results: CanonicalizedLanePath[] = [];
  for (const variant of fsVariants) {
    const res = canonicalizeSingleFsPath(variant, options);
    if (!res.ok) {
      return res;
    }
    results.push(res.value);
  }

  return { ok: true, values: results };
}

/**
 * Canonicalizes a candidate path securely:
 * - Rejects null bytes and invalid/double-encoded `file://` URIs
 * - Expands `~` / `~/` against `homeDir`
 * - Resolves relative paths strictly against an explicit absolute `baseDir` (never `process.cwd()`)
 * - Resolves symlinks component-by-component BEFORE collapsing `..` via `resolvePathSymlinkSafe`
 */
export function canonicalizeLanePath(
  inputPath: string,
  options?: { baseDir?: string; homeDir?: string }
): CanonicalizeOutcome {
  const multi = canonicalizeLanePathVariants(inputPath, options);
  if (!multi.ok) {
    return multi;
  }
  return { ok: true, value: multi.values[multi.values.length - 1]! };
}

/**
 * Loads and parses a JSON or YAML lane policy / `stack.yaml` configuration file strictly.
 * - `.yaml`/`.yml` files are ALWAYS parsed with `parseYamlStrict` (never `JSON.parse`).
 * - `.json` files are parsed with `parseJsonStrict` (rejecting duplicate keys and forbidden keys).
 * Throws an Error on missing, unreadable, malformed, or non-object files.
 */
export function loadLanePolicyFile(filePath: string): Record<string, unknown> {
  let st: ReturnType<typeof statSync>;
  try {
    st = statSync(filePath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code ?? 'ERR';
    throw new Error(`Unable to read lane config "${filePath}" (${code})`);
  }

  if (!st.isFile()) {
    throw new Error(`Lane config path "${filePath}" is not a regular file`);
  }

  let raw: string;
  try {
    raw = readFileSync(filePath, 'utf8');
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code ?? 'ERR';
    throw new Error(`Failed reading lane config "${filePath}" (${code})`);
  }

  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    throw new Error(`Lane config "${filePath}" is empty`);
  }

  const lower = filePath.toLowerCase();
  let parsed: unknown;
  if (lower.endsWith('.yaml') || lower.endsWith('.yml')) {
    try {
      parsed = parseYamlStrict(raw);
    } catch (err) {
      const msg =
        err instanceof YamlParseError || err instanceof Error ? err.message : String(err);
      throw new Error(`Invalid YAML in "${filePath}": ${msg}`);
    }
  } else if (lower.endsWith('.json') || trimmed.startsWith('{')) {
    try {
      parsed = parseJsonStrict(trimmed);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new Error(`Invalid JSON in "${filePath}": ${msg}`);
    }
  } else {
    try {
      parsed = parseYamlStrict(raw);
    } catch (err) {
      const msg =
        err instanceof YamlParseError || err instanceof Error ? err.message : String(err);
      throw new Error(`Invalid YAML in "${filePath}": ${msg}`);
    }
  }

  if (!isPlainRecord(parsed)) {
    throw new Error(`Lane config "${filePath}" must decode to a top-level mapping/object`);
  }

  return parsed;
}

function validateSinkPatternArray(value: unknown, fieldName: string): string[] {
  if (!Array.isArray(value)) {
    throw new Error(`Expected "${fieldName}" to be an array of strings`);
  }
  const out: string[] = [];
  for (let i = 0; i < value.length; i++) {
    const item = value[i];
    const check = inspectSinkIdentifier(item);
    if (!check.ok) {
      throw new Error(`Invalid sink pattern in "${fieldName}[${i}]": ${check.reason}`);
    }
    out.push(check.sink);
  }
  return out;
}

function validateStringArray(
  value: unknown,
  fieldName: string,
  allowNullBytes = false
): string[] {
  if (value === undefined || value === null) {
    return [];
  }
  if (!Array.isArray(value)) {
    throw new Error(`Expected "${fieldName}" to be an array of strings`);
  }
  const out: string[] = [];
  for (let i = 0; i < value.length; i++) {
    const item = value[i];
    if (typeof item !== 'string' || item.trim().length === 0) {
      throw new Error(`Expected "${fieldName}[${i}]" to be a non-empty string`);
    }
    if (!allowNullBytes && item.includes('\0')) {
      throw new Error(`Null byte not allowed in "${fieldName}[${i}]"`);
    }
    out.push(item.trim());
  }
  return out;
}

function extractRootPathFromRepoEntry(entry: unknown, label: string): string {
  if (typeof entry === 'string') {
    if (entry.trim().length === 0 || entry.includes('\0')) {
      throw new Error(`Invalid root path in ${label}`);
    }
    return entry.trim();
  }
  if (!isPlainRecord(entry)) {
    throw new Error(`Expected string or object in ${label}`);
  }
  const candidate = entry.path ?? entry.root ?? entry.dir;
  if (typeof candidate !== 'string' || candidate.trim().length === 0 || candidate.includes('\0')) {
    throw new Error(`Missing or invalid "path"/"root"/"dir" in ${label}`);
  }
  return candidate.trim();
}

function parseRepoCollection(
  raw: unknown,
  fieldName: string
): Array<{
  path: string;
  lane?: string;
  remotes: string[];
  explicitlyDenied: boolean;
  explicitlyAllowed: boolean;
}> {
  if (raw === undefined || raw === null) {
    return [];
  }
  const entries: Array<{ item: unknown; label: string }> = [];
  if (Array.isArray(raw)) {
    for (let i = 0; i < raw.length; i++) {
      entries.push({ item: raw[i], label: `${fieldName}[${i}]` });
    }
  } else if (isPlainRecord(raw)) {
    for (const [key, val] of Object.entries(raw)) {
      entries.push({ item: val, label: `${fieldName}.${key}` });
    }
  } else {
    throw new Error(`Expected "${fieldName}" to be an array or object`);
  }

  const out: Array<{
    path: string;
    lane?: string;
    remotes: string[];
    explicitlyDenied: boolean;
    explicitlyAllowed: boolean;
  }> = [];

  for (const { item, label } of entries) {
    if (!isPlainRecord(item)) {
      throw new Error(`Expected object entry at ${label}`);
    }
    const repoPath = extractRootPathFromRepoEntry(item, label);
    let lane: string | undefined;
    if (item.lane !== undefined) {
      if (typeof item.lane !== 'string' || item.lane.trim().length === 0) {
        throw new Error(`Invalid "lane" in ${label}`);
      }
      lane = item.lane.trim().toLowerCase();
    }

    const remotes: string[] = [];
    if (item.remote !== undefined) {
      if (
        typeof item.remote !== 'string' ||
        item.remote.trim().length === 0 ||
        item.remote.includes('\0')
      ) {
        throw new Error(`Invalid "remote" in ${label}`);
      }
      remotes.push(item.remote.trim());
    }
    if (item.remotes !== undefined && item.remotes !== null) {
      remotes.push(...validateStringArray(item.remotes, `${label}.remotes`));
    }

    for (const boolKey of [
      'denied',
      'restricted',
      'isolated',
      'allowed',
      'allowRestrictedSinks',
    ] as const) {
      if (item[boolKey] !== undefined && typeof item[boolKey] !== 'boolean') {
        throw new Error(`Expected boolean for "${label}.${boolKey}"`);
      }
    }

    const explicitlyDenied =
      item.denied === true ||
      item.restricted === true ||
      item.isolated === true ||
      item.allowed === false ||
      item.allowRestrictedSinks === false;

    const explicitlyAllowed =
      !explicitlyDenied &&
      (item.allowed === true || item.allowRestrictedSinks === true);

    out.push({ path: repoPath, lane, remotes, explicitlyDenied, explicitlyAllowed });
  }

  return out;
}

interface ParsedConfigDocument {
  sink?: string;
  restrictedSinks?: string[];
  deniedLanes: string[];
  allowedLanes?: string[];
  deniedLaneRoots: string[];
  allowedLaneRoots: Array<{ lane: string; root: string }>;
  deniedRemotes: string[];
  allowedRemotes?: string[];
  laneDefinitions: Array<{
    name: string;
    roots: string[];
    remotes: string[];
    explicitlyDenied: boolean;
  }>;
  repos: Array<{
    path: string;
    lane?: string;
    remotes: string[];
    explicitlyDenied: boolean;
    explicitlyAllowed: boolean;
  }>;
  stackConfigPath?: string;
  requireContext?: boolean;
}

function parseLaneConfigDocument(
  doc: Record<string, unknown>,
  mode: 'policy' | 'stack'
): ParsedConfigDocument {
  const keys = Object.keys(doc);

  // NB2: In policy mode, reject unrecognized keys so typos like `denyLaneRoots:` fail closed!
  if (mode === 'policy') {
    for (const k of keys) {
      if (!ALLOWED_POLICY_KEYS.has(k)) {
        throw new Error(`Unrecognized key "${k}" in lane policy config`);
      }
    }
  }

  const recognized = mode === 'policy' ? RECOGNIZED_POLICY_KEYS : RECOGNIZED_STACK_KEYS;
  const hasRecognizedKey = keys.some((k) => recognized.has(k));
  if (!hasRecognizedKey) {
    throw new Error(
      `Config does not contain any recognized ${mode} fields (expected e.g. lanes, repos, allowedLaneRoots, deniedLaneRoots)`
    );
  }

  let sink: string | undefined;
  if (mode === 'policy' && doc.sink !== undefined) {
    const sinkCheck = inspectSinkIdentifier(doc.sink);
    if (!sinkCheck.ok) {
      throw new Error(`Invalid "sink" in policy config: ${sinkCheck.reason}`);
    }
    sink = sinkCheck.sink;
  }

  // B2: Never adopt `restrictedSinks` from `stack.yaml` (stack inventories cannot weaken sink scope).
  // In policy mode, an explicit empty array `restrictedSinks: []` fails closed!
  let restrictedSinks: string[] | undefined;
  if (mode === 'policy' && doc.restrictedSinks !== undefined) {
    restrictedSinks = validateSinkPatternArray(doc.restrictedSinks, 'restrictedSinks');
    if (restrictedSinks.length === 0) {
      throw new Error('Explicit "restrictedSinks" array must not be empty (fail-closed)');
    }
  }

  const deniedLanes = validateStringArray(doc.deniedLanes, 'deniedLanes').map((l) =>
    l.toLowerCase()
  );

  let allowedLanes: string[] | undefined;
  if (doc.allowedLanes !== undefined) {
    allowedLanes = validateStringArray(doc.allowedLanes, 'allowedLanes').map((l) =>
      l.toLowerCase()
    );
  }

  const deniedLaneRoots = validateStringArray(doc.deniedLaneRoots, 'deniedLaneRoots');
  const allowedLaneRoots = validateStringArray(doc.allowedLaneRoots, 'allowedLaneRoots').map(
    (root) => ({ lane: 'allowed', root })
  );
  const deniedRemotes = validateStringArray(doc.deniedRemotes, 'deniedRemotes');
  let allowedRemotes: string[] | undefined;
  if (doc.allowedRemotes !== undefined) {
    allowedRemotes = validateStringArray(doc.allowedRemotes, 'allowedRemotes');
  }

  let stackConfigPath: string | undefined;
  if (mode === 'policy' && doc.stackConfigPath !== undefined) {
    if (typeof doc.stackConfigPath !== 'string' || doc.stackConfigPath.trim().length === 0) {
      throw new Error('Expected "stackConfigPath" to be a non-empty string');
    }
    stackConfigPath = doc.stackConfigPath.trim();
  }

  let requireContext: boolean | undefined;
  if (mode === 'policy' && doc.requireContext !== undefined) {
    if (typeof doc.requireContext !== 'boolean') {
      throw new Error('Expected "requireContext" to be a boolean');
    }
    requireContext = doc.requireContext;
  }

  const laneDefinitions: ParsedConfigDocument['laneDefinitions'] = [];

  if (doc.lanes !== undefined && doc.lanes !== null) {
    const rawLanes: Array<{ name: string; value: unknown; label: string }> = [];
    if (Array.isArray(doc.lanes)) {
      for (let i = 0; i < doc.lanes.length; i++) {
        const entry = doc.lanes[i];
        if (!isPlainRecord(entry)) {
          throw new Error(`Expected object at lanes[${i}]`);
        }
        const laneName = entry.name ?? entry.id;
        if (typeof laneName !== 'string' || laneName.trim().length === 0) {
          throw new Error(`Expected non-empty "name" at lanes[${i}]`);
        }
        rawLanes.push({
          name: laneName.trim().toLowerCase(),
          value: entry,
          label: `lanes[${i}]`,
        });
      }
    } else if (isPlainRecord(doc.lanes)) {
      for (const [name, value] of Object.entries(doc.lanes)) {
        if (name.trim().length === 0) {
          throw new Error('Empty lane name in "lanes"');
        }
        rawLanes.push({
          name: name.trim().toLowerCase(),
          value,
          label: `lanes.${name}`,
        });
      }
    } else {
      throw new Error('Expected "lanes" to be an object or array');
    }

    for (const { name, value, label } of rawLanes) {
      if (typeof value === 'string') {
        if (value.trim().length === 0 || value.includes('\0')) {
          throw new Error(`Invalid root path in ${label}`);
        }
        laneDefinitions.push({
          name,
          roots: [value.trim()],
          remotes: [],
          explicitlyDenied: false,
        });
        continue;
      }
      if (Array.isArray(value)) {
        const roots = validateStringArray(value, label);
        laneDefinitions.push({ name, roots, remotes: [], explicitlyDenied: false });
        continue;
      }
      if (!isPlainRecord(value)) {
        throw new Error(`Expected string, array, or object at ${label}`);
      }

      const roots: string[] = [];
      if (value.root !== undefined) {
        if (
          typeof value.root !== 'string' ||
          value.root.trim().length === 0 ||
          value.root.includes('\0')
        ) {
          throw new Error(`Invalid "root" at ${label}`);
        }
        roots.push(value.root.trim());
      }
      if (value.path !== undefined) {
        if (
          typeof value.path !== 'string' ||
          value.path.trim().length === 0 ||
          value.path.includes('\0')
        ) {
          throw new Error(`Invalid "path" at ${label}`);
        }
        roots.push(value.path.trim());
      }
      if (value.roots !== undefined) {
        roots.push(...validateStringArray(value.roots, `${label}.roots`));
      }
      if (value.paths !== undefined) {
        roots.push(...validateStringArray(value.paths, `${label}.paths`));
      }
      for (const repoKey of ['repos', 'repositories'] as const) {
        const repoList = value[repoKey];
        if (repoList !== undefined && repoList !== null) {
          if (Array.isArray(repoList)) {
            for (let i = 0; i < repoList.length; i++) {
              roots.push(extractRootPathFromRepoEntry(repoList[i], `${label}.${repoKey}[${i}]`));
            }
          } else if (isPlainRecord(repoList)) {
            for (const [rKey, rVal] of Object.entries(repoList)) {
              roots.push(extractRootPathFromRepoEntry(rVal, `${label}.${repoKey}.${rKey}`));
            }
          } else {
            throw new Error(`Expected array or object at ${label}.${repoKey}`);
          }
        }
      }

      const remotes: string[] = [];
      if (value.remote !== undefined) {
        if (
          typeof value.remote !== 'string' ||
          value.remote.trim().length === 0 ||
          value.remote.includes('\0')
        ) {
          throw new Error(`Invalid "remote" at ${label}`);
        }
        remotes.push(value.remote.trim());
      }
      if (value.remotes !== undefined && value.remotes !== null) {
        remotes.push(...validateStringArray(value.remotes, `${label}.remotes`));
      }

      for (const boolKey of [
        'denied',
        'restricted',
        'isolated',
        'allowed',
        'allowRestrictedSinks',
      ] as const) {
        if (value[boolKey] !== undefined && typeof value[boolKey] !== 'boolean') {
          throw new Error(`Expected boolean for "${label}.${boolKey}"`);
        }
      }

      const explicitlyDenied =
        value.denied === true ||
        value.restricted === true ||
        value.isolated === true ||
        value.allowed === false ||
        value.allowRestrictedSinks === false;

      laneDefinitions.push({ name, roots, remotes, explicitlyDenied });
    }
  }

  const repos = [
    ...parseRepoCollection(doc.repos, 'repos'),
    ...parseRepoCollection(doc.repositories, 'repositories'),
    ...parseRepoCollection(doc.projects, 'projects'),
  ];

  return {
    sink,
    restrictedSinks,
    deniedLanes,
    allowedLanes,
    deniedLaneRoots,
    allowedLaneRoots,
    deniedRemotes,
    allowedRemotes,
    laneDefinitions,
    repos,
    stackConfigPath,
    requireContext,
  };
}

function canonicalizeConfigRoot(
  root: string,
  configBaseDir: string,
  homeDir: string
): CanonicalizedLanePath {
  const res = canonicalizeLanePath(root, { baseDir: configBaseDir, homeDir });
  if (!res.ok) {
    throw new Error(`Invalid configured root "${sanitizePathForOutput(root)}": ${res.reason}`);
  }
  return res.value;
}

type PolicyResolutionResult =
  | { ok: true; policy: ResolvedLanePolicy; sink: string; restrictedSink: boolean }
  | { ok: false; denial: LaneCheckResult };

function resolveEffectivePolicy(
  requestedSink: unknown,
  options: LaneIsolationPolicyOptions
): PolicyResolutionResult {
  const rawFallbackSink: unknown =
    requestedSink !== undefined ? requestedSink : options.sink;
  const fallbackCheck =
    rawFallbackSink === undefined ? undefined : inspectSinkIdentifier(rawFallbackSink);
  const fallbackSink = fallbackCheck
    ? fallbackCheck.ok
      ? sanitizeSinkForOutput(fallbackCheck.sink)
      : fallbackCheck.sinkForOutput
    : '';
  const makePolicyError = (reason: string, sinkOverride?: string): PolicyResolutionResult => ({
    ok: false,
    denial: {
      allowed: false,
      code: 'LANE_POLICY_INVALID_FAIL_CLOSED',
      reason,
      sink: sinkOverride ?? fallbackSink,
      restrictedSink: true,
    },
  });

  const useEnv = options.useEnv ?? true;
  const env = useEnv ? (options.env ?? process.env) : {};
  const homeDir = options.homeDir ?? homedir();
  const caseInsensitiveDenied =
    options.caseInsensitivePaths ??
    (process.platform === 'darwin' || process.platform === 'win32');
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;

  if (!Number.isInteger(maxDepth) || maxDepth < 1) {
    return makePolicyError('Invalid maxDepth in lane isolation policy');
  }

  // B5: Validate explicit options.baseDir (must be absolute after ~ expansion).
  // `configBaseDir` is ONLY for locating config files; `explicitRequestBaseDir` is ONLY used
  // for anchoring request paths and NEVER falls back to process.cwd()!
  let explicitRequestBaseDir: string | undefined;
  if (options.baseDir !== undefined) {
    const expanded = expandTilde(options.baseDir.trim(), homeDir);
    if (!expanded.ok) {
      return makePolicyError(expanded.reason);
    }
    if (!isAbsolute(expanded.path)) {
      return makePolicyError('options.baseDir must be an absolute path');
    }
    explicitRequestBaseDir = stripTrailingSeparators(expanded.path);
  }
  const configBaseDir = explicitRequestBaseDir ?? process.cwd();

  let optRestrictedSinks: string[] | undefined;
  let optDeniedRoots: string[];
  let optDeniedLanes: string[];
  let optAllowedRoots: string[];
  let optAllowedLanes: string[] | undefined;
  let optDeniedRemotes: string[];
  let optAllowedRemotes: string[] | undefined;

  try {
    if (options.restrictedSinks !== undefined) {
      optRestrictedSinks = validateSinkPatternArray(
        options.restrictedSinks,
        'restrictedSinks'
      );
      // B2: Explicit empty restrictedSinks array fails closed!
      if (optRestrictedSinks.length === 0) {
        return makePolicyError(
          'Explicit "restrictedSinks" array must not be empty (fail-closed)'
        );
      }
    }
    optDeniedRoots = validateStringArray(options.deniedLaneRoots, 'deniedLaneRoots');
    optDeniedLanes = validateStringArray(options.deniedLanes, 'deniedLanes').map((l) =>
      l.toLowerCase()
    );
    optAllowedRoots = validateStringArray(options.allowedLaneRoots, 'allowedLaneRoots');
    if (options.allowedLanes !== undefined) {
      optAllowedLanes = validateStringArray(options.allowedLanes, 'allowedLanes').map((l) =>
        l.toLowerCase()
      );
    }
    optDeniedRemotes = validateStringArray(options.deniedRemotes, 'deniedRemotes');
    if (options.allowedRemotes !== undefined) {
      optAllowedRemotes = validateStringArray(options.allowedRemotes, 'allowedRemotes');
    }
  } catch (err) {
    return makePolicyError(err instanceof Error ? err.message : String(err));
  }

  let envRestrictedSinks: string[];
  try {
    envRestrictedSinks = parseEnvSinkList(env.MCP_CORDON_RESTRICTED_SINKS);
  } catch (err) {
    return makePolicyError(err instanceof Error ? err.message : String(err));
  }
  const envDeniedRoots = parseEnvList(env.MCP_CORDON_DENY_ROOTS, true);
  const envDeniedLanes = parseEnvList(env.MCP_CORDON_DENY_LANES, true).map((l) =>
    l.toLowerCase()
  );
  const envDeniedRemotes = parseEnvList(env.MCP_CORDON_DENY_REMOTES, false);

  // NB4: Resolve relative policyFilePath against configBaseDir AND load + merge both
  // options.policyFilePath and immutable MCP_CORDON_LANE_POLICY_FILE if both are set.
  const policySources: Array<{ doc: ParsedConfigDocument; dir: string }> = [];
  const seenPolicyPaths = new Set<string>();
  const rawPolicyFiles: Array<{ rawPath: string; baseForResolve: string }> = [];

  const envPolicyFile = env.MCP_CORDON_LANE_POLICY_FILE?.trim();
  if (envPolicyFile) {
    rawPolicyFiles.push({ rawPath: envPolicyFile, baseForResolve: configBaseDir });
  }
  if (options.policyFilePath) {
    rawPolicyFiles.push({ rawPath: options.policyFilePath, baseForResolve: configBaseDir });
  }

  for (const item of rawPolicyFiles) {
    const resolvedFilePath = isAbsolute(item.rawPath)
      ? item.rawPath
      : resolve(item.baseForResolve, item.rawPath);
    if (seenPolicyPaths.has(resolvedFilePath)) {
      continue;
    }
    seenPolicyPaths.add(resolvedFilePath);
    try {
      const rawDoc = loadLanePolicyFile(resolvedFilePath);
      const parsedDoc = parseLaneConfigDocument(rawDoc, 'policy');
      policySources.push({ doc: parsedDoc, dir: dirname(resolvedFilePath) });
    } catch (err) {
      return makePolicyError(err instanceof Error ? err.message : String(err));
    }
  }

  // NB1: Wire policyDoc.sink into effective sink resolution when caller omits input.sink / options.sink.
  const policyFileSink = [...policySources].reverse().find((s) => s.doc.sink)?.doc.sink;
  const rawEffectiveSink: unknown =
    requestedSink !== undefined
      ? requestedSink
      : options.sink !== undefined
        ? options.sink
        : policyFileSink;
  if (rawEffectiveSink === undefined) {
    return makePolicyError('Target sink identifier is missing or empty', '');
  }
  const sinkCheck = inspectSinkIdentifier(rawEffectiveSink);
  if (!sinkCheck.ok) {
    return {
      ok: false,
      denial: {
        allowed: false,
        code: sinkCheck.code,
        reason: sinkCheck.reason,
        sink: sinkCheck.sinkForOutput,
        restrictedSink: true,
      },
    };
  }
  const rawSink = sinkCheck.sink;
  const sink = sanitizeSinkForOutput(rawSink);

  // 2. Determine immutable restrictedSinks from options + policyFiles + env.
  // (B2: stack.yaml can NEVER set or weaken restrictedSinks!)
  const policyRestrictedSinks = policySources.flatMap((s) => s.doc.restrictedSinks ?? []);
  const hasExplicitRestrictedSinks =
    optRestrictedSinks !== undefined ||
    policySources.some((s) => s.doc.restrictedSinks !== undefined) ||
    envRestrictedSinks.length > 0;

  const effectiveRestrictedSinks: string[] | undefined = hasExplicitRestrictedSinks
    ? [
        ...(optRestrictedSinks ?? []),
        ...policyRestrictedSinks,
        ...envRestrictedSinks,
      ]
    : undefined;

  const policyRequireContext = [...policySources]
    .reverse()
    .find((s) => s.doc.requireContext !== undefined)?.doc.requireContext;

  if (effectiveRestrictedSinks !== undefined) {
    if (!matchesSinkPattern(rawSink, effectiveRestrictedSinks)) {
      return {
        ok: true,
        sink,
        restrictedSink: false,
        policy: {
          restrictedSinks: effectiveRestrictedSinks,
          deniedLanes: new Set(),
          allowedLanes: undefined,
          deniedRoots: [],
          allowedRoots: [],
          deniedRemotes: [],
          allowedRemotes: undefined,
          knownRootParents: new Set(),
          requireContext: options.requireContext ?? policyRequireContext ?? true,
          homeDir,
          explicitRequestBaseDir,
          caseInsensitiveDenied,
          maxDepth,
        },
      };
    }
  }

  // 3. Load stack.yaml / external lane inventory if configured (option -> policyFiles -> env).
  const policyStackEntry = [...policySources].reverse().find((s) => s.doc.stackConfigPath);
  const stackConfigPath =
    options.stackConfigPath ??
    policyStackEntry?.doc.stackConfigPath ??
    (env.MCP_CORDON_STACK_CONFIG?.trim() || undefined);

  let stackDoc: ParsedConfigDocument | undefined;
  let stackFileDir = configBaseDir;
  if (stackConfigPath) {
    try {
      const stackResolveBase = options.stackConfigPath
        ? configBaseDir
        : (policyStackEntry?.dir ?? configBaseDir);
      const resolvedStackPath = isAbsolute(stackConfigPath)
        ? stackConfigPath
        : resolve(stackResolveBase, stackConfigPath);
      const rawStack = loadLanePolicyFile(resolvedStackPath);
      stackDoc = parseLaneConfigDocument(rawStack, 'stack');
      stackFileDir = dirname(resolvedStackPath);
    } catch (err) {
      return makePolicyError(err instanceof Error ? err.message : String(err), sink);
    }
  }

  // 4. Build immutable deniedLanes & deniedRoots FIRST (always takes precedence over stack.yaml).
  const immutableDeniedLanes = new Set<string>([
    ...optDeniedLanes,
    ...policySources.flatMap((s) => s.doc.deniedLanes),
    ...envDeniedLanes,
  ]);
  const effectiveDeniedLanes = new Set<string>([
    ...immutableDeniedLanes,
    ...(stackDoc?.deniedLanes ?? []),
  ]);

  const policyAllowedLanesEntries = policySources.filter((s) => s.doc.allowedLanes !== undefined);
  const hasImmutableAllowedLanes =
    optAllowedLanes !== undefined || policyAllowedLanesEntries.length > 0;

  const effectiveAllowedLanesRaw: string[] | undefined =
    hasImmutableAllowedLanes || stackDoc?.allowedLanes !== undefined
      ? [
          ...(optAllowedLanes ?? []),
          ...policyAllowedLanesEntries.flatMap((s) => s.doc.allowedLanes ?? []),
          ...(!hasImmutableAllowedLanes ? (stackDoc?.allowedLanes ?? []) : []),
        ].filter((lane) => !effectiveDeniedLanes.has(lane))
      : undefined;

  const effectiveAllowedLanes =
    effectiveAllowedLanesRaw !== undefined ? new Set(effectiveAllowedLanesRaw) : undefined;

  const deniedRoots: DeniedRootEntry[] = [];
  const allowedRoots: AllowedRootEntry[] = [];
  const deniedRemotePatterns = new Set<string>([
    ...optDeniedRemotes,
    ...envDeniedRemotes,
  ]);
  const allowedRemotePatterns: string[] = [...(optAllowedRemotes ?? [])];
  let hasExplicitAllowedRemotes = optAllowedRemotes !== undefined;
  const knownRootParents = new Set<string>();

  const addParentHint = (resolvedRoot: string): void => {
    const parent = dirname(resolvedRoot);
    if (parent && parent !== resolvedRoot && parent !== sep && parent !== '/') {
      knownRootParents.add(parent);
    }
  };

  const addDeniedRoot = (rawRoot: string, baseForRoot: string, lane?: string): void => {
    const canon = canonicalizeConfigRoot(rawRoot, baseForRoot, homeDir);
    deniedRoots.push({
      lexicalRoot: stripTrailingSeparators(canon.lexicalPath),
      resolvedRoot: stripTrailingSeparators(canon.resolvedPath),
      lane,
    });
    addParentHint(canon.resolvedPath);
  };

  const addAllowedRoot = (rawRoot: string, baseForRoot: string, lane: string): void => {
    const canon = canonicalizeConfigRoot(rawRoot, baseForRoot, homeDir);
    const hitsDenied = deniedRoots.some(
      (d) =>
        isInsideRoot(canon.resolvedPath, d.resolvedRoot, caseInsensitiveDenied) ||
        isInsideRoot(canon.lexicalPath, d.lexicalRoot, caseInsensitiveDenied)
    );
    if (hitsDenied) {
      addParentHint(canon.resolvedPath);
      return;
    }
    allowedRoots.push({ lane, resolvedRoot: stripTrailingSeparators(canon.resolvedPath) });
    addParentHint(canon.resolvedPath);
  };

  try {
    // 4a. Immutable denied roots (programmatic, policy files, env)
    for (const r of optDeniedRoots) {
      addDeniedRoot(r, configBaseDir);
    }
    for (const { doc, dir } of policySources) {
      for (const rem of doc.deniedRemotes) {
        deniedRemotePatterns.add(rem);
      }
      if (doc.allowedRemotes !== undefined) {
        hasExplicitAllowedRemotes = true;
        allowedRemotePatterns.push(...doc.allowedRemotes);
      }
      for (const r of doc.deniedLaneRoots) {
        addDeniedRoot(r, dir);
      }
      for (const laneDef of doc.laneDefinitions) {
        if (laneDef.explicitlyDenied || effectiveDeniedLanes.has(laneDef.name)) {
          effectiveDeniedLanes.add(laneDef.name);
          for (const r of laneDef.roots) {
            addDeniedRoot(r, dir, laneDef.name);
          }
          for (const rem of laneDef.remotes) {
            deniedRemotePatterns.add(rem);
          }
        }
      }
      for (const repo of doc.repos) {
        if (
          repo.explicitlyDenied ||
          (repo.lane !== undefined && effectiveDeniedLanes.has(repo.lane))
        ) {
          addDeniedRoot(repo.path, dir, repo.lane);
          for (const rem of repo.remotes) {
            deniedRemotePatterns.add(rem);
          }
        }
      }
    }
    for (const r of envDeniedRoots) {
      addDeniedRoot(r, configBaseDir);
    }

    // 4b. Stack.yaml denied roots (additively merged; can never weaken immutable denies)
    if (stackDoc) {
      for (const rem of stackDoc.deniedRemotes) {
        deniedRemotePatterns.add(rem);
      }
      if (!hasExplicitAllowedRemotes && stackDoc.allowedRemotes !== undefined && effectiveAllowedLanes === undefined) {
        hasExplicitAllowedRemotes = true;
        allowedRemotePatterns.push(...stackDoc.allowedRemotes);
      }
      for (const r of stackDoc.deniedLaneRoots) {
        addDeniedRoot(r, stackFileDir);
      }
      for (const laneDef of stackDoc.laneDefinitions) {
        if (laneDef.explicitlyDenied || effectiveDeniedLanes.has(laneDef.name)) {
          effectiveDeniedLanes.add(laneDef.name);
          for (const r of laneDef.roots) {
            addDeniedRoot(r, stackFileDir, laneDef.name);
          }
          for (const rem of laneDef.remotes) {
            deniedRemotePatterns.add(rem);
          }
        }
      }
      for (const repo of stackDoc.repos) {
        if (
          repo.explicitlyDenied ||
          (repo.lane !== undefined && effectiveDeniedLanes.has(repo.lane))
        ) {
          addDeniedRoot(repo.path, stackFileDir, repo.lane);
          for (const rem of repo.remotes) {
            deniedRemotePatterns.add(rem);
          }
        }
      }
    }

    // Discover git remotes directly from existing deniedRoots repositories on disk so clones
    // of a denied local repository are automatically blocked even without explicit deniedRemotes.
    for (const d of deniedRoots) {
      for (const discoveredRemote of discoverRepoRootRemotes(d.resolvedRoot)) {
        deniedRemotePatterns.add(discoveredRemote);
      }
    }

    // 4c. Allowed roots (only after ALL denied roots/lanes are registered!)
    for (const r of optAllowedRoots) {
      addAllowedRoot(r, configBaseDir, 'allowed');
    }

    const ingestDocAllowed = (
      doc: ParsedConfigDocument,
      docDir: string,
      isStack: boolean
    ): void => {
      // B6: When effectiveAllowedLanes is restricted, stack.yaml MUST NOT smuggle un-laned
      // roots via top-level allowedLaneRoots or un-laned repos[].allowed: true!
      if (!isStack || effectiveAllowedLanes === undefined) {
        for (const entry of doc.allowedLaneRoots) {
          addAllowedRoot(entry.root, docDir, entry.lane);
        }
      }
      for (const laneDef of doc.laneDefinitions) {
        if (laneDef.explicitlyDenied || effectiveDeniedLanes.has(laneDef.name)) {
          continue;
        }
        if (effectiveAllowedLanes && !effectiveAllowedLanes.has(laneDef.name)) {
          continue;
        }
        for (const r of laneDef.roots) {
          addAllowedRoot(r, docDir, laneDef.name);
        }
      }
      for (const repo of doc.repos) {
        if (repo.explicitlyDenied) {
          continue;
        }
        if (repo.lane !== undefined) {
          if (effectiveDeniedLanes.has(repo.lane)) {
            continue;
          }
          if (effectiveAllowedLanes && !effectiveAllowedLanes.has(repo.lane)) {
            continue;
          }
          addAllowedRoot(repo.path, docDir, repo.lane);
        } else if (
          repo.explicitlyAllowed &&
          (!isStack || effectiveAllowedLanes === undefined)
        ) {
          addAllowedRoot(repo.path, docDir, 'allowed');
        }
      }
    };

    for (const { doc, dir } of policySources) {
      ingestDocAllowed(doc, dir, false);
    }
    if (stackDoc) {
      ingestDocAllowed(stackDoc, stackFileDir, true);
    }
  } catch (err) {
    return makePolicyError(err instanceof Error ? err.message : String(err), sink);
  }

  return {
    ok: true,
    sink,
    restrictedSink: true,
    policy: {
      restrictedSinks: effectiveRestrictedSinks,
      deniedLanes: effectiveDeniedLanes,
      allowedLanes: effectiveAllowedLanes,
      deniedRoots,
      allowedRoots,
      deniedRemotes: Array.from(deniedRemotePatterns),
      allowedRemotes: hasExplicitAllowedRemotes ? allowedRemotePatterns : undefined,
      knownRootParents,
      requireContext: options.requireContext ?? policyRequireContext ?? true,
      homeDir,
      explicitRequestBaseDir,
      caseInsensitiveDenied,
      maxDepth,
    },
  };
}

/**
 * Strips trailing punctuation without stripping `.` belonging to `.`, `..`, `/.`, `/..`, `\.`, or `\..`.
 * When `stripEmphasis` is true, also strips Markdown emphasis/wrapper trailers (`*`, `>`, `"`, `'`, `` ` ``).
 */
function stripTrailingPunctuation(token: string, stripEmphasis = false): string {
  let out = token;
  const trailerChars = stripEmphasis ? ',:;!?)]}*>"\'`' : ',:;!?)]}';
  while (out.length > 0) {
    const last = out[out.length - 1]!;
    if (trailerChars.includes(last)) {
      out = out.slice(0, -1);
      continue;
    }
    if (last === '.') {
      const prev = out.length >= 2 ? out[out.length - 2] : undefined;
      if (prev === undefined || prev === '.' || prev === '/' || prev === '\\') {
        break;
      }
      out = out.slice(0, -1);
      continue;
    }
    break;
  }
  return out;
}

const MAX_URL_INSPECT_DEPTH = 3;
const MAX_DELIMITED_PATH_SPANS = 2048;
const FILE_URI_RE = /\bfile:\/[^\s"'`<>)}\],;]*/gi;

const LEADING_DELIMITER_CHARS = new Set(
  '*+!#-$^%])}([{<>"\'`=,:;@|&?'.split('')
);
const HARD_SPLIT_TABLE = new Uint8Array(128);
for (const ch of ' \t\r\n"\'`()[]{}<>,;=@|&?') {
  HARD_SPLIT_TABLE[ch.charCodeAt(0)] = 1;
}
const URL_STOP_TABLE = new Uint8Array(128);
for (const ch of ' \t\r\n"\'`<>)}],;') {
  URL_STOP_TABLE[ch.charCodeAt(0)] = 1;
}

function isHardTokenSplit(code: number): boolean {
  return code < 128 && HARD_SPLIT_TABLE[code] === 1;
}

function isUrlStopChar(code: number): boolean {
  return code < 128 && URL_STOP_TABLE[code] === 1;
}

function isAsciiLetter(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122);
}

function isUrlSchemeChar(code: number): boolean {
  return (
    isAsciiLetter(code) ||
    (code >= 48 && code <= 57) ||
    code === 43 || // '+'
    code === 45 || // '-'
    code === 46 // '.'
  );
}

function isWordChar(code: number): boolean {
  return isAsciiLetter(code) || (code >= 48 && code <= 57) || code === 95;
}

/**
 * Strictly O(N) scanner for non-file URLs (`scheme://...`) using native `indexOf('://')`
 * with monotonic forward advance so adversarial inputs like `'a-'.repeat(50000)` never backtrack.
 */
function findNonFileUrlSpans(text: string): Array<{ start: number; end: number; raw: string }> {
  const spans: Array<{ start: number; end: number; raw: string }> = [];
  let searchFrom = 0;
  while (searchFrom < text.length) {
    const idx = text.indexOf('://', searchFrom);
    if (idx === -1) {
      break;
    }
    let start = idx;
    const minStart = Math.max(0, idx - 32);
    while (start > minStart && isUrlSchemeChar(text.charCodeAt(start - 1))) {
      start--;
    }
    // Trim any leading non-letter scheme chars (RFC 3986 scheme starts with ALPHA)
    while (start < idx && !isAsciiLetter(text.charCodeAt(start))) {
      start++;
    }
    if (
      start < idx &&
      (start === 0 || !isWordChar(text.charCodeAt(start - 1)))
    ) {
      const scheme = text.slice(start, idx).toLowerCase();
      let end = idx + 3;
      while (end < text.length && !isUrlStopChar(text.charCodeAt(end))) {
        end++;
      }
      if (end > idx + 3 && scheme !== 'file') {
        spans.push({ start, end, raw: text.slice(start, end) });
        searchFrom = end;
        continue;
      }
    }
    searchFrom = idx + 3;
  }
  return spans;
}

/**
 * Masks an array of `[start, end)` spans with ASCII spaces in strictly O(N) time.
 */
function maskSpansWithSpaces(
  text: string,
  spans: ReadonlyArray<{ start: number; end: number }>
): string {
  if (spans.length === 0) {
    return text;
  }
  const sorted = [...spans].sort((a, b) => a.start - b.start);
  const parts: string[] = [];
  let cursor = 0;
  for (const span of sorted) {
    const s = Math.max(cursor, span.start);
    const e = Math.max(s, span.end);
    if (s > cursor) {
      parts.push(text.slice(cursor, s));
    }
    if (e > s) {
      parts.push(' '.repeat(e - s));
    }
    cursor = e;
  }
  if (cursor < text.length) {
    parts.push(text.slice(cursor));
  }
  return parts.join('');
}

function hasPathLikeHint(text: string): boolean {
  return text.includes('/') || text.includes('\\') || /file:/i.test(text);
}

function stripLeadingDelimiters(token: string): string {
  let start = 0;
  while (start < token.length) {
    const ch = token[start]!;
    if (!LEADING_DELIMITER_CHARS.has(ch)) {
      break;
    }
    // Preserve leading `%` when it begins a percent-encoded dot/separator/null sequence (`%2e%2e%2f`).
    if (ch === '%' && startsWithForbiddenEncoding(token.slice(start))) {
      break;
    }
    start++;
  }
  return start === 0 ? token : token.slice(start);
}

interface DelimitedSpanResult {
  spans: string[];
  overflowed: boolean;
}

/**
 * Extracts intact delimited spans in strictly O(N) time before whitespace tokenization:
 * - Consecutive same-line pairs `(pos[k], pos[k+1])` for each quote character `"`, `'`, and `` ` `` independently
 *   so an unpaired quote earlier on the line can never phase-shift or mask a later quoted path.
 * - Balanced same-line `(...)`, `<...>`, `[...]`, and `{...}` spans containing whitespace and path hints
 *   (e.g. Markdown `[link](/path/with spaces/file)`, `</path/with spaces/file>`, `[/path/with spaces/file]`,
 *   `{/path/with spaces/file}`).
 * - Uses monotonically cached newline pointers (`nextNl`/`nextCr`) so no `indexOf` call ever rescans
 *   the remainder of the string after returning `-1`.
 * - Enforces a fail-closed cap (`MAX_DELIMITED_PATH_SPANS`) so adversarial delimiter flooding never fails open.
 */
function extractDelimitedSpans(text: string): DelimitedSpanResult {
  const seen = new Set<string>();
  let overflowed = false;

  const recordSpan = (raw: string): boolean => {
    if (raw.length === 0 || !hasPathLikeHint(raw)) {
      return true;
    }
    if (!seen.has(raw)) {
      if (seen.size >= MAX_DELIMITED_PATH_SPANS) {
        overflowed = true;
        return false;
      }
      seen.add(raw);
    }
    return true;
  };

  // 1. Consecutive same-line pairs for `"`, `'`, and `` ` `` independently (monotonic nextNl/nextCr pointers)
  const quoteChars = ['"', "'", '`'] as const;
  for (const quote of quoteChars) {
    const firstIdx = text.indexOf(quote);
    if (firstIdx === -1) {
      continue;
    }
    let i = text.indexOf(quote, firstIdx + 1);
    if (i === -1) {
      continue;
    }
    let prevPos = firstIdx;
    let nextNl = text.indexOf('\n', firstIdx + 1);
    let nextCr = text.indexOf('\r', firstIdx + 1);

    while (i !== -1) {
      if (i > prevPos + 1) {
        if (nextNl !== -1 && nextNl <= prevPos) {
          nextNl = text.indexOf('\n', prevPos + 1);
        }
        if (nextCr !== -1 && nextCr <= prevPos) {
          nextCr = text.indexOf('\r', prevPos + 1);
        }
        const hasLineBreak =
          (nextNl !== -1 && nextNl < i) || (nextCr !== -1 && nextCr < i);
        if (!hasLineBreak) {
          const inner = text.slice(prevPos + 1, i);
          if (!recordSpan(inner)) {
            return { spans: Array.from(seen), overflowed: true };
          }
          // Handle escaped inner double quotes `\"/path/with spaces\"` cleanly
          if (quote === '"' && prevPos > 0 && text[prevPos - 1] === '\\' && text[i - 1] === '\\') {
            const trimmedEscaped = inner.slice(0, -1);
            if (!recordSpan(trimmedEscaped)) {
              return { spans: Array.from(seen), overflowed: true };
            }
          }
        }
      }
      prevPos = i;
      i = text.indexOf(quote, i + 1);
    }
  }

  // 2. Balanced same-line `(...)`, `<...>`, `[...]`, and `{...}` spans containing whitespace + path hints
  const delimiterPairs: ReadonlyArray<readonly [string, string]> = [
    ['(', ')'],
    ['<', '>'],
    ['[', ']'],
    ['{', '}'],
  ];
  for (const [openCh, closeCh] of delimiterPairs) {
    const firstOpen = text.indexOf(openCh);
    if (firstOpen === -1 || text.indexOf(closeCh, firstOpen + 1) === -1) {
      continue;
    }
    const openCode = openCh.charCodeAt(0);
    const closeCode = closeCh.charCodeAt(0);
    const stack: number[] = [];
    let lastPathHintIdx = -1;
    let lastSpaceIdx = -1;

    for (let i = firstOpen; i < text.length; i++) {
      const code = text.charCodeAt(i);
      if (code === 13 || code === 10) {
        stack.length = 0;
        lastPathHintIdx = -1;
        lastSpaceIdx = -1;
        continue;
      }
      if (code === 47 || code === 92 || code === 58) {
        lastPathHintIdx = i;
      } else if (code === 32 || code === 9) {
        lastSpaceIdx = i;
      }

      if (code === openCode) {
        stack.push(i);
      } else if (code === closeCode && stack.length > 0) {
        const openPos = stack.pop()!;
        if (lastPathHintIdx > openPos && lastSpaceIdx > openPos && i > openPos + 1) {
          const inner = text.slice(openPos + 1, i);
          if (!recordSpan(inner)) {
            return { spans: Array.from(seen), overflowed: true };
          }
        }
      }
    }
  }

  return { spans: Array.from(seen), overflowed };
}

/**
 * Strictly O(N) line scanner for:
 * - Markdown reference-link / labeled line definitions (`[1]: /path with spaces/...`, `label: /path...`)
 * - Bare path-like lines inside multi-line strings (including relative space-containing paths like
 *   `dir with spaces/work_link/secret.txt`).
 * Uses monotonic `nextNl`/`nextCr` pointers so LF-only or CR-only inputs never rescan for the missing
 * line-ending character, and passes candidates directly to `onCandidate` (outside `MAX_DELIMITED_PATH_SPANS`)
 * so large benign multi-line Markdown documents with >2,048 `/` lines do not false-positive.
 */
function scanLineCandidates(text: string, onCandidate: (raw: string) => void): void {
  if (
    !text.includes('/') &&
    !text.includes('\\') &&
    !text.includes('%') &&
    !text.includes('..')
  ) {
    return;
  }

  let nextNl = text.indexOf('\n');
  let nextCr = text.indexOf('\r');
  const isMultiline = nextNl !== -1 || nextCr !== -1;

  // For single-line strings, Pass 0a already evaluates the whole line; only check `: ` / `:\t` label RHS.
  if (!isMultiline && !text.includes(': ') && !text.includes(':\t')) {
    return;
  }

  let lineStart = 0;
  const len = text.length;
  while (lineStart <= len) {
    if (nextNl !== -1 && nextNl < lineStart) {
      nextNl = text.indexOf('\n', lineStart);
    }
    if (nextCr !== -1 && nextCr < lineStart) {
      nextCr = text.indexOf('\r', lineStart);
    }

    let lineEnd: number;
    if (nextNl === -1 && nextCr === -1) {
      lineEnd = len;
    } else if (nextNl === -1) {
      lineEnd = nextCr;
    } else if (nextCr === -1) {
      lineEnd = nextNl;
    } else {
      lineEnd = nextNl < nextCr ? nextNl : nextCr;
    }

    if (lineEnd - lineStart > 1) {
      const line = text.slice(lineStart, lineEnd).trim();
      if (line.length > 1) {
        let colonIdx = line.indexOf(':');
        while (colonIdx !== -1) {
          const nextCh = line[colonIdx + 1];
          if (nextCh === ' ' || nextCh === '\t') {
            const rhs = line.slice(colonIdx + 1).trim();
            if (
              rhs.length > 0 &&
              !isNonFileUri(rhs) &&
              (hasPathLikeHint(rhs) || rhs === '..' || hasEncodedTraversal(rhs))
            ) {
              onCandidate(rhs);
            }
            break;
          }
          colonIdx = line.indexOf(':', colonIdx + 1);
        }

        if (
          isMultiline &&
          !isNonFileUri(line) &&
          (hasPathLikeHint(line) || line === '..' || hasEncodedTraversal(line))
        ) {
          onCandidate(line);
        }
      }
    }

    if (lineEnd >= len) {
      break;
    }
    lineStart = lineEnd + 1;
    if (text.charCodeAt(lineEnd) === 13 && lineStart < len && text.charCodeAt(lineStart) === 10) {
      lineStart++;
    }
  }
}

/**
 * Single-pass O(N) POSIX shell-word tokenizer/dequoter per line.
 * Handles both POSIX backslash-escaped spaces (`\ `) and partial-segment inline quotes
 * (e.g. `/tmp/personal/"dir with spaces"/work_link/secret.txt`, `dir" "with" "spaces/work_link/secret.txt`,
 * `'dir with spaces'/work_link/secret.txt`) while preserving backslashes before non-space characters
 * (so Windows paths like `C:\Users\alice\secret.txt` remain intact).
 */
function extractShellWords(text: string): string[] {
  // Fast-skip when no POSIX quoting or backslash-space escaping appears (scanDelimitedTokens handles plain words).
  if (!text.includes('"') && !text.includes("'") && !text.includes('\\ ') && !text.includes('\\\t')) {
    return [];
  }

  const words = new Set<string>();
  const parts: string[] = [];
  let segStart = -1;
  let quote = 0; // 0 = unquoted, 34 = '"', 39 = "'"

  const flushSeg = (end: number): void => {
    if (segStart !== -1 && end > segStart) {
      parts.push(text.slice(segStart, end));
    }
    segStart = -1;
  };

  const flushWord = (end: number): void => {
    flushSeg(end);
    if (parts.length === 0) {
      return;
    }
    const word = parts.length === 1 ? parts[0]! : parts.join('');
    parts.length = 0;
    if (word.length > 0 && (hasPathLikeHint(word) || word === '..' || hasEncodedTraversal(word))) {
      words.add(word);
      const eqIdx = word.indexOf('=');
      if (eqIdx > 0 && eqIdx + 1 < word.length) {
        const rhs = word.slice(eqIdx + 1);
        if (hasPathLikeHint(rhs) || rhs === '..' || hasEncodedTraversal(rhs)) {
          words.add(rhs);
        }
      }
    }
  };

  let i = 0;
  const len = text.length;
  while (i < len) {
    const code = text.charCodeAt(i);

    if (code === 13 || code === 10) {
      quote = 0;
      flushWord(i);
      i++;
      continue;
    }

    if (quote === 0) {
      // Unquoted shell word/operator separators: ' ', '\t', ';', '|', '&', '<', '>', '(', ')'
      if (
        code === 32 ||
        code === 9 ||
        code === 59 ||
        code === 124 ||
        code === 38 ||
        code === 60 ||
        code === 62 ||
        code === 40 ||
        code === 41
      ) {
        flushWord(i);
        i++;
        continue;
      }
      if (code === 34 || code === 39) {
        flushSeg(i);
        quote = code;
        i++;
        continue;
      }
      if (code === 92 && i + 1 < len) {
        const nextCode = text.charCodeAt(i + 1);
        if (nextCode === 32 || nextCode === 9) {
          flushSeg(i);
          parts.push(nextCode === 32 ? ' ' : '\t');
          i += 2;
          continue;
        }
      }
      if (segStart === -1) {
        segStart = i;
      }
      i++;
      continue;
    }

    if (quote === 34) {
      if (code === 34) {
        flushSeg(i);
        quote = 0;
        i++;
        continue;
      }
      if (code === 92 && i + 1 < len && text.charCodeAt(i + 1) === 34) {
        flushSeg(i);
        parts.push('"');
        i += 2;
        continue;
      }
      if (segStart === -1) {
        segStart = i;
      }
      i++;
      continue;
    }

    // quote === 39 ("'")
    if (code === 39) {
      flushSeg(i);
      quote = 0;
      i++;
      continue;
    }
    if (segStart === -1) {
      segStart = i;
    }
    i++;
  }

  flushWord(len);
  return Array.from(words);
}

/**
 * Strictly O(N) monotonic token scanner splitting on hard whitespace and structural delimiters.
 * Returns deduplicated path-relevant tokens without any regex backtracking.
 */
function scanDelimitedTokens(text: string): string[] {
  const tokens = new Set<string>();
  let i = 0;
  const len = text.length;

  while (i < len) {
    while (i < len && isHardTokenSplit(text.charCodeAt(i))) {
      i++;
    }
    const start = i;
    while (i < len && !isHardTokenSplit(text.charCodeAt(i))) {
      i++;
    }
    if (i - start > 1) {
      const token = text.slice(start, i);
      if (hasPathLikeHint(token) || token === '..' || hasEncodedTraversal(token)) {
        tokens.add(token);
      }
    }
  }

  return Array.from(tokens);
}

function safeDecodeUrlComponent(input: string): string {
  try {
    return decodeUriRepeatedly(input);
  } catch {
    try {
      return input.replace(/%[0-9a-fA-F]{2}/g, (seq) => {
        try {
          return decodeURIComponent(seq);
        } catch {
          return seq;
        }
      });
    } catch {
      return input;
    }
  }
}

function classifyIntactCandidate(
  raw: string,
  fieldPath: string | undefined,
  fromUrlParam = false
): ExtractedCandidate | undefined {
  const trimmed = raw.trim();
  if (trimmed.length === 0 || isNonFileUri(trimmed)) {
    return undefined;
  }
  if (/^file:/i.test(trimmed)) {
    return {
      raw: trimmed,
      source: fromUrlParam ? 'url_param_file_uri' : 'quoted_file_uri',
      strict: true,
      fieldPath,
    };
  }
  if (trimmed.startsWith('~/') || trimmed.startsWith('~\\')) {
    return {
      raw: trimmed,
      source: fromUrlParam ? 'url_param_tilde_path' : 'quoted_tilde_path',
      strict: true,
      fieldPath,
    };
  }
  if (isWindowsDrivePath(trimmed) || isUncPath(trimmed)) {
    return {
      raw: trimmed,
      source: fromUrlParam ? 'url_param_windows_path' : 'quoted_windows_path',
      strict: true,
      fieldPath,
    };
  }
  if (hasEncodedTraversal(trimmed)) {
    return {
      raw: trimmed,
      source: fromUrlParam ? 'url_param_encoded_path' : 'quoted_encoded_path',
      strict: true,
      fieldPath,
    };
  }
  if (trimmed === '..' || hasDotDotSegment(trimmed)) {
    return {
      raw: trimmed,
      source: fromUrlParam ? 'url_param_traversal_path' : 'quoted_traversal_path',
      strict: true,
      fieldPath,
    };
  }
  if (trimmed.startsWith('/')) {
    // Reject bare `/` or slash-only sequences like `//` (JS comments) that normalize to filesystem root `/`
    if (trimmed.length <= 1 || /^\/+$/.test(trimmed)) {
      return undefined;
    }
    return {
      raw: trimmed,
      source: fromUrlParam ? 'url_param_posix_path' : 'quoted_posix_path',
      strict: false,
      fieldPath,
    };
  }
  if (trimmed.includes('/') || trimmed.includes('\\')) {
    if (startsWithNonFileUriScheme(trimmed)) {
      return undefined;
    }
    return {
      raw: trimmed,
      source: 'embedded_relative_path',
      strict: false,
      fieldPath,
    };
  }
  return undefined;
}

function extractPathsFromNonFileUrl(
  rawUrl: string,
  fieldPath: string | undefined,
  urlDepth: number
): ExtractedCandidate[] {
  const rawParts = new Set<string>();

  const addParamText = (rawSegment: string, plusAsSpace: boolean): void => {
    const seg = rawSegment.trim();
    if (!seg) return;
    rawParts.add(seg);
    const withSpaces = plusAsSpace ? seg.replace(/\+/g, ' ') : seg;
    if (withSpaces !== seg) {
      rawParts.add(withSpaces);
    }
    const decoded = safeDecodeUrlComponent(seg);
    if (decoded !== seg) {
      rawParts.add(decoded);
    }
    if (plusAsSpace) {
      const decodedPlus = safeDecodeUrlComponent(withSpaces);
      if (decodedPlus !== decoded) {
        rawParts.add(decodedPlus);
      }
    }
  };

  const inspectQueryString = (query: string): void => {
    if (!query) return;
    if (!query.includes('&') && !query.includes('=')) {
      addParamText(query, true);
      return;
    }
    for (const pair of query.split('&')) {
      if (!pair) continue;
      const eqIdx = pair.indexOf('=');
      if (eqIdx === -1) {
        addParamText(pair, true);
      } else {
        addParamText(pair.slice(0, eqIdx), true);
        addParamText(pair.slice(eqIdx + 1), true);
      }
    }
  };

  const inspectFragment = (fragment: string): void => {
    if (!fragment) return;
    addParamText(fragment, false);
    if (fragment.includes('&') || fragment.includes('=')) {
      for (const pair of fragment.split('&')) {
        if (!pair) continue;
        const eqIdx = pair.indexOf('=');
        if (eqIdx === -1) {
          addParamText(pair, false);
        } else {
          addParamText(pair.slice(0, eqIdx), false);
          addParamText(pair.slice(eqIdx + 1), false);
        }
      }
    }
  };

  let parsed: URL | undefined;
  try {
    parsed = new URL(rawUrl);
  } catch {
    parsed = undefined;
  }

  if (parsed) {
    if (parsed.search.length > 1) {
      inspectQueryString(parsed.search.slice(1));
    }
    if (parsed.hash.length > 1) {
      inspectFragment(parsed.hash.slice(1));
    }
  } else {
    const hashIdx = rawUrl.indexOf('#');
    const withoutHash = hashIdx >= 0 ? rawUrl.slice(0, hashIdx) : rawUrl;
    if (hashIdx >= 0 && hashIdx + 1 < rawUrl.length) {
      inspectFragment(rawUrl.slice(hashIdx + 1));
    }
    const qIdx = withoutHash.indexOf('?');
    if (qIdx >= 0 && qIdx + 1 < withoutHash.length) {
      inspectQueryString(withoutHash.slice(qIdx + 1));
    }
  }

  const out: ExtractedCandidate[] = [];
  for (const part of rawParts) {
    if (
      (part.includes('/') || part.includes('\\') || /^file:/i.test(part)) &&
      !isNonFileUri(part)
    ) {
      const intact = classifyIntactCandidate(part, fieldPath, true);
      if (intact) {
        out.push(intact);
      }
    }
    out.push(...extractPathsFromString(part, fieldPath, false, urlDepth, true));
  }
  return out;
}

function extractPathsFromString(
  text: string,
  fieldPath: string | undefined,
  underPathKey: boolean,
  urlDepth = 0,
  fromUrlParam = false
): ExtractedCandidate[] {
  const candidates: ExtractedCandidate[] = [];
  const byRaw = new Map<string, number>();
  const addCandidate = (cand: ExtractedCandidate): void => {
    const existingIdx = byRaw.get(cand.raw);
    if (existingIdx !== undefined) {
      if (cand.strict && !candidates[existingIdx]!.strict) {
        candidates[existingIdx] = cand;
      }
      return;
    }
    byRaw.set(cand.raw, candidates.length);
    candidates.push(cand);
  };

  const trimmed = text.trim();
  if (trimmed.length === 0) {
    return candidates;
  }

  // If this value is under a path-like key and does not start with a non-file URL scheme,
  // evaluate the entire string strictly; also continue into embedded extraction if delimiters
  // or nested URLs/file URIs appear (e.g. comma-joined paths or URLs).
  if (underPathKey && !startsWithNonFileUriScheme(trimmed)) {
    addCandidate({
      raw: trimmed,
      source: 'path_key',
      strict: true,
      fieldPath,
    });
    if (
      !/[,;]|(?:[a-zA-Z][a-zA-Z0-9+.-]*:\/\/)|(?:[\s"'`({\[)}\]=,:;@<>|&?]file:)/i.test(trimmed)
    ) {
      return candidates;
    }
  }

  // Standalone full filesystem path (including `//...`, `file:`, `~/`, `C:\`, `\\unc`, `..`, mid-path `..`, encoded traversal).
  // Skip this fast-path when delimiter/wrapper chars appear (e.g. `(tag)../../...`, `**/path**`, `]%2e%2e...`)
  // so embedded token extractors isolate the real path cleanly after the delimiter.
  if (
    !underPathKey &&
    !fromUrlParam &&
    !/[\s,;'"`(){}\[\]<>@|&?=*+!#$^%]/.test(trimmed) &&
    !startsWithNonFileUriScheme(trimmed) &&
    (/^file:/i.test(trimmed) ||
      trimmed.startsWith('~/') ||
      trimmed.startsWith('~\\') ||
      isWindowsDrivePath(trimmed) ||
      isUncPath(trimmed) ||
      trimmed === '..' ||
      hasDotDotSegment(trimmed) ||
      hasEncodedTraversal(trimmed) ||
      /^\/+[^/]+\/[^/]+/.test(trimmed))
  ) {
    addCandidate({
      raw: trimmed,
      source: 'standalone_path',
      strict: true,
      fieldPath,
    });
    return candidates;
  }

  // Helper that emits intact + delimiter-stripped variants for any token/word (R2-ADJ-1).
  // Evaluates the intact token first so legitimate paths like `/opt/g++/bin` resolve cleanly,
  // then strips leading/trailing Markdown/diff/negation/comment/operator delimiters.
  const addTokenVariants = (rawToken: string): void => {
    const variants = new Set<string>();
    const intact = stripTrailingPunctuation(rawToken, false);
    if (intact.length > 0) {
      variants.add(intact);
    }
    const stripped = stripTrailingPunctuation(stripLeadingDelimiters(rawToken), true);
    if (stripped.length > 0) {
      variants.add(stripped);
    }

    // Expand colon-delimited tokens (`prefix:/path`, `tag:C:\Users\...`) in strict O(N) time
    // without quadratic slicing on repeated `:` inputs or breaking Windows drive letters / `file:` URIs.
    for (const v of Array.from(variants)) {
      if (v.includes(':') && !isWindowsDrivePath(v) && !/^file:/i.test(v)) {
        const parts = v.split(':');
        for (let idx = 0; idx < parts.length; idx++) {
          const part = parts[idx]!;
          const next = parts[idx + 1];
          // Recombine Windows drive letter (`tag:C:\Users\...` -> `C:\Users\...`)
          if (
            part.length === 1 &&
            isAsciiLetter(part.charCodeAt(0)) &&
            next !== undefined &&
            (next.startsWith('\\') || next.startsWith('/'))
          ) {
            const winCand = `${part}:${next}`;
            variants.add(stripTrailingPunctuation(winCand, false));
            const strippedWin = stripTrailingPunctuation(winCand, true);
            if (strippedWin.length > 0) {
              variants.add(strippedWin);
            }
            idx++;
            continue;
          }
          if (
            idx > 0 &&
            part.length > 0 &&
            (hasPathLikeHint(part) || part === '..' || hasEncodedTraversal(part))
          ) {
            variants.add(stripTrailingPunctuation(part, false));
            const strippedPart = stripTrailingPunctuation(stripLeadingDelimiters(part), true);
            if (strippedPart.length > 0) {
              variants.add(strippedPart);
            }
          }
        }
      }
    }

    for (const v of variants) {
      const cand = classifyIntactCandidate(v, fieldPath, fromUrlParam);
      if (cand) {
        addCandidate(cand);
      }
    }
  };

  // 0a. Single-line JSON string value evaluation under ANY key/array element (e.g. argv[], target_item) (R2-ADJ-2b)
  if (
    !underPathKey &&
    !fromUrlParam &&
    !trimmed.includes('\r') &&
    !trimmed.includes('\n') &&
    (hasPathLikeHint(trimmed) || hasEncodedTraversal(trimmed) || trimmed === '..')
  ) {
    addTokenVariants(trimmed);
  }

  // 0b. Extract intact delimited spans ("...", '...', `...`, balanced ()/<>/[]/{})
  // BEFORE whitespace tokenization in strict O(N) time (C1 / C1-BYPASS-2 / R2-ADJ-2c / R3-PERF-1)
  const delimited = extractDelimitedSpans(text);
  if (delimited.overflowed) {
    addCandidate({
      raw: '',
      source: 'extract_limit_exceeded',
      strict: true,
      fieldPath,
      failClosedReason: `Payload exceeded maximum inspectable delimited path spans (${MAX_DELIMITED_PATH_SPANS}) at "${sanitizePathForOutput(fieldPath ?? 'payload')}" (fail-closed)`,
    });
    return candidates;
  }
  for (const span of delimited.spans) {
    addTokenVariants(span);
  }

  // 0c. Inspect Markdown reference-link / labeled line RHS and bare multi-line path-hint lines directly
  // (outside MAX_DELIMITED_PATH_SPANS so large benign Markdown docs with >2,048 `/` lines do not false-positive) (R3-ADJ-1)
  scanLineCandidates(text, addTokenVariants);

  // 1. Extract all file:/ URIs strictly and record their spans for masking
  const maskSpans: Array<{ start: number; end: number }> = [];
  for (const match of text.matchAll(FILE_URI_RE)) {
    const start = match.index ?? 0;
    const end = start + match[0].length;
    maskSpans.push({ start, end });
    const cleaned = stripTrailingPunctuation(match[0], true);
    if (cleaned.length > 0) {
      addCandidate({
        raw: cleaned,
        source: 'embedded_file_uri',
        strict: true,
        fieldPath,
      });
    }
  }

  // 1a. Strictly O(N) non-file URL scan: inspect query params & fragments BEFORE masking (H1 / R2-PERF-1)
  const nonFileUrls = findNonFileUrlSpans(text);
  for (const urlSpan of nonFileUrls) {
    maskSpans.push({ start: urlSpan.start, end: urlSpan.end });
    if (urlDepth < MAX_URL_INSPECT_DEPTH) {
      const cleanedUrl = stripTrailingPunctuation(urlSpan.raw, true);
      if (cleanedUrl.length > 0) {
        for (const urlCand of extractPathsFromNonFileUrl(cleanedUrl, fieldPath, urlDepth + 1)) {
          addCandidate(urlCand);
        }
      }
    }
  }

  // Mask file: and non-file URLs in O(N) so their URL path portion isn't misread as a POSIX path.
  const maskedText = maskSpansWithSpaces(text, maskSpans);

  // 2. Single-pass O(N) POSIX shell-word tokenizer/dequoter (backslash-space + partial-segment inline quotes) (R2-ADJ-2a)
  for (const word of extractShellWords(maskedText)) {
    addTokenVariants(word);
  }

  // 3. Single-pass O(N) hard-delimiter token scanner with leading/trailing delimiter stripping (R2-PERF-1 / R2-ADJ-1 / C1-BYPASS-1)
  for (const token of scanDelimitedTokens(maskedText)) {
    addTokenVariants(token);
  }

  return candidates;
}

function hasExistingFilesystemAnchor(resolvedPath: string): boolean {
  if (existsSync(resolvedPath)) {
    return true;
  }
  const parent = dirname(resolvedPath);
  if (parent && parent !== resolvedPath && parent !== '/' && parent !== sep) {
    return existsSync(parent);
  }
  return false;
}

const MAX_GIT_METADATA_BYTES = 65_536;
const MAX_GIT_CONFIG_BYTES = 262_144;

interface GitDirInspection {
  errorReason?: string;
  hasGitAnchor: boolean;
  associatedPaths: string[];
  remotes: string[];
  verifiedWorktreeRepoRoots: string[];
}

function normalizeGitRemote(rawUrl: string): string {
  let s = rawUrl.trim();
  while (s.length > 1 && s.endsWith('/')) {
    s = s.slice(0, -1);
  }
  if (s.toLowerCase().endsWith('.git') && s.length > 4) {
    s = s.slice(0, -4);
  }
  while (s.length > 1 && s.endsWith('/')) {
    s = s.slice(0, -1);
  }

  const schemeIdx = s.indexOf('://');
  if (schemeIdx > 0) {
    const scheme = s.slice(0, schemeIdx).toLowerCase();
    if (scheme === 'file') {
      return s.toLowerCase();
    }
    const rest = s.slice(schemeIdx + 3);
    const slashIdx = rest.indexOf('/');
    const authority = slashIdx === -1 ? rest : rest.slice(0, slashIdx);
    const rawPath = slashIdx === -1 ? '' : rest.slice(slashIdx + 1);
    const atIdx = authority.lastIndexOf('@');
    const hostPort = atIdx === -1 ? authority : authority.slice(atIdx + 1);
    let host: string;
    if (hostPort.startsWith('[')) {
      const closeBr = hostPort.indexOf(']');
      host = closeBr !== -1 ? hostPort.slice(0, closeBr + 1) : hostPort;
    } else {
      const colonIdx = hostPort.indexOf(':');
      host = colonIdx === -1 ? hostPort : hostPort.slice(0, colonIdx);
    }
    const cleanPath = rawPath
      .split('/')
      .filter((seg) => seg.length > 0)
      .join('/')
      .toLowerCase();
    const cleanHost = host.toLowerCase();
    return cleanPath.length > 0 ? `${cleanHost}/${cleanPath}` : cleanHost;
  }

  if (!isWindowsDrivePath(s) && !isUncPath(s)) {
    const colonIdx = s.indexOf(':');
    if (
      colonIdx > 0 &&
      !s.slice(0, colonIdx).includes('/') &&
      !s.slice(0, colonIdx).includes('\\')
    ) {
      const hostPart = s.slice(0, colonIdx);
      const atIdx = hostPart.lastIndexOf('@');
      const host = (atIdx === -1 ? hostPart : hostPart.slice(atIdx + 1)).toLowerCase();
      const cleanPath = s
        .slice(colonIdx + 1)
        .split('/')
        .filter((seg) => seg.length > 0)
        .join('/')
        .toLowerCase();
      return cleanPath.length > 0 ? `${host}/${cleanPath}` : host;
    }
  }

  return s.toLowerCase();
}

function matchesRemotePattern(rawRemote: string, patterns: readonly string[]): boolean {
  const trimmed = rawRemote.trim();
  if (!trimmed) {
    return false;
  }
  const lowerRaw = trimmed.toLowerCase();
  const normRemote = normalizeGitRemote(trimmed);

  for (const rawPattern of patterns) {
    const pat = rawPattern.trim();
    if (!pat) continue;
    const lowerPat = pat.toLowerCase();
    if (pat.includes('*') || pat.includes('?')) {
      const rawRe = toolGlobToRegExp(lowerPat);
      const normRe = toolGlobToRegExp(normalizeGitRemote(pat));
      if (rawRe.test(lowerRaw) || rawRe.test(normRemote) || normRe.test(normRemote)) {
        return true;
      }
      continue;
    }
    const normPat = normalizeGitRemote(pat);
    if (normRemote === normPat || lowerRaw === lowerPat) {
      return true;
    }
    if (normPat.includes('/') && normRemote.startsWith(`${normPat}/`)) {
      return true;
    }
  }

  return false;
}

function stripGitIniValue(rawRhs: string): string {
  let out = '';
  let inQuotes = false;
  let escaped = false;
  const trimmed = rawRhs.trim();

  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i]!;
    if (escaped) {
      if (ch === 'n') out += '\n';
      else if (ch === 't') out += '\t';
      else if (ch === 'b') out += '\b';
      else out += ch;
      escaped = false;
      continue;
    }
    if (ch === '\\') {
      if (inQuotes) {
        escaped = true;
      } else {
        out += ch;
      }
      continue;
    }
    if (ch === '"') {
      inQuotes = !inQuotes;
      continue;
    }
    if (!inQuotes && (ch === '#' || ch === ';')) {
      break;
    }
    out += ch;
  }

  return out.trim();
}

function parseGitConfigRemotes(
  configPath: string
): { ok: true; remotes: string[] } | { ok: false; reason: string } {
  let resolvedCfg: string;
  try {
    resolvedCfg = resolvePathSymlinkSafe(configPath);
  } catch {
    return { ok: false, reason: 'Symlink loop or invalid path in .git/config (fail-closed)' };
  }

  let st: ReturnType<typeof lstatSync>;
  try {
    st = lstatSync(resolvedCfg);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'ENOENT' || code === 'ENOTDIR') {
      return { ok: true, remotes: [] };
    }
    return { ok: false, reason: 'Unable to stat .git/config safely (fail-closed)' };
  }

  if (!st.isFile()) {
    return { ok: false, reason: '.git/config is not a regular file (fail-closed)' };
  }
  if (st.size > MAX_GIT_CONFIG_BYTES) {
    return { ok: false, reason: '.git/config exceeds maximum inspectable size (fail-closed)' };
  }

  let raw: string;
  try {
    raw = readFileSync(resolvedCfg, 'utf8');
  } catch {
    return { ok: false, reason: 'Unable to read .git/config safely (fail-closed)' };
  }
  if (raw.includes('\0')) {
    return { ok: false, reason: 'Null byte in .git/config (fail-closed)' };
  }

  const remotes: string[] = [];
  let inRemoteSection = false;
  const lines = raw.split(/\r?\n/);

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed.startsWith(';')) {
      continue;
    }
    if (trimmed.startsWith('[')) {
      let closeIdx = -1;
      let inQ = false;
      let esc = false;
      for (let i = 1; i < trimmed.length; i++) {
        const ch = trimmed[i]!;
        if (esc) {
          esc = false;
          continue;
        }
        if (ch === '\\' && inQ) {
          esc = true;
          continue;
        }
        if (ch === '"') {
          inQ = !inQ;
          continue;
        }
        if (!inQ && ch === ']') {
          closeIdx = i;
          break;
        }
      }
      if (closeIdx !== -1) {
        const header = trimmed.slice(1, closeIdx).trim().toLowerCase();
        inRemoteSection =
          header === 'remote' ||
          header.startsWith('remote ') ||
          header.startsWith('remote\t') ||
          header.startsWith('remote"') ||
          header.startsWith('remote.');
        const remainder = trimmed.slice(closeIdx + 1).trim();
        if (
          inRemoteSection &&
          remainder.length > 0 &&
          !remainder.startsWith('#') &&
          !remainder.startsWith(';')
        ) {
          const inlineEqIdx = remainder.indexOf('=');
          if (inlineEqIdx !== -1) {
            const inlineKey = remainder.slice(0, inlineEqIdx).trim().toLowerCase();
            if (inlineKey === 'url' || inlineKey === 'pushurl') {
              const inlineVal = stripGitIniValue(remainder.slice(inlineEqIdx + 1));
              if (inlineVal.length > 0) {
                remotes.push(inlineVal);
              }
            }
          }
        }
      } else {
        inRemoteSection = false;
      }
      continue;
    }

    if (!inRemoteSection) {
      continue;
    }

    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) {
      continue;
    }
    const key = trimmed.slice(0, eqIdx).trim().toLowerCase();
    if (key === 'url' || key === 'pushurl') {
      const val = stripGitIniValue(trimmed.slice(eqIdx + 1));
      if (val.length > 0) {
        remotes.push(val);
      }
    }
  }

  return { ok: true, remotes };
}

function isScpGitRemote(rawRemote: string): boolean {
  const s = rawRemote.trim();
  if (!s || isWindowsDrivePath(s) || /^[A-Za-z]:$/.test(s) || isUncPath(s) || s.startsWith('~')) {
    return false;
  }
  const colonIdx = s.indexOf(':');
  if (colonIdx <= 0) {
    return false;
  }
  const hostPart = s.slice(0, colonIdx);
  if (
    hostPart === '.' ||
    hostPart === '..' ||
    hostPart.includes('/') ||
    hostPart.includes('\\')
  ) {
    return false;
  }
  return true;
}

function discoverRepoRootRemotes(repoRoot: string): string[] {
  const candidates = [join(repoRoot, '.git', 'config'), join(repoRoot, 'config')];
  try {
    const entries = readdirSync(repoRoot, { withFileTypes: true });
    let count = 0;
    for (const entry of entries) {
      if (entry.name === '.git' || entry.name.startsWith('.')) continue;
      if (entry.isDirectory()) {
        candidates.push(join(repoRoot, entry.name, '.git', 'config'));
        count++;
        if (count >= 128) break;
      }
    }
  } catch {
    // Non-existent or unreadable deniedRoot directory has no local git remotes to index.
  }

  const out: string[] = [];
  for (const cfg of candidates) {
    if (!existsSync(cfg)) continue;
    const parsed = parseGitConfigRemotes(cfg);
    if (parsed.ok) {
      for (const rem of parsed.remotes) {
        const norm = normalizeGitRemote(rem);
        if (norm && !norm.startsWith('/') && !norm.startsWith('file:')) {
          out.push(norm);
        }
      }
    }
  }
  return out;
}

function inspectSingleGitDirectoryAnchor(
  dir: string,
  homeDir: string
): GitDirInspection {
  const dotGitPath = join(dir, '.git');
  let rawStat: ReturnType<typeof lstatSync>;
  try {
    rawStat = lstatSync(dotGitPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'ENOENT' || code === 'ENOTDIR' || code === 'ENAMETOOLONG') {
      return {
        hasGitAnchor: false,
        associatedPaths: [],
        remotes: [],
        verifiedWorktreeRepoRoots: [],
      };
    }
    return {
      errorReason: 'Unable to inspect ancestor .git entry safely (fail-closed)',
      hasGitAnchor: true,
      associatedPaths: [],
      remotes: [],
      verifiedWorktreeRepoRoots: [],
    };
  }

  let resolvedDotGit: string;
  try {
    resolvedDotGit = stripTrailingSeparators(resolvePathSymlinkSafe(dotGitPath));
  } catch {
    return {
      errorReason: 'Symlink loop or invalid target in ancestor .git entry (fail-closed)',
      hasGitAnchor: true,
      associatedPaths: [],
      remotes: [],
      verifiedWorktreeRepoRoots: [],
    };
  }

  let targetStat: ReturnType<typeof lstatSync>;
  if (rawStat.isSymbolicLink()) {
    try {
      targetStat = lstatSync(resolvedDotGit);
    } catch {
      // Dangling .git symlink still exposes its resolved target path for deny-root checking.
      const assoc = [resolvedDotGit];
      if (basename(resolvedDotGit).toLowerCase() === '.git') {
        assoc.push(stripTrailingSeparators(dirname(resolvedDotGit)));
      }
      return {
        hasGitAnchor: true,
        associatedPaths: assoc,
        remotes: [],
        verifiedWorktreeRepoRoots: [],
      };
    }
  } else {
    targetStat = rawStat;
  }

  const associatedPaths = new Set<string>([resolvedDotGit]);
  const verifiedWorktreeRepoRoots = new Set<string>();
  let gitDir: string;
  let isGitFile = false;

  if (targetStat.isFile()) {
    isGitFile = true;
    if (targetStat.size > MAX_GIT_METADATA_BYTES) {
      return {
        errorReason: 'Ancestor .git worktree file exceeds maximum size (fail-closed)',
        hasGitAnchor: true,
        associatedPaths: Array.from(associatedPaths),
        remotes: [],
        verifiedWorktreeRepoRoots: [],
      };
    }
    let content: string;
    try {
      content = readFileSync(resolvedDotGit, 'utf8');
    } catch {
      return {
        errorReason: 'Unable to read ancestor .git worktree file (fail-closed)',
        hasGitAnchor: true,
        associatedPaths: Array.from(associatedPaths),
        remotes: [],
        verifiedWorktreeRepoRoots: [],
      };
    }
    if (content.includes('\0')) {
      return {
        errorReason: 'Null byte in ancestor .git worktree file (fail-closed)',
        hasGitAnchor: true,
        associatedPaths: Array.from(associatedPaths),
        remotes: [],
        verifiedWorktreeRepoRoots: [],
      };
    }
    const firstLine = content
      .split(/\r?\n/)
      .map((l) => l.trim())
      .find((l) => l.length > 0);
    if (!firstLine || !firstLine.toLowerCase().startsWith('gitdir:')) {
      return {
        errorReason: 'Malformed ancestor .git worktree file (expected "gitdir: <path>")',
        hasGitAnchor: true,
        associatedPaths: Array.from(associatedPaths),
        remotes: [],
        verifiedWorktreeRepoRoots: [],
      };
    }
    const rawGitDirTarget = firstLine.slice(7).trim();
    if (!rawGitDirTarget) {
      return {
        errorReason: 'Empty gitdir target in ancestor .git worktree file (fail-closed)',
        hasGitAnchor: true,
        associatedPaths: Array.from(associatedPaths),
        remotes: [],
        verifiedWorktreeRepoRoots: [],
      };
    }
    try {
      gitDir = stripTrailingSeparators(
        resolvePathSymlinkSafe(rawGitDirTarget, dirname(resolvedDotGit))
      );
    } catch {
      return {
        errorReason: 'Symlink loop in .git worktree gitdir target (fail-closed)',
        hasGitAnchor: true,
        associatedPaths: Array.from(associatedPaths),
        remotes: [],
        verifiedWorktreeRepoRoots: [],
      };
    }
    associatedPaths.add(gitDir);
  } else if (targetStat.isDirectory()) {
    gitDir = resolvedDotGit;
  } else {
    return {
      errorReason: 'Unsupported ancestor .git special file type (fail-closed)',
      hasGitAnchor: true,
      associatedPaths: Array.from(associatedPaths),
      remotes: [],
      verifiedWorktreeRepoRoots: [],
    };
  }

  // Resolve commondir if present (linked git worktrees store `../..` in `<gitDir>/commondir`)
  let commonGitDir = gitDir;
  const commonDirFile = join(gitDir, 'commondir');
  let commonStat: ReturnType<typeof lstatSync> | undefined;
  try {
    commonStat = lstatSync(commonDirFile);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code !== 'ENOENT' && code !== 'ENOTDIR' && code !== 'ENAMETOOLONG') {
      return {
        errorReason: 'Unable to inspect .git/commondir safely (fail-closed)',
        hasGitAnchor: true,
        associatedPaths: Array.from(associatedPaths),
        remotes: [],
        verifiedWorktreeRepoRoots: [],
      };
    }
  }

  if (commonStat !== undefined) {
    let resolvedCommonFile: string;
    try {
      resolvedCommonFile = stripTrailingSeparators(resolvePathSymlinkSafe(commonDirFile));
    } catch (err) {
      const isLoop =
        err instanceof SymlinkLoopError ||
        (err as NodeJS.ErrnoException)?.code === 'ELOOP';
      return {
        errorReason: isLoop
          ? 'Symlink loop in .git/commondir (fail-closed)'
          : 'Unable to resolve .git/commondir target safely (fail-closed)',
        hasGitAnchor: true,
        associatedPaths: Array.from(associatedPaths),
        remotes: [],
        verifiedWorktreeRepoRoots: [],
      };
    }
    associatedPaths.add(resolvedCommonFile);

    let stCommon: ReturnType<typeof lstatSync>;
    try {
      stCommon = lstatSync(resolvedCommonFile);
    } catch {
      return {
        errorReason: 'Dangling or unreadable .git/commondir target (fail-closed)',
        hasGitAnchor: true,
        associatedPaths: Array.from(associatedPaths),
        remotes: [],
        verifiedWorktreeRepoRoots: [],
      };
    }
    if (!stCommon.isFile() || stCommon.size > MAX_GIT_METADATA_BYTES) {
      return {
        errorReason: 'Invalid .git/commondir metadata file (fail-closed)',
        hasGitAnchor: true,
        associatedPaths: Array.from(associatedPaths),
        remotes: [],
        verifiedWorktreeRepoRoots: [],
      };
    }
    let rawCommon: string;
    try {
      rawCommon = readFileSync(resolvedCommonFile, 'utf8');
    } catch {
      return {
        errorReason: 'Unable to read .git/commondir metadata file (fail-closed)',
        hasGitAnchor: true,
        associatedPaths: Array.from(associatedPaths),
        remotes: [],
        verifiedWorktreeRepoRoots: [],
      };
    }
    if (rawCommon.includes('\0') || rawCommon.trim().length === 0) {
      return {
        errorReason: 'Malformed .git/commondir metadata file (fail-closed)',
        hasGitAnchor: true,
        associatedPaths: Array.from(associatedPaths),
        remotes: [],
        verifiedWorktreeRepoRoots: [],
      };
    }
    try {
      commonGitDir = stripTrailingSeparators(
        resolvePathSymlinkSafe(rawCommon.trim(), gitDir)
      );
    } catch {
      return {
        errorReason: 'Symlink loop or invalid path in .git/commondir (fail-closed)',
        hasGitAnchor: true,
        associatedPaths: Array.from(associatedPaths),
        remotes: [],
        verifiedWorktreeRepoRoots: [],
      };
    }
    associatedPaths.add(commonGitDir);
  }

  // Record parent repository root when commonGitDir is `<repoRoot>/.git` (or `<repoRoot>/.git/modules/...`)
  let commonRepoRoot: string | undefined;
  if (basename(commonGitDir).toLowerCase() === '.git') {
    commonRepoRoot = stripTrailingSeparators(dirname(commonGitDir));
    associatedPaths.add(commonRepoRoot);
  } else {
    // Also detect `<repoRoot>/.git/worktrees/<name>` or `<repoRoot>/.git/modules/<name>` even if commondir is absent
    let probe = commonGitDir;
    for (let depth = 0; depth < 8; depth++) {
      const parent = dirname(probe);
      if (!parent || parent === probe) break;
      if (basename(probe).toLowerCase() === '.git') {
        associatedPaths.add(stripTrailingSeparators(probe));
        associatedPaths.add(stripTrailingSeparators(parent));
        commonRepoRoot = stripTrailingSeparators(parent);
        break;
      }
      probe = parent;
    }
  }

  // Bidirectional worktree verification (`<wt>/.git` <-> `<commonGitDir>/worktrees/<name>/gitdir`) before trusting for ALLOW
  if (isGitFile && commonRepoRoot) {
    const worktreesDir = stripTrailingSeparators(join(commonGitDir, 'worktrees'));
    const backGitDirFile = join(gitDir, 'gitdir');
    try {
      const commonGitStat = lstatSync(commonGitDir);
      const worktreesStat = lstatSync(worktreesDir);
      if (
        commonGitStat.isDirectory() &&
        worktreesStat.isDirectory() &&
        isInsideRoot(gitDir, worktreesDir, false) &&
        gitDir !== worktreesDir &&
        existsSync(backGitDirFile)
      ) {
        const resolvedBackFile = stripTrailingSeparators(
          resolvePathSymlinkSafe(backGitDirFile)
        );
        if (
          isInsideRoot(resolvedBackFile, commonGitDir, false) &&
          resolvedBackFile !== commonGitDir
        ) {
          const backStat = lstatSync(resolvedBackFile);
          if (backStat.isFile() && backStat.size <= MAX_GIT_METADATA_BYTES) {
            const rawBack = readFileSync(resolvedBackFile, 'utf8');
            if (!rawBack.includes('\0') && rawBack.trim().length > 0) {
              const backTarget = stripTrailingSeparators(
                resolvePathSymlinkSafe(rawBack.trim(), gitDir)
              );
              if (backTarget === resolvedDotGit) {
                verifiedWorktreeRepoRoots.add(commonRepoRoot);
              }
            }
          }
        }
      }
    } catch {
      // Unverifiable back-pointer or missing commonGitDir/worktrees withholds ALLOW inheritance (fails closed).
    }
  }

  // Inspect object alternates (`objects/info/alternates`) in both gitDir and commonGitDir
  for (const gDir of new Set([gitDir, commonGitDir])) {
    const altFile = join(gDir, 'objects', 'info', 'alternates');
    let altLstat: ReturnType<typeof lstatSync> | undefined;
    try {
      altLstat = lstatSync(altFile);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code !== 'ENOENT' && code !== 'ENOTDIR' && code !== 'ENAMETOOLONG') {
        return {
          errorReason: 'Unable to inspect .git/objects/info/alternates safely (fail-closed)',
          hasGitAnchor: true,
          associatedPaths: Array.from(associatedPaths),
          remotes: [],
          verifiedWorktreeRepoRoots: [],
        };
      }
    }

    if (altLstat !== undefined) {
      let resolvedAlt: string;
      try {
        resolvedAlt = stripTrailingSeparators(resolvePathSymlinkSafe(altFile));
      } catch (err) {
        const isLoop =
          err instanceof SymlinkLoopError ||
          (err as NodeJS.ErrnoException)?.code === 'ELOOP';
        return {
          errorReason: isLoop
            ? 'Symlink loop in .git/objects/info/alternates (fail-closed)'
            : 'Unable to resolve .git/objects/info/alternates target safely (fail-closed)',
          hasGitAnchor: true,
          associatedPaths: Array.from(associatedPaths),
          remotes: [],
          verifiedWorktreeRepoRoots: [],
        };
      }
      associatedPaths.add(resolvedAlt);

      let altStat: ReturnType<typeof lstatSync>;
      try {
        altStat = lstatSync(resolvedAlt);
      } catch {
        return {
          errorReason: 'Dangling or unreadable .git/objects/info/alternates target (fail-closed)',
          hasGitAnchor: true,
          associatedPaths: Array.from(associatedPaths),
          remotes: [],
          verifiedWorktreeRepoRoots: [],
        };
      }
      if (!altStat.isFile() || altStat.size > MAX_GIT_METADATA_BYTES) {
        return {
          errorReason: 'Invalid .git/objects/info/alternates file (fail-closed)',
          hasGitAnchor: true,
          associatedPaths: Array.from(associatedPaths),
          remotes: [],
          verifiedWorktreeRepoRoots: [],
        };
      }
      let altRaw: string;
      try {
        altRaw = readFileSync(resolvedAlt, 'utf8');
      } catch {
        return {
          errorReason: 'Unable to read .git/objects/info/alternates file (fail-closed)',
          hasGitAnchor: true,
          associatedPaths: Array.from(associatedPaths),
          remotes: [],
          verifiedWorktreeRepoRoots: [],
        };
      }
      if (altRaw.includes('\0')) {
        return {
          errorReason: 'Null byte in .git/objects/info/alternates (fail-closed)',
          hasGitAnchor: true,
          associatedPaths: Array.from(associatedPaths),
          remotes: [],
          verifiedWorktreeRepoRoots: [],
        };
      }
      const objectsBase = join(gDir, 'objects');
      for (const line of altRaw.split(/\r?\n/)) {
        const trimmedLine = line.trim();
        if (!trimmedLine || trimmedLine.startsWith('#')) continue;
        try {
          const resolvedObjDir = stripTrailingSeparators(
            resolvePathSymlinkSafe(trimmedLine, objectsBase)
          );
          associatedPaths.add(resolvedObjDir);
        } catch {
          return {
            errorReason: 'Symlink loop or invalid path in .git/objects/info/alternates (fail-closed)',
            hasGitAnchor: true,
            associatedPaths: Array.from(associatedPaths),
            remotes: [],
            verifiedWorktreeRepoRoots: [],
          };
        }
      }
    }
  }

  // Inspect remotes in `<commonGitDir>/config` and `<gitDir>/config`
  const remotes = new Set<string>();
  for (const gDir of new Set([commonGitDir, gitDir])) {
    const cfgRes = parseGitConfigRemotes(join(gDir, 'config'));
    if (!cfgRes.ok) {
      return {
        errorReason: cfgRes.reason,
        hasGitAnchor: true,
        associatedPaths: Array.from(associatedPaths),
        remotes: [],
        verifiedWorktreeRepoRoots: [],
      };
    }
    for (const rem of cfgRes.remotes) {
      remotes.add(rem);
      // If remote is a local filesystem path or file:// URI, resolve and check against deniedRoots!
      const fileUri = parseStrictFileUri(rem);
      if (fileUri.kind === 'error') {
        return {
          errorReason: `Invalid file:// git remote URI: ${fileUri.reason}`,
          hasGitAnchor: true,
          associatedPaths: Array.from(associatedPaths),
          remotes: Array.from(remotes),
          verifiedWorktreeRepoRoots: [],
        };
      }
      if (fileUri.kind === 'ok') {
        try {
          associatedPaths.add(stripTrailingSeparators(normalize(fileUri.path)));
          associatedPaths.add(stripTrailingSeparators(resolvePathSymlinkSafe(fileUri.path)));
        } catch {
          return {
            errorReason: 'Symlink loop in local file:// git remote (fail-closed)',
            hasGitAnchor: true,
            associatedPaths: Array.from(associatedPaths),
            remotes: Array.from(remotes),
            verifiedWorktreeRepoRoots: [],
          };
        }
      } else if (
        !startsWithNonFileUriScheme(rem) &&
        !isScpGitRemote(rem) &&
        (rem.includes('/') ||
          rem.includes('\\') ||
          rem.startsWith('~') ||
          rem === '..' ||
          rem === '.' ||
          isWindowsDrivePath(rem) ||
          isUncPath(rem))
      ) {
        if (sep === '/' && (isWindowsDrivePath(rem) || isUncPath(rem))) {
          const posixShadow = isWindowsDrivePath(rem)
            ? stripTrailingSeparators(normalize(rem.slice(2).replace(/\\/g, '/')))
            : stripTrailingSeparators(normalize(rem.replace(/\\/g, '/')));
          associatedPaths.add(posixShadow);
          return {
            errorReason: 'Cross-platform Windows/UNC path in local git remote (fail-closed)',
            hasGitAnchor: true,
            associatedPaths: Array.from(associatedPaths),
            remotes: Array.from(remotes),
            verifiedWorktreeRepoRoots: [],
          };
        }
        const anchorBase = commonRepoRoot ?? dir;
        const canonRem = canonicalizeLanePathVariants(rem, {
          baseDir: anchorBase,
          homeDir,
        });
        if (!canonRem.ok) {
          return {
            errorReason: canonRem.reason,
            hasGitAnchor: true,
            associatedPaths: Array.from(associatedPaths),
            remotes: Array.from(remotes),
            verifiedWorktreeRepoRoots: [],
          };
        }
        for (const variant of canonRem.values) {
          associatedPaths.add(variant.lexicalPath);
          associatedPaths.add(variant.resolvedPath);
        }
      }
    }
  }

  return {
    hasGitAnchor: true,
    associatedPaths: Array.from(associatedPaths),
    remotes: Array.from(remotes),
    verifiedWorktreeRepoRoots: Array.from(verifiedWorktreeRepoRoots),
  };
}

function inspectGitAncestry(
  resolvedPath: string,
  homeDir: string,
  dirCache: Map<string, GitDirInspection>
): GitDirInspection {
  const associatedPaths: string[] = [];
  const remotes: string[] = [];
  const verifiedWorktreeRepoRoots: string[] = [];
  let hasGitAnchor = false;

  let current = stripTrailingSeparators(resolvedPath);
  for (let depth = 0; depth < 128; depth++) {
    let info = dirCache.get(current);
    if (!info) {
      info = inspectSingleGitDirectoryAnchor(current, homeDir);
      dirCache.set(current, info);
    }
    if (info.errorReason) {
      return info;
    }
    if (info.hasGitAnchor) {
      hasGitAnchor = true;
      associatedPaths.push(...info.associatedPaths);
      remotes.push(...info.remotes);
      verifiedWorktreeRepoRoots.push(...info.verifiedWorktreeRepoRoots);
    }
    const parent = stripTrailingSeparators(dirname(current));
    if (!parent || parent === current) {
      break;
    }
    current = parent;
  }

  return {
    hasGitAnchor,
    associatedPaths,
    remotes,
    verifiedWorktreeRepoRoots,
  };
}

/**
 * Evaluates a request against the fail-closed Repo-Lane & Sink Isolation policy.
 *
 * Guarantees:
 * - Never throws on policy/config/path failures; always returns a structured `LaneCheckResult`.
 * - Missing/malformed policy or `stack.yaml` -> `{ allowed: false, code: 'LANE_POLICY_INVALID_FAIL_CLOSED', ... }`.
 * - Denied root or denied lane (directly, embedded, or via symlink / `..` / encoded traversal) -> `{ allowed: false, code: 'LANE_ISOLATION_DENIED', ... }`.
 * - Path outside all allowed lanes or missing verifiable context -> `{ allowed: false, code: 'LANE_UNRESOLVED_FAIL_CLOSED', ... }`.
 */
export function checkLaneIsolation(
  input: LaneCheckInput,
  options: LaneIsolationPolicyOptions
): LaneCheckResult {
  const res = checkLaneIsolationCore(input, options);
  if (!res.allowed && res.recoveryHint === undefined) {
    return {
      ...res,
      recoveryHint: resolveRecoveryHint({
        category: 'lane',
        reason: res.code,
        ruleId: res.code,
      }),
    };
  }
  return res;
}

function checkLaneIsolationCore(
  input: LaneCheckInput,
  options: LaneIsolationPolicyOptions
): LaneCheckResult {
  if (!options || typeof options !== 'object' || Array.isArray(options)) {
    return {
      allowed: false,
      code: 'LANE_POLICY_INVALID_FAIL_CLOSED',
      reason: 'Lane isolation policy options must be an object',
      sink: '',
      restrictedSink: true,
    };
  }
  if (
    input !== undefined &&
    input !== null &&
    (typeof input !== 'object' || Array.isArray(input))
  ) {
    return {
      allowed: false,
      code: 'LANE_POLICY_INVALID_FAIL_CLOSED',
      reason: 'Lane check input must be an object or null/undefined',
      sink: '',
      restrictedSink: true,
    };
  }
  const safeInput: LaneCheckInput = input ?? {};
  const resolvedPolicyRes = resolveEffectivePolicy(safeInput.sink, options);
  if (!resolvedPolicyRes.ok) {
    return resolvedPolicyRes.denial;
  }

  const sink = resolvedPolicyRes.sink;
  const safeSinkForReason = sanitizePathForOutput(sink);

  if (!resolvedPolicyRes.restrictedSink) {
    return {
      allowed: true,
      sink,
      restrictedSink: false,
    };
  }

  const policy = resolvedPolicyRes.policy;

  // B5: Anchor explicit cwd/repoPath ONLY against explicit absolute options.baseDir (NEVER process.cwd()).
  let anchoredCwd: string | undefined;
  if (safeInput.cwd !== undefined) {
    const cwdCanon = canonicalizeLanePathVariants(safeInput.cwd, {
      baseDir: policy.explicitRequestBaseDir,
      homeDir: policy.homeDir,
      deniedRoots: policy.deniedRoots,
      caseInsensitiveDenied: policy.caseInsensitiveDenied,
    });
    if (!cwdCanon.ok) {
      return {
        allowed: false,
        code: cwdCanon.code,
        reason: cwdCanon.reason,
        sink,
        restrictedSink: true,
        matchedPath: sanitizePathForOutput(String(safeInput.cwd)),
      };
    }
    anchoredCwd = cwdCanon.values[0]!.resolvedPath;
  }

  let anchoredRepoPath: string | undefined;
  if (safeInput.repoPath !== undefined) {
    const repoCanon = canonicalizeLanePathVariants(safeInput.repoPath, {
      baseDir: anchoredCwd ?? policy.explicitRequestBaseDir,
      homeDir: policy.homeDir,
      deniedRoots: policy.deniedRoots,
      caseInsensitiveDenied: policy.caseInsensitiveDenied,
    });
    if (!repoCanon.ok) {
      return {
        allowed: false,
        code: repoCanon.code,
        reason: repoCanon.reason,
        sink,
        restrictedSink: true,
        matchedPath: sanitizePathForOutput(String(safeInput.repoPath)),
      };
    }
    anchoredRepoPath = repoCanon.values[0]!.resolvedPath;
  }

  // Effective absolute base directory for resolving relative paths inside `paths` and `payload`.
  const effectiveBaseDir = anchoredCwd ?? anchoredRepoPath ?? policy.explicitRequestBaseDir;

  // 1. Validate explicit `input.lane` claim if provided (never allows bypassing path checks).
  let claimedLane: string | undefined;
  if (safeInput.lane !== undefined) {
    if (typeof safeInput.lane !== 'string') {
      return {
        allowed: false,
        code: 'LANE_UNRESOLVED_FAIL_CLOSED',
        reason: 'Invalid non-string lane label cannot be verified',
        sink,
        restrictedSink: true,
      };
    }
    const rawLane = safeInput.lane.trim();
    const normalizedLane = rawLane.toLowerCase();
    // NB5: Redact BEFORE lowercasing so case-sensitive secret rules (e.g. AKIA...) & entropy match accurately.
    const safeLaneLabel = sanitizePathForOutput(rawLane);
    if (!normalizedLane) {
      return {
        allowed: false,
        code: 'LANE_UNRESOLVED_FAIL_CLOSED',
        reason: 'Empty lane label cannot be verified',
        sink,
        restrictedSink: true,
      };
    }
    if (policy.deniedLanes.has(normalizedLane)) {
      return {
        allowed: false,
        code: 'LANE_ISOLATION_DENIED',
        reason: `Lane "${safeLaneLabel}" is denied for restricted sink "${safeSinkForReason}"`,
        sink,
        restrictedSink: true,
      };
    }
    if (policy.allowedLanes && !policy.allowedLanes.has(normalizedLane)) {
      return {
        allowed: false,
        code: 'LANE_UNRESOLVED_FAIL_CLOSED',
        reason: `Lane "${safeLaneLabel}" is not in allowedLanes for restricted sink "${safeSinkForReason}"`,
        sink,
        restrictedSink: true,
      };
    }
    claimedLane = normalizedLane;
  }

  // 2. Collect all candidate paths from explicit context + recursive payload inspection.
  const candidates: ExtractedCandidate[] = [];
  const laneLabelsFound: Array<{ lane: string; rawLane: string; fieldPath: string }> = [];
  let maxDepthExceededField: string | undefined;

  if (safeInput.cwd !== undefined) {
    candidates.push({
      raw: safeInput.cwd,
      source: 'cwd',
      strict: true,
      fieldPath: 'cwd',
      baseDirOverride: policy.explicitRequestBaseDir,
    });
  }
  if (safeInput.repoPath !== undefined) {
    candidates.push({
      raw: safeInput.repoPath,
      source: 'repoPath',
      strict: true,
      fieldPath: 'repoPath',
      baseDirOverride: anchoredCwd ?? policy.explicitRequestBaseDir,
    });
  }
  if (safeInput.paths) {
    for (let i = 0; i < safeInput.paths.length; i++) {
      candidates.push({
        raw: safeInput.paths[i]!,
        source: 'paths',
        strict: true,
        fieldPath: `paths[${i}]`,
      });
    }
  }

  if (safeInput.payload !== undefined) {
    const seenPlain = new WeakSet<object>();
    const seenUnderPathKey = new WeakSet<object>();

    const walk = (
      node: unknown,
      fieldPath: string,
      underPathKey: boolean,
      depth: number
    ): void => {
      if (maxDepthExceededField !== undefined) {
        return;
      }

      if (typeof node === 'string') {
        candidates.push(...extractPathsFromString(node, fieldPath || 'payload', underPathKey));
        return;
      }

      if (node === null || typeof node !== 'object') {
        return;
      }

      if (depth > policy.maxDepth) {
        maxDepthExceededField = fieldPath || 'payload';
        return;
      }

      if (underPathKey) {
        if (seenUnderPathKey.has(node)) {
          return;
        }
        seenUnderPathKey.add(node);
      } else {
        if (seenPlain.has(node) || seenUnderPathKey.has(node)) {
          return;
        }
        seenPlain.add(node);
      }

      if (Array.isArray(node)) {
        for (let i = 0; i < node.length; i++) {
          const childPath = fieldPath ? `${fieldPath}[${i}]` : `[${i}]`;
          walk(node[i], childPath, underPathKey, depth + 1);
        }
        return;
      }

      for (const [key, val] of Object.entries(node as Record<string, unknown>)) {
        const childPath = fieldPath ? `${fieldPath}.${key}` : key;
        // B4: Inspect object keys as well as values for embedded/standalone paths!
        candidates.push(...extractPathsFromString(key, `${childPath}[key]`, false));
        if (isLaneLikeKey(key) && typeof val === 'string' && val.trim().length > 0) {
          const rawLane = val.trim();
          laneLabelsFound.push({ lane: rawLane.toLowerCase(), rawLane, fieldPath: childPath });
        }
        const childPathLike = underPathKey || isPathLikeKey(key);
        walk(val, childPath, childPathLike, depth + 1);
      }
    };

    walk(safeInput.payload, '', false, 0);
  }

  if (maxDepthExceededField !== undefined) {
    return {
      allowed: false,
      code: 'LANE_ISOLATION_DENIED',
      reason: `Payload nesting exceeded maxDepth (${policy.maxDepth}) at "${sanitizePathForOutput(maxDepthExceededField)}" (fail-closed)`,
      sink,
      restrictedSink: true,
    };
  }

  // Validate any lane labels discovered inside payload (NB5: sanitize original-case lane labels)
  for (const found of laneLabelsFound) {
    const safeLaneLabel = sanitizePathForOutput(found.rawLane);
    const safeFieldPath = sanitizePathForOutput(found.fieldPath);
    if (policy.deniedLanes.has(found.lane)) {
      return {
        allowed: false,
        code: 'LANE_ISOLATION_DENIED',
        reason: `Payload field "${safeFieldPath}" references denied lane "${safeLaneLabel}" for restricted sink "${safeSinkForReason}"`,
        sink,
        restrictedSink: true,
      };
    }
    if (policy.allowedLanes && !policy.allowedLanes.has(found.lane)) {
      return {
        allowed: false,
        code: 'LANE_UNRESOLVED_FAIL_CLOSED',
        reason: `Payload field "${safeFieldPath}" references unapproved lane "${safeLaneLabel}" for restricted sink "${safeSinkForReason}"`,
        sink,
        restrictedSink: true,
      };
    }
  }

  // 3. Evaluate every candidate path (and all raw/decoded/slash variants) against
  // IMMUTABLE deniedRoots FIRST, then .git worktree/remote ancestry, then allowedRoots.
  const evaluatedPaths: string[] = [];
  const resolvedLanes = new Set<string>();
  const gitDirCache = new Map<string, GitDirInspection>();
  let resolvedEffectiveBaseDir: string | undefined;
  if (effectiveBaseDir) {
    try {
      resolvedEffectiveBaseDir = stripTrailingSeparators(
        resolvePathSymlinkSafe(effectiveBaseDir)
      );
    } catch {
      resolvedEffectiveBaseDir = effectiveBaseDir;
    }
  }

  for (const candidate of candidates) {
    if (candidate.failClosedReason) {
      return {
        allowed: false,
        code: 'LANE_ISOLATION_DENIED',
        reason: candidate.failClosedReason,
        sink,
        restrictedSink: true,
      };
    }

    const candidateBase =
      candidate.source === 'cwd' || candidate.source === 'repoPath'
        ? candidate.baseDirOverride
        : effectiveBaseDir;

    // For non-strict relative tokens in free-form prose (e.g. `application/json`, `HTTP/1.1`, `yes/no`),
    // skip when there is no verifiable base directory to resolve them against (explicit `..` traversal is strict).
    if (
      !candidate.strict &&
      candidate.source === 'embedded_relative_path' &&
      !candidateBase
    ) {
      continue;
    }

    const multiCanon = canonicalizeLanePathVariants(candidate.raw, {
      baseDir: candidateBase,
      homeDir: policy.homeDir,
      deniedRoots: policy.deniedRoots,
      caseInsensitiveDenied: policy.caseInsensitiveDenied,
    });

    if (!multiCanon.ok) {
      return {
        allowed: false,
        code: multiCanon.code,
        reason: multiCanon.reason,
        sink,
        restrictedSink: true,
        matchedPath: sanitizePathForOutput(candidate.raw),
      };
    }

    for (const { lexicalPath, resolvedPath } of multiCanon.values) {
      // 3a. IMMUTABLE DENY PRECEDENCE: check BOTH symlink-resolved and lexical paths against deniedRoots!
      for (const denied of policy.deniedRoots) {
        if (
          isInsideRoot(resolvedPath, denied.resolvedRoot, policy.caseInsensitiveDenied) ||
          isInsideRoot(lexicalPath, denied.lexicalRoot, policy.caseInsensitiveDenied) ||
          isInsideRoot(lexicalPath, denied.resolvedRoot, policy.caseInsensitiveDenied) ||
          isInsideRoot(resolvedPath, denied.lexicalRoot, policy.caseInsensitiveDenied)
        ) {
          const laneHint = denied.lane ? ` (lane "${sanitizePathForOutput(denied.lane)}")` : '';
          return {
            allowed: false,
            code: 'LANE_ISOLATION_DENIED',
            reason: `Path resolves inside denied lane root${laneHint} for restricted sink "${safeSinkForReason}"`,
            sink,
            restrictedSink: true,
            matchedPath: sanitizePathForOutput(resolvedPath),
          };
        }
      }

      // 3a-git. Dynamic .git worktree, alternates, and remote ancestor deny checks!
      const gitAncestry = inspectGitAncestry(resolvedPath, policy.homeDir, gitDirCache);
      if (gitAncestry.errorReason) {
        return {
          allowed: false,
          code: 'LANE_ISOLATION_DENIED',
          reason: gitAncestry.errorReason,
          sink,
          restrictedSink: true,
          matchedPath: sanitizePathForOutput(resolvedPath),
        };
      }
      for (const assocGitPath of gitAncestry.associatedPaths) {
        for (const denied of policy.deniedRoots) {
          if (
            isInsideRoot(assocGitPath, denied.resolvedRoot, policy.caseInsensitiveDenied) ||
            isInsideRoot(assocGitPath, denied.lexicalRoot, policy.caseInsensitiveDenied)
          ) {
            const laneHint = denied.lane ? ` (lane "${sanitizePathForOutput(denied.lane)}")` : '';
            return {
              allowed: false,
              code: 'LANE_ISOLATION_DENIED',
              reason: `Git worktree or repository ancestry resolves inside denied lane root${laneHint} for restricted sink "${safeSinkForReason}"`,
              sink,
              restrictedSink: true,
              matchedPath: sanitizePathForOutput(resolvedPath),
            };
          }
        }
      }
      if (policy.deniedRemotes.length > 0 && gitAncestry.remotes.length > 0) {
        for (const rem of gitAncestry.remotes) {
          if (matchesRemotePattern(rem, policy.deniedRemotes)) {
            return {
              allowed: false,
              code: 'LANE_ISOLATION_DENIED',
              reason: `Git repository remote matches denied remote policy for restricted sink "${safeSinkForReason}"`,
              sink,
              restrictedSink: true,
              matchedPath: sanitizePathForOutput(resolvedPath),
            };
          }
        }
      }

      // 3b. For non-strict embedded tokens in free-form prose (e.g. "GET /api/v1/users", "application/json"),
      // enforce allowed-root membership when anchored on disk, redirected by a symlink, or (for absolute paths)
      // sharing a parent with a configured root.
      const isRelativeEmbedded = candidate.source === 'embedded_relative_path';
      const normalizedLexicalForBase =
        isRelativeEmbedded &&
        candidateBase &&
        resolvedEffectiveBaseDir &&
        candidateBase !== resolvedEffectiveBaseDir &&
        lexicalPath.startsWith(candidateBase + sep)
          ? resolvedEffectiveBaseDir + lexicalPath.slice(candidateBase.length)
          : lexicalPath;
      const redirectedBySymlink = resolvedPath !== normalizedLexicalForBase;
      const shouldEnforceAllowed =
        candidate.strict ||
        gitAncestry.hasGitAnchor ||
        hasExistingFilesystemAnchor(resolvedPath) ||
        redirectedBySymlink ||
        (!isRelativeEmbedded &&
          Array.from(policy.knownRootParents).some((parent) =>
            isInsideRoot(resolvedPath, parent, policy.caseInsensitiveDenied)
          ));

      if (!shouldEnforceAllowed) {
        continue;
      }

      evaluatedPaths.push(resolvedPath);

      if (
        policy.allowedRemotes !== undefined &&
        gitAncestry.remotes.length > 0 &&
        !gitAncestry.remotes.every((rem) => matchesRemotePattern(rem, policy.allowedRemotes!))
      ) {
        return {
          allowed: false,
          code: 'LANE_UNRESOLVED_FAIL_CLOSED',
          reason: `Git repository remote is not in allowedRemotes for restricted sink "${safeSinkForReason}"`,
          sink,
          restrictedSink: true,
          matchedPath: sanitizePathForOutput(resolvedPath),
        };
      }

      // 3c. Allowed-lane verification MUST use symlink-resolved canonical path (or bidirectionally verified git worktree parent repo).
      let matchedAllowed = policy.allowedRoots.find((entry) =>
        isInsideRoot(resolvedPath, entry.resolvedRoot, false)
      );
      if (!matchedAllowed && gitAncestry.verifiedWorktreeRepoRoots.length > 0) {
        for (const wtRepoRoot of gitAncestry.verifiedWorktreeRepoRoots) {
          matchedAllowed = policy.allowedRoots.find((entry) =>
            isInsideRoot(wtRepoRoot, entry.resolvedRoot, false)
          );
          if (matchedAllowed) {
            break;
          }
        }
      }

      if (!matchedAllowed) {
        return {
          allowed: false,
          code: 'LANE_UNRESOLVED_FAIL_CLOSED',
          reason: `Path cannot be resolved into any explicitly allowed lane for restricted sink "${safeSinkForReason}"`,
          sink,
          restrictedSink: true,
          matchedPath: sanitizePathForOutput(resolvedPath),
        };
      }

      resolvedLanes.add(matchedAllowed.lane);
    }
  }

  // 4. Strict fail-closed context check: restricted sinks require verifiable lane/path context!
  if (policy.requireContext && evaluatedPaths.length === 0) {
    if (claimedLane && policy.allowedLanes?.has(claimedLane) && policy.allowedRoots.length === 0) {
      resolvedLanes.add(claimedLane);
    } else {
      return {
        allowed: false,
        code: 'LANE_UNRESOLVED_FAIL_CLOSED',
        reason: `No verifiable path or repository lane context provided for restricted sink "${safeSinkForReason}"`,
        sink,
        restrictedSink: true,
      };
    }
  }

  if (policy.requireContext && policy.allowedRoots.length === 0 && resolvedLanes.size === 0) {
    return {
      allowed: false,
      code: 'LANE_POLICY_INVALID_FAIL_CLOSED',
      reason: `No allowed lane roots are configured for restricted sink "${safeSinkForReason}"`,
      sink,
      restrictedSink: true,
    };
  }

  const primaryLane =
    resolvedLanes.size > 0 ? Array.from(resolvedLanes)[0] : claimedLane;

  return {
    allowed: true,
    sink,
    restrictedSink: true,
    resolvedLane: primaryLane,
    evaluatedPaths,
  };
}

/**
 * Enforces fail-closed repo-lane isolation and throws `LaneIsolationError` on any denial.
 */
export function assertLaneIsolation(
  input: LaneCheckInput,
  options: LaneIsolationPolicyOptions
): LaneCheckResult {
  const result = checkLaneIsolation(input, options);
  if (!result.allowed) {
    throw new LaneIsolationError(result);
  }
  return result;
}

/**
 * Resolves the target sink identifier for an MCP request based on `resolveSink`, `toolSinkMap`, or `sink`.
 */
export function resolveRequestSink(
  policy: LaneIsolationPolicyOptions,
  context: {
    method: string;
    toolName?: string;
    params?: Record<string, unknown>;
  }
): string | undefined {
  if (policy.resolveSink) {
    try {
      const dynamicSink: unknown = policy.resolveSink(context);
      if (dynamicSink !== undefined) {
        if (typeof dynamicSink !== 'string') {
          return '';
        }
        const trimmed = trimAsciiSpaces(dynamicSink);
        return trimmed.length > 0 ? trimmed : '';
      }
    } catch {
      return '';
    }
  }

  if (policy.toolSinkMap) {
    const matchTarget =
      context.method === 'tools/call' ? context.toolName : context.method;
    if (matchTarget) {
      for (const [pattern, mappedSink] of Object.entries(policy.toolSinkMap)) {
        if (toolGlobToRegExp(pattern).test(matchTarget)) {
          return mappedSink;
        }
      }
    }
  }

  return policy.sink;
}

/**
 * Extracts `LaneCheckInput` from an MCP tool/resource/prompt/response payload.
 * Always inspects the entire `params` object (including `_meta` and sibling fields)
 * so restricted-lane references cannot hide outside `params.arguments`.
 */
export function buildLaneCheckInputFromMcp(
  sink: string | undefined,
  method: string,
  params?: Record<string, unknown>,
  rawArgs?: unknown
): LaneCheckInput {
  if (
    method === 'resources/read' ||
    method === 'resources/subscribe' ||
    method === 'resources/unsubscribe'
  ) {
    const uri = params && typeof params.uri === 'string' ? params.uri : undefined;
    return {
      sink,
      paths: uri ? [uri] : undefined,
      payload: params,
    };
  }

  // B8: Include entire `params` (including `_meta` and sibling fields) alongside any `rawArgs`.
  let payload: unknown;
  if (params !== undefined && rawArgs !== undefined) {
    payload = { ...params, arguments: rawArgs };
  } else if (params !== undefined) {
    payload = params;
  } else {
    payload = rawArgs;
  }

  const argSource =
    rawArgs !== undefined
      ? rawArgs
      : params && isPlainRecord(params.arguments)
        ? params.arguments
        : params && isPlainRecord(params.result)
          ? params.result
          : params;

  const extractField = (keys: readonly string[]): string | undefined => {
    for (const source of [argSource, params]) {
      if (isPlainRecord(source)) {
        for (const k of keys) {
          if (typeof source[k] === 'string') {
            return source[k];
          }
        }
      }
    }
    return undefined;
  };

  const cwd = extractField(['cwd', 'workdir', 'workingDir', 'working_dir']);
  const repoPath = extractField(['repoPath', 'repo_path']);
  const lane = extractField(['lane']);

  return {
    sink,
    cwd,
    repoPath,
    lane,
    payload,
  };
}

/**
 * Creates a reusable lane isolation guard bound to a policy configuration, including
 * a higher-order `wrapSinkHandler` helper that guarantees zero upstream egress on denial.
 */
export function createLaneGuard(policy: LaneIsolationPolicyOptions) {
  return {
    check(input: LaneCheckInput): LaneCheckResult {
      return checkLaneIsolation(input, policy);
    },
    assert(input: LaneCheckInput): LaneCheckResult {
      return assertLaneIsolation(input, policy);
    },
    wrapSinkHandler<TInput, TResult>(
      sink: string,
      handler: (input: TInput) => Promise<TResult> | TResult,
      extractInput?: (input: TInput) => Omit<LaneCheckInput, 'sink'>
    ): (input: TInput) => Promise<TResult> {
      return async (input: TInput): Promise<TResult> => {
        const laneInput: LaneCheckInput = extractInput
          ? { sink, ...extractInput(input) }
          : buildLaneCheckInputFromMcp(sink, 'tools/call', undefined, input);
        assertLaneIsolation(laneInput, policy);
        return await handler(input);
      };
    },
  };
}
