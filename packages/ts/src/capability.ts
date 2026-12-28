/**
 * Pre-execution executable capability contracts / tool-call policy gate.
 *
 * Deny-by-default gate composing existing mcp-cordon primitives:
 * - tool glob matching & `allowedArgKeys` enforcement (`policy.ts`)
 * - outbound URL / SSRF / private-IP / metadata validation (`egress.ts`)
 * - path confinement & credential/sensitive-file checks (`paths.ts`)
 * - secret/credential exfiltration detection (`secrets.ts`)
 * - download content/magic-byte inspection (`downloads.ts`)
 * - `untrusted_origin` taint verification & nested taint scanning (`taint.ts`)
 * - zero-echo audit event formatting (`audit.ts`)
 *
 * Strictly zero runtime dependencies and zero network I/O.
 */

import type { AuditEventInput } from './audit.js';
import { sanitizeAuditRuleId, sanitizeAuditToolName } from './audit.js';
import {
  inspectDownload,
  type DownloadInspectionInput,
  type DownloadPolicyOptions,
} from './downloads.js';
import {
  checkOutboundUrl,
  isUrlLikeKey,
  type OutboundUrlDenyReason,
  type OutboundUrlPolicy,
} from './egress.js';
import { checkPath } from './paths.js';
import { resolveRecoveryHint } from './recovery.js';
import {
  checkAllowedArgKeys,
  MCP_CORDON_BLOCKED_CODE,
  toolGlobToRegExp,
  type ViolationCategory,
} from './policy.js';
import { scanText } from './secrets.js';
import {
  scanNestedTaint,
  verifyTaintMetadata,
  type TaintedPayload,
  type TaintMetadata,
} from './taint.js';

export type ToolActionClass =
  | 'read'
  | 'write'
  | 'exec'
  | 'outbound'
  | 'secret'
  | 'privileged'
  | 'other';

export type CapabilityDenyCode =
  | 'CAP_CONTRACT_INVALID'
  | 'CAP_INVOCATION_INVALID'
  | 'CAP_PROTOTYPE_POLLUTION_DENIED'
  | 'CAP_DEPTH_LIMIT_EXCEEDED'
  | 'CAP_TOOL_DENIED'
  | 'CAP_TOOL_NOT_ALLOWED'
  | 'CAP_ARG_KEY_NOT_ALLOWED'
  | 'CAP_ACTION_NOT_ALLOWED'
  | 'CAP_SECRET_PATH_DENIED'
  | 'CAP_SECRET_EXFIL_DENIED'
  | 'CAP_PATH_NOT_ALLOWED'
  | 'CAP_PATH_OUTSIDE_ROOTS'
  | 'CAP_EGRESS_HOST_NOT_ALLOWED'
  | 'CAP_EGRESS_PROTOCOL_NOT_ALLOWED'
  | 'CAP_EGRESS_SSRF_BLOCKED'
  | 'CAP_EGRESS_URL_INVALID'
  | 'CAP_DOWNLOAD_DENIED'
  | 'CAP_TAINT_INVALID'
  | 'CAP_TAINTED_OUTBOUND_DENIED'
  | 'CAP_TAINTED_PRIVILEGED_DENIED';

export interface CapabilityContract {
  /** Optional contract identifier stamped into decisions. */
  id?: string;
  /** Explicit allowlist of permitted tool names or glob patterns (deny-by-default when omitted/empty). */
  allowedTools?: readonly string[];
  /** Explicit denylist of blocked tool names or glob patterns (always overrides `allowedTools`). */
  deniedTools?: readonly string[];
  /** Optional explicit allowlist of permitted action classes. */
  allowedActionClasses?: readonly ToolActionClass[];
  /** Explicit allowlist of permitted outbound URL hosts/domains (deny-by-default when omitted/empty). */
  allowedOutboundHosts?: readonly string[];
  /** Permitted outbound URL protocols. Defaults to `['https:']`. */
  allowedOutboundProtocols?: readonly string[];
  /** Optional permitted outbound destination ports. */
  allowedOutboundPorts?: readonly number[];
  /** Additional blocked outbound hostnames/patterns (overrides `allowedOutboundHosts`). */
  blockedHosts?: readonly string[];
  /** Additional blocked outbound CIDR ranges. */
  blockedCidrs?: readonly string[];
  /** Allow private/loopback/link-local/metadata IPs. Defaults to `false`. */
  allowPrivateNetworks?: boolean;
  /** Allowed root directories for readable path arguments. */
  allowedReadPaths?: readonly string[];
  /** Allowed root directories for writable path arguments. */
  allowedWritePaths?: readonly string[];
  /** Allow credential/secret file access and secret tokens in tool arguments. Defaults to `false`. */
  allowSecretAccess?: boolean;
  /** Allow `untrusted_origin` tainted payloads to drive outbound tool calls or URL args. Defaults to `false`. */
  allowTaintedOutbound?: boolean;
  /** Allow `untrusted_origin` tainted payloads to drive `exec`/`write`/`privileged`/`secret` calls. Defaults to `false`. */
  allowTaintedPrivileged?: boolean;
  /** Allow downloads when `invocation.download` metadata is supplied. Defaults to `false`. */
  allowDownloads?: boolean;
  /** Optional download policy forwarded to `inspectDownload`. */
  downloadPolicy?: DownloadPolicyOptions;
  /** Optional per-tool allowlists of permitted top-level argument keys. */
  allowedArgKeysByTool?: Record<string, readonly string[]>;
  /** Base directory for resolving relative filesystem paths. */
  baseDir?: string;
  /** Maximum nesting depth when inspecting args/contract objects. Defaults to `64` (capped at `128`). */
  maxDepth?: number;
  /** Maximum total object/array nodes visited during validation & inspection. Defaults to `10_000` (capped at `100_000`). */
  maxNodes?: number;
  /** Maximum UTF-8 serialized byte length of args. Defaults to `1_048_576` (1 MiB). */
  maxArgsBytes?: number;
  /** Reject prototype-pollution keys and non-plain objects. Defaults to `true`. */
  strictPlainObjects?: boolean;
}

export interface ToolCallInvocation {
  /** Name of the MCP tool being invoked. */
  toolName: string;
  /** Tool arguments (must be omitted/undefined or a plain object). */
  args?: unknown;
  /** Optional explicit taint metadata or `TaintedPayload` wrapper. */
  taint?: TaintMetadata | TaintedPayload<unknown>;
  /** Optional explicit action class. When omitted, inferred conservatively from `toolName`. */
  actionClass?: ToolActionClass;
  /** Optional download inspection input for `inspectDownload`. */
  download?: DownloadInspectionInput;
  /** Optional ISO-8601 timestamp for deterministic decision records. */
  timestamp?: string;
}

export interface CapabilityViolation {
  readonly code: CapabilityDenyCode;
  readonly category: ViolationCategory;
  readonly ruleId: string;
  readonly fieldPath?: string;
  readonly message: string;
}

export interface CapabilityDecision {
  readonly allowed: boolean;
  readonly decision: 'allow' | 'deny';
  readonly code?: CapabilityDenyCode;
  readonly ruleId: string;
  readonly reason?: string;
  readonly toolName: string;
  readonly actionClass: ToolActionClass;
  readonly tainted: boolean;
  readonly contractId: string | null;
  readonly checkedCategories: readonly string[];
  readonly violations: readonly CapabilityViolation[];
  readonly timestamp: string;
  readonly auditEvent: AuditEventInput;
  readonly recoveryHint?: string;
}

export class CapabilityDeniedError extends Error {
  public readonly allowed = false as const;
  public readonly code: CapabilityDenyCode;
  public readonly rpcCode: number = MCP_CORDON_BLOCKED_CODE;
  public readonly ruleId: string;
  public readonly reason: string;
  public readonly recoveryHint: string;
  public readonly decision: CapabilityDecision;

  constructor(decision: CapabilityDecision) {
    const code: CapabilityDenyCode = decision.code ?? 'CAP_CONTRACT_INVALID';
    const reason = decision.reason ?? 'Blocked by capability contract policy';
    super(`Blocked by mcp-cordon capability contract (${code}): ${reason}`);
    this.name = 'CapabilityDeniedError';
    this.code = code;
    this.ruleId = decision.ruleId;
    this.reason = reason;
    this.recoveryHint =
      decision.recoveryHint ??
      resolveRecoveryHint({
        category: 'capability',
        reason: code,
        ruleId: decision.ruleId,
      });
    this.decision = decision;
  }
}

export const DEFAULT_CAPABILITY_MAX_DEPTH = 64;
export const MAX_CAPABILITY_MAX_DEPTH = 128;
export const DEFAULT_CAPABILITY_MAX_NODES = 10_000;
export const MAX_CAPABILITY_MAX_NODES = 100_000;
export const DEFAULT_CAPABILITY_MAX_ARGS_BYTES = 1_048_576;

export const EXTRA_CREDENTIAL_DENY_GLOBS: readonly string[] = [
  '**/age.key',
  '**/.age/**',
  '**/vault.key',
  '**/vault*.key',
  '**/.vault-token',
  '**/.vault/**',
  '**/credentials',
  '**/credentials.json',
  '**/credentials.yaml',
  '**/credentials.yml',
  '**/secrets.json',
  '**/secrets.yaml',
  '**/secrets.yml',
  '**/.netrc',
  '**/.npmrc',
  '**/.pypirc',
  '**/.kube/config',
  '**/.docker/config.json',
  '/etc/shadow',
  '/etc/passwd',
  '/etc/sudoers',
  '**/id_dsa*',
  '**/id_ecdsa*',
  '**/.env.local',
  '**/.env.production',
  '**/.env.secret',
];

const DANGEROUS_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const VALID_ACTION_CLASSES = new Set<string>([
  'read',
  'write',
  'exec',
  'outbound',
  'secret',
  'privileged',
  'other',
]);

const PRIVILEGED_ACTION_CLASSES = new Set<ToolActionClass>([
  'exec',
  'write',
  'privileged',
  'secret',
]);

const ISO_8601_TIMESTAMP_RE =
  /^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])T(?:[01]\d|2[0-3]):[0-5]\d:(?:[0-5]\d|60)(?:\.\d{1,9})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/;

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
  'location',
  'target',
  'source',
  'src',
  'dest',
  'destination',
  'input',
  'inputpath',
  'input_path',
  'output',
  'outputpath',
  'output_path',
]);

const PATH_KEY_SUFFIX_RE =
  /(?:path|paths|file|files|dir|dirs|directory|folder|root|roots|cwd|location)$/i;

const ACTION_KEYWORDS_PRIVILEGED = new Set([
  'sudo',
  'admin',
  'iam',
  'role',
  'policy',
  'deploy',
  'publish',
  'grant',
  'revoke',
  'privileged',
  'install',
]);

const ACTION_KEYWORDS_SECRET = new Set([
  'secret',
  'secrets',
  'credential',
  'credentials',
  'vault',
  'keychain',
  'password',
  'token',
  'apikey',
  'sshkey',
]);

const ACTION_KEYWORDS_EXEC = new Set([
  'exec',
  'shell',
  'bash',
  'sh',
  'zsh',
  'cmd',
  'command',
  'run',
  'spawn',
  'eval',
  'subprocess',
  'system',
  'powershell',
  'terminal',
  'script',
  'execute',
]);

const ACTION_KEYWORDS_OUTBOUND = new Set([
  'http',
  'https',
  'fetch',
  'curl',
  'wget',
  'request',
  'webhook',
  'email',
  'mail',
  'send',
  'upload',
  'download',
  'browse',
  'scrape',
  'navigate',
  'post',
  'proxy',
  'api',
]);

const ACTION_KEYWORDS_WRITE = new Set([
  'write',
  'edit',
  'patch',
  'create',
  'delete',
  'remove',
  'rm',
  'unlink',
  'mkdir',
  'mv',
  'move',
  'rename',
  'cp',
  'copy',
  'append',
  'overwrite',
  'put',
  'update',
  'save',
  'chmod',
  'chown',
  'modify',
  'set',
  'drop',
  'truncate',
]);

const ACTION_KEYWORDS_READ = new Set([
  'read',
  'get',
  'list',
  'search',
  'find',
  'stat',
  'inspect',
  'view',
  'cat',
  'head',
  'tail',
  'grep',
  'show',
  'lookup',
  'query',
  'load',
  'open',
  'describe',
  'info',
  'status',
]);

const METADATA_HOST_LITERALS = [
  '169.254.169.254',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data.ec2.internal',
  'fd00:ec2::254',
] as const;

const SENSITIVE_EXACT_TOKENS = new Set([
  '.env',
  '.env.local',
  '.env.production',
  '.env.staging',
  '.env.development',
  '.env.secret',
  '.netrc',
  '.npmrc',
  '.pypirc',
  '.vault-token',
  'age.key',
  'vault.key',
  'id_rsa',
  'id_ed25519',
  'id_dsa',
  'id_ecdsa',
  'credentials.json',
  'credentials.yaml',
  'credentials.yml',
  'secrets.json',
  'secrets.yaml',
  'secrets.yml',
]);

const SENSITIVE_PATH_SUBSTRINGS = [
  '.ssh/',
  '.aws/',
  '.gnupg/',
  '.age/',
  '.vault/',
  '.kube/config',
  '.docker/config.json',
  '.git/config',
  '/etc/shadow',
  '/etc/passwd',
  '/etc/sudoers',
  'id_rsa',
  'id_ed25519',
  'id_dsa',
  'id_ecdsa',
  'age.key',
  'vault.key',
  '.vault-token',
] as const;

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function hasDangerousOwnKey(obj: object): string | undefined {
  for (const key of Object.getOwnPropertyNames(obj)) {
    if (DANGEROUS_KEYS.has(key)) {
      return key;
    }
  }
  return undefined;
}

function isAsciiAlpha(code: number): boolean {
  return (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a);
}

function isSchemeChar(code: number): boolean {
  return (
    isAsciiAlpha(code) ||
    (code >= 0x30 && code <= 0x39) ||
    code === 0x2b || // +
    code === 0x2d || // -
    code === 0x2e // .
  );
}

function isUrlStopChar(code: number, inIpv6Bracket: boolean): boolean {
  if (inIpv6Bracket) {
    return (
      code <= 0x20 ||
      code === 0x22 || // "
      code === 0x27 || // '
      code === 0x3c || // <
      code === 0x3e || // >
      code === 0x60 || // `
      code === 0x7b || // {
      code === 0x7d || // }
      code === 0x5c || // \
      code === 0x28 || // (
      code === 0x29 || // )
      code === 0x2c || // ,
      code === 0x3b // ;
    );
  }
  return (
    code <= 0x20 ||
    code === 0x22 || // "
    code === 0x27 || // '
    code === 0x3c || // <
    code === 0x3e || // >
    code === 0x60 || // `
    code === 0x7b || // {
    code === 0x7d || // }
    code === 0x5b || // [
    code === 0x5d || // ]
    code === 0x28 || // (
    code === 0x29 || // )
    code === 0x2c || // ,
    code === 0x3b // ;
  );
}

function scanUrlEndLinear(text: string, afterSchemeSep: number): number {
  const len = text.length;
  let end = afterSchemeSep;
  let inAuthority = true;
  let inIpv6Bracket = false;
  let bracketAllowedAt = afterSchemeSep;

  while (end < len) {
    const code = text.charCodeAt(end);
    if (inIpv6Bracket) {
      if (code === 0x5d /* ] */) {
        inIpv6Bracket = false;
        end++;
        continue;
      }
      if (isUrlStopChar(code, true)) {
        break;
      }
      end++;
      continue;
    }

    if (inAuthority) {
      if (code === 0x5b /* [ */ && end === bracketAllowedAt) {
        inIpv6Bracket = true;
        end++;
        continue;
      }
      if (code === 0x40 /* @ */) {
        bracketAllowedAt = end + 1;
        end++;
        continue;
      }
      if (code === 0x2f /* / */ || code === 0x3f /* ? */ || code === 0x23 /* # */) {
        inAuthority = false;
      }
    }

    if (isUrlStopChar(code, false)) {
      break;
    }
    end++;
  }

  return end;
}

function stripTrailingUrlPunctuation(url: string): string {
  let end = url.length;
  while (end > 0) {
    const ch = url.charCodeAt(end - 1);
    if (ch === 0x2e || ch === 0x21 || ch === 0x3f || ch === 0x3a) {
      end--;
    } else {
      break;
    }
  }
  return url.slice(0, end);
}

/**
 * Strictly O(N) extractor for URLs (`scheme://...`), including bracketed IPv6 literals.
 */
function extractUrlsLinear(text: string): string[] {
  const urls: string[] = [];
  const seen = new Set<string>();
  const len = text.length;
  let pos = text.indexOf('://');
  while (pos !== -1) {
    let start = pos;
    while (start > 0 && isSchemeChar(text.charCodeAt(start - 1))) {
      start--;
    }
    if (start < pos && isAsciiAlpha(text.charCodeAt(start))) {
      // Ensure the scheme is not glued to an identifier character such as `foo_https://`.
      const prevCode = start > 0 ? text.charCodeAt(start - 1) : 0;
      const validBoundary =
        start === 0 ||
        (!isSchemeChar(prevCode) && prevCode !== 0x5f /* _ */);
      if (validBoundary) {
        const end = scanUrlEndLinear(text, pos + 3);
        const candidate = stripTrailingUrlPunctuation(text.slice(start, end));
        if (candidate.length > pos - start + 3 && !seen.has(candidate)) {
          seen.add(candidate);
          urls.push(candidate);
        }
        pos = text.indexOf('://', end);
        continue;
      }
    }
    pos = text.indexOf('://', pos + 3);
  }

  // Also capture opaque `file:/...` references when not already captured via `file://`.
  const lower = text.toLowerCase();
  let fpos = lower.indexOf('file:/');
  while (fpos !== -1) {
    const prev = fpos > 0 ? text.charCodeAt(fpos - 1) : 0;
    const okPrev =
      fpos === 0 ||
      (!isSchemeChar(prev) && prev !== 0x5f && prev !== 0x2f);
    if (okPrev && !lower.startsWith('file://', fpos)) {
      let end = fpos + 6;
      while (end < len && !isUrlStopChar(text.charCodeAt(end), false)) {
        end++;
      }
      const candidate = stripTrailingUrlPunctuation(text.slice(fpos, end));
      if (!seen.has(candidate)) {
        seen.add(candidate);
        urls.push(candidate);
      }
      fpos = lower.indexOf('file:/', end);
      continue;
    }
    fpos = lower.indexOf('file:/', fpos + 6);
  }

  return urls;
}

const ANSI_ESCAPE_RE =
  /(?:\x1b\[|\x9b)[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b\x9c\r\n]*(?:\x07|\x1b\\|\x9c)|[\x1b\x9b]/g;
const UTF8_LENIENT_DECODER = new TextDecoder('utf-8', { fatal: false });

function isInvisibleOrSmuggledCodePoint(cp: number): boolean {
  return (
    cp === 0x00ad ||
    cp === 0x034f ||
    cp === 0x061c ||
    cp === 0x180e ||
    (cp >= 0x200b && cp <= 0x200f) ||
    (cp >= 0x202a && cp <= 0x202e) ||
    (cp >= 0x2060 && cp <= 0x2064) ||
    (cp >= 0x2066 && cp <= 0x2069) ||
    (cp >= 0xfe00 && cp <= 0xfe0f) ||
    cp === 0xfeff ||
    (cp >= 0xe0000 && cp <= 0xe007f) ||
    (cp >= 0xe0100 && cp <= 0xe01ef)
  );
}

function stripAnsiAndInvisible(input: string): string {
  const noAnsi =
    input.includes('\x1b') || input.includes('\x9b')
      ? input.replace(ANSI_ESCAPE_RE, '')
      : input;
  let changed = false;
  for (let i = 0; i < noAnsi.length; ) {
    const cp = noAnsi.codePointAt(i)!;
    const step = cp > 0xffff ? 2 : 1;
    if (isInvisibleOrSmuggledCodePoint(cp)) {
      changed = true;
      break;
    }
    i += step;
  }
  if (!changed) return noAnsi;
  let out = '';
  for (let i = 0; i < noAnsi.length; ) {
    const cp = noAnsi.codePointAt(i)!;
    const step = cp > 0xffff ? 2 : 1;
    if (!isInvisibleOrSmuggledCodePoint(cp)) {
      out += noAnsi.slice(i, i + step);
    }
    i += step;
  }
  return out;
}

function hexDigitVal(code: number): number {
  if (code >= 0x30 && code <= 0x39) return code - 0x30;
  if (code >= 0x41 && code <= 0x46) return code - 0x37;
  if (code >= 0x61 && code <= 0x66) return code - 0x57;
  return -1;
}

function percentDecodeOnceLinear(input: string): string {
  if (!input.includes('%')) return input;
  const len = input.length;
  let out = '';
  let i = 0;
  while (i < len) {
    if (input.charCodeAt(i) === 0x25 /* % */ && i + 2 < len) {
      const h1 = hexDigitVal(input.charCodeAt(i + 1));
      const h2 = hexDigitVal(input.charCodeAt(i + 2));
      if (h1 !== -1 && h2 !== -1) {
        const bytes: number[] = [];
        let j = i;
        while (j + 2 < len && input.charCodeAt(j) === 0x25) {
          const a = hexDigitVal(input.charCodeAt(j + 1));
          const b = hexDigitVal(input.charCodeAt(j + 2));
          if (a === -1 || b === -1) break;
          bytes.push((a << 4) | b);
          j += 3;
        }
        out += UTF8_LENIENT_DECODER.decode(new Uint8Array(bytes));
        i = j;
        continue;
      }
    }
    out += input[i]!;
    i++;
  }
  return out;
}

function buildNormalizedScanViews(raw: string): string[] {
  const views: string[] = [raw];
  const seen = new Set<string>([raw]);
  const push = (v: string): void => {
    if (v && !seen.has(v)) {
      seen.add(v);
      views.push(v);
    }
  };
  const stripped = stripAnsiAndInvisible(raw);
  const nfkc = stripped.normalize('NFKC');
  push(stripped);
  push(nfkc);

  let decoded = nfkc;
  for (let pass = 0; pass < 2; pass++) {
    if (!decoded.includes('%')) break;
    const next = percentDecodeOnceLinear(decoded);
    if (next === decoded) break;
    decoded = next;
    const decNorm = stripAnsiAndInvisible(decoded).normalize('NFKC');
    push(decNorm);
  }
  return views;
}

function hasBareMetadataHost(text: string): string | undefined {
  const lower = text.toLowerCase();
  for (const host of METADATA_HOST_LITERALS) {
    let idx = lower.indexOf(host);
    while (idx !== -1) {
      const before = idx > 0 ? lower.charCodeAt(idx - 1) : 0;
      const afterIdx = idx + host.length;
      const after = afterIdx < lower.length ? lower.charCodeAt(afterIdx) : 0;
      const beforeOk =
        idx === 0 ||
        (!((before >= 0x30 && before <= 0x39) || (before >= 0x61 && before <= 0x7a)) &&
          before !== 0x2e &&
          before !== 0x2d);
      const afterOk =
        afterIdx === lower.length ||
        (!((after >= 0x30 && after <= 0x39) || (after >= 0x61 && after <= 0x7a)) &&
          after !== 0x2e &&
          after !== 0x2d);
      if (beforeOk && afterOk) {
        return host;
      }
      idx = lower.indexOf(host, idx + host.length);
    }
  }
  return undefined;
}

function isPathLikeKey(key: string): boolean {
  return PATH_LIKE_KEYS.has(key.toLowerCase()) || PATH_KEY_SUFFIX_RE.test(key);
}

function looksLikeFilesystemPath(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed || trimmed.includes('\n') || trimmed.includes('\r')) {
    return false;
  }
  if (/^https?:\/\//i.test(trimmed)) {
    return false;
  }
  if (
    trimmed.startsWith('/') ||
    trimmed.startsWith('~/') ||
    trimmed === '~' ||
    trimmed.startsWith('./') ||
    trimmed.startsWith('../') ||
    trimmed === '..' ||
    trimmed.startsWith('.\\') ||
    trimmed.startsWith('..\\') ||
    /^file:/i.test(trimmed) ||
    /^[A-Za-z]:[\\/]/.test(trimmed)
  ) {
    return true;
  }
  return false;
}

function detectEmbeddedSensitivePathToken(text: string): string | undefined {
  const normalized = text.replace(/\\/g, '/').toLowerCase();
  for (const needle of SENSITIVE_PATH_SUBSTRINGS) {
    if (normalized.includes(needle)) {
      return needle;
    }
  }
  const len = normalized.length;
  let i = 0;
  while (i < len) {
    while (i < len && isPathTokenSeparator(normalized.charCodeAt(i))) {
      i++;
    }
    const start = i;
    while (i < len && !isPathTokenSeparator(normalized.charCodeAt(i))) {
      i++;
    }
    if (start < i) {
      const token = normalized.slice(start, i);
      const base = token.includes('/') ? token.slice(token.lastIndexOf('/') + 1) : token;
      if (SENSITIVE_EXACT_TOKENS.has(base)) {
        return base;
      }
      if (base.startsWith('.env.') && base !== '.env.example' && base !== '.env.sample' && base !== '.env.template') {
        return '.env.*';
      }
      if (base.length > 4 && (base.endsWith('.pem') || base.endsWith('.key'))) {
        // Avoid matching benign prose ending in ".key" after punctuation only if token looks like a filename.
        if (/^[a-z0-9_.-]+\.(?:pem|key)$/.test(base) && !base.startsWith('dict.') && !base.startsWith('obj.') && !base.startsWith('item.')) {
          return base.endsWith('.pem') ? '*.pem' : '*.key';
        }
      }
    }
  }
  return undefined;
}

function isPathTokenSeparator(code: number): boolean {
  return (
    code <= 0x20 ||
    code === 0x22 ||
    code === 0x27 ||
    code === 0x3b ||
    code === 0x2c ||
    code === 0x3a ||
    code === 0x3d ||
    code === 0x28 ||
    code === 0x29 ||
    code === 0x5b ||
    code === 0x5d ||
    code === 0x7b ||
    code === 0x7d ||
    code === 0x3c ||
    code === 0x3e ||
    code === 0x60 ||
    code === 0x7c ||
    code === 0x26
  );
}

function tokenizeToolName(toolName: string): string[] {
  // Split camelCase, snake_case, kebab-case, dot, slash, colon linearly.
  const tokens: string[] = [];
  let buf = '';
  for (let i = 0; i < toolName.length; i++) {
    const ch = toolName[i]!;
    const code = ch.charCodeAt(0);
    const isUpper = code >= 0x41 && code <= 0x5a;
    const isLower = code >= 0x61 && code <= 0x7a;
    const isDigit = code >= 0x30 && code <= 0x39;
    if (!isUpper && !isLower && !isDigit) {
      if (buf.length > 0) {
        tokens.push(buf.toLowerCase());
        buf = '';
      }
      continue;
    }
    if (isUpper && buf.length > 0) {
      const prevCode = buf.charCodeAt(buf.length - 1);
      if (prevCode >= 0x61 && prevCode <= 0x7a) {
        tokens.push(buf.toLowerCase());
        buf = ch;
        continue;
      }
    }
    buf += ch;
  }
  if (buf.length > 0) {
    tokens.push(buf.toLowerCase());
  }
  return tokens;
}

function inferToolActionClass(toolName: string): ToolActionClass {
  const tokens = tokenizeToolName(toolName);
  for (const t of tokens) {
    if (ACTION_KEYWORDS_PRIVILEGED.has(t)) return 'privileged';
  }
  for (const t of tokens) {
    if (ACTION_KEYWORDS_SECRET.has(t)) return 'secret';
  }
  for (const t of tokens) {
    if (ACTION_KEYWORDS_EXEC.has(t)) return 'exec';
  }
  for (const t of tokens) {
    if (ACTION_KEYWORDS_OUTBOUND.has(t)) return 'outbound';
  }
  for (const t of tokens) {
    if (ACTION_KEYWORDS_WRITE.has(t)) return 'write';
  }
  for (const t of tokens) {
    if (ACTION_KEYWORDS_READ.has(t)) return 'read';
  }
  return 'other';
}

function isLeapYear(year: number): boolean {
  return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
}

function daysInMonth(year: number, month: number): number {
  if (month === 2) return isLeapYear(year) ? 29 : 28;
  if (month === 4 || month === 6 || month === 9 || month === 11) return 30;
  return 31;
}

function isValidIsoTimestamp(raw: string): boolean {
  if (!ISO_8601_TIMESTAMP_RE.test(raw)) return false;
  const year = Number(raw.slice(0, 4));
  const month = Number(raw.slice(5, 7));
  const day = Number(raw.slice(8, 10));
  if (month < 1 || month > 12) return false;
  return day >= 1 && day <= daysInMonth(year, month);
}

function resolveTimestamp(raw: unknown): { ok: true; value: string } | { ok: false } {
  if (raw === undefined) {
    return { ok: true, value: new Date().toISOString() };
  }
  if (typeof raw === 'string' && isValidIsoTimestamp(raw.trim())) {
    return { ok: true, value: raw.trim() };
  }
  return { ok: false };
}

function isStringArray(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === 'string');
}

function isNonEmptyStringArray(value: unknown): value is string[] {
  return (
    Array.isArray(value) &&
    value.every((item) => typeof item === 'string' && item.trim().length > 0)
  );
}

function validateValueShape(
  value: unknown,
  strictPlainObjects: boolean,
  maxDepth: number,
  maxNodes: number,
  depth: number,
  state: { visited: number },
  ancestors: WeakSet<object>,
  fieldPath: string
): { code: CapabilityDenyCode; ruleId: string; fieldPath: string; message: string } | null {
  state.visited++;
  if (state.visited > maxNodes) {
    return {
      code: 'CAP_DEPTH_LIMIT_EXCEEDED',
      ruleId: 'cap_node_limit_exceeded',
      fieldPath,
      message: `Total visited node count exceeds maximum limit of ${maxNodes}`,
    };
  }
  if (depth > maxDepth) {
    return {
      code: 'CAP_DEPTH_LIMIT_EXCEEDED',
      ruleId: 'cap_depth_limit_exceeded',
      fieldPath,
      message: `Nesting depth exceeds maximum limit of ${maxDepth}`,
    };
  }
  if (
    value === null ||
    value === undefined ||
    typeof value === 'string' ||
    typeof value === 'boolean'
  ) {
    return null;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      return {
        code: 'CAP_INVOCATION_INVALID',
        ruleId: 'cap_non_finite_number',
        fieldPath,
        message: 'Non-finite numeric value is not permitted',
      };
    }
    return null;
  }
  if (typeof value === 'function' || typeof value === 'symbol' || typeof value === 'bigint') {
    return {
      code: 'CAP_INVOCATION_INVALID',
      ruleId: 'cap_unsupported_value_type',
      fieldPath,
      message: `Unsupported value type "${typeof value}" is not permitted`,
    };
  }
  if (typeof value === 'object') {
    if (ancestors.has(value)) {
      return {
        code: 'CAP_DEPTH_LIMIT_EXCEEDED',
        ruleId: 'cap_circular_reference',
        fieldPath,
        message: 'Circular reference detected in object graph',
      };
    }
    if (!Array.isArray(value) && !isPlainRecord(value)) {
      if (strictPlainObjects) {
        return {
          code: 'CAP_PROTOTYPE_POLLUTION_DENIED',
          ruleId: 'cap_non_plain_object_denied',
          fieldPath,
          message: 'Non-plain object instance is rejected fail-closed',
        };
      }
      return {
        code: 'CAP_INVOCATION_INVALID',
        ruleId: 'cap_unsupported_value_type',
        fieldPath,
        message: 'Unsupported non-plain object value is not permitted',
      };
    }
    if (Array.isArray(value)) {
      ancestors.add(value);
      for (let i = 0; i < value.length; i++) {
        const err = validateValueShape(
          value[i],
          strictPlainObjects,
          maxDepth,
          maxNodes,
          depth + 1,
          state,
          ancestors,
          `${fieldPath}[${i}]`
        );
        if (err) {
          ancestors.delete(value);
          return err;
        }
      }
      ancestors.delete(value);
      return null;
    }
    const badKey = hasDangerousOwnKey(value);
    if (badKey) {
      return {
        code: 'CAP_PROTOTYPE_POLLUTION_DENIED',
        ruleId: `cap_prototype_pollution_key:${badKey}`,
        fieldPath,
        message: `Prototype-pollution key "${badKey}" is rejected fail-closed`,
      };
    }
    ancestors.add(value);
    const rec = value as Record<string, unknown>;
    for (const key of Object.getOwnPropertyNames(rec)) {
      const nextPath = fieldPath ? `${fieldPath}.${key}` : key;
      const err = validateValueShape(
        rec[key],
        strictPlainObjects,
        maxDepth,
        maxNodes,
        depth + 1,
        state,
        ancestors,
        nextPath
      );
      if (err) {
        ancestors.delete(value);
        return err;
      }
    }
    ancestors.delete(value);
    return null;
  }
  return null;
}

function mapEgressDenyReason(reason: OutboundUrlDenyReason | undefined): {
  code: CapabilityDenyCode;
  ruleId: string;
} {
  switch (reason) {
    case 'ssrf_blocked':
      return { code: 'CAP_EGRESS_SSRF_BLOCKED', ruleId: 'cap_egress_ssrf_blocked' };
    case 'host_blocked':
      return { code: 'CAP_EGRESS_SSRF_BLOCKED', ruleId: 'cap_egress_host_blocked' };
    case 'protocol_not_allowed':
    case 'protocol_downgrade':
      return {
        code: 'CAP_EGRESS_PROTOCOL_NOT_ALLOWED',
        ruleId: 'cap_egress_protocol_not_allowed',
      };
    case 'domain_not_allowed':
    case 'port_not_allowed':
      return {
        code: 'CAP_EGRESS_HOST_NOT_ALLOWED',
        ruleId: `cap_egress_${reason}`,
      };
    default:
      return {
        code: 'CAP_EGRESS_URL_INVALID',
        ruleId: `cap_egress_${reason ?? 'invalid_url'}`,
      };
  }
}

function makeDecision(params: {
  allowed: boolean;
  toolName: string;
  actionClass: ToolActionClass;
  tainted: boolean;
  contractId: string | null;
  checkedCategories: string[];
  violations: CapabilityViolation[];
  timestamp: string;
}): CapabilityDecision {
  const safeToolName = sanitizeAuditToolName(params.toolName) ?? 'unknown_tool';
  const primary = params.violations[0];
  const ruleId = primary ? sanitizeAuditRuleId(primary.ruleId) : 'cap_allow';
  const auditCategory: ViolationCategory = primary ? primary.category : 'tool';
  const auditEvent: AuditEventInput = {
    ruleId,
    category: auditCategory,
    direction: 'inbound',
    action: params.allowed ? 'audited' : 'blocked',
    timestamp: params.timestamp,
    toolName: safeToolName,
  };
  const recoveryHint = params.allowed
    ? undefined
    : resolveRecoveryHint({
        category: primary?.category ?? 'capability',
        reason: primary?.code,
        ruleId: primary?.ruleId ?? ruleId,
      });
  return {
    allowed: params.allowed,
    decision: params.allowed ? 'allow' : 'deny',
    ...(primary ? { code: primary.code, reason: primary.message } : {}),
    ruleId,
    toolName: params.toolName,
    actionClass: params.actionClass,
    tainted: params.tainted,
    contractId: params.contractId,
    checkedCategories: params.checkedCategories,
    violations: params.violations,
    timestamp: params.timestamp,
    auditEvent,
    ...(recoveryHint !== undefined ? { recoveryHint } : {}),
  };
}

function isPositiveSafeInt(value: unknown): value is number {
  return typeof value === 'number' && Number.isSafeInteger(value) && value >= 1;
}

function validateContract(raw: unknown):
  | { ok: true; value: CapabilityContract; contractId: string | null }
  | { ok: false; violation: CapabilityViolation } {
  if (!isPlainRecord(raw)) {
    return {
      ok: false,
      violation: {
        code: 'CAP_CONTRACT_INVALID',
        category: 'tool',
        ruleId: 'cap_contract_invalid',
        message: 'Capability contract must be a plain object',
      },
    };
  }
  const badKey = hasDangerousOwnKey(raw);
  if (badKey) {
    return {
      ok: false,
      violation: {
        code: 'CAP_PROTOTYPE_POLLUTION_DENIED',
        category: 'tool',
        ruleId: `cap_prototype_pollution_key:${badKey}`,
        message: `Capability contract contains forbidden key "${badKey}"`,
      },
    };
  }

  let contractId: string | null = null;
  if (raw.id !== undefined && raw.id !== null) {
    if (typeof raw.id !== 'string' || raw.id.trim().length === 0) {
      return {
        ok: false,
        violation: {
          code: 'CAP_CONTRACT_INVALID',
          category: 'tool',
          ruleId: 'cap_contract_invalid_id',
          message: 'contract.id must be a non-empty string when provided',
        },
      };
    }
    contractId = sanitizeAuditRuleId(raw.id);
  }

  const stringArrayFields = [
    'allowedTools',
    'deniedTools',
    'allowedOutboundHosts',
    'allowedOutboundProtocols',
    'blockedHosts',
    'blockedCidrs',
    'allowedReadPaths',
    'allowedWritePaths',
  ] as const;
  for (const field of stringArrayFields) {
    const val = raw[field];
    if (val !== undefined && !isNonEmptyStringArray(val)) {
      return {
        ok: false,
        violation: {
          code: 'CAP_CONTRACT_INVALID',
          category: 'tool',
          ruleId: `cap_contract_invalid_${field}`,
          message: `contract.${field} must be an array of non-empty strings`,
        },
      };
    }
  }

  if (raw.allowedActionClasses !== undefined) {
    if (
      !isStringArray(raw.allowedActionClasses) ||
      !raw.allowedActionClasses.every((c) => VALID_ACTION_CLASSES.has(c))
    ) {
      return {
        ok: false,
        violation: {
          code: 'CAP_CONTRACT_INVALID',
          category: 'tool',
          ruleId: 'cap_contract_invalid_action_classes',
          message: 'contract.allowedActionClasses contains an invalid action class',
        },
      };
    }
  }

  if (raw.allowedOutboundPorts !== undefined) {
    if (
      !Array.isArray(raw.allowedOutboundPorts) ||
      !raw.allowedOutboundPorts.every(
        (p) => typeof p === 'number' && Number.isSafeInteger(p) && p >= 1 && p <= 65535
      )
    ) {
      return {
        ok: false,
        violation: {
          code: 'CAP_CONTRACT_INVALID',
          category: 'egress',
          ruleId: 'cap_contract_invalid_ports',
          message: 'contract.allowedOutboundPorts must be integers between 1 and 65535',
        },
      };
    }
  }

  const boolFields = [
    'allowPrivateNetworks',
    'allowSecretAccess',
    'allowTaintedOutbound',
    'allowTaintedPrivileged',
    'allowDownloads',
    'strictPlainObjects',
  ] as const;
  for (const field of boolFields) {
    if (raw[field] !== undefined && typeof raw[field] !== 'boolean') {
      return {
        ok: false,
        violation: {
          code: 'CAP_CONTRACT_INVALID',
          category: 'tool',
          ruleId: `cap_contract_invalid_${field}`,
          message: `contract.${field} must be a boolean`,
        },
      };
    }
  }

  if (raw.baseDir !== undefined && (typeof raw.baseDir !== 'string' || raw.baseDir.trim().length === 0)) {
    return {
      ok: false,
      violation: {
        code: 'CAP_CONTRACT_INVALID',
        category: 'path',
        ruleId: 'cap_contract_invalid_base_dir',
        message: 'contract.baseDir must be a non-empty string',
      },
    };
  }
  if (
    raw.maxDepth !== undefined &&
    (!isPositiveSafeInt(raw.maxDepth) || raw.maxDepth > MAX_CAPABILITY_MAX_DEPTH)
  ) {
    return {
      ok: false,
      violation: {
        code: 'CAP_CONTRACT_INVALID',
        category: 'tool',
        ruleId: 'cap_contract_invalid_max_depth',
        message: `contract.maxDepth must be an integer between 1 and ${MAX_CAPABILITY_MAX_DEPTH}`,
      },
    };
  }
  if (
    raw.maxNodes !== undefined &&
    (!isPositiveSafeInt(raw.maxNodes) || raw.maxNodes > MAX_CAPABILITY_MAX_NODES)
  ) {
    return {
      ok: false,
      violation: {
        code: 'CAP_CONTRACT_INVALID',
        category: 'tool',
        ruleId: 'cap_contract_invalid_max_nodes',
        message: `contract.maxNodes must be an integer between 1 and ${MAX_CAPABILITY_MAX_NODES}`,
      },
    };
  }
  if (raw.downloadPolicy !== undefined) {
    if (!isPlainRecord(raw.downloadPolicy)) {
      return {
        ok: false,
        violation: {
          code: 'CAP_CONTRACT_INVALID',
          category: 'download',
          ruleId: 'cap_contract_invalid_download_policy',
          message: 'contract.downloadPolicy must be a plain object',
        },
      };
    }
    const badDlKey = hasDangerousOwnKey(raw.downloadPolicy);
    if (badDlKey) {
      return {
        ok: false,
        violation: {
          code: 'CAP_PROTOTYPE_POLLUTION_DENIED',
          category: 'download',
          ruleId: `cap_prototype_pollution_key:${badDlKey}`,
          message: `contract.downloadPolicy contains forbidden key "${badDlKey}"`,
        },
      };
    }
    const dp = raw.downloadPolicy;
    const validVerdicts = new Set(['allow', 'quarantine', 'block']);
    if (
      dp.maxBytes !== undefined &&
      (typeof dp.maxBytes !== 'number' || !Number.isFinite(dp.maxBytes) || dp.maxBytes < 0)
    ) {
      return {
        ok: false,
        violation: {
          code: 'CAP_CONTRACT_INVALID',
          category: 'download',
          ruleId: 'cap_contract_invalid_download_policy',
          message: 'contract.downloadPolicy.maxBytes must be a finite non-negative number',
        },
      };
    }
    if (dp.allowedContentTypes !== undefined && !isNonEmptyStringArray(dp.allowedContentTypes)) {
      return {
        ok: false,
        violation: {
          code: 'CAP_CONTRACT_INVALID',
          category: 'download',
          ruleId: 'cap_contract_invalid_download_policy',
          message: 'contract.downloadPolicy.allowedContentTypes must be an array of non-empty strings',
        },
      };
    }
    if (dp.allowedExtensions !== undefined && !isNonEmptyStringArray(dp.allowedExtensions)) {
      return {
        ok: false,
        violation: {
          code: 'CAP_CONTRACT_INVALID',
          category: 'download',
          ruleId: 'cap_contract_invalid_download_policy',
          message: 'contract.downloadPolicy.allowedExtensions must be an array of non-empty strings',
        },
      };
    }
    if (dp.archiveAction !== undefined && (typeof dp.archiveAction !== 'string' || !validVerdicts.has(dp.archiveAction))) {
      return {
        ok: false,
        violation: {
          code: 'CAP_CONTRACT_INVALID',
          category: 'download',
          ruleId: 'cap_contract_invalid_download_policy',
          message: 'contract.downloadPolicy.archiveAction must be allow, quarantine, or block',
        },
      };
    }
    if (dp.oleAction !== undefined && (typeof dp.oleAction !== 'string' || !validVerdicts.has(dp.oleAction))) {
      return {
        ok: false,
        violation: {
          code: 'CAP_CONTRACT_INVALID',
          category: 'download',
          ruleId: 'cap_contract_invalid_download_policy',
          message: 'contract.downloadPolicy.oleAction must be allow, quarantine, or block',
        },
      };
    }
  }
  if (raw.maxArgsBytes !== undefined && !isPositiveSafeInt(raw.maxArgsBytes)) {
    return {
      ok: false,
      violation: {
        code: 'CAP_CONTRACT_INVALID',
        category: 'tool',
        ruleId: 'cap_contract_invalid_max_args_bytes',
        message: 'contract.maxArgsBytes must be a positive integer',
      },
    };
  }
  if (raw.allowedArgKeysByTool !== undefined) {
    if (!isPlainRecord(raw.allowedArgKeysByTool)) {
      return {
        ok: false,
        violation: {
          code: 'CAP_CONTRACT_INVALID',
          category: 'tool',
          ruleId: 'cap_contract_invalid_allowed_arg_keys',
          message: 'contract.allowedArgKeysByTool must be a plain object',
        },
      };
    }
    const badArgMapKey = hasDangerousOwnKey(raw.allowedArgKeysByTool);
    if (badArgMapKey) {
      return {
        ok: false,
        violation: {
          code: 'CAP_PROTOTYPE_POLLUTION_DENIED',
          category: 'tool',
          ruleId: `cap_prototype_pollution_key:${badArgMapKey}`,
          message: `contract.allowedArgKeysByTool contains forbidden key "${badArgMapKey}"`,
        },
      };
    }
    for (const [pattern, keys] of Object.entries(raw.allowedArgKeysByTool)) {
      if (!pattern || !isStringArray(keys)) {
        return {
          ok: false,
          violation: {
            code: 'CAP_CONTRACT_INVALID',
            category: 'tool',
            ruleId: 'cap_contract_invalid_allowed_arg_keys',
            message: 'contract.allowedArgKeysByTool entries must be arrays of strings',
          },
        };
      }
    }
  }

  return { ok: true, value: raw as CapabilityContract, contractId };
}

function resolveAllowedArgKeysForTool(
  toolName: string,
  map: Record<string, readonly string[]> | undefined
): readonly string[] | undefined {
  if (!map) return undefined;
  if (Object.hasOwn(map, toolName)) {
    return map[toolName];
  }
  let bestPattern: string | undefined;
  let bestLiterals = -1;
  for (const pattern of Object.keys(map)) {
    if ((pattern.includes('*') || pattern.includes('?')) && toolGlobToRegExp(pattern).test(toolName)) {
      let literals = 0;
      for (let i = 0; i < pattern.length; i++) {
        if (pattern[i] !== '*' && pattern[i] !== '?') literals++;
      }
      if (
        literals > bestLiterals ||
        (literals === bestLiterals && (bestPattern === undefined || pattern < bestPattern))
      ) {
        bestLiterals = literals;
        bestPattern = pattern;
      }
    }
  }
  return bestPattern !== undefined ? map[bestPattern] : undefined;
}

/**
 * Evaluates a proposed tool invocation against a deny-by-default executable capability contract.
 * Never throws on policy denials; always returns a structured, zero-echo, audit-ready decision.
 */
export function evaluateToolCall(
  invocation: ToolCallInvocation,
  contract: CapabilityContract
): CapabilityDecision {
  const checkedCategories: string[] = [];
  const violations: CapabilityViolation[] = [];
  const fallbackTs = new Date().toISOString();

  const contractCheck = validateContract(contract);
  if (!contractCheck.ok) {
    return makeDecision({
      allowed: false,
      toolName:
        isPlainRecord(invocation) && typeof invocation.toolName === 'string'
          ? invocation.toolName
          : 'unknown_tool',
      actionClass: 'other',
      tainted: false,
      contractId: null,
      checkedCategories: ['tool'],
      violations: [contractCheck.violation],
      timestamp:
        isPlainRecord(invocation) && typeof invocation.timestamp === 'string'
          ? resolveTimestamp(invocation.timestamp).ok
            ? invocation.timestamp.trim()
            : fallbackTs
          : fallbackTs,
    });
  }

  const cfg = contractCheck.value;
  const contractId = contractCheck.contractId;
  const strictPlainObjects = cfg.strictPlainObjects ?? true;
  const maxDepth = cfg.maxDepth ?? DEFAULT_CAPABILITY_MAX_DEPTH;
  const maxNodes = cfg.maxNodes ?? DEFAULT_CAPABILITY_MAX_NODES;
  const maxArgsBytes = cfg.maxArgsBytes ?? DEFAULT_CAPABILITY_MAX_ARGS_BYTES;
  const allowSecretAccess = cfg.allowSecretAccess ?? false;
  const allowTaintedOutbound = cfg.allowTaintedOutbound ?? false;
  const allowTaintedPrivileged = cfg.allowTaintedPrivileged ?? false;
  const allowDownloads = cfg.allowDownloads ?? false;
  const allowPrivateNetworks = cfg.allowPrivateNetworks ?? false;

  if (!isPlainRecord(invocation)) {
    return makeDecision({
      allowed: false,
      toolName: 'unknown_tool',
      actionClass: 'other',
      tainted: false,
      contractId,
      checkedCategories: ['tool'],
      violations: [
        {
          code: 'CAP_INVOCATION_INVALID',
          category: 'tool',
          ruleId: 'cap_invocation_invalid',
          message: 'Tool call invocation must be a plain object',
        },
      ],
      timestamp: fallbackTs,
    });
  }

  const badInvKey = hasDangerousOwnKey(invocation);
  if (badInvKey) {
    return makeDecision({
      allowed: false,
      toolName: typeof invocation.toolName === 'string' ? invocation.toolName : 'unknown_tool',
      actionClass: 'other',
      tainted: false,
      contractId,
      checkedCategories: ['tool'],
      violations: [
        {
          code: 'CAP_PROTOTYPE_POLLUTION_DENIED',
          category: 'tool',
          ruleId: `cap_prototype_pollution_key:${badInvKey}`,
          message: `Tool call invocation contains forbidden key "${badInvKey}"`,
        },
      ],
      timestamp: fallbackTs,
    });
  }

  const tsRes = resolveTimestamp(invocation.timestamp);
  if (!tsRes.ok) {
    return makeDecision({
      allowed: false,
      toolName: typeof invocation.toolName === 'string' ? invocation.toolName : 'unknown_tool',
      actionClass: 'other',
      tainted: false,
      contractId,
      checkedCategories: ['tool'],
      violations: [
        {
          code: 'CAP_INVOCATION_INVALID',
          category: 'tool',
          ruleId: 'cap_invocation_invalid_timestamp',
          message: 'invocation.timestamp must be a valid ISO-8601 string',
        },
      ],
      timestamp: fallbackTs,
    });
  }
  const timestamp = tsRes.value;

  const toolName = invocation.toolName;
  if (typeof toolName !== 'string' || toolName.trim().length === 0 || /[\x00-\x1f\x7f]/.test(toolName)) {
    return makeDecision({
      allowed: false,
      toolName: 'unknown_tool',
      actionClass: 'other',
      tainted: false,
      contractId,
      checkedCategories: ['tool'],
      violations: [
        {
          code: 'CAP_INVOCATION_INVALID',
          category: 'tool',
          ruleId: 'cap_invocation_invalid_tool_name',
          message: 'invocation.toolName must be a non-empty string without control characters',
        },
      ],
      timestamp,
    });
  }

  let actionClass: ToolActionClass;
  if (invocation.actionClass !== undefined) {
    if (typeof invocation.actionClass !== 'string' || !VALID_ACTION_CLASSES.has(invocation.actionClass)) {
      return makeDecision({
        allowed: false,
        toolName,
        actionClass: 'other',
        tainted: false,
        contractId,
        checkedCategories: ['tool'],
        violations: [
          {
            code: 'CAP_INVOCATION_INVALID',
            category: 'tool',
            ruleId: 'cap_invocation_invalid_action_class',
            message: 'invocation.actionClass is not a recognized action class',
          },
        ],
        timestamp,
      });
    }
    actionClass = invocation.actionClass;
  } else {
    actionClass = inferToolActionClass(toolName);
  }

  // 1. Validate tool allow/deny & action class (deny-by-default)
  checkedCategories.push('tool');
  if (cfg.deniedTools && cfg.deniedTools.length > 0) {
    for (const pattern of cfg.deniedTools) {
      if (toolGlobToRegExp(pattern).test(toolName)) {
        violations.push({
          code: 'CAP_TOOL_DENIED',
          category: 'tool',
          ruleId: `cap_tool_denied:${pattern}`,
          message: 'Tool is explicitly denied by capability contract',
        });
        break;
      }
    }
  }

  const allowedTools = cfg.allowedTools ?? [];
  const toolAllowed =
    allowedTools.length > 0 &&
    allowedTools.some((pattern) => toolGlobToRegExp(pattern).test(toolName));
  if (!toolAllowed && !violations.some((v) => v.code === 'CAP_TOOL_DENIED')) {
    violations.push({
      code: 'CAP_TOOL_NOT_ALLOWED',
      category: 'tool',
      ruleId: 'cap_tool_not_allowed',
      message: 'Tool is not declared in capability contract allowedTools',
    });
  }

  if (
    cfg.allowedActionClasses &&
    !cfg.allowedActionClasses.includes(actionClass)
  ) {
    violations.push({
      code: 'CAP_ACTION_NOT_ALLOWED',
      category: 'tool',
      ruleId: `cap_action_not_allowed:${actionClass}`,
      message: `Action class "${actionClass}" is not permitted by capability contract`,
    });
  }

  // 2. Validate args shape, prototype pollution, depth, size, and allowedArgKeys
  checkedCategories.push('args');
  const args = invocation.args;
  let safeArgs: Record<string, unknown> | undefined;
  if (args !== undefined) {
    const shapeErr = validateValueShape(
      args,
      strictPlainObjects,
      maxDepth,
      maxNodes,
      0,
      { visited: 0 },
      new WeakSet<object>(),
      'args'
    );
    if (shapeErr) {
      violations.push({
        code: shapeErr.code,
        category: 'tool',
        ruleId: shapeErr.ruleId,
        fieldPath: shapeErr.fieldPath,
        message: shapeErr.message,
      });
    } else if (!isPlainRecord(args)) {
      violations.push({
        code: 'CAP_INVOCATION_INVALID',
        category: 'tool',
        ruleId: 'cap_args_not_object',
        fieldPath: 'args',
        message: 'invocation.args must be a plain object when provided',
      });
    } else {
      const serializedBytes = Buffer.byteLength(JSON.stringify(args), 'utf8');
      if (serializedBytes > maxArgsBytes) {
        violations.push({
          code: 'CAP_INVOCATION_INVALID',
          category: 'size',
          ruleId: 'cap_args_too_large',
          fieldPath: 'args',
          message: `Tool arguments exceed maximum size of ${maxArgsBytes} bytes`,
        });
      } else {
        safeArgs = args;
      }
    }
  }

  const allowedArgKeys = resolveAllowedArgKeysForTool(
    toolName,
    cfg.allowedArgKeysByTool
  );
  if (allowedArgKeys !== undefined && safeArgs !== undefined) {
    const keyRes = checkAllowedArgKeys(safeArgs, allowedArgKeys);
    if (!keyRes.allowed) {
      violations.push({
        code: 'CAP_ARG_KEY_NOT_ALLOWED',
        category: 'tool',
        ruleId: 'cap_arg_key_not_allowed',
        fieldPath: keyRes.unknownKeys.length > 0 ? `args.${keyRes.unknownKeys[0]}` : 'args',
        message: keyRes.invalidShape
          ? 'Tool arguments do not match expected object shape'
          : `Undeclared argument key "${keyRes.unknownKeys[0]}" rejected`,
      });
    }
  }

  // 3. Verify explicit taint metadata & scan args for nested taint/untrusted envelopes
  checkedCategories.push('taint');
  let tainted = false;
  if (invocation.taint !== undefined) {
    const rawTaint = invocation.taint;
    if (!isPlainRecord(rawTaint)) {
      violations.push({
        code: 'CAP_TAINT_INVALID',
        category: 'injection',
        ruleId: 'cap_taint_invalid',
        fieldPath: 'taint',
        message: 'invocation.taint must be a plain object',
      });
    } else {
      const hasPayloadWrapper =
        Object.hasOwn(rawTaint, 'taint') && Object.hasOwn(rawTaint, 'payload');
      const metaCandidate = hasPayloadWrapper ? rawTaint.taint : rawTaint;
      const boundPayload = hasPayloadWrapper ? rawTaint.payload : undefined;
      const verifyRes = verifyTaintMetadata(
        metaCandidate,
        hasPayloadWrapper ? { payload: boundPayload } : undefined
      );
      if (!verifyRes.valid) {
        violations.push({
          code: 'CAP_TAINT_INVALID',
          category: 'injection',
          ruleId: `cap_taint_invalid:${verifyRes.code ?? 'TAINT_METADATA_INVALID'}`,
          fieldPath: 'taint',
          message: verifyRes.reason ?? 'Taint metadata verification failed',
        });
      } else if (
        verifyRes.untrustedOrigin === true ||
        verifyRes.trustTier === 'untrusted'
      ) {
        tainted = true;
      }
    }
  }

  if (safeArgs !== undefined) {
    const nested = scanNestedTaint(safeArgs, { maxDepth });
    if (nested.limitExceeded || nested.invalidNodeReason) {
      violations.push({
        code: 'CAP_TAINT_INVALID',
        category: 'injection',
        ruleId: `cap_taint_invalid:${nested.invalidNodeCode ?? 'TAINT_METADATA_INVALID'}`,
        fieldPath: 'args',
        message: nested.invalidNodeReason ?? 'Nested taint metadata validation failed',
      });
    } else if (
      nested.foundUntrustedEnvelope ||
      nested.maxTrustTier === 'untrusted' ||
      nested.taintedNodes.some((n) => n.untrustedOrigin || n.trustTier === 'untrusted')
    ) {
      tainted = true;
    }
  }

  // 4. Inspect args strings for secrets, sensitive credential paths, filesystem paths, and outbound URLs
  checkedCategories.push('secret', 'path', 'egress');
  let sawOutboundUrl = false;
  const egressPolicy: OutboundUrlPolicy = {
    allowedDomains: cfg.allowedOutboundHosts ?? [],
    allowedProtocols: cfg.allowedOutboundProtocols ?? ['https:'],
    ...(cfg.allowedOutboundPorts ? { allowedPorts: cfg.allowedOutboundPorts } : {}),
    ...(cfg.blockedHosts ? { blockedHosts: cfg.blockedHosts } : {}),
    ...(cfg.blockedCidrs ? { blockedCidrs: cfg.blockedCidrs } : {}),
    allowPrivateNetworks,
  };
  const ssrfProbePolicy: OutboundUrlPolicy = {
    allowedDomains: [],
    allowedProtocols: ['http:', 'https:'],
    ...(cfg.blockedHosts ? { blockedHosts: cfg.blockedHosts } : {}),
    ...(cfg.blockedCidrs ? { blockedCidrs: cfg.blockedCidrs } : {}),
    allowPrivateNetworks: false,
  };
  const isWriteLike = actionClass === 'write' || actionClass === 'exec' || actionClass === 'privileged';
  const activeAllowRoots = isWriteLike
    ? cfg.allowedWritePaths
    : cfg.allowedReadPaths;

  const enforcePathCandidate = (
    candidate: string,
    fieldPath: string,
    isFileUri: boolean
  ): void => {
    const pathRes = checkPath(candidate, {
      ...(activeAllowRoots && activeAllowRoots.length > 0
        ? { allowRoots: [...activeAllowRoots] }
        : {}),
      denyGlobs: [...EXTRA_CREDENTIAL_DENY_GLOBS],
      useDefaultDenyGlobs: true,
      ...(cfg.baseDir ? { baseDir: cfg.baseDir } : {}),
    });
    if (!pathRes.allowed) {
      if (pathRes.reason === 'denied_glob') {
        if (!allowSecretAccess) {
          violations.push({
            code: 'CAP_SECRET_PATH_DENIED',
            category: 'secret',
            ruleId: `cap_secret_path:${pathRes.ruleId ?? 'denied_glob'}`,
            fieldPath,
            message: isFileUri
              ? 'Credential or sensitive file URI denied by default'
              : 'Credential or sensitive file path denied by default',
          });
          return;
        }
        // allowSecretAccess: true MUST still enforce allowRoots confinement!
        if (!activeAllowRoots || activeAllowRoots.length === 0) {
          violations.push({
            code: 'CAP_PATH_NOT_ALLOWED',
            category: 'path',
            ruleId: 'cap_path_no_allowed_roots',
            fieldPath,
            message: isFileUri
              ? 'File URI access denied: no allowed path roots declared'
              : 'Filesystem path access denied: no allowed path roots declared',
          });
          return;
        }
        const rootCheck = checkPath(candidate, {
          allowRoots: [...activeAllowRoots],
          denyGlobs: [],
          useDefaultDenyGlobs: false,
          ...(cfg.baseDir ? { baseDir: cfg.baseDir } : {}),
        });
        if (!rootCheck.allowed) {
          violations.push({
            code:
              rootCheck.reason === 'outside_allow_roots'
                ? 'CAP_PATH_OUTSIDE_ROOTS'
                : 'CAP_PATH_NOT_ALLOWED',
            category: 'path',
            ruleId: `cap_path:${rootCheck.ruleId ?? rootCheck.reason ?? 'denied'}`,
            fieldPath,
            message: isFileUri
              ? 'File URI is outside permitted capability contract roots'
              : 'Filesystem path rejected by capability contract',
          });
        }
        return;
      }
      violations.push({
        code:
          pathRes.reason === 'outside_allow_roots'
            ? 'CAP_PATH_OUTSIDE_ROOTS'
            : 'CAP_PATH_NOT_ALLOWED',
        category: 'path',
        ruleId: `cap_path:${pathRes.ruleId ?? pathRes.reason ?? 'denied'}`,
        fieldPath,
        message: isFileUri
          ? 'File URI is outside permitted capability contract roots'
          : 'Filesystem path rejected by capability contract',
      });
    } else if (!activeAllowRoots || activeAllowRoots.length === 0) {
      violations.push({
        code: 'CAP_PATH_NOT_ALLOWED',
        category: 'path',
        ruleId: 'cap_path_no_allowed_roots',
        fieldPath,
        message: isFileUri
          ? 'File URI access denied: no allowed path roots declared'
          : 'Filesystem path access denied: no allowed path roots declared',
      });
    }
  };

  const inspectStringValue = (val: string, fieldPath: string, keyName: string): void => {
    const views = buildNormalizedScanViews(val);

    // 4a. Secret-exfil scanning across raw & normalized views
    if (!allowSecretAccess) {
      for (const view of views) {
        const secretRes = scanText(view);
        if (secretRes.matched && secretRes.matches.length > 0) {
          const first = secretRes.matches[0]!;
          violations.push({
            code: 'CAP_SECRET_EXFIL_DENIED',
            category: 'secret',
            ruleId: `cap_secret_exfil:${first.ruleId}`,
            fieldPath,
            message: 'Secret or credential material detected in tool arguments',
          });
          break;
        }
      }
    }

    // 4b. Outbound URL & SSRF / metadata checks across raw & normalized views
    const checkedUrls = new Set<string>();
    let reportedBareMeta = false;
    for (let vi = 0; vi < views.length; vi++) {
      const view = views[vi]!;
      const urls = extractUrlsLinear(view);
      if (!reportedBareMeta) {
        const bareMeta = hasBareMetadataHost(view);
        if (bareMeta !== undefined) {
          sawOutboundUrl = true;
          reportedBareMeta = true;
          if (!allowPrivateNetworks) {
            violations.push({
              code: 'CAP_EGRESS_SSRF_BLOCKED',
              category: 'egress',
              ruleId: 'cap_egress_metadata_endpoint',
              fieldPath,
              message: 'Cloud metadata endpoint reference blocked by capability contract',
            });
          }
        }
      }
      if (urls.length === 0 && isUrlLikeKey(keyName) && /^https?:/i.test(view.trim())) {
        urls.push(view.trim());
      }
      for (const urlStr of urls) {
        if (checkedUrls.has(urlStr)) continue;
        checkedUrls.add(urlStr);
        if (/^file:/i.test(urlStr)) {
          enforcePathCandidate(urlStr, fieldPath, true);
          continue;
        }

        sawOutboundUrl = true;
        const egressRes = checkOutboundUrl(urlStr, egressPolicy);
        if (!egressRes.allowed) {
          let mapped = mapEgressDenyReason(egressRes.reason);
          if (egressRes.reason === 'protocol_not_allowed' && /^http:/i.test(urlStr)) {
            const probe = checkOutboundUrl(urlStr, ssrfProbePolicy);
            if (probe.reason === 'ssrf_blocked' || probe.reason === 'host_blocked') {
              mapped = mapEgressDenyReason(probe.reason);
            }
          }
          violations.push({
            code: mapped.code,
            category: 'egress',
            ruleId: mapped.ruleId,
            fieldPath,
            message: `Outbound URL rejected by capability contract (${egressRes.reason ?? 'blocked'})`,
          });
        }
      }
    }

    // 4c. Sensitive path tokens anywhere in raw & normalized views
    if (!allowSecretAccess) {
      for (const view of views) {
        const sensitiveHit = detectEmbeddedSensitivePathToken(view);
        if (sensitiveHit !== undefined) {
          violations.push({
            code: 'CAP_SECRET_PATH_DENIED',
            category: 'secret',
            ruleId: 'cap_secret_path_detected',
            fieldPath,
            message: 'Reference to credential or sensitive file path denied by default',
          });
          break;
        }
      }
    }

    // 4d. Path confinement for path-like keys or filesystem-path-shaped strings (raw & normalized)
    for (let vi = 0; vi < views.length; vi++) {
      const view = views[vi]!;
      const trimmedView = view.trim();
      if (/^file:/i.test(trimmedView)) continue;
      const isHttp = /^https?:\/\//i.test(trimmedView);
      if (isHttp) continue;
      if (
        (vi === 0 && (isPathLikeKey(keyName) || looksLikeFilesystemPath(view))) ||
        (vi > 0 && looksLikeFilesystemPath(view))
      ) {
        enforcePathCandidate(view, fieldPath, false);
      }
    }
  };

  const walkState = { visited: 0 };
  const walkArgs = (node: unknown, fieldPath: string, keyName: string, depth: number): void => {
    walkState.visited++;
    if (walkState.visited > maxNodes || depth > maxDepth) {
      return;
    }
    if (typeof node === 'string') {
      inspectStringValue(node, fieldPath, keyName);
      return;
    }
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) {
        walkArgs(node[i], `${fieldPath}[${i}]`, keyName, depth + 1);
      }
      return;
    }
    if (isPlainRecord(node)) {
      for (const key of Object.getOwnPropertyNames(node)) {
        // Inspect object key itself (zero-echo placeholder path).
        inspectStringValue(key, `${fieldPath}.<key>`, '');
        walkArgs(node[key], `${fieldPath}.${key}`, key, depth + 1);
      }
    }
  };

  if (safeArgs !== undefined) {
    walkArgs(safeArgs, 'args', '', 0);
  }

  // 5. Tainted-payload gating for outbound (including download) and privileged/exec/write/secret actions
  const hasDownload = invocation.download !== undefined;
  if (tainted) {
    if ((actionClass === 'outbound' || sawOutboundUrl || hasDownload) && !allowTaintedOutbound) {
      violations.push({
        code: 'CAP_TAINTED_OUTBOUND_DENIED',
        category: 'egress',
        ruleId: 'cap_tainted_outbound_denied',
        message: 'Untrusted-origin tainted payload cannot drive outbound calls without explicit opt-in',
      });
    }
    if (PRIVILEGED_ACTION_CLASSES.has(actionClass) && !allowTaintedPrivileged) {
      violations.push({
        code: 'CAP_TAINTED_PRIVILEGED_DENIED',
        category: 'tool',
        ruleId: 'cap_tainted_privileged_denied',
        message: `Untrusted-origin tainted payload cannot drive "${actionClass}" calls without explicit opt-in`,
      });
    }
  }

  // 6. Optional download inspection integration
  if (invocation.download !== undefined) {
    checkedCategories.push('download');
    if (!allowDownloads) {
      violations.push({
        code: 'CAP_DOWNLOAD_DENIED',
        category: 'download',
        ruleId: 'cap_downloads_not_allowed',
        fieldPath: 'download',
        message: 'Download operations are denied by capability contract',
      });
    } else if (!isPlainRecord(invocation.download)) {
      violations.push({
        code: 'CAP_DOWNLOAD_DENIED',
        category: 'download',
        ruleId: 'cap_download_invalid',
        fieldPath: 'download',
        message: 'invocation.download must be a plain object',
      });
    } else {
      const dlRes = inspectDownload(invocation.download, cfg.downloadPolicy);
      if (dlRes.verdict !== 'allow') {
        const firstRule = dlRes.ruleIds[0] ?? 'download_blocked';
        violations.push({
          code: 'CAP_DOWNLOAD_DENIED',
          category: 'download',
          ruleId: `cap_download:${firstRule}`,
          fieldPath: 'download',
          message: `Download rejected by policy (verdict=${dlRes.verdict})`,
        });
      }
    }
  }

  // 7. Sort priority so structural/tool/taint violations precede lower-level content details
  const PRIORITY_ORDER: Record<CapabilityDenyCode, number> = {
    CAP_CONTRACT_INVALID: 1,
    CAP_INVOCATION_INVALID: 2,
    CAP_PROTOTYPE_POLLUTION_DENIED: 3,
    CAP_DEPTH_LIMIT_EXCEEDED: 4,
    CAP_TOOL_DENIED: 5,
    CAP_TOOL_NOT_ALLOWED: 6,
    CAP_ACTION_NOT_ALLOWED: 7,
    CAP_ARG_KEY_NOT_ALLOWED: 8,
    CAP_TAINT_INVALID: 9,
    CAP_TAINTED_OUTBOUND_DENIED: 10,
    CAP_TAINTED_PRIVILEGED_DENIED: 11,
    CAP_SECRET_PATH_DENIED: 12,
    CAP_SECRET_EXFIL_DENIED: 13,
    CAP_EGRESS_SSRF_BLOCKED: 14,
    CAP_EGRESS_PROTOCOL_NOT_ALLOWED: 15,
    CAP_EGRESS_URL_INVALID: 16,
    CAP_EGRESS_HOST_NOT_ALLOWED: 17,
    CAP_PATH_OUTSIDE_ROOTS: 18,
    CAP_PATH_NOT_ALLOWED: 19,
    CAP_DOWNLOAD_DENIED: 20,
  };
  violations.sort((a, b) => PRIORITY_ORDER[a.code] - PRIORITY_ORDER[b.code]);

  return makeDecision({
    allowed: violations.length === 0,
    toolName,
    actionClass,
    tainted,
    contractId,
    checkedCategories,
    violations,
    timestamp,
  });
}

/**
 * Asserts that a proposed tool invocation is permitted by `contract`.
 * Returns the allow `CapabilityDecision`, or throws `CapabilityDeniedError` fail-closed.
 */
export function assertToolCallAllowed(
  invocation: ToolCallInvocation,
  contract: CapabilityContract
): CapabilityDecision {
  const decision = evaluateToolCall(invocation, contract);
  if (!decision.allowed) {
    throw new CapabilityDeniedError(decision);
  }
  return decision;
}
