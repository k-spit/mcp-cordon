import { createHash, createHmac, timingSafeEqual } from 'node:crypto';
import {
  closeSync,
  constants as fsConstants,
  fchmodSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  openSync,
  readSync,
  unlinkSync,
  writeSync,
} from 'node:fs';
import { compileOutboundPolicy } from './egress.js';
import { DEFAULT_DENY_GLOBS, globToRegExp } from './paths.js';
import type {
  GuardOptions,
  ViolationAction,
  ViolationCategory,
  ViolationDirection,
  ViolationEvent,
} from './policy.js';
import { redactTextWithUnderscoreBoundaries } from './secrets.js';
import { parseJsonStrict } from './yaml.js';

export const AUDIT_LEDGER_SCHEMA_VERSION = 1 as const;
export const AUDIT_GENESIS_PREV_HASH =
  '0000000000000000000000000000000000000000000000000000000000000000';

export const AUDIT_VERIFY_OK_EXIT_CODE = 0;
export const AUDIT_VERIFY_FAILED_EXIT_CODE = 1;
export const AUDIT_VERIFY_ERROR_EXIT_CODE = 2;

export type AuditVerifyFailureCode =
  | 'EMPTY_LEDGER'
  | 'CORRUPTED_ENCODING'
  | 'TRUNCATED_OR_MALFORMED'
  | 'SCHEMA_INVALID'
  | 'SEQ_MISMATCH'
  | 'PREV_HASH_MISMATCH'
  | 'HASH_MISMATCH'
  | 'HMAC_INVALID';

export interface AuditLedgerRecord {
  schemaVersion: 1;
  seq: number;
  timestamp: string;
  ruleId: string;
  category: ViolationCategory;
  direction: ViolationDirection;
  action: ViolationAction;
  toolName: string | null;
  policyHash: string | null;
  prevHash: string;
  hash: string;
  hmac: string | null;
}

export interface AuditEventInput {
  ruleId: string;
  category: ViolationCategory;
  direction: ViolationDirection;
  action: ViolationAction;
  timestamp?: string;
  toolName?: string | null;
  policyHash?: string | null;
}

export interface AuditLedgerOptions {
  /** Destination path for the append-only 0600 JSONL ledger. */
  filePath: string;
  /** Optional HMAC-SHA256 signing key (non-empty UTF-8 string or raw bytes). */
  hmacKey?: string | Uint8Array;
  /** Optional explicit 64-char lowercase hex policy hash stamped on records. */
  policyHash?: string | null;
  /** Optional GuardOptions used to derive a deterministic 64-hex `policyHash` when `policyHash` is omitted. */
  policy?: GuardOptions;
  /** Call `fsyncSync` after each appended record. Defaults to `false`. */
  fsync?: boolean;
}

export interface VerifyAuditLedgerOptions {
  /** Optional HMAC-SHA256 verification key (non-empty UTF-8 string or raw bytes). */
  hmacKey?: string | Uint8Array;
  /** Permit verifying a 0-byte empty ledger as valid (`recordCount: 0`). Defaults to `false` (fail-closed against `truncate -s 0`). */
  allowEmpty?: boolean;
  /** Permit hash-only verification when records carry HMAC signatures and `hmacKey` is omitted. Defaults to `false` (fail-closed). */
  allowUnverifiedHmac?: boolean;
}

export interface AuditVerifyResult {
  valid: boolean;
  recordCount: number;
  headHash: string | null;
  hmacVerified: boolean;
  code?: AuditVerifyFailureCode;
  reason?: string;
  failedAtLine?: number;
  failedAtSeq?: number;
}

export class AuditLedgerError extends Error {
  public readonly code: string;

  constructor(message: string, code = 'AUDIT_LEDGER_ERROR') {
    super(message);
    this.name = 'AuditLedgerError';
    this.code = code;
  }
}

const HEX64_LOWER_RE = /^[0-9a-f]{64}$/;
const ISO_8601_TIMESTAMP_RE =
  /^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])T(?:[01]\d|2[0-3]):[0-5]\d:(?:[0-5]\d|60)(?:\.\d{1,9})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/;
const STRICT_JSON_INT_TOKEN_RE = /^-?(?:0|[1-9]\d*)$/;
const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/g;
const WIN_DRIVE_PREFIX_RE = /^[A-Za-z]:[\\/]/;
const EMBEDDED_POSIX_PATH_RE = /(?:^|[\s:=("'`\[{<,;|])\/[^\s"'`)\]>},;|]+/;
const EMBEDDED_TILDE_PATH_RE = /(?:^|[\s:=("'`\[{<,;|])~(?:[\\/]|$)/;
const EMBEDDED_WIN_DRIVE_RE = /(?:^|[\s:=("'`\[{<,;|])[A-Za-z]:[\\/]/;
const EMBEDDED_UNC_PATH_RE = /(?:^|[\s:=("'`\[{<,;|])\\\\[^\\\s"'`]+\\/;
const EMBEDDED_FILE_SCHEME_RE = /(?:^|[\s:=("'`\[{<,;|])file:(?:\/|\\)/i;
const DOT_DOT_SEGMENT_RE = /(?:^|[\s:=("'`\[{<,;|\\/])\.\.(?:[\\/\s"'`)\]>},;|]|$)/;
const ENCODED_SENSITIVE_PATH_RE = /%(?:25)*(?:2e|2f|5c|00)/i;
const TOKEN_SPLIT_RE = /[\s:=("'`\[{<,;|)\]>}]+/;
const UTF8_FATAL_DECODER = new TextDecoder('utf-8', { fatal: true });
const MAX_AUDIT_STRING_LENGTH = 256;
const MAX_AUDIT_SCAN_WINDOW = 16_896;
const AUDIT_LOCK_TIMEOUT_MS = 15_000;
const AUDIT_LOCK_STALE_MS = 30_000;
const AUDIT_LOCK_GRACE_MS = 500;
const SLEEP_SAB = new Int32Array(new SharedArrayBuffer(4));

const VALID_CATEGORIES = new Set<string>([
  'secret',
  'path',
  'project',
  'tool',
  'size',
  'egress',
  'download',
  'injection',
  'lane',
]);

const VALID_DIRECTIONS = new Set<string>(['inbound', 'outbound', 'error']);

const VALID_ACTIONS = new Set<string>([
  'blocked',
  'redacted',
  'truncated',
  'audited',
]);

const EXPECTED_RECORD_KEYS = new Set<string>([
  'schemaVersion',
  'seq',
  'timestamp',
  'ruleId',
  'category',
  'direction',
  'action',
  'toolName',
  'policyHash',
  'prevHash',
  'hash',
  'hmac',
]);

const COMPILED_DEFAULT_DENY_GLOBS = DEFAULT_DENY_GLOBS.map((g) =>
  globToRegExp(g, false)
);

function normalizeHmacKeyBytes(hmacKey: string | Uint8Array | undefined): Buffer | null {
  if (hmacKey === undefined) {
    return null;
  }
  if (typeof hmacKey === 'string') {
    const buf = Buffer.from(hmacKey, 'utf8');
    if (buf.length === 0) {
      throw new AuditLedgerError(
        'Audit HMAC key must not be empty.',
        'AUDIT_INVALID_HMAC_KEY'
      );
    }
    return buf;
  }
  if (hmacKey instanceof Uint8Array) {
    const buf = Buffer.from(hmacKey.buffer, hmacKey.byteOffset, hmacKey.byteLength);
    if (buf.length === 0) {
      throw new AuditLedgerError(
        'Audit HMAC key must not be empty.',
        'AUDIT_INVALID_HMAC_KEY'
      );
    }
    return Buffer.from(buf);
  }
  throw new AuditLedgerError(
    'Audit HMAC key must be a non-empty string or Uint8Array.',
    'AUDIT_INVALID_HMAC_KEY'
  );
}

/**
 * Resolves an HMAC key strictly from an environment variable name, throwing `AuditLedgerError`
 * if the variable name is empty or the environment variable is unset/empty.
 */
export function resolveAuditHmacKeyFromEnv(
  envVarName: string,
  env: Record<string, string | undefined> = process.env
): string {
  const trimmedName = envVarName.trim();
  if (!trimmedName) {
    throw new AuditLedgerError(
      'HMAC key environment variable name must not be empty.',
      'AUDIT_INVALID_HMAC_KEY_ENV'
    );
  }
  const secret = env[trimmedName];
  if (typeof secret !== 'string' || secret.length === 0) {
    throw new AuditLedgerError(
      `Environment variable "${trimmedName}" for audit HMAC key is unset or empty.`,
      'AUDIT_MISSING_HMAC_KEY_ENV'
    );
  }
  return secret;
}

function matchesDefaultSensitiveGlob(candidate: string): boolean {
  const lower = candidate.toLowerCase();
  if (
    !lower.includes('.') &&
    !lower.includes('id_rsa') &&
    !lower.includes('id_ed25519')
  ) {
    return false;
  }
  let posix = candidate.replace(/\\/g, '/');
  if (!posix.includes('/') && posix.length > 512) {
    posix = `${posix.slice(0, 128)}${posix.slice(-128)}`;
  }
  const withSlash = posix.startsWith('/') ? posix : `/${posix}`;
  for (const re of COMPILED_DEFAULT_DENY_GLOBS) {
    if (re.test(posix) || re.test(withSlash)) {
      return true;
    }
  }
  return false;
}

/**
 * Detects raw filesystem paths, `file://` URIs, `~/` paths, `..` traversals, or sensitive
 * dotfile paths so zero-echo sanitization never logs raw sensitive paths into the audit ledger.
 */
export function looksLikeRawSensitivePath(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed) {
    return false;
  }
  if (
    trimmed.startsWith('/') ||
    trimmed.startsWith('\\') ||
    trimmed === '~' ||
    trimmed.startsWith('~/') ||
    trimmed.startsWith('~\\') ||
    WIN_DRIVE_PREFIX_RE.test(trimmed) ||
    EMBEDDED_POSIX_PATH_RE.test(trimmed) ||
    EMBEDDED_TILDE_PATH_RE.test(trimmed) ||
    EMBEDDED_WIN_DRIVE_RE.test(trimmed) ||
    EMBEDDED_UNC_PATH_RE.test(trimmed) ||
    EMBEDDED_FILE_SCHEME_RE.test(trimmed)
  ) {
    return true;
  }
  const lower = trimmed.toLowerCase();
  if (lower.startsWith('file:') || lower.includes('file://')) {
    return true;
  }
  if (
    trimmed === '..' ||
    DOT_DOT_SEGMENT_RE.test(trimmed) ||
    ENCODED_SENSITIVE_PATH_RE.test(trimmed)
  ) {
    return true;
  }
  if (matchesDefaultSensitiveGlob(trimmed)) {
    return true;
  }
  if (trimmed.length <= 4096) {
    for (const token of trimmed.split(TOKEN_SPLIT_RE)) {
      if (token && matchesDefaultSensitiveGlob(token)) {
        return true;
      }
    }
  }
  return false;
}

function clampAndRedactControlChars(raw: string): string {
  const cleaned = raw.replace(CONTROL_CHARS_RE, ' ').trim();
  const scanSlice =
    cleaned.length > MAX_AUDIT_SCAN_WINDOW
      ? cleaned.slice(0, MAX_AUDIT_SCAN_WINDOW)
      : cleaned;
  const redacted = redactTextWithUnderscoreBoundaries(scanSlice).text;
  if (redacted.length > MAX_AUDIT_STRING_LENGTH || cleaned.length > MAX_AUDIT_SCAN_WINDOW) {
    return `${redacted.slice(0, MAX_AUDIT_STRING_LENGTH - 3)}...`;
  }
  return redacted;
}

/**
 * Sanitizes `ruleId` under strict zero-echo rules: preserves standard generic rule IDs
 * (including `denied_glob:**` patterns) while scrubbing embedded secrets and raw concrete paths.
 */
export function sanitizeAuditRuleId(rawRuleId: string): string {
  if (typeof rawRuleId !== 'string') {
    throw new AuditLedgerError('Audit record ruleId must be a string.', 'AUDIT_INVALID_EVENT');
  }
  const noControls = rawRuleId.replace(CONTROL_CHARS_RE, ' ').trim();
  if (!noControls) {
    return 'unknown_rule';
  }

  if (noControls.startsWith('denied_glob:')) {
    const globPart = noControls.slice('denied_glob:'.length).trim();
    if (
      globPart.startsWith('**/') &&
      !DOT_DOT_SEGMENT_RE.test(globPart) &&
      !ENCODED_SENSITIVE_PATH_RE.test(globPart) &&
      !EMBEDDED_POSIX_PATH_RE.test(globPart) &&
      !EMBEDDED_TILDE_PATH_RE.test(globPart) &&
      !EMBEDDED_WIN_DRIVE_RE.test(globPart) &&
      !EMBEDDED_UNC_PATH_RE.test(globPart) &&
      !globPart.toLowerCase().includes('file:')
    ) {
      return clampAndRedactControlChars(`denied_glob:${globPart}`);
    }
    if (looksLikeRawSensitivePath(globPart)) {
      return 'denied_glob:[REDACTED:sensitive_path]';
    }
    return clampAndRedactControlChars(`denied_glob:${globPart}`);
  }

  if (noControls.startsWith('excluded_project:')) {
    const projPart = noControls.slice('excluded_project:'.length).trim();
    if (looksLikeRawSensitivePath(projPart)) {
      return 'excluded_project:[REDACTED:sensitive_path]';
    }
    return clampAndRedactControlChars(`excluded_project:${projPart}`);
  }

  if (noControls.startsWith('tool_denied:')) {
    const patPart = noControls.slice('tool_denied:'.length).trim();
    if (looksLikeRawSensitivePath(patPart)) {
      return 'tool_denied:[REDACTED:sensitive_path]';
    }
    return clampAndRedactControlChars(`tool_denied:${patPart}`);
  }

  if (looksLikeRawSensitivePath(noControls)) {
    return '[REDACTED:sensitive_path]';
  }
  const sanitized = clampAndRedactControlChars(noControls);
  if (looksLikeRawSensitivePath(sanitized)) {
    return '[REDACTED:sensitive_path]';
  }
  return sanitized;
}

/**
 * Sanitizes `toolName` under strict zero-echo rules: scrubs any embedded secrets or raw paths.
 */
export function sanitizeAuditToolName(rawToolName: string | null | undefined): string | null {
  if (rawToolName === undefined || rawToolName === null) {
    return null;
  }
  if (typeof rawToolName !== 'string') {
    throw new AuditLedgerError(
      'Audit record toolName must be a string or null.',
      'AUDIT_INVALID_EVENT'
    );
  }
  const noControls = rawToolName.replace(CONTROL_CHARS_RE, ' ').trim();
  if (!noControls) {
    return null;
  }
  if (looksLikeRawSensitivePath(noControls)) {
    return '[REDACTED:sensitive_path]';
  }
  const sanitized = clampAndRedactControlChars(noControls);
  if (looksLikeRawSensitivePath(sanitized)) {
    return '[REDACTED:sensitive_path]';
  }
  return sanitized;
}

function normalizePolicyHash(rawPolicyHash: string | null | undefined): string | null {
  if (rawPolicyHash === undefined || rawPolicyHash === null) {
    return null;
  }
  if (typeof rawPolicyHash !== 'string') {
    throw new AuditLedgerError(
      'Audit policyHash must be a 64-character lowercase hex SHA-256 string or null.',
      'AUDIT_INVALID_POLICY_HASH'
    );
  }
  const normalized = rawPolicyHash.trim().toLowerCase();
  if (!normalized) {
    return null;
  }
  if (!HEX64_LOWER_RE.test(normalized)) {
    throw new AuditLedgerError(
      'Audit policyHash must be a 64-character hex SHA-256 string.',
      'AUDIT_INVALID_POLICY_HASH'
    );
  }
  return normalized;
}

/**
 * Encodes a string as an RFC 8785 / ES2019 canonical JSON string literal so TypeScript
 * and Python produce bit-for-bit identical UTF-8 bytes across all Unicode and escape sequences.
 */
export function encodeCanonicalJsonString(value: string): string {
  let out = '"';
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code === 0x22) {
      out += '\\"';
    } else if (code === 0x5c) {
      out += '\\\\';
    } else if (code === 0x08) {
      out += '\\b';
    } else if (code === 0x09) {
      out += '\\t';
    } else if (code === 0x0a) {
      out += '\\n';
    } else if (code === 0x0c) {
      out += '\\f';
    } else if (code === 0x0d) {
      out += '\\r';
    } else if (code < 0x20) {
      out += `\\u${code.toString(16).padStart(4, '0')}`;
    } else if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < value.length ? value.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        out += value.slice(i, i + 2);
        i++;
      } else {
        out += `\\u${code.toString(16).padStart(4, '0')}`;
      }
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      out += `\\u${code.toString(16).padStart(4, '0')}`;
    } else {
      out += value[i]!;
    }
  }
  out += '"';
  return out;
}

export interface AuditHashPayload {
  schemaVersion: 1;
  seq: number;
  timestamp: string;
  ruleId: string;
  category: ViolationCategory;
  direction: ViolationDirection;
  action: ViolationAction;
  toolName: string | null;
  policyHash: string | null;
  prevHash: string;
}

/**
 * Serializes the 10-field audit record payload + `prevHash` into canonical JSON with
 * lexicographically sorted keys and zero whitespace:
 * `action`, `category`, `direction`, `policyHash`, `prevHash`, `ruleId`, `schemaVersion`, `seq`, `timestamp`, `toolName`.
 */
export function canonicalizeAuditRecordPayload(payload: AuditHashPayload): string {
  const policyHashJson =
    payload.policyHash === null ? 'null' : encodeCanonicalJsonString(payload.policyHash);
  const toolNameJson =
    payload.toolName === null ? 'null' : encodeCanonicalJsonString(payload.toolName);

  return (
    '{' +
    `"action":${encodeCanonicalJsonString(payload.action)},` +
    `"category":${encodeCanonicalJsonString(payload.category)},` +
    `"direction":${encodeCanonicalJsonString(payload.direction)},` +
    `"policyHash":${policyHashJson},` +
    `"prevHash":${encodeCanonicalJsonString(payload.prevHash)},` +
    `"ruleId":${encodeCanonicalJsonString(payload.ruleId)},` +
    `"schemaVersion":${payload.schemaVersion},` +
    `"seq":${payload.seq},` +
    `"timestamp":${encodeCanonicalJsonString(payload.timestamp)},` +
    `"toolName":${toolNameJson}` +
    '}'
  );
}

/**
 * Computes the lowercase 64-hex SHA-256 hash over `canonicalizeAuditRecordPayload(payload)`.
 */
export function computeAuditRecordHash(payload: AuditHashPayload): string {
  const canonical = canonicalizeAuditRecordPayload(payload);
  return createHash('sha256').update(canonical, 'utf8').digest('hex');
}

/**
 * Computes the lowercase 64-hex HMAC-SHA256 over a 64-hex `recordHash`.
 */
export function computeAuditRecordHmac(
  recordHash: string,
  hmacKey: string | Uint8Array
): string {
  const keyBuf = normalizeHmacKeyBytes(hmacKey)!;
  return createHmac('sha256', keyBuf).update(recordHash, 'utf8').digest('hex');
}

/**
 * Constant-time HMAC verification over `recordHash` using `node:crypto` `timingSafeEqual`.
 */
export function verifyAuditRecordHmac(
  recordHash: string,
  actualHmacHex: string,
  hmacKey: string | Uint8Array
): boolean {
  if (typeof actualHmacHex !== 'string' || !HEX64_LOWER_RE.test(actualHmacHex)) {
    return false;
  }
  const expectedHex = computeAuditRecordHmac(recordHash, hmacKey);
  const expectedBuf = Buffer.from(expectedHex, 'hex');
  const actualBuf = Buffer.from(actualHmacHex, 'hex');
  if (expectedBuf.length !== actualBuf.length) {
    return false;
  }
  return timingSafeEqual(expectedBuf, actualBuf);
}

/**
 * Serializes a full 12-field `AuditLedgerRecord` into a deterministic single-line JSON string (without `\n`).
 */
export function serializeAuditLedgerRecord(record: AuditLedgerRecord): string {
  const policyHashJson =
    record.policyHash === null ? 'null' : encodeCanonicalJsonString(record.policyHash);
  const toolNameJson =
    record.toolName === null ? 'null' : encodeCanonicalJsonString(record.toolName);
  const hmacJson =
    record.hmac === null ? 'null' : encodeCanonicalJsonString(record.hmac);

  return (
    '{' +
    `"schemaVersion":${record.schemaVersion},` +
    `"seq":${record.seq},` +
    `"timestamp":${encodeCanonicalJsonString(record.timestamp)},` +
    `"ruleId":${encodeCanonicalJsonString(record.ruleId)},` +
    `"category":${encodeCanonicalJsonString(record.category)},` +
    `"direction":${encodeCanonicalJsonString(record.direction)},` +
    `"action":${encodeCanonicalJsonString(record.action)},` +
    `"toolName":${toolNameJson},` +
    `"policyHash":${policyHashJson},` +
    `"prevHash":${encodeCanonicalJsonString(record.prevHash)},` +
    `"hash":${encodeCanonicalJsonString(record.hash)},` +
    `"hmac":${hmacJson}` +
    '}'
  );
}

function sortStringsAscii(items: readonly string[] | undefined): string[] {
  if (!items || items.length === 0) return [];
  return Array.from(new Set(items)).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

function serializeCanonicalUnknown(val: unknown): string {
  if (val === null || val === undefined) {
    return 'null';
  }
  if (typeof val === 'boolean') {
    return val ? 'true' : 'false';
  }
  if (typeof val === 'number') {
    if (!Number.isFinite(val)) return 'null';
    return String(val);
  }
  if (typeof val === 'string') {
    return encodeCanonicalJsonString(val);
  }
  if (Array.isArray(val)) {
    return `[${val.map((v) => serializeCanonicalUnknown(v)).join(',')}]`;
  }
  if (typeof val === 'object') {
    const rec = val as Record<string, unknown>;
    const keys = Object.keys(rec)
      .filter((k) => rec[k] !== undefined && typeof rec[k] !== 'function')
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const entries = keys.map(
      (k) => `${encodeCanonicalJsonString(k)}:${serializeCanonicalUnknown(rec[k])}`
    );
    return `{${entries.join(',')}}`;
  }
  return 'null';
}

/**
 * Computes a deterministic zero-secret 64-hex SHA-256 `policyHash` over `GuardOptions`.
 * Never includes raw allowlisted/denied filesystem roots that might expose sensitive local paths;
 * hashes sensitive path lists individually before folding into the canonical policy digest.
 */
export function computeGuardPolicyHash(options?: GuardOptions): string {
  const opts = options ?? {};

  const hashList = (values: readonly string[] | undefined): string[] =>
    sortStringsAscii(values).map((v) =>
      createHash('sha256').update(v, 'utf8').digest('hex')
    );

  const secretsSummary =
    opts.secrets === false
      ? false
      : {
          disableRules: sortStringsAscii(opts.secrets?.disableRules),
          extraRuleIds: sortStringsAscii(
            opts.secrets?.extraRules?.map((r) => r.id)
          ),
          mode: opts.secrets?.mode ?? 'redact',
        };

  const pathsSummary =
    opts.paths === false
      ? {
          enabled: false,
          excludeProjectsHash: hashList(opts.excludeProjects),
        }
      : {
          allowRootsCount: opts.paths?.allowRoots?.length ?? 0,
          allowRootsHash: hashList(opts.paths?.allowRoots),
          caseSensitiveGlobs: opts.paths?.caseSensitiveGlobs ?? false,
          denyGlobsHash: hashList(opts.paths?.denyGlobs),
          enabled: true,
          excludeProjectsHash: hashList([
            ...(opts.paths?.excludeProjects ?? []),
            ...(opts.excludeProjects ?? []),
          ]),
          useDefaultDenyGlobs: opts.paths?.useDefaultDenyGlobs ?? true,
        };

  const toolsSummary = {
    allow: sortStringsAscii(opts.tools?.allow),
    contractKeys: sortStringsAscii(
      opts.tools?.contracts ? Object.keys(opts.tools.contracts) : []
    ),
    deny: sortStringsAscii(opts.tools?.deny),
    maxResponseBytes: opts.tools?.maxResponseBytes ?? null,
    onOversize: opts.tools?.onOversize ?? 'truncate',
  };

  let egressSummary: unknown = false;
  if (opts.egress && typeof opts.egress === 'object') {
    const compiled = compileOutboundPolicy(opts.egress);
    egressSummary = compiled.ok
      ? { canonicalPolicyHash: compiled.canonicalPolicyHash }
      : { rawHash: createHash('sha256').update(serializeCanonicalUnknown(opts.egress), 'utf8').digest('hex') };
  }

  const untrustedSummary =
    !opts.untrusted
      ? false
      : {
          boundaryTag: opts.untrusted.boundaryTag ?? 'untrusted_data',
          enabled: opts.untrusted.enabled ?? true,
          mode: opts.untrusted.mode ?? 'frame',
          redactSecrets: opts.untrusted.redactSecrets ?? false,
          stripInvisibleChars: opts.untrusted.stripInvisibleChars ?? true,
          trustedTools: sortStringsAscii(opts.untrusted.trustedTools),
        };

  const hashSingle = (value: string | undefined | null): string | null =>
    typeof value === 'string' && value.length > 0
      ? createHash('sha256').update(value, 'utf8').digest('hex')
      : null;

  const lanesSummary = !opts.lanes
    ? false
    : {
        allowedLanes: sortStringsAscii(opts.lanes.allowedLanes),
        allowedRemotes: sortStringsAscii(opts.lanes.allowedRemotes),
        allowedRootsHash: hashList(opts.lanes.allowedLaneRoots),
        deniedLanes: sortStringsAscii(opts.lanes.deniedLanes),
        deniedRemotes: sortStringsAscii(opts.lanes.deniedRemotes),
        deniedRootsHash: hashList(opts.lanes.deniedLaneRoots),
        policyFilePathHash: hashSingle(opts.lanes.policyFilePath),
        requireContext: opts.lanes.requireContext ?? true,
        restrictedSinks: sortStringsAscii(opts.lanes.restrictedSinks),
        sink: opts.lanes.sink ?? null,
        stackConfigPathHash: hashSingle(opts.lanes.stackConfigPath),
        useEnv: opts.lanes.useEnv ?? true,
      };

  const canonical = serializeCanonicalUnknown({
    egress: egressSummary,
    lanes: lanesSummary,
    paths: pathsSummary,
    schemaVersion: 1,
    secrets: secretsSummary,
    tools: toolsSummary,
    untrusted: untrustedSummary,
  });

  return createHash('sha256').update(canonical, 'utf8').digest('hex');
}

/**
 * Builds a single `AuditLedgerRecord` deterministically from a `ViolationEvent` / `AuditEventInput`.
 */
export function buildAuditLedgerRecord(
  seq: number,
  prevHash: string,
  event: AuditEventInput,
  options?: {
    policyHash?: string | null;
    hmacKey?: string | Uint8Array;
  }
): AuditLedgerRecord {
  if (!Number.isSafeInteger(seq) || seq < 1) {
    throw new AuditLedgerError('Audit record seq must be a positive integer.', 'AUDIT_INVALID_SEQ');
  }
  if (typeof prevHash !== 'string' || !HEX64_LOWER_RE.test(prevHash)) {
    throw new AuditLedgerError(
      'Audit record prevHash must be a 64-character lowercase hex SHA-256 string.',
      'AUDIT_INVALID_PREV_HASH'
    );
  }
  if (!VALID_CATEGORIES.has(event.category)) {
    throw new AuditLedgerError(
      `Invalid audit event category "${String(event.category)}".`,
      'AUDIT_INVALID_EVENT'
    );
  }
  if (!VALID_DIRECTIONS.has(event.direction)) {
    throw new AuditLedgerError(
      `Invalid audit event direction "${String(event.direction)}".`,
      'AUDIT_INVALID_EVENT'
    );
  }
  if (!VALID_ACTIONS.has(event.action)) {
    throw new AuditLedgerError(
      `Invalid audit event action "${String(event.action)}".`,
      'AUDIT_INVALID_EVENT'
    );
  }

  const rawTs = event.timestamp ?? new Date().toISOString();
  if (typeof rawTs !== 'string' || rawTs.trim().length === 0) {
    throw new AuditLedgerError('Audit record timestamp must be a non-empty string.', 'AUDIT_INVALID_EVENT');
  }
  const trimmedTs = rawTs.trim();
  if (!ISO_8601_TIMESTAMP_RE.test(trimmedTs)) {
    throw new AuditLedgerError(
      'Audit record timestamp must be a valid ISO-8601 timestamp.',
      'AUDIT_INVALID_TIMESTAMP'
    );
  }
  const safeTimestamp = trimmedTs;
  const safeRuleId = sanitizeAuditRuleId(event.ruleId);
  const safeToolName = sanitizeAuditToolName(event.toolName);
  const effectivePolicyHash = normalizePolicyHash(
    event.policyHash !== undefined ? event.policyHash : options?.policyHash
  );

  const payload: AuditHashPayload = {
    schemaVersion: AUDIT_LEDGER_SCHEMA_VERSION,
    seq,
    timestamp: safeTimestamp,
    ruleId: safeRuleId,
    category: event.category,
    direction: event.direction,
    action: event.action,
    toolName: safeToolName,
    policyHash: effectivePolicyHash,
    prevHash,
  };

  const hash = computeAuditRecordHash(payload);
  const hmac =
    options?.hmacKey !== undefined
      ? computeAuditRecordHmac(hash, options.hmacKey)
      : null;

  return {
    ...payload,
    hash,
    hmac,
  };
}

/**
 * Single-pass O(N) lexical extractor for top-level JSON object scalar tokens on `schemaVersion`
 * and `seq` so JS `JSON.parse` cannot silently coerce float literals (`1.0`, `1e0`) to integers.
 */
function extractTopLevelIntegerTokens(jsonLine: string): {
  schemaVersionToken?: string;
  seqToken?: string;
} {
  const out: { schemaVersionToken?: string; seqToken?: string } = {};
  let depth = 0;
  let i = 0;
  const n = jsonLine.length;

  const readJsonStringEnd = (startQuote: number): number => {
    let idx = startQuote + 1;
    while (idx < n) {
      const ch = jsonLine[idx]!;
      if (ch === '\\') {
        idx += 2;
        continue;
      }
      if (ch === '"') {
        return idx;
      }
      idx++;
    }
    return n;
  };

  while (i < n) {
    const ch = jsonLine[i]!;
    if (ch === '"') {
      const endQuote = readJsonStringEnd(i);
      if (depth === 1 && endQuote < n) {
        let j = endQuote + 1;
        while (j < n && (jsonLine[j] === ' ' || jsonLine[j] === '\t')) {
          j++;
        }
        if (j < n && jsonLine[j] === ':') {
          let rawKey: string | null = null;
          try {
            rawKey = JSON.parse(jsonLine.slice(i, endQuote + 1)) as string;
          } catch {
            rawKey = null;
          }
          j++;
          while (j < n && (jsonLine[j] === ' ' || jsonLine[j] === '\t')) {
            j++;
          }
          if (rawKey === 'schemaVersion' || rawKey === 'seq') {
            if (j < n && jsonLine[j] !== '"' && jsonLine[j] !== '{' && jsonLine[j] !== '[') {
              let k = j;
              while (
                k < n &&
                jsonLine[k] !== ',' &&
                jsonLine[k] !== '}' &&
                jsonLine[k] !== ' ' &&
                jsonLine[k] !== '\t'
              ) {
                k++;
              }
              const token = jsonLine.slice(j, k);
              if (rawKey === 'schemaVersion') {
                out.schemaVersionToken = token;
              } else {
                out.seqToken = token;
              }
              i = k;
              continue;
            }
          }
          i = j;
          continue;
        }
      }
      i = endQuote + 1;
      continue;
    }
    if (ch === '{' || ch === '[') {
      depth++;
    } else if (ch === '}' || ch === ']') {
      depth--;
    }
    i++;
  }
  return out;
}

/**
 * Verifies raw UTF-8 bytes or string content of an audit JSONL ledger against SHA-256
 * hash-chaining, sequence monotonicity, schema integrity, truncation, and optional HMAC-SHA256.
 */
export function verifyAuditLedgerBytes(
  rawBytes: Uint8Array,
  options?: VerifyAuditLedgerOptions
): AuditVerifyResult {
  const hmacKeyBuf =
    options?.hmacKey !== undefined ? normalizeHmacKeyBytes(options.hmacKey) : null;
  const allowEmpty = options?.allowEmpty ?? false;
  const allowUnverifiedHmac = options?.allowUnverifiedHmac ?? false;

  if (rawBytes.byteLength === 0) {
    if (allowEmpty) {
      return {
        valid: true,
        recordCount: 0,
        headHash: null,
        hmacVerified: false,
      };
    }
    return {
      valid: false,
      recordCount: 0,
      headHash: null,
      hmacVerified: false,
      code: 'EMPTY_LEDGER',
      reason: 'Audit ledger is empty (0 records); possible full-file truncation.',
      failedAtLine: 1,
      failedAtSeq: 1,
    };
  }

  let text: string;
  try {
    text = UTF8_FATAL_DECODER.decode(rawBytes);
  } catch {
    return {
      valid: false,
      recordCount: 0,
      headHash: null,
      hmacVerified: false,
      code: 'CORRUPTED_ENCODING',
      reason: 'Audit ledger contains invalid UTF-8 byte sequence.',
      failedAtLine: 1,
      failedAtSeq: 1,
    };
  }

  if (text.includes('\0')) {
    return {
      valid: false,
      recordCount: 0,
      headHash: null,
      hmacVerified: false,
      code: 'CORRUPTED_ENCODING',
      reason: 'Audit ledger contains null byte.',
      failedAtLine: 1,
      failedAtSeq: 1,
    };
  }

  const hasTrailingNewline = text.endsWith('\n');
  const allSplitLines = hasTrailingNewline ? text.slice(0, -1).split('\n') : text.split('\n');
  const completeLineCount = hasTrailingNewline
    ? allSplitLines.length
    : Math.max(0, allSplitLines.length - 1);

  let expectedSeq = 1;
  let expectedPrevHash = AUDIT_GENESIS_PREV_HASH;
  let sawSignedRecord: boolean | null = null;

  for (let idx = 0; idx < completeLineCount; idx++) {
    const lineNum = idx + 1;
    let rawLine = allSplitLines[idx]!;
    if (rawLine.endsWith('\r')) {
      rawLine = rawLine.slice(0, -1);
    }

    if (rawLine.length === 0 || rawLine.trim().length === 0) {
      return {
        valid: false,
        recordCount: idx,
        headHash: idx > 0 ? expectedPrevHash : null,
        hmacVerified: false,
        code: 'TRUNCATED_OR_MALFORMED',
        reason: `Empty or whitespace-only line at line ${lineNum}.`,
        failedAtLine: lineNum,
        failedAtSeq: expectedSeq,
      };
    }

    let parsed: unknown;
    try {
      parsed = parseJsonStrict(rawLine);
    } catch (err) {
      const rawMsg = err instanceof Error ? err.message : '';
      let safeReason = `Malformed or truncated JSON record at line ${lineNum}.`;
      if (rawMsg.startsWith('Duplicate JSON key')) {
        safeReason = `Malformed JSON record at line ${lineNum}: duplicate object key.`;
      } else if (rawMsg.startsWith('Forbidden JSON key')) {
        safeReason = `Malformed JSON record at line ${lineNum}: forbidden object key.`;
      }
      return {
        valid: false,
        recordCount: idx,
        headHash: idx > 0 ? expectedPrevHash : null,
        hmacVerified: false,
        code: 'TRUNCATED_OR_MALFORMED',
        reason: safeReason,
        failedAtLine: lineNum,
        failedAtSeq: expectedSeq,
      };
    }

    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return {
        valid: false,
        recordCount: idx,
        headHash: idx > 0 ? expectedPrevHash : null,
        hmacVerified: false,
        code: 'SCHEMA_INVALID',
        reason: `Audit record at line ${lineNum} must be a JSON object.`,
        failedAtLine: lineNum,
        failedAtSeq: expectedSeq,
      };
    }

    const rec = parsed as Record<string, unknown>;
    const keys = Object.keys(rec);
    if (
      keys.length !== EXPECTED_RECORD_KEYS.size ||
      keys.some((k) => !EXPECTED_RECORD_KEYS.has(k))
    ) {
      return {
        valid: false,
        recordCount: idx,
        headHash: idx > 0 ? expectedPrevHash : null,
        hmacVerified: false,
        code: 'SCHEMA_INVALID',
        reason: `Audit record at line ${lineNum} has missing or unrecognized schema fields.`,
        failedAtLine: lineNum,
        failedAtSeq: expectedSeq,
      };
    }

    const intTokens = extractTopLevelIntegerTokens(rawLine);
    if (
      rec.schemaVersion !== AUDIT_LEDGER_SCHEMA_VERSION ||
      intTokens.schemaVersionToken === undefined ||
      !STRICT_JSON_INT_TOKEN_RE.test(intTokens.schemaVersionToken)
    ) {
      return {
        valid: false,
        recordCount: idx,
        headHash: idx > 0 ? expectedPrevHash : null,
        hmacVerified: false,
        code: 'SCHEMA_INVALID',
        reason: `Unsupported schemaVersion at line ${lineNum} (expected ${AUDIT_LEDGER_SCHEMA_VERSION}).`,
        failedAtLine: lineNum,
        failedAtSeq: expectedSeq,
      };
    }

    const seq = rec.seq;
    if (
      typeof seq !== 'number' ||
      !Number.isSafeInteger(seq) ||
      seq < 1 ||
      intTokens.seqToken === undefined ||
      !STRICT_JSON_INT_TOKEN_RE.test(intTokens.seqToken)
    ) {
      return {
        valid: false,
        recordCount: idx,
        headHash: idx > 0 ? expectedPrevHash : null,
        hmacVerified: false,
        code: 'SCHEMA_INVALID',
        reason: `Invalid seq field at line ${lineNum} (expected positive integer).`,
        failedAtLine: lineNum,
        failedAtSeq: expectedSeq,
      };
    }

    if (seq !== expectedSeq) {
      return {
        valid: false,
        recordCount: idx,
        headHash: idx > 0 ? expectedPrevHash : null,
        hmacVerified: false,
        code: 'SEQ_MISMATCH',
        reason: `Sequence number mismatch at line ${lineNum} (expected ${expectedSeq}, got ${seq}).`,
        failedAtLine: lineNum,
        failedAtSeq: expectedSeq,
      };
    }

    const timestamp = rec.timestamp;
    const ruleId = rec.ruleId;
    const category = rec.category;
    const direction = rec.direction;
    const action = rec.action;
    const toolName = rec.toolName;
    const policyHash = rec.policyHash;
    const prevHash = rec.prevHash;
    const hash = rec.hash;
    const hmac = rec.hmac;

    if (
      typeof timestamp !== 'string' ||
      !ISO_8601_TIMESTAMP_RE.test(timestamp) ||
      typeof ruleId !== 'string' ||
      ruleId.length === 0 ||
      typeof category !== 'string' ||
      !VALID_CATEGORIES.has(category) ||
      typeof direction !== 'string' ||
      !VALID_DIRECTIONS.has(direction) ||
      typeof action !== 'string' ||
      !VALID_ACTIONS.has(action) ||
      (toolName !== null && (typeof toolName !== 'string' || toolName.length === 0)) ||
      (policyHash !== null &&
        (typeof policyHash !== 'string' || !HEX64_LOWER_RE.test(policyHash))) ||
      typeof prevHash !== 'string' ||
      !HEX64_LOWER_RE.test(prevHash) ||
      typeof hash !== 'string' ||
      !HEX64_LOWER_RE.test(hash) ||
      (hmac !== null && (typeof hmac !== 'string' || !HEX64_LOWER_RE.test(hmac)))
    ) {
      return {
        valid: false,
        recordCount: idx,
        headHash: idx > 0 ? expectedPrevHash : null,
        hmacVerified: false,
        code: 'SCHEMA_INVALID',
        reason: `Invalid field value types or hex format at line ${lineNum}.`,
        failedAtLine: lineNum,
        failedAtSeq: expectedSeq,
      };
    }

    if (prevHash !== expectedPrevHash) {
      return {
        valid: false,
        recordCount: idx,
        headHash: idx > 0 ? expectedPrevHash : null,
        hmacVerified: false,
        code: 'PREV_HASH_MISMATCH',
        reason: `Broken hash chain prevHash at line ${lineNum} (seq ${seq}).`,
        failedAtLine: lineNum,
        failedAtSeq: seq,
      };
    }

    const recomputedHash = computeAuditRecordHash({
      schemaVersion: AUDIT_LEDGER_SCHEMA_VERSION,
      seq,
      timestamp,
      ruleId,
      category: category as ViolationCategory,
      direction: direction as ViolationDirection,
      action: action as ViolationAction,
      toolName,
      policyHash,
      prevHash,
    });

    if (hash !== recomputedHash) {
      return {
        valid: false,
        recordCount: idx,
        headHash: idx > 0 ? expectedPrevHash : null,
        hmacVerified: false,
        code: 'HASH_MISMATCH',
        reason: `Record SHA-256 hash mismatch at line ${lineNum} (seq ${seq}).`,
        failedAtLine: lineNum,
        failedAtSeq: seq,
      };
    }

    const isRecordSigned = hmac !== null;
    if (sawSignedRecord === null) {
      sawSignedRecord = isRecordSigned;
    } else if (sawSignedRecord !== isRecordSigned) {
      return {
        valid: false,
        recordCount: idx,
        headHash: idx > 0 ? expectedPrevHash : null,
        hmacVerified: false,
        code: 'HMAC_INVALID',
        reason: `Inconsistent HMAC presence across ledger records at line ${lineNum} (seq ${seq}).`,
        failedAtLine: lineNum,
        failedAtSeq: seq,
      };
    }

    if (hmacKeyBuf !== null) {
      if (hmac === null) {
        return {
          valid: false,
          recordCount: idx,
          headHash: idx > 0 ? expectedPrevHash : null,
          hmacVerified: false,
          code: 'HMAC_INVALID',
          reason: `Missing HMAC signature at line ${lineNum} (seq ${seq}) when verification key was provided.`,
          failedAtLine: lineNum,
          failedAtSeq: seq,
        };
      }
      if (!verifyAuditRecordHmac(hash, hmac, hmacKeyBuf)) {
        return {
          valid: false,
          recordCount: idx,
          headHash: idx > 0 ? expectedPrevHash : null,
          hmacVerified: false,
          code: 'HMAC_INVALID',
          reason: `HMAC-SHA256 verification failed at line ${lineNum} (seq ${seq}).`,
          failedAtLine: lineNum,
          failedAtSeq: seq,
        };
      }
    } else if (hmac !== null && !allowUnverifiedHmac) {
      return {
        valid: false,
        recordCount: idx,
        headHash: idx > 0 ? expectedPrevHash : null,
        hmacVerified: false,
        code: 'HMAC_INVALID',
        reason: `Ledger record at line ${lineNum} (seq ${seq}) is HMAC-signed, but no HMAC verification key was provided.`,
        failedAtLine: lineNum,
        failedAtSeq: seq,
      };
    }

    expectedSeq = seq + 1;
    expectedPrevHash = hash;
  }

  if (!hasTrailingNewline) {
    const truncLine = completeLineCount + 1;
    return {
      valid: false,
      recordCount: completeLineCount,
      headHash: completeLineCount > 0 ? expectedPrevHash : null,
      hmacVerified: false,
      code: 'TRUNCATED_OR_MALFORMED',
      reason: `Audit ledger is truncated (missing trailing newline at line ${truncLine}).`,
      failedAtLine: truncLine,
      failedAtSeq: expectedSeq,
    };
  }

  return {
    valid: true,
    recordCount: completeLineCount,
    headHash: expectedPrevHash,
    hmacVerified: hmacKeyBuf !== null && completeLineCount > 0,
  };
}

/**
 * Verifies UTF-8 text of an audit JSONL ledger.
 */
export function verifyAuditLedgerText(
  content: string,
  options?: VerifyAuditLedgerOptions
): AuditVerifyResult {
  return verifyAuditLedgerBytes(Buffer.from(content, 'utf8'), options);
}

/**
 * Reads `<filePath>` from disk and verifies the tamper-evident hash chain and optional HMAC-SHA256.
 * Throws on IO/usage errors (e.g. missing file, directory, invalid HMAC key option);
 * returns `{ valid: false, ... }` on tampering, truncation, schema corruption, or HMAC failure.
 */
export function verifyAuditLedger(
  filePath: string,
  options?: VerifyAuditLedgerOptions
): AuditVerifyResult {
  if (typeof filePath !== 'string' || filePath.trim().length === 0 || filePath.includes('\0')) {
    throw new AuditLedgerError('Invalid audit ledger file path.', 'AUDIT_INVALID_PATH');
  }
  if (options?.hmacKey !== undefined) {
    normalizeHmacKeyBytes(options.hmacKey);
  }

  const noFollowFlag =
    typeof fsConstants.O_NOFOLLOW === 'number' ? fsConstants.O_NOFOLLOW : 0;
  let fd: number;
  try {
    fd = openSync(filePath, fsConstants.O_RDONLY | noFollowFlag);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'ELOOP' || code === 'EMLINK' || code === 'EFTYPE') {
      try {
        if (lstatSync(filePath).isSymbolicLink()) {
          throw new AuditLedgerError(
            `Refusing to open symbolic link "${filePath}" as audit ledger.`,
            'AUDIT_SYMLINK_REJECTED'
          );
        }
      } catch (inner) {
        if (inner instanceof AuditLedgerError) {
          throw inner;
        }
      }
    }
    throw err;
  }

  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      throw new AuditLedgerError(
        `Audit ledger path "${filePath}" is not a regular file.`,
        'AUDIT_NOT_REGULAR_FILE'
      );
    }

    const chunks: Buffer[] = [];
    const buf = Buffer.allocUnsafe(65536);
    while (true) {
      const n = readSync(fd, buf, 0, buf.length, null);
      if (n <= 0) {
        break;
      }
      chunks.push(Buffer.from(buf.subarray(0, n)));
    }
    return verifyAuditLedgerBytes(Buffer.concat(chunks), options);
  } finally {
    closeSync(fd);
  }
}

function writeAllSync(fd: number, buf: Buffer): void {
  let offset = 0;
  while (offset < buf.length) {
    const written = writeSync(fd, buf, offset, buf.length - offset);
    if (written <= 0) {
      throw new AuditLedgerError('Short write while appending audit ledger record.', 'AUDIT_IO_ERROR');
    }
    offset += written;
  }
}

function sleepSyncMs(ms: number): void {
  if (ms <= 0) {
    return;
  }
  try {
    Atomics.wait(SLEEP_SAB, 0, 0, ms);
  } catch {
    const end = Date.now() + ms;
    while (Date.now() < end) {
      // Fallback spin-wait if Atomics.wait is unavailable in environment
    }
  }
}

function isProcessAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) {
    return false;
  }
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'EPERM') {
      return true;
    }
    return false;
  }
}

function tryBreakStaleAuditLock(
  lockPath: string,
  expectedIno: number,
  expectedMtimeMs: number
): void {
  const noFollowFlag =
    typeof fsConstants.O_NOFOLLOW === 'number' ? fsConstants.O_NOFOLLOW : 0;
  const breakPath = `${lockPath}.break`;
  try {
    const existingBreak = lstatSync(breakPath);
    if (Date.now() - existingBreak.mtimeMs > AUDIT_LOCK_STALE_MS) {
      try {
        unlinkSync(breakPath);
      } catch {
        // Ignore racing cleanup
      }
    }
  } catch {
    // breakPath does not exist
  }

  let breakFd: number;
  try {
    breakFd = openSync(
      breakPath,
      fsConstants.O_CREAT | fsConstants.O_EXCL | fsConstants.O_WRONLY | noFollowFlag,
      0o600
    );
  } catch {
    return;
  }

  try {
    const currentStat = lstatSync(lockPath);
    if (
      !currentStat.isSymbolicLink() &&
      currentStat.ino === expectedIno &&
      Math.abs(currentStat.mtimeMs - expectedMtimeMs) < 1
    ) {
      unlinkSync(lockPath);
    }
  } catch {
    // Lock already released or rotated
  } finally {
    try {
      closeSync(breakFd);
    } catch {
      // Ignore close error
    }
    try {
      unlinkSync(breakPath);
    } catch {
      // Ignore unlink error
    }
  }
}

function tryInspectAndBreakStaleLock(lockPath: string): void {
  let st: ReturnType<typeof lstatSync>;
  try {
    st = lstatSync(lockPath);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'ENOENT') {
      return;
    }
    return;
  }

  if (st.isSymbolicLink()) {
    throw new AuditLedgerError(
      `Refusing to use symbolic link audit lockfile "${lockPath}".`,
      'AUDIT_SYMLINK_REJECTED'
    );
  }

  const ageMs = Date.now() - st.mtimeMs;
  if (ageMs <= AUDIT_LOCK_GRACE_MS) {
    return;
  }

  let isStale = ageMs >= AUDIT_LOCK_STALE_MS;
  if (!isStale && st.isFile() && st.size > 0 && st.size <= 4096) {
    const noFollowFlag =
      typeof fsConstants.O_NOFOLLOW === 'number' ? fsConstants.O_NOFOLLOW : 0;
    let rfd: number | null = null;
    try {
      rfd = openSync(lockPath, fsConstants.O_RDONLY | noFollowFlag);
      const buf = Buffer.allocUnsafe(st.size);
      const n = readSync(rfd, buf, 0, buf.length, 0);
      const rawMeta = buf.subarray(0, n).toString('utf8').trim();
      if (rawMeta) {
        const parsed = JSON.parse(rawMeta) as { pid?: unknown };
        if (
          typeof parsed.pid === 'number' &&
          Number.isInteger(parsed.pid) &&
          parsed.pid > 0 &&
          !isProcessAlive(parsed.pid)
        ) {
          isStale = true;
        }
      }
    } catch {
      // Ignore transient read/parse failure while holder finishes writing metadata
    } finally {
      if (rfd !== null) {
        try {
          closeSync(rfd);
        } catch {
          // Ignore close error
        }
      }
    }
  }

  if (isStale) {
    tryBreakStaleAuditLock(lockPath, st.ino, st.mtimeMs);
  }
}

function withAuditFileLock<T>(filePath: string, fn: () => T): T {
  const lockPath = `${filePath}.lock`;
  const noFollowFlag =
    typeof fsConstants.O_NOFOLLOW === 'number' ? fsConstants.O_NOFOLLOW : 0;
  const flags =
    fsConstants.O_CREAT |
    fsConstants.O_EXCL |
    fsConstants.O_WRONLY |
    noFollowFlag;
  const deadline = Date.now() + AUDIT_LOCK_TIMEOUT_MS;
  let attempt = 0;
  let lockFd: number | null = null;

  while (true) {
    try {
      lockFd = openSync(lockPath, flags, 0o600);
      break;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code !== 'EEXIST') {
        if (code === 'ELOOP' || code === 'EMLINK' || code === 'EFTYPE') {
          try {
            if (lstatSync(lockPath).isSymbolicLink()) {
              throw new AuditLedgerError(
                `Refusing to use symbolic link audit lockfile "${lockPath}".`,
                'AUDIT_SYMLINK_REJECTED'
              );
            }
          } catch (inner) {
            if (inner instanceof AuditLedgerError) {
              throw inner;
            }
          }
        }
        throw err;
      }

      tryInspectAndBreakStaleLock(lockPath);

      if (Date.now() >= deadline) {
        throw new AuditLedgerError(
          `Timed out waiting for exclusive audit ledger lock "${lockPath}".`,
          'AUDIT_LOCK_TIMEOUT'
        );
      }

      attempt++;
      const baseDelay = Math.min(10, 1 + Math.floor(attempt / 2));
      const jitter = process.pid % 3;
      sleepSyncMs(baseDelay + (attempt > 2 ? jitter : 0));
    }
  }

  try {
    const metaBytes = Buffer.from(
      `${JSON.stringify({ pid: process.pid, ts: Date.now() })}\n`,
      'utf8'
    );
    try {
      writeAllSync(lockFd, metaBytes);
    } finally {
      closeSync(lockFd);
      lockFd = null;
    }
    return fn();
  } finally {
    if (lockFd !== null) {
      try {
        closeSync(lockFd);
      } catch {
        // Ignore close error
      }
    }
    try {
      unlinkSync(lockPath);
    } catch {
      // Ignore unlink error if cleaned up
    }
  }
}

/**
 * Append-only, tamper-evident, zero-echo JSONL audit ledger sink with SHA-256 hash chaining,
 * optional HMAC-SHA256 record signing, and strict `0600` file permissions.
 */
export class AuditLedgerSink {
  public readonly filePath: string;
  public readonly policyHash: string | null;
  private readonly hmacKeyBuf: Buffer | null;
  private readonly fsyncEnabled: boolean;
  private fd: number | null = null;
  private seq = 0;
  private lastHash: string = AUDIT_GENESIS_PREV_HASH;
  private syncedSize = 0;
  private closed = false;

  constructor(options: AuditLedgerOptions) {
    if (
      !options ||
      typeof options.filePath !== 'string' ||
      options.filePath.trim().length === 0 ||
      options.filePath.includes('\0')
    ) {
      throw new AuditLedgerError(
        'AuditLedgerSink requires a valid non-empty filePath.',
        'AUDIT_INVALID_PATH'
      );
    }

    this.filePath = options.filePath;
    this.hmacKeyBuf = normalizeHmacKeyBytes(options.hmacKey);
    this.fsyncEnabled = options.fsync ?? false;

    if (options.policyHash !== undefined) {
      this.policyHash = normalizePolicyHash(options.policyHash);
    } else if (options.policy !== undefined) {
      this.policyHash = computeGuardPolicyHash(options.policy);
    } else {
      this.policyHash = null;
    }

    this.openAndInitialize();
  }

  private openAndInitialize(): void {
    withAuditFileLock(this.filePath, () => {
      try {
        const existingStat = lstatSync(this.filePath);
        if (existingStat.isSymbolicLink()) {
          throw new AuditLedgerError(
            `Refusing to open symbolic link "${this.filePath}" as audit ledger.`,
            'AUDIT_SYMLINK_REJECTED'
          );
        }
        if (!existingStat.isFile()) {
          throw new AuditLedgerError(
            `Audit ledger path "${this.filePath}" is not a regular file.`,
            'AUDIT_NOT_REGULAR_FILE'
          );
        }
      } catch (err) {
        if (err instanceof AuditLedgerError) {
          throw err;
        }
        const errnoCode = (err as NodeJS.ErrnoException)?.code;
        if (errnoCode !== 'ENOENT') {
          throw err;
        }
      }

      const noFollowFlag =
        typeof fsConstants.O_NOFOLLOW === 'number' ? fsConstants.O_NOFOLLOW : 0;
      const flags =
        fsConstants.O_CREAT |
        fsConstants.O_APPEND |
        fsConstants.O_RDWR |
        noFollowFlag;

      const fd = openSync(this.filePath, flags, 0o600);
      try {
        const openedStat = fstatSync(fd);
        if (!openedStat.isFile()) {
          throw new AuditLedgerError(
            `Audit ledger "${this.filePath}" is not a regular file.`,
            'AUDIT_NOT_REGULAR_FILE'
          );
        }
        try {
          fchmodSync(fd, 0o600);
        } catch {
          // Non-POSIX platforms where fchmodSync is unsupported still honor 0o600 open mode.
        }

        if (openedStat.size > 0) {
          const buf = Buffer.allocUnsafe(openedStat.size);
          let readOffset = 0;
          while (readOffset < openedStat.size) {
            const n = readSync(fd, buf, readOffset, openedStat.size - readOffset, readOffset);
            if (n <= 0) break;
            readOffset += n;
          }
          const verifyRes = verifyAuditLedgerBytes(buf.subarray(0, readOffset), {
            ...(this.hmacKeyBuf ? { hmacKey: this.hmacKeyBuf } : {}),
          });
          if (!verifyRes.valid) {
            throw new AuditLedgerError(
              `Existing audit ledger "${this.filePath}" failed integrity check (${verifyRes.code}): ${verifyRes.reason}`,
              'AUDIT_EXISTING_LEDGER_TAMPERED'
            );
          }
          this.seq = verifyRes.recordCount;
          this.lastHash = verifyRes.headHash ?? AUDIT_GENESIS_PREV_HASH;
          this.syncedSize = readOffset;
        }
        this.fd = fd;
      } catch (err) {
        try {
          closeSync(fd);
        } catch {
          // Ignore close error on failed init
        }
        throw err;
      }
    });
  }

  private syncExternalGrowth(fd: number): void {
    const st = fstatSync(fd);
    if (st.size < this.syncedSize) {
      throw new AuditLedgerError(
        'Audit ledger was externally truncated while open.',
        'AUDIT_EXTERNAL_TRUNCATION'
      );
    }
    if (st.size === this.syncedSize) {
      return;
    }
    const fullBuf = Buffer.allocUnsafe(st.size);
    let readOffset = 0;
    while (readOffset < st.size) {
      const n = readSync(fd, fullBuf, readOffset, st.size - readOffset, readOffset);
      if (n <= 0) break;
      readOffset += n;
    }
    const verifyRes = verifyAuditLedgerBytes(fullBuf.subarray(0, readOffset), {
      ...(this.hmacKeyBuf ? { hmacKey: this.hmacKeyBuf } : {}),
    });
    if (!verifyRes.valid) {
      throw new AuditLedgerError(
        `Audit ledger failed integrity check after external write (${verifyRes.code}): ${verifyRes.reason}`,
        'AUDIT_EXISTING_LEDGER_TAMPERED'
      );
    }
    this.seq = verifyRes.recordCount;
    this.lastHash = verifyRes.headHash ?? AUDIT_GENESIS_PREV_HASH;
    this.syncedSize = readOffset;
  }

  public get currentSeq(): number {
    return this.seq;
  }

  public get headHash(): string | null {
    return this.seq === 0 ? null : this.lastHash;
  }

  /**
   * Appends a zero-echo `ViolationEvent` / `AuditEventInput` to the JSONL ledger and returns the record.
   */
  public append(event: ViolationEvent | AuditEventInput): AuditLedgerRecord {
    if (this.closed || this.fd === null) {
      throw new AuditLedgerError('AuditLedgerSink is closed.', 'AUDIT_SINK_CLOSED');
    }

    const fd = this.fd;
    return withAuditFileLock(this.filePath, () => {
      if (this.closed || this.fd === null) {
        throw new AuditLedgerError('AuditLedgerSink is closed.', 'AUDIT_SINK_CLOSED');
      }

      this.syncExternalGrowth(fd);

      const nextSeq = this.seq + 1;
      const record = buildAuditLedgerRecord(
        nextSeq,
        this.lastHash,
        {
          ruleId: event.ruleId,
          category: event.category,
          direction: event.direction,
          action: event.action,
          timestamp: event.timestamp,
          toolName: event.toolName ?? null,
          policyHash:
            'policyHash' in event && event.policyHash !== undefined
              ? event.policyHash
              : this.policyHash,
        },
        {
          policyHash: this.policyHash,
          ...(this.hmacKeyBuf ? { hmacKey: this.hmacKeyBuf } : {}),
        }
      );

      const lineBytes = Buffer.from(`${serializeAuditLedgerRecord(record)}\n`, 'utf8');
      writeAllSync(fd, lineBytes);
      if (this.fsyncEnabled) {
        fsyncSync(fd);
      }

      this.seq = nextSeq;
      this.lastHash = record.hash;
      this.syncedSize += lineBytes.byteLength;

      return record;
    });
  }

  /** Alias for `append(event)`. */
  public recordViolation(event: ViolationEvent | AuditEventInput): AuditLedgerRecord {
    return this.append(event);
  }

  /**
   * Returns a `(event: ViolationEvent) => void` callback suitable for `GuardOptions.onViolation`.
   */
  public asViolationHandler(): (event: ViolationEvent) => void {
    return (event: ViolationEvent): void => {
      this.append(event);
    };
  }

  public close(): void {
    if (this.closed) {
      return;
    }
    this.closed = true;
    if (this.fd !== null) {
      const fdToClose = this.fd;
      this.fd = null;
      closeSync(fdToClose);
    }
  }
}

export function createAuditLedgerSink(options: AuditLedgerOptions): AuditLedgerSink {
  return new AuditLedgerSink(options);
}
