/**
 * Multi-bot `untrusted_origin` taint-propagation tagging with monotonic provenance
 * preservation, tamper-evident canonical SHA-256 digests, and fail-closed verification.
 *
 * Strictly zero runtime dependencies.
 */

import { createHash } from 'node:crypto';
import { encodeCanonicalJsonString } from './audit.js';
import { MCP_CORDON_BLOCKED_CODE } from './policy.js';
import { resolveRecoveryHint } from './recovery.js';
import {
  hasInvisibleCharacters,
  UNTRUSTED_ENVELOPE_HEADER,
  type UntrustedContentEnvelope,
  type UntrustedSourceKind,
} from './untrusted.js';

export const TAINT_SCHEMA_VERSION = 1 as const;
export const UNTRUSTED_ORIGIN_TAG = 'untrusted_origin' as const;

export const DEFAULT_MAX_TAINT_DEPTH = 32;
export const DEFAULT_MAX_TAINT_HOPS = 64;
export const DEFAULT_MAX_TAINT_ORIGINS = 64;
export const DEFAULT_MAX_TAINT_TAGS = 64;
export const DEFAULT_MAX_TAINT_FIELD_LENGTH = 512;
export const DEFAULT_MAX_TAG_LENGTH = 64;
export const DEFAULT_MAX_NONCE_LENGTH = 128;

export type TaintTrustTier = 'trusted' | 'internal' | 'untrusted';

export type TaintOriginKind = UntrustedSourceKind | 'agent' | 'system' | 'user';

export type TaintDenyCode =
  | 'TAINT_METADATA_MISSING'
  | 'TAINT_METADATA_INVALID'
  | 'TAINT_ORIGIN_DOWNGRADE_DENIED'
  | 'TAINT_TRUST_FORGERY_DENIED'
  | 'TAINT_DIGEST_MISMATCH'
  | 'TAINT_SPOOF_DETECTED'
  | 'TAINT_HOP_CHAIN_INVALID'
  | 'TAINT_LIMIT_EXCEEDED';

export interface TaintOriginRecord {
  readonly source: string;
  readonly channel: TaintOriginKind;
  readonly trustTier: TaintTrustTier;
  readonly retrievedAt: string;
  readonly nonce: string | null;
  readonly digest: string | null;
}

export interface TaintHop {
  readonly hop: number;
  readonly actor: string;
  readonly operation: string;
  readonly timestamp: string;
  readonly inputCount: number;
  readonly prevDigest: string | null;
}

export interface TaintMetadata {
  readonly schemaVersion: 1;
  readonly trustTier: TaintTrustTier;
  readonly untrustedOrigin: boolean;
  readonly tags: readonly string[];
  readonly origins: readonly TaintOriginRecord[];
  readonly hops: readonly TaintHop[];
  readonly payloadDigest: string | null;
  readonly digest: string;
}

export interface TaintedPayload<T = unknown> {
  readonly payload: T;
  readonly taint: TaintMetadata;
}

export interface TaintLimits {
  maxDepth?: number;
  maxHops?: number;
  maxOrigins?: number;
  maxTags?: number;
  maxFieldLength?: number;
  maxTagLength?: number;
  maxNonceLength?: number;
}

export interface TagUntrustedOriginOptions extends TaintLimits {
  source: string;
  channel: TaintOriginKind;
  actor?: string;
  operation?: string;
  tags?: readonly string[];
  retrievedAt?: string;
  nonce?: string | null;
  originDigest?: string | null;
  bindPayloadDigest?: boolean;
}

export interface TagUntrustedEnvelopeOptions extends TaintLimits {
  actor?: string;
  operation?: string;
  tags?: readonly string[];
  nonce?: string | null;
  bindPayloadDigest?: boolean;
}

export interface TagTrustedPayloadOptions extends TaintLimits {
  source: string;
  channel?: 'system' | 'user' | 'agent';
  actor?: string;
  operation?: string;
  tags?: readonly string[];
  retrievedAt?: string;
  nonce?: string | null;
  trustTier?: 'trusted' | 'internal';
  bindPayloadDigest?: boolean;
}

export interface MergeTaintOptions extends TaintLimits {
  actor: string;
  operation?: string;
  timestamp?: string;
  extraTags?: readonly string[];
  payloadDigest?: string | null;
}

export interface PropagateTaintOptions extends TaintLimits {
  actor: string;
  operation?: string;
  timestamp?: string;
  extraTags?: readonly string[];
  bindPayloadDigest?: boolean;
  /** Scan `nextPayload` for nested tainted objects or untrusted envelope markers and merge monotonically. Defaults to `true`. */
  scanPayload?: boolean;
}

export interface HandoffTaintedPayloadOptions extends TaintLimits {
  actor: string;
  operation?: string;
  timestamp?: string;
  extraTags?: readonly string[];
  /** Re-bind payload digest on handoff (defaults to true when source already had a payloadDigest). */
  bindPayloadDigest?: boolean;
  /** Reject untrusted payloads at privileged handoff boundaries. Defaults to `true`. */
  allowUntrusted?: boolean;
  /** Require `payloadDigest` to be present and verified. Defaults to `false`. */
  requirePayloadDigest?: boolean;
}

export interface VerifyTaintOptions extends TaintLimits {
  /** Optional payload value checked against `payloadDigest` and inspected for embedded trust forgery. */
  payload?: unknown;
  /** Optional previous taint metadata to enforce monotonic transition (no downgrade, dropped tags/origins/hops, or replay). */
  previous?: TaintMetadata;
  /** Require `payloadDigest` to be present on verified metadata. Defaults to `false`. */
  requirePayloadDigest?: boolean;
  /** Reject payloads lacking `untrusted_origin` taint (for untrusted-only sinks/tests). Defaults to `false`. */
  requireUntrustedOrigin?: boolean;
  /** Set `false` at privileged trusted-only boundaries to fail closed on untrusted payloads. Defaults to `true`. */
  allowUntrusted?: boolean;
  /** Explicitly required taint tags that must all be present. */
  requiredTags?: readonly string[];
}

export interface TaintVerificationResult {
  readonly valid: boolean;
  readonly code?: TaintDenyCode;
  readonly reason?: string;
  readonly trustTier?: TaintTrustTier;
  readonly untrustedOrigin?: boolean;
  readonly recoveryHint?: string;
}

export interface NestedTaintScanResult {
  readonly foundUntrustedEnvelope: boolean;
  readonly taintedNodes: readonly TaintMetadata[];
  readonly maxTrustTier: TaintTrustTier | null;
  readonly invalidNodeReason?: string;
  readonly invalidNodeCode?: TaintDenyCode;
  readonly limitExceeded?: boolean;
}

export class TaintVerificationError extends Error {
  public readonly valid = false as const;
  public readonly code: TaintDenyCode;
  public readonly rpcCode: number = MCP_CORDON_BLOCKED_CODE;
  public readonly reason: string;
  public readonly recoveryHint: string;
  public readonly result: TaintVerificationResult;

  constructor(result: TaintVerificationResult) {
    const code: TaintDenyCode = result.code ?? 'TAINT_METADATA_INVALID';
    const reason = result.reason ?? 'Blocked by fail-closed taint verification';
    const recoveryHint =
      result.recoveryHint ??
      resolveRecoveryHint({ category: 'taint', reason: code, ruleId: code });
    super(`Blocked by mcp-cordon taint verification (${code}): ${reason}`);
    this.name = 'TaintVerificationError';
    this.code = code;
    this.reason = reason;
    this.recoveryHint = recoveryHint;
    this.result = {
      ...result,
      valid: false,
      code,
      reason,
      recoveryHint,
    };
  }
}

const HEX64_LOWER_RE = /^[0-9a-f]{64}$/;
const ISO_8601_TIMESTAMP_RE =
  /^(\d{4})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])T([01]\d|2[0-3]):([0-5]\d):([0-5]\d|60)(?:\.(\d{1,9}))?(Z|([+-])([01]\d|2[0-3]):([0-5]\d))$/;
const VALID_TAINT_TAG_RE = /^[a-z][a-z0-9_.:-]{0,63}$/;
const ENVELOPE_HEADER_PREFIX = '[UNTRUSTED EXTERNAL DATA';
const UNTRUSTED_DATA_TOKEN = 'untrusted_data';

const VALID_TRUST_TIERS = new Set<string>(['trusted', 'internal', 'untrusted']);
const VALID_ORIGIN_KINDS = new Set<string>([
  'web',
  'pdf',
  'code',
  'ocr',
  'email',
  'mcp_tool',
  'file',
  'api',
  'database',
  'agent',
  'system',
  'user',
  'other',
]);

const EXPECTED_TAINT_KEYS = new Set<string>([
  'schemaVersion',
  'trustTier',
  'untrustedOrigin',
  'tags',
  'origins',
  'hops',
  'payloadDigest',
  'digest',
]);

const EXPECTED_ORIGIN_KEYS = new Set<string>([
  'source',
  'channel',
  'trustTier',
  'retrievedAt',
  'nonce',
  'digest',
]);

const EXPECTED_HOP_KEYS = new Set<string>([
  'hop',
  'actor',
  'operation',
  'timestamp',
  'inputCount',
  'prevDigest',
]);

const EXPECTED_WRAPPER_KEYS = new Set<string>(['payload', 'taint']);

interface ResolvedLimits {
  maxDepth: number;
  maxHops: number;
  maxOrigins: number;
  maxTags: number;
  maxFieldLength: number;
  maxTagLength: number;
  maxNonceLength: number;
}

function hasOwn(obj: object, key: string): boolean {
  return Object.hasOwn(obj, key);
}

function fail(
  code: TaintDenyCode,
  reason: string,
  extra?: { trustTier?: TaintTrustTier; untrustedOrigin?: boolean }
): TaintVerificationResult {
  return {
    valid: false,
    code,
    reason,
    ...(extra?.trustTier !== undefined ? { trustTier: extra.trustTier } : {}),
    ...(extra?.untrustedOrigin !== undefined
      ? { untrustedOrigin: extra.untrustedOrigin }
      : {}),
    recoveryHint: resolveRecoveryHint({ category: 'taint', reason: code, ruleId: code }),
  };
}

function resolveLimits(
  limits?: TaintLimits
): { ok: true; value: ResolvedLimits } | { ok: false; result: TaintVerificationResult } {
  const entries: [keyof ResolvedLimits, unknown][] = [
    ['maxDepth', limits?.maxDepth ?? DEFAULT_MAX_TAINT_DEPTH],
    ['maxHops', limits?.maxHops ?? DEFAULT_MAX_TAINT_HOPS],
    ['maxOrigins', limits?.maxOrigins ?? DEFAULT_MAX_TAINT_ORIGINS],
    ['maxTags', limits?.maxTags ?? DEFAULT_MAX_TAINT_TAGS],
    ['maxFieldLength', limits?.maxFieldLength ?? DEFAULT_MAX_TAINT_FIELD_LENGTH],
    ['maxTagLength', limits?.maxTagLength ?? DEFAULT_MAX_TAG_LENGTH],
    ['maxNonceLength', limits?.maxNonceLength ?? DEFAULT_MAX_NONCE_LENGTH],
  ];
  const out = {} as ResolvedLimits;
  for (const [name, raw] of entries) {
    if (typeof raw !== 'number' || !Number.isSafeInteger(raw) || raw < 1) {
      return {
        ok: false,
        result: fail(
          'TAINT_METADATA_INVALID',
          `limit "${name}" must be a finite positive integer`
        ),
      };
    }
    out[name] = raw;
  }
  return { ok: true, value: out };
}

function resolveLimitsOrThrow(limits?: TaintLimits): ResolvedLimits {
  const resolved = resolveLimits(limits);
  if (!resolved.ok) {
    throw new TaintVerificationError(resolved.result);
  }
  return resolved.value;
}

function compareCodePoints(a: string, b: string): number {
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    const cpA = a.codePointAt(i)!;
    const cpB = b.codePointAt(j)!;
    if (cpA !== cpB) {
      return cpA < cpB ? -1 : 1;
    }
    i += cpA > 0xffff ? 2 : 1;
    j += cpB > 0xffff ? 2 : 1;
  }
  return a.length - b.length;
}

function trustRank(tier: TaintTrustTier): number {
  switch (tier) {
    case 'trusted':
      return 0;
    case 'internal':
      return 1;
    case 'untrusted':
      return 2;
  }
}

function maxTrustTier(a: TaintTrustTier, b: TaintTrustTier): TaintTrustTier {
  return trustRank(a) >= trustRank(b) ? a : b;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function isBidiOrInvisibleOrVariationCodePoint(cp: number): boolean {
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

function isControlOrSeparatorCodePoint(cp: number): boolean {
  return (
    cp < 0x20 ||
    (cp >= 0x7f && cp <= 0x9f) ||
    cp === 0x2028 ||
    cp === 0x2029
  );
}

function isNonWhitespaceStripCodePoint(cp: number): boolean {
  if (isBidiOrInvisibleOrVariationCodePoint(cp)) {
    return true;
  }
  if (cp === 0x09 || cp === 0x0a || cp === 0x0d) {
    return false;
  }
  return isControlOrSeparatorCodePoint(cp);
}

function stripSmuggledCharsForMarkerScan(input: string): string {
  let out = '';
  let changed = false;
  for (let i = 0; i < input.length; ) {
    const cp = input.codePointAt(i)!;
    const step = cp > 0xffff ? 2 : 1;
    if (isNonWhitespaceStripCodePoint(cp)) {
      changed = true;
    } else if (changed) {
      out += input.slice(i, i + step);
    }
    i += step;
  }
  if (!changed) {
    return input;
  }
  // Rebuild from start if we delayed buffering before the first stripped char.
  out = '';
  for (let i = 0; i < input.length; ) {
    const cp = input.codePointAt(i)!;
    const step = cp > 0xffff ? 2 : 1;
    if (!isNonWhitespaceStripCodePoint(cp)) {
      out += input.slice(i, i + step);
    }
    i += step;
  }
  return out;
}

function hasSpoofCharacters(value: string): boolean {
  if (hasInvisibleCharacters(value)) {
    return true;
  }
  for (let i = 0; i < value.length; ) {
    const cp = value.codePointAt(i)!;
    const step = cp > 0xffff ? 2 : 1;
    if (
      isControlOrSeparatorCodePoint(cp) ||
      isBidiOrInvisibleOrVariationCodePoint(cp)
    ) {
      return true;
    }
    i += step;
  }
  if (value.includes('<') || value.includes('>')) {
    return true;
  }
  if (value.includes(UNTRUSTED_ENVELOPE_HEADER)) {
    return true;
  }
  const stripped = stripSmuggledCharsForMarkerScan(value);
  if (stripped.toUpperCase().includes(ENVELOPE_HEADER_PREFIX)) {
    return true;
  }
  return false;
}

function isWhitespaceCharCode(code: number): boolean {
  return (
    code === 0x20 ||
    code === 0x09 ||
    code === 0x0a ||
    code === 0x0d ||
    code === 0x0b ||
    code === 0x0c ||
    code === 0x00a0 ||
    code === 0x1680 ||
    (code >= 0x2000 && code <= 0x200a) ||
    code === 0x2028 ||
    code === 0x2029 ||
    code === 0x202f ||
    code === 0x205f ||
    code === 0x3000 ||
    code === 0xfeff
  );
}

/**
 * Strictly O(N) linear-time scanner for `<untrusted_data` / `</untrusted_data` tags.
 * Completely avoids regex backtracking on adversarial inputs like `"<" + " ".repeat(N) + "x"`.
 */
function hasUntrustedDataTagLinear(text: string): boolean {
  const len = text.length;
  let pos = text.indexOf('<');
  while (pos !== -1) {
    let i = pos + 1;
    while (i < len && isWhitespaceCharCode(text.charCodeAt(i))) {
      i++;
    }
    if (i < len && text.charCodeAt(i) === 0x2f /* '/' */) {
      i++;
      while (i < len && isWhitespaceCharCode(text.charCodeAt(i))) {
        i++;
      }
    }
    if (i + UNTRUSTED_DATA_TOKEN.length <= len) {
      const candidate = text.slice(i, i + UNTRUSTED_DATA_TOKEN.length).toLowerCase();
      if (candidate === UNTRUSTED_DATA_TOKEN) {
        const afterIdx = i + UNTRUSTED_DATA_TOKEN.length;
        if (afterIdx === len) {
          return true;
        }
        const nextCode = text.charCodeAt(afterIdx);
        if (
          isWhitespaceCharCode(nextCode) ||
          nextCode === 0x2f /* '/' */ ||
          nextCode === 0x3e /* '>' */ ||
          nextCode < 0x20 ||
          nextCode === 0x7f
        ) {
          return true;
        }
      }
    }
    pos = text.indexOf('<', pos + 1);
  }
  return false;
}

function hasUntrustedEnvelopeMarker(text: string): boolean {
  if (!text) {
    return false;
  }
  if (
    text.includes(UNTRUSTED_ENVELOPE_HEADER) ||
    text.toUpperCase().includes(ENVELOPE_HEADER_PREFIX)
  ) {
    return true;
  }
  if (text.includes('<') && hasUntrustedDataTagLinear(text)) {
    return true;
  }
  const stripped = stripSmuggledCharsForMarkerScan(text);
  if (stripped !== text) {
    if (
      stripped.includes(UNTRUSTED_ENVELOPE_HEADER) ||
      stripped.toUpperCase().includes(ENVELOPE_HEADER_PREFIX)
    ) {
      return true;
    }
    if (stripped.includes('<') && hasUntrustedDataTagLinear(stripped)) {
      return true;
    }
  }
  return false;
}

function validateProvenanceString(
  raw: unknown,
  fieldName: string,
  maxLength: number
): { ok: true; value: string } | { ok: false; result: TaintVerificationResult } {
  if (typeof raw !== 'string') {
    return {
      ok: false,
      result: fail('TAINT_METADATA_INVALID', `${fieldName} must be a string`),
    };
  }
  if (raw.length === 0 || raw.trim().length === 0) {
    return {
      ok: false,
      result: fail('TAINT_METADATA_INVALID', `${fieldName} must be a non-empty string`),
    };
  }
  if (raw.length > maxLength) {
    return {
      ok: false,
      result: fail(
        'TAINT_LIMIT_EXCEEDED',
        `${fieldName} exceeds maximum length of ${maxLength}`
      ),
    };
  }
  if (hasSpoofCharacters(raw)) {
    return {
      ok: false,
      result: fail(
        'TAINT_SPOOF_DETECTED',
        `${fieldName} contains disallowed control, invisible, or delimiter characters`
      ),
    };
  }
  if (raw.trim() !== raw) {
    return {
      ok: false,
      result: fail(
        'TAINT_SPOOF_DETECTED',
        `${fieldName} must not contain leading or trailing whitespace`
      ),
    };
  }
  return { ok: true, value: raw };
}

function validateOptionalNonce(
  raw: unknown,
  maxLength: number
): { ok: true; value: string | null } | { ok: false; result: TaintVerificationResult } {
  if (raw === undefined || raw === null) {
    return { ok: true, value: null };
  }
  return validateProvenanceString(raw, 'nonce', maxLength);
}

function validateOptionalHexDigest(
  raw: unknown,
  fieldName: string
): { ok: true; value: string | null } | { ok: false; result: TaintVerificationResult } {
  if (raw === undefined || raw === null) {
    return { ok: true, value: null };
  }
  if (typeof raw !== 'string' || !HEX64_LOWER_RE.test(raw)) {
    return {
      ok: false,
      result: fail(
        'TAINT_METADATA_INVALID',
        `${fieldName} must be a 64-character lowercase hex SHA-256 string or null`
      ),
    };
  }
  return { ok: true, value: raw };
}

function isLeapYear(year: number): boolean {
  return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
}

function daysInMonth(year: number, month: number): number {
  switch (month) {
    case 2:
      return isLeapYear(year) ? 29 : 28;
    case 4:
    case 6:
    case 9:
    case 11:
      return 30;
    default:
      return 31;
  }
}

function parseIsoTimestampToUtcNanos(raw: string): bigint | null {
  const m = ISO_8601_TIMESTAMP_RE.exec(raw);
  if (!m) {
    return null;
  }
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  const fracStr = (m[7] ?? '').padEnd(9, '0');
  const fracNanos = BigInt(fracStr);

  if (day < 1 || day > daysInMonth(year, month)) {
    return null;
  }

  let offsetSeconds = 0;
  if (m[8] !== 'Z') {
    const sign = m[9] === '-' ? -1 : 1;
    const offH = Number(m[10]);
    const offM = Number(m[11]);
    offsetSeconds = sign * (offH * 3600 + offM * 60);
  }

  // Convert date/time (handling leap second :60 safely) to UTC epoch nanoseconds.
  const baseSecond = second === 60 ? 59 : second;
  const leapBonus = second === 60 ? 1_000_000_000n : 0n;
  const utcMs = Date.UTC(year, month - 1, day, hour, minute, baseSecond, 0);
  const utcSeconds = BigInt(Math.floor(utcMs / 1000)) - BigInt(offsetSeconds);
  return utcSeconds * 1_000_000_000n + fracNanos + leapBonus;
}

function validateTimestamp(
  raw: unknown,
  fieldName: string
): { ok: true; value: string } | { ok: false; result: TaintVerificationResult } {
  if (typeof raw !== 'string' || parseIsoTimestampToUtcNanos(raw) === null) {
    return {
      ok: false,
      result: fail(
        'TAINT_METADATA_INVALID',
        `${fieldName} must be a valid ISO-8601 timestamp`
      ),
    };
  }
  return { ok: true, value: raw };
}

function validateTag(
  raw: unknown,
  maxTagLength: number
): { ok: true; value: string } | { ok: false; result: TaintVerificationResult } {
  if (typeof raw !== 'string') {
    return {
      ok: false,
      result: fail('TAINT_METADATA_INVALID', 'taint tag must be a string'),
    };
  }
  if (raw.length === 0) {
    return {
      ok: false,
      result: fail('TAINT_METADATA_INVALID', 'taint tag must be non-empty'),
    };
  }
  if (raw.length > maxTagLength) {
    return {
      ok: false,
      result: fail(
        'TAINT_LIMIT_EXCEEDED',
        `taint tag exceeds maximum length of ${maxTagLength}`
      ),
    };
  }
  if (hasSpoofCharacters(raw)) {
    return {
      ok: false,
      result: fail(
        'TAINT_SPOOF_DETECTED',
        'taint tag contains disallowed control, invisible, or delimiter characters'
      ),
    };
  }
  if (!VALID_TAINT_TAG_RE.test(raw)) {
    return {
      ok: false,
      result: fail(
        'TAINT_METADATA_INVALID',
        `taint tag "${raw}" must match /^[a-z][a-z0-9_.:-]{0,63}$/`
      ),
    };
  }
  return { ok: true, value: raw };
}

function normalizeTags(
  rawTags: readonly string[] | undefined,
  trustTier: TaintTrustTier,
  limits: ResolvedLimits
): string[] {
  const seen = new Set<string>();
  if (rawTags !== undefined) {
    if (!Array.isArray(rawTags)) {
      throw new TaintVerificationError(
        fail('TAINT_METADATA_INVALID', 'tags must be an array of strings')
      );
    }
    for (const rawTag of rawTags) {
      const checked = validateTag(rawTag, limits.maxTagLength);
      if (!checked.ok) {
        throw new TaintVerificationError(checked.result);
      }
      seen.add(checked.value);
    }
  }
  if (trustTier === 'untrusted') {
    seen.add(UNTRUSTED_ORIGIN_TAG);
  }
  if (seen.has(UNTRUSTED_ORIGIN_TAG) && trustTier !== 'untrusted') {
    throw new TaintVerificationError(
      fail(
        'TAINT_TRUST_FORGERY_DENIED',
        `Cannot apply "${UNTRUSTED_ORIGIN_TAG}" tag to non-untrusted tier "${trustTier}"`
      )
    );
  }
  const sorted = Array.from(seen).sort(compareCodePoints);
  if (sorted.length > limits.maxTags) {
    throw new TaintVerificationError(
      fail(
        'TAINT_LIMIT_EXCEEDED',
        `taint tag count ${sorted.length} exceeds limit of ${limits.maxTags}`
      )
    );
  }
  return sorted;
}

function serializeCanonicalJsonValue(
  value: unknown,
  depth: number,
  maxDepth: number,
  seen: WeakSet<object>
): string {
  if (depth > maxDepth) {
    throw new TaintVerificationError(
      fail(
        'TAINT_LIMIT_EXCEEDED',
        `payload nesting depth exceeds limit of ${maxDepth}`
      )
    );
  }
  if (value === null || value === undefined) {
    return 'null';
  }
  if (typeof value === 'boolean') {
    return value ? 'true' : 'false';
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new TaintVerificationError(
        fail('TAINT_METADATA_INVALID', 'payload contains non-finite number')
      );
    }
    return Object.is(value, -0) ? '0' : String(value);
  }
  if (typeof value === 'string') {
    return encodeCanonicalJsonString(value);
  }
  if (typeof value === 'bigint') {
    return String(value);
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) {
      throw new TaintVerificationError(
        fail('TAINT_LIMIT_EXCEEDED', 'payload contains circular reference')
      );
    }
    seen.add(value);
    const items = value.map((item) =>
      serializeCanonicalJsonValue(item, depth + 1, maxDepth, seen)
    );
    seen.delete(value);
    return `[${items.join(',')}]`;
  }
  if (isPlainRecord(value)) {
    if (seen.has(value)) {
      throw new TaintVerificationError(
        fail('TAINT_LIMIT_EXCEEDED', 'payload contains circular reference')
      );
    }
    seen.add(value);
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined && typeof value[k] !== 'function')
      .sort(compareCodePoints);
    const entries = keys.map(
      (k) =>
        `${encodeCanonicalJsonString(k)}:${serializeCanonicalJsonValue(
          value[k],
          depth + 1,
          maxDepth,
          seen
        )}`
    );
    seen.delete(value);
    return `{${entries.join(',')}}`;
  }
  throw new TaintVerificationError(
    fail(
      'TAINT_METADATA_INVALID',
      `unsupported non-plain payload type: ${
        typeof value === 'object' ? Object.prototype.toString.call(value) : typeof value
      }`
    )
  );
}

/**
 * Computes a deterministic 64-hex lowercase SHA-256 digest over a JSON-serializable payload.
 * Fails closed on circular references, non-finite floats, non-plain containers, or depth overflow.
 */
export function computePayloadDigest(
  payload: unknown,
  limits?: Pick<TaintLimits, 'maxDepth'>
): string {
  const resolved = resolveLimitsOrThrow(limits);
  const canonical = serializeCanonicalJsonValue(
    payload,
    0,
    resolved.maxDepth,
    new WeakSet<object>()
  );
  return createHash('sha256').update(canonical, 'utf8').digest('hex');
}

function serializeOriginCanonical(origin: TaintOriginRecord): string {
  const digestJson =
    origin.digest === null ? 'null' : encodeCanonicalJsonString(origin.digest);
  const nonceJson =
    origin.nonce === null ? 'null' : encodeCanonicalJsonString(origin.nonce);
  return (
    '{' +
    `"channel":${encodeCanonicalJsonString(origin.channel)},` +
    `"digest":${digestJson},` +
    `"nonce":${nonceJson},` +
    `"retrievedAt":${encodeCanonicalJsonString(origin.retrievedAt)},` +
    `"source":${encodeCanonicalJsonString(origin.source)},` +
    `"trustTier":${encodeCanonicalJsonString(origin.trustTier)}` +
    '}'
  );
}

function serializeHopCanonical(hop: TaintHop): string {
  const prevJson =
    hop.prevDigest === null ? 'null' : encodeCanonicalJsonString(hop.prevDigest);
  return (
    '{' +
    `"actor":${encodeCanonicalJsonString(hop.actor)},` +
    `"hop":${hop.hop},` +
    `"inputCount":${hop.inputCount},` +
    `"operation":${encodeCanonicalJsonString(hop.operation)},` +
    `"prevDigest":${prevJson},` +
    `"timestamp":${encodeCanonicalJsonString(hop.timestamp)}` +
    '}'
  );
}

function hopIdentityKey(hop: TaintHop): string {
  const prevJson =
    hop.prevDigest === null ? 'null' : encodeCanonicalJsonString(hop.prevDigest);
  return (
    `${encodeCanonicalJsonString(hop.timestamp)}|` +
    `${encodeCanonicalJsonString(hop.actor)}|` +
    `${encodeCanonicalJsonString(hop.operation)}|` +
    `${hop.inputCount}|${prevJson}`
  );
}

/**
 * Serializes `TaintMetadata` (excluding `digest`) into canonical sorted-key JSON and
 * returns its lowercase 64-hex SHA-256 digest. Bit-for-bit identical in TypeScript and Python.
 */
export function computeTaintDigest(metadata: Omit<TaintMetadata, 'digest'>): string {
  const tagsJson = `[${metadata.tags.map(encodeCanonicalJsonString).join(',')}]`;
  const originsJson = `[${metadata.origins.map(serializeOriginCanonical).join(',')}]`;
  const hopsJson = `[${metadata.hops.map(serializeHopCanonical).join(',')}]`;
  const payloadDigestJson =
    metadata.payloadDigest === null
      ? 'null'
      : encodeCanonicalJsonString(metadata.payloadDigest);

  const canonical =
    '{' +
    `"hops":${hopsJson},` +
    `"origins":${originsJson},` +
    `"payloadDigest":${payloadDigestJson},` +
    `"schemaVersion":${metadata.schemaVersion},` +
    `"tags":${tagsJson},` +
    `"trustTier":${encodeCanonicalJsonString(metadata.trustTier)},` +
    `"untrustedOrigin":${metadata.untrustedOrigin ? 'true' : 'false'}` +
    '}';

  return createHash('sha256').update(canonical, 'utf8').digest('hex');
}

function buildFinalMetadata(base: Omit<TaintMetadata, 'digest'>): TaintMetadata {
  return {
    schemaVersion: base.schemaVersion,
    trustTier: base.trustTier,
    untrustedOrigin: base.untrustedOrigin,
    tags: base.tags,
    origins: base.origins,
    hops: base.hops,
    payloadDigest: base.payloadDigest,
    digest: computeTaintDigest(base),
  };
}

function deduplicateAndSortOrigins(
  origins: readonly TaintOriginRecord[],
  maxOrigins: number
): TaintOriginRecord[] {
  const map = new Map<string, TaintOriginRecord>();
  for (const origin of origins) {
    const key = serializeOriginCanonical(origin);
    if (!map.has(key)) {
      map.set(key, { ...origin });
    }
  }
  const sorted = Array.from(map.entries())
    .sort(([a], [b]) => compareCodePoints(a, b))
    .map(([, val]) => val);
  if (sorted.length > maxOrigins) {
    throw new TaintVerificationError(
      fail(
        'TAINT_LIMIT_EXCEEDED',
        `origin provenance count ${sorted.length} exceeds limit of ${maxOrigins}`
      )
    );
  }
  return sorted;
}

function isExactTaintMetadataShape(value: Record<string, unknown>): boolean {
  return (
    hasOwn(value, 'schemaVersion') &&
    hasOwn(value, 'trustTier') &&
    hasOwn(value, 'untrustedOrigin') &&
    hasOwn(value, 'tags') &&
    hasOwn(value, 'origins') &&
    hasOwn(value, 'hops') &&
    hasOwn(value, 'digest')
  );
}

function hasUntrustedTaintHint(value: Record<string, unknown>): boolean {
  const uo = hasOwn(value, 'untrustedOrigin')
    ? value.untrustedOrigin
    : hasOwn(value, 'untrusted_origin')
      ? value.untrusted_origin
      : undefined;
  if (uo === true) {
    return true;
  }
  if (typeof uo === 'string' && uo.trim().toLowerCase() === 'true') {
    return true;
  }

  for (const key of ['trustTier', 'trust_tier', 'trust'] as const) {
    if (hasOwn(value, key)) {
      const val = value[key];
      if (typeof val === 'string' && val.trim().toLowerCase() === 'untrusted') {
        return true;
      }
    }
  }

  if (hasOwn(value, 'tags') && Array.isArray(value.tags)) {
    for (const tag of value.tags) {
      if (typeof tag === 'string' && tag.trim().toLowerCase() === UNTRUSTED_ORIGIN_TAG) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Recursively scans a payload value (bounded depth, cycle-safe) for nested tainted objects,
 * object keys, non-plain container smuggling, or untrusted envelope markers.
 */
export function scanNestedTaint(
  value: unknown,
  limits?: Pick<TaintLimits, 'maxDepth'> & TaintLimits
): NestedTaintScanResult {
  const resolvedRes = resolveLimits(limits);
  if (!resolvedRes.ok) {
    return {
      foundUntrustedEnvelope: false,
      taintedNodes: [],
      maxTrustTier: null,
      invalidNodeReason: resolvedRes.result.reason,
      invalidNodeCode: resolvedRes.result.code,
      limitExceeded: true,
    };
  }
  const resolved = resolvedRes.value;
  const taintedNodes: TaintMetadata[] = [];
  const seenDigest = new Set<string>();
  const visiting = new WeakSet<object>();
  let foundUntrustedEnvelope = false;
  let maxTier: TaintTrustTier | null = null;
  let invalidNodeReason: string | undefined;
  let invalidNodeCode: TaintDenyCode | undefined;
  let limitExceeded = false;

  const setInvalid = (
    code: TaintDenyCode,
    reason: string,
    isLimit = false
  ): void => {
    if (!invalidNodeReason) {
      invalidNodeCode = code;
      invalidNodeReason = reason;
    }
    if (isLimit) {
      limitExceeded = true;
    }
  };

  const recordVerifiedMeta = (verified: TaintMetadata): void => {
    if (!seenDigest.has(verified.digest)) {
      seenDigest.add(verified.digest);
      taintedNodes.push(verified);
    }
    maxTier = maxTier
      ? maxTrustTier(maxTier, verified.trustTier)
      : verified.trustTier;
  };

  const visit = (
    node: unknown,
    depth: number
  ): { found: boolean; maxTier: TaintTrustTier | null } => {
    if (limitExceeded || invalidNodeReason) {
      return { found: false, maxTier: null };
    }
    if (depth > resolved.maxDepth) {
      setInvalid(
        'TAINT_LIMIT_EXCEEDED',
        `payload nesting depth exceeds limit of ${resolved.maxDepth}`,
        true
      );
      return { found: false, maxTier: null };
    }
    if (typeof node === 'string') {
      if (hasUntrustedEnvelopeMarker(node)) {
        return { found: true, maxTier: 'untrusted' };
      }
      return { found: false, maxTier: null };
    }
    if (
      node === null ||
      node === undefined ||
      typeof node === 'boolean' ||
      typeof node === 'number' ||
      typeof node === 'bigint'
    ) {
      return { found: false, maxTier: null };
    }
    if (typeof node !== 'object') {
      setInvalid(
        'TAINT_METADATA_INVALID',
        `unsupported payload type "${typeof node}"`
      );
      return { found: false, maxTier: null };
    }
    if (visiting.has(node)) {
      setInvalid(
        'TAINT_LIMIT_EXCEEDED',
        'payload contains circular reference',
        true
      );
      return { found: false, maxTier: null };
    }

    let localFound = false;
    let localMaxTier: TaintTrustTier | null = null;
    const mergeLocal = (found: boolean, tier: TaintTrustTier | null): void => {
      if (found) {
        localFound = true;
      }
      if (tier !== null) {
        localMaxTier = localMaxTier ? maxTrustTier(localMaxTier, tier) : tier;
      }
    };

    if (Array.isArray(node)) {
      visiting.add(node);
      for (const item of node) {
        const sub = visit(item, depth + 1);
        mergeLocal(sub.found, sub.maxTier);
        if (limitExceeded || invalidNodeReason) {
          break;
        }
      }
      visiting.delete(node);
      return { found: localFound, maxTier: localMaxTier };
    }

    if (!isPlainRecord(node)) {
      setInvalid(
        'TAINT_METADATA_INVALID',
        `unsupported non-plain container type "${Object.prototype.toString.call(node)}"`
      );
      return { found: false, maxTier: null };
    }

    visiting.add(node);

    // Case 1: nested `{ payload, taint }` wrapper (single-pass: R2-B1, R2-B2, R2-B3).
    const ownTaint = hasOwn(node, 'taint') ? node.taint : undefined;
    if (isPlainRecord(ownTaint) && isExactTaintMetadataShape(ownTaint)) {
      for (const key of Object.keys(node)) {
        if (!EXPECTED_WRAPPER_KEYS.has(key)) {
          setInvalid(
            'TAINT_METADATA_INVALID',
            `unexpected nested wrapper field "${key}"`
          );
          visiting.delete(node);
          return { found: false, maxTier: null };
        }
      }
      if (!hasOwn(node, 'payload')) {
        setInvalid(
          'TAINT_METADATA_INVALID',
          'nested tainted wrapper is missing payload field'
        );
        visiting.delete(node);
        return { found: false, maxTier: null };
      }
      // Step 1: validate metadata ONLY (hasPayload: false) — no double recursion.
      const check = verifyTaintMetadataCore(ownTaint, resolved, {
        hasPayload: false,
      });
      if (!check.valid) {
        setInvalid(
          check.code ?? 'TAINT_METADATA_INVALID',
          `nested taint metadata invalid (${check.code}): ${check.reason}`,
          check.code === 'TAINT_LIMIT_EXCEEDED'
        );
        visiting.delete(node);
        return { found: false, maxTier: null };
      }
      const verified = ownTaint as unknown as TaintMetadata;

      // Step 2: if payloadDigest is bound, verify directly with shared visiting set & depth + 1.
      if (verified.payloadDigest !== null) {
        if (node.payload === undefined) {
          setInvalid(
            'TAINT_DIGEST_MISMATCH',
            'bound payloadDigest cannot be verified against undefined payload'
          );
          visiting.delete(node);
          return { found: false, maxTier: null };
        }
        let canonical: string;
        try {
          canonical = serializeCanonicalJsonValue(
            node.payload,
            depth + 1,
            resolved.maxDepth,
            visiting
          );
        } catch (err) {
          if (err instanceof TaintVerificationError) {
            setInvalid(
              err.code,
              err.reason,
              err.code === 'TAINT_LIMIT_EXCEEDED'
            );
          } else {
            setInvalid('TAINT_METADATA_INVALID', 'failed to digest nested payload');
          }
          visiting.delete(node);
          return { found: false, maxTier: null };
        }
        const computed = createHash('sha256')
          .update(canonical, 'utf8')
          .digest('hex');
        if (computed !== verified.payloadDigest) {
          setInvalid(
            'TAINT_DIGEST_MISMATCH',
            'nested payloadDigest does not match actual payload contents'
          );
          visiting.delete(node);
          return { found: false, maxTier: null };
        }
      }

      recordVerifiedMeta(verified);
      mergeLocal(false, verified.trustTier);

      // Step 3: traverse inner payload ONCE using the shared visiting set & depth + 1.
      const inner = visit(node.payload, depth + 1);
      if (invalidNodeReason || limitExceeded) {
        visiting.delete(node);
        return { found: false, maxTier: null };
      }
      if (inner.found) {
        if (verified.trustTier !== 'untrusted') {
          setInvalid(
            'TAINT_TRUST_FORGERY_DENIED',
            `nested payload claiming trustTier "${verified.trustTier}" contains untrusted envelope markers`
          );
          visiting.delete(node);
          return { found: false, maxTier: null };
        }
        mergeLocal(true, 'untrusted');
      }
      if (
        inner.maxTier !== null &&
        trustRank(inner.maxTier) > trustRank(verified.trustTier)
      ) {
        setInvalid(
          'TAINT_TRUST_FORGERY_DENIED',
          `nested payload claiming trustTier "${verified.trustTier}" embeds "${inner.maxTier}" tainted content`
        );
        visiting.delete(node);
        return { found: false, maxTier: null };
      }
      mergeLocal(false, inner.maxTier);
      visiting.delete(node);
      return { found: localFound, maxTier: localMaxTier };
    }

    // Case 2: raw TaintMetadata object directly embedded (B7(1): return immediately so origins aren't rescanned).
    if (isExactTaintMetadataShape(node)) {
      const check = verifyTaintMetadataCore(node, resolved, { hasPayload: false });
      if (!check.valid) {
        setInvalid(
          check.code ?? 'TAINT_METADATA_INVALID',
          `nested taint metadata invalid (${check.code}): ${check.reason}`,
          check.code === 'TAINT_LIMIT_EXCEEDED'
        );
        visiting.delete(node);
        return { found: false, maxTier: null };
      }
      const verified = node as unknown as TaintMetadata;
      recordVerifiedMeta(verified);
      visiting.delete(node);
      return { found: false, maxTier: verified.trustTier };
    }

    // Case 3: heuristic untrusted taint hint on plain object.
    if (hasUntrustedTaintHint(node)) {
      mergeLocal(true, 'untrusted');
    }

    // Scan BOTH keys and values (B3(1)).
    for (const key of Object.keys(node)) {
      if (hasUntrustedEnvelopeMarker(key)) {
        mergeLocal(true, 'untrusted');
      }
      const sub = visit(node[key], depth + 1);
      mergeLocal(sub.found, sub.maxTier);
      if (limitExceeded || invalidNodeReason) {
        break;
      }
    }
    visiting.delete(node);
    return { found: localFound, maxTier: localMaxTier };
  };

  const root = visit(value, 0);
  foundUntrustedEnvelope = root.found;
  if (root.maxTier !== null) {
    maxTier = maxTier ? maxTrustTier(maxTier, root.maxTier) : root.maxTier;
  }

  return {
    foundUntrustedEnvelope,
    taintedNodes,
    maxTrustTier: maxTier,
    ...(invalidNodeReason !== undefined ? { invalidNodeReason } : {}),
    ...(invalidNodeCode !== undefined ? { invalidNodeCode } : {}),
    ...(limitExceeded ? { limitExceeded: true } : {}),
  };
}

/**
 * Tags an external, scraped, or tool-returned payload with explicit `untrusted_origin`
 * provenance and a tamper-evident SHA-256 digest.
 */
export function tagUntrustedOrigin<T>(
  payload: T,
  options: TagUntrustedOriginOptions
): TaintedPayload<T> {
  const limits = resolveLimitsOrThrow(options);
  const source = validateProvenanceString(
    options.source,
    'source',
    limits.maxFieldLength
  );
  if (!source.ok) throw new TaintVerificationError(source.result);

  if (!VALID_ORIGIN_KINDS.has(options.channel)) {
    throw new TaintVerificationError(
      fail(
        'TAINT_METADATA_INVALID',
        `invalid origin channel "${String(options.channel)}"`
      )
    );
  }

  const retrievedAt = validateTimestamp(
    options.retrievedAt ?? new Date().toISOString(),
    'retrievedAt'
  );
  if (!retrievedAt.ok) throw new TaintVerificationError(retrievedAt.result);

  const actor = validateProvenanceString(
    options.actor ?? `ingest:${options.channel}`,
    'actor',
    limits.maxFieldLength
  );
  if (!actor.ok) throw new TaintVerificationError(actor.result);

  const operation = validateProvenanceString(
    options.operation ?? 'ingest',
    'operation',
    limits.maxFieldLength
  );
  if (!operation.ok) throw new TaintVerificationError(operation.result);

  const nonce = validateOptionalNonce(options.nonce, limits.maxNonceLength);
  if (!nonce.ok) throw new TaintVerificationError(nonce.result);

  const originDigest = validateOptionalHexDigest(
    options.originDigest,
    'originDigest'
  );
  if (!originDigest.ok) throw new TaintVerificationError(originDigest.result);

  const tags = normalizeTags(options.tags, 'untrusted', limits);
  const payloadDigest = options.bindPayloadDigest
    ? computePayloadDigest(payload, limits)
    : null;

  const origin: TaintOriginRecord = {
    source: source.value,
    channel: options.channel,
    trustTier: 'untrusted',
    retrievedAt: retrievedAt.value,
    nonce: nonce.value,
    digest: originDigest.value ?? payloadDigest,
  };

  const hop: TaintHop = {
    hop: 1,
    actor: actor.value,
    operation: operation.value,
    timestamp: retrievedAt.value,
    inputCount: 1,
    prevDigest: null,
  };

  const taint = buildFinalMetadata({
    schemaVersion: TAINT_SCHEMA_VERSION,
    trustTier: 'untrusted',
    untrustedOrigin: true,
    tags,
    origins: [origin],
    hops: [hop],
    payloadDigest,
  });

  return { payload, taint };
}

/**
 * Wraps an existing `UntrustedContentEnvelope` from `wrapUntrustedContent` into a
 * first-class `TaintedPayload` preserving its sourceKind, origin, and retrievedAt provenance.
 */
export function tagUntrustedEnvelope(
  envelope: UntrustedContentEnvelope,
  options?: TagUntrustedEnvelopeOptions
): TaintedPayload<UntrustedContentEnvelope> {
  return tagUntrustedOrigin(envelope, {
    source: envelope.origin,
    channel: envelope.sourceKind,
    retrievedAt: envelope.retrievedAt,
    actor: options?.actor ?? `envelope:${envelope.sourceKind}`,
    operation: options?.operation ?? 'wrap',
    tags: options?.tags,
    nonce: options?.nonce,
    bindPayloadDigest: options?.bindPayloadDigest,
    maxDepth: options?.maxDepth,
    maxHops: options?.maxHops,
    maxOrigins: options?.maxOrigins,
    maxTags: options?.maxTags,
    maxFieldLength: options?.maxFieldLength,
    maxTagLength: options?.maxTagLength,
    maxNonceLength: options?.maxNonceLength,
  });
}

/**
 * Tags a verified trusted or internal payload. Fails closed with `TAINT_TRUST_FORGERY_DENIED`
 * if the payload already contains untrusted envelope markers or nested untrusted taint.
 */
export function tagTrustedPayload<T>(
  payload: T,
  options: TagTrustedPayloadOptions
): TaintedPayload<T> {
  const limits = resolveLimitsOrThrow(options);
  const trustTier: 'trusted' | 'internal' = options.trustTier ?? 'trusted';
  if (trustTier !== 'trusted' && trustTier !== 'internal') {
    throw new TaintVerificationError(
      fail(
        'TAINT_TRUST_FORGERY_DENIED',
        `tagTrustedPayload only permits trustTier "trusted" or "internal"`
      )
    );
  }

  const source = validateProvenanceString(
    options.source,
    'source',
    limits.maxFieldLength
  );
  if (!source.ok) throw new TaintVerificationError(source.result);

  const channel: 'system' | 'user' | 'agent' = options.channel ?? 'system';
  if (channel !== 'system' && channel !== 'user' && channel !== 'agent') {
    throw new TaintVerificationError(
      fail(
        'TAINT_METADATA_INVALID',
        `invalid trusted origin channel "${String(channel)}"`
      )
    );
  }

  const retrievedAt = validateTimestamp(
    options.retrievedAt ?? new Date().toISOString(),
    'retrievedAt'
  );
  if (!retrievedAt.ok) throw new TaintVerificationError(retrievedAt.result);

  const actor = validateProvenanceString(
    options.actor ?? `trusted:${channel}`,
    'actor',
    limits.maxFieldLength
  );
  if (!actor.ok) throw new TaintVerificationError(actor.result);

  const operation = validateProvenanceString(
    options.operation ?? 'originate',
    'operation',
    limits.maxFieldLength
  );
  if (!operation.ok) throw new TaintVerificationError(operation.result);

  const nonce = validateOptionalNonce(options.nonce, limits.maxNonceLength);
  if (!nonce.ok) throw new TaintVerificationError(nonce.result);

  const scan = scanNestedTaint(payload, limits);
  if (scan.invalidNodeReason) {
    throw new TaintVerificationError(
      fail(
        scan.invalidNodeCode ??
          (scan.limitExceeded ? 'TAINT_LIMIT_EXCEEDED' : 'TAINT_METADATA_INVALID'),
        scan.invalidNodeReason
      )
    );
  }
  if (
    scan.foundUntrustedEnvelope ||
    (scan.maxTrustTier !== null && trustRank(scan.maxTrustTier) > trustRank(trustTier))
  ) {
    throw new TaintVerificationError(
      fail(
        'TAINT_TRUST_FORGERY_DENIED',
        `Cannot tag payload as "${trustTier}" because it contains untrusted markers or lower-trust tainted content`
      )
    );
  }

  const tags = normalizeTags(options.tags, trustTier, limits);
  const payloadDigest = options.bindPayloadDigest
    ? computePayloadDigest(payload, limits)
    : null;

  const origin: TaintOriginRecord = {
    source: source.value,
    channel,
    trustTier,
    retrievedAt: retrievedAt.value,
    nonce: nonce.value,
    digest: payloadDigest,
  };

  const hop: TaintHop = {
    hop: 1,
    actor: actor.value,
    operation: operation.value,
    timestamp: retrievedAt.value,
    inputCount: 1,
    prevDigest: null,
  };

  const taint = buildFinalMetadata({
    schemaVersion: TAINT_SCHEMA_VERSION,
    trustTier,
    untrustedOrigin: false,
    tags,
    origins: [origin],
    hops: [hop],
    payloadDigest,
  });

  return { payload, taint };
}

function unwrapTaintInput(
  input: TaintMetadata | TaintedPayload<unknown>,
  limits: ResolvedLimits
): TaintMetadata {
  if (isPlainRecord(input) && hasOwn(input, 'taint') && hasOwn(input, 'payload')) {
    const res = verifyTaintedPayload(input, limits);
    if (!res.valid) {
      throw new TaintVerificationError(res);
    }
    return (input as TaintedPayload<unknown>).taint;
  }
  const res = verifyTaintMetadata(input, limits);
  if (!res.valid) {
    throw new TaintVerificationError(res);
  }
  return input as TaintMetadata;
}

function computeParentPrevDigest(inputs: readonly TaintMetadata[]): string {
  if (inputs.length === 1) {
    return inputs[0]!.digest;
  }
  const sortedDigests = inputs.map((item) => item.digest).sort(compareCodePoints);
  const canonical = `[${sortedDigests.map(encodeCanonicalJsonString).join(',')}]`;
  return createHash('sha256').update(canonical, 'utf8').digest('hex');
}

/**
 * Monotonically merges one or more verified `TaintMetadata` records (lattice join):
 * - `trustTier` takes the least-trusted (highest rank) tier;
 * - `untrustedOrigin` is sticky (`true` if any input is untrusted);
 * - `tags` and `origins` are unioned without dropping or downgrading provenance;
 * - All ancestor hops are preserved and a new hop is appended linking `prevDigest`.
 *
 * Commutative across input ordering for `digest`, `tags`, `origins`, and `hops`.
 */
export function mergeTaintMetadata(
  inputs: readonly (TaintMetadata | TaintedPayload<unknown>)[],
  options: MergeTaintOptions
): TaintMetadata {
  const limits = resolveLimitsOrThrow(options);
  if (!Array.isArray(inputs) || inputs.length === 0) {
    throw new TaintVerificationError(
      fail('TAINT_METADATA_MISSING', 'mergeTaintMetadata requires at least one input')
    );
  }

  const actor = validateProvenanceString(
    options.actor,
    'actor',
    limits.maxFieldLength
  );
  if (!actor.ok) throw new TaintVerificationError(actor.result);

  const operation = validateProvenanceString(
    options.operation ?? (inputs.length > 1 ? 'merge' : 'transform'),
    'operation',
    limits.maxFieldLength
  );
  if (!operation.ok) throw new TaintVerificationError(operation.result);

  const timestamp = validateTimestamp(
    options.timestamp ?? new Date().toISOString(),
    'timestamp'
  );
  if (!timestamp.ok) throw new TaintVerificationError(timestamp.result);

  const payloadDigest = validateOptionalHexDigest(
    options.payloadDigest,
    'payloadDigest'
  );
  if (!payloadDigest.ok) throw new TaintVerificationError(payloadDigest.result);

  const verifiedInputs = inputs.map((item) => unwrapTaintInput(item, limits));

  let joinedTier: TaintTrustTier = 'trusted';
  let untrusted = false;
  const tagSet = new Set<string>();
  const allOrigins: TaintOriginRecord[] = [];
  const hopMap = new Map<string, TaintHop>();

  for (const meta of verifiedInputs) {
    joinedTier = maxTrustTier(joinedTier, meta.trustTier);
    if (meta.untrustedOrigin) {
      untrusted = true;
    }
    for (const tag of meta.tags) {
      tagSet.add(tag);
    }
    for (const origin of meta.origins) {
      allOrigins.push(origin);
    }
    for (const hop of meta.hops) {
      const key = hopIdentityKey(hop);
      if (!hopMap.has(key)) {
        hopMap.set(key, hop);
      }
    }
  }

  if (options.extraTags !== undefined) {
    if (!Array.isArray(options.extraTags)) {
      throw new TaintVerificationError(
        fail('TAINT_METADATA_INVALID', 'extraTags must be an array of strings')
      );
    }
    for (const rawTag of options.extraTags) {
      const checked = validateTag(rawTag, limits.maxTagLength);
      if (!checked.ok) {
        throw new TaintVerificationError(checked.result);
      }
      if (checked.value === UNTRUSTED_ORIGIN_TAG) {
        joinedTier = 'untrusted';
        untrusted = true;
      }
      tagSet.add(checked.value);
    }
  }

  if (untrusted || joinedTier === 'untrusted') {
    joinedTier = 'untrusted';
    untrusted = true;
    tagSet.add(UNTRUSTED_ORIGIN_TAG);
  }

  const tags = Array.from(tagSet).sort(compareCodePoints);
  if (tags.length > limits.maxTags) {
    throw new TaintVerificationError(
      fail(
        'TAINT_LIMIT_EXCEEDED',
        `merged taint tag count ${tags.length} exceeds limit of ${limits.maxTags}`
      )
    );
  }

  const origins = deduplicateAndSortOrigins(allOrigins, limits.maxOrigins);

  const ancestorHops = Array.from(hopMap.entries())
    .sort(([a], [b]) => compareCodePoints(a, b))
    .map(([, hop], idx): TaintHop => ({
      hop: idx + 1,
      actor: hop.actor,
      operation: hop.operation,
      timestamp: hop.timestamp,
      inputCount: hop.inputCount,
      prevDigest: hop.prevDigest,
    }));

  const prevDigest = computeParentPrevDigest(verifiedInputs);
  const newHop: TaintHop = {
    hop: ancestorHops.length + 1,
    actor: actor.value,
    operation: operation.value,
    timestamp: timestamp.value,
    inputCount: verifiedInputs.length,
    prevDigest,
  };

  const hops = [...ancestorHops, newHop];
  if (hops.length > limits.maxHops) {
    throw new TaintVerificationError(
      fail(
        'TAINT_LIMIT_EXCEEDED',
        `hop chain length ${hops.length} exceeds limit of ${limits.maxHops}`
      )
    );
  }

  return buildFinalMetadata({
    schemaVersion: TAINT_SCHEMA_VERSION,
    trustTier: joinedTier,
    untrustedOrigin: untrusted,
    tags,
    origins,
    hops,
    payloadDigest: payloadDigest.value,
  });
}

/**
 * Propagates taint monotonically from one or more inputs onto a transformed/summarized payload.
 * When `scanPayload` is enabled (default), also detects nested tainted objects or untrusted
 * envelope markers inside `nextPayload` and merges them so taint can never be silently dropped.
 */
export function propagateTaint<T>(
  inputs: readonly (TaintMetadata | TaintedPayload<unknown>)[],
  nextPayload: T,
  options: PropagateTaintOptions
): TaintedPayload<T> {
  const limits = resolveLimitsOrThrow(options);
  const collected: (TaintMetadata | TaintedPayload<unknown>)[] = [...inputs];
  let extraTags: string[] = options.extraTags ? [...options.extraTags] : [];

  if (options.scanPayload ?? true) {
    const scan = scanNestedTaint(nextPayload, limits);
    if (scan.invalidNodeReason) {
      throw new TaintVerificationError(
        fail(
          scan.invalidNodeCode ??
            (scan.limitExceeded ? 'TAINT_LIMIT_EXCEEDED' : 'TAINT_METADATA_INVALID'),
          scan.invalidNodeReason
        )
      );
    }
    for (const node of scan.taintedNodes) {
      collected.push(node);
    }
    const alreadyUntrusted = collected.some((c) => {
      if (isPlainRecord(c) && hasOwn(c, 'taint') && isPlainRecord(c.taint)) {
        return hasOwn(c.taint, 'untrustedOrigin') && c.taint.untrustedOrigin === true;
      }
      return isPlainRecord(c) && hasOwn(c, 'untrustedOrigin') && c.untrustedOrigin === true;
    });
    if (scan.foundUntrustedEnvelope && !alreadyUntrusted) {
      const ts = options.timestamp ?? new Date().toISOString();
      const synthetic = tagUntrustedOrigin(null, {
        source: `embedded:${options.actor}`,
        channel: 'other',
        actor: options.actor,
        operation: 'detect_embedded_untrusted',
        retrievedAt: ts,
        ...limits,
      }).taint;
      collected.push(synthetic);
      if (!extraTags.includes(UNTRUSTED_ORIGIN_TAG)) {
        extraTags = [...extraTags, UNTRUSTED_ORIGIN_TAG];
      }
    }
  }

  const payloadDigest = options.bindPayloadDigest
    ? computePayloadDigest(nextPayload, limits)
    : null;

  const taint = mergeTaintMetadata(collected, {
    actor: options.actor,
    operation: options.operation,
    timestamp: options.timestamp,
    extraTags,
    payloadDigest,
    ...limits,
  });

  return { payload: nextPayload, taint };
}

/**
 * Performs a fail-closed inter-agent / cross-bot handoff transition:
 * verifies the source payload before emitting a new payload with an appended `'handoff'` hop.
 */
export function handoffTaintedPayload<T>(
  tainted: TaintedPayload<T>,
  options: HandoffTaintedPayloadOptions
): TaintedPayload<T> {
  const limits = resolveLimitsOrThrow(options);
  const check = verifyTaintedPayload(tainted, {
    ...limits,
    allowUntrusted: options.allowUntrusted ?? true,
    requirePayloadDigest: options.requirePayloadDigest ?? false,
  });
  if (!check.valid) {
    throw new TaintVerificationError(check);
  }

  const shouldBind =
    options.bindPayloadDigest ?? tainted.taint.payloadDigest !== null;
  const payloadDigest = shouldBind
    ? computePayloadDigest(tainted.payload, limits)
    : null;

  const nextTaint = mergeTaintMetadata([tainted.taint], {
    actor: options.actor,
    operation: options.operation ?? 'handoff',
    timestamp: options.timestamp,
    extraTags: options.extraTags,
    payloadDigest,
    ...limits,
  });

  return { payload: tainted.payload, taint: nextTaint };
}

function verifyOriginRecord(
  raw: unknown,
  limits: ResolvedLimits
): { ok: true; value: TaintOriginRecord } | { ok: false; result: TaintVerificationResult } {
  if (!isPlainRecord(raw)) {
    return {
      ok: false,
      result: fail('TAINT_METADATA_INVALID', 'origin record must be a plain object'),
    };
  }
  for (const key of Object.keys(raw)) {
    if (!EXPECTED_ORIGIN_KEYS.has(key)) {
      return {
        ok: false,
        result: fail('TAINT_METADATA_INVALID', `unexpected origin field "${key}"`),
      };
    }
  }
  const source = validateProvenanceString(
    hasOwn(raw, 'source') ? raw.source : undefined,
    'origin.source',
    limits.maxFieldLength
  );
  if (!source.ok) return source;

  const channelVal = hasOwn(raw, 'channel') ? raw.channel : undefined;
  if (typeof channelVal !== 'string' || !VALID_ORIGIN_KINDS.has(channelVal)) {
    return {
      ok: false,
      result: fail('TAINT_METADATA_INVALID', 'invalid origin.channel'),
    };
  }
  const tierVal = hasOwn(raw, 'trustTier') ? raw.trustTier : undefined;
  if (typeof tierVal !== 'string' || !VALID_TRUST_TIERS.has(tierVal)) {
    return {
      ok: false,
      result: fail('TAINT_METADATA_INVALID', 'invalid origin.trustTier'),
    };
  }
  const retrievedAt = validateTimestamp(
    hasOwn(raw, 'retrievedAt') ? raw.retrievedAt : undefined,
    'origin.retrievedAt'
  );
  if (!retrievedAt.ok) return retrievedAt;

  const nonce = validateOptionalNonce(
    hasOwn(raw, 'nonce') ? raw.nonce : undefined,
    limits.maxNonceLength
  );
  if (!nonce.ok) return nonce;

  const digest = validateOptionalHexDigest(
    hasOwn(raw, 'digest') ? raw.digest : undefined,
    'origin.digest'
  );
  if (!digest.ok) return digest;

  return {
    ok: true,
    value: {
      source: source.value,
      channel: channelVal as TaintOriginKind,
      trustTier: tierVal as TaintTrustTier,
      retrievedAt: retrievedAt.value,
      nonce: nonce.value,
      digest: digest.value,
    },
  };
}

function verifyHopRecord(
  raw: unknown,
  expectedHopNumber: number,
  limits: ResolvedLimits
): { ok: true; value: TaintHop } | { ok: false; result: TaintVerificationResult } {
  if (!isPlainRecord(raw)) {
    return {
      ok: false,
      result: fail('TAINT_HOP_CHAIN_INVALID', 'hop entry must be a plain object'),
    };
  }
  for (const key of Object.keys(raw)) {
    if (!EXPECTED_HOP_KEYS.has(key)) {
      return {
        ok: false,
        result: fail('TAINT_HOP_CHAIN_INVALID', `unexpected hop field "${key}"`),
      };
    }
  }
  const hopVal = hasOwn(raw, 'hop') ? raw.hop : undefined;
  if (!Number.isSafeInteger(hopVal) || hopVal !== expectedHopNumber) {
    return {
      ok: false,
      result: fail(
        'TAINT_HOP_CHAIN_INVALID',
        `hop number mismatch: expected ${expectedHopNumber}, got ${String(hopVal)}`
      ),
    };
  }
  const actor = validateProvenanceString(
    hasOwn(raw, 'actor') ? raw.actor : undefined,
    'hop.actor',
    limits.maxFieldLength
  );
  if (!actor.ok) return actor;

  const operation = validateProvenanceString(
    hasOwn(raw, 'operation') ? raw.operation : undefined,
    'hop.operation',
    limits.maxFieldLength
  );
  if (!operation.ok) return operation;

  const timestamp = validateTimestamp(
    hasOwn(raw, 'timestamp') ? raw.timestamp : undefined,
    'hop.timestamp'
  );
  if (!timestamp.ok) return timestamp;

  const inputCountVal = hasOwn(raw, 'inputCount') ? raw.inputCount : undefined;
  if (!Number.isSafeInteger(inputCountVal) || (inputCountVal as number) < 1) {
    return {
      ok: false,
      result: fail(
        'TAINT_HOP_CHAIN_INVALID',
        'hop.inputCount must be a positive integer'
      ),
    };
  }
  const prevDigest = validateOptionalHexDigest(
    hasOwn(raw, 'prevDigest') ? raw.prevDigest : undefined,
    'hop.prevDigest'
  );
  if (!prevDigest.ok) {
    return {
      ok: false,
      result: fail(
        'TAINT_HOP_CHAIN_INVALID',
        'hop.prevDigest must be a 64-hex SHA-256 string or null'
      ),
    };
  }

  return {
    ok: true,
    value: {
      hop: expectedHopNumber,
      actor: actor.value,
      operation: operation.value,
      timestamp: timestamp.value,
      inputCount: inputCountVal as number,
      prevDigest: prevDigest.value,
    },
  };
}

function checkMonotonicTransition(
  previous: TaintMetadata,
  next: TaintMetadata
): TaintVerificationResult | null {
  if (trustRank(next.trustTier) < trustRank(previous.trustTier)) {
    return fail(
      'TAINT_ORIGIN_DOWNGRADE_DENIED',
      `trustTier downgraded from "${previous.trustTier}" to "${next.trustTier}"`,
      { trustTier: next.trustTier, untrustedOrigin: next.untrustedOrigin }
    );
  }
  if (previous.untrustedOrigin && !next.untrustedOrigin) {
    return fail(
      'TAINT_ORIGIN_DOWNGRADE_DENIED',
      'untrustedOrigin flag cannot be cleared during propagation',
      { trustTier: next.trustTier, untrustedOrigin: next.untrustedOrigin }
    );
  }
  const nextTags = new Set(next.tags);
  for (const tag of previous.tags) {
    if (!nextTags.has(tag)) {
      return fail(
        'TAINT_ORIGIN_DOWNGRADE_DENIED',
        `required taint tag "${tag}" was dropped during propagation`,
        { trustTier: next.trustTier, untrustedOrigin: next.untrustedOrigin }
      );
    }
  }
  const nextOrigins = new Set(next.origins.map(serializeOriginCanonical));
  for (const origin of previous.origins) {
    if (!nextOrigins.has(serializeOriginCanonical(origin))) {
      return fail(
        'TAINT_ORIGIN_DOWNGRADE_DENIED',
        `origin provenance "${origin.source}" was dropped during propagation`,
        { trustTier: next.trustTier, untrustedOrigin: next.untrustedOrigin }
      );
    }
  }
  if (next.hops.length < previous.hops.length) {
    return fail(
      'TAINT_HOP_CHAIN_INVALID',
      `hop chain truncated from ${previous.hops.length} to ${next.hops.length}`,
      { trustTier: next.trustTier, untrustedOrigin: next.untrustedOrigin }
    );
  }
  const nextHops = new Set(next.hops.map(hopIdentityKey));
  for (const hop of previous.hops) {
    if (!nextHops.has(hopIdentityKey(hop))) {
      return fail(
        'TAINT_HOP_CHAIN_INVALID',
        `ancestor hop by "${hop.actor}" (${hop.operation}) was dropped from hop chain`,
        { trustTier: next.trustTier, untrustedOrigin: next.untrustedOrigin }
      );
    }
  }
  // Reject replay / non-advancing transitions (B9(1)).
  if (next.digest === previous.digest || next.hops.length === previous.hops.length) {
    return fail(
      'TAINT_HOP_CHAIN_INVALID',
      'transition replay rejected: hop chain did not advance',
      { trustTier: next.trustTier, untrustedOrigin: next.untrustedOrigin }
    );
  }

  // Require linked non-null prevDigest & non-decreasing timestamp on transition hop (B9(2)).
  const lastHop = next.hops[next.hops.length - 1]!;
  if (lastHop.prevDigest === null) {
    return fail(
      'TAINT_HOP_CHAIN_INVALID',
      'transition hop must link a non-null prevDigest',
      { trustTier: next.trustTier, untrustedOrigin: next.untrustedOrigin }
    );
  }
  if (
    next.hops.length === previous.hops.length + 1 &&
    lastHop.inputCount === 1 &&
    lastHop.prevDigest !== previous.digest
  ) {
    return fail(
      'TAINT_HOP_CHAIN_INVALID',
      'linear transition hop prevDigest does not match previous metadata digest',
      { trustTier: next.trustTier, untrustedOrigin: next.untrustedOrigin }
    );
  }

  let maxPrevTs = 0n;
  for (const prevHop of previous.hops) {
    const nanos = parseIsoTimestampToUtcNanos(prevHop.timestamp);
    if (nanos !== null && nanos > maxPrevTs) {
      maxPrevTs = nanos;
    }
  }
  const lastTs = parseIsoTimestampToUtcNanos(lastHop.timestamp);
  if (lastTs !== null && lastTs < maxPrevTs) {
    return fail(
      'TAINT_HOP_CHAIN_INVALID',
      'transition hop timestamp cannot be earlier than prior hop timestamps',
      { trustTier: next.trustTier, untrustedOrigin: next.untrustedOrigin }
    );
  }

  return null;
}

function verifyTaintMetadataCore(
  metadata: unknown,
  limits: ResolvedLimits,
  options?: {
    hasPayload: boolean;
    payload?: unknown;
    previous?: TaintMetadata;
    requirePayloadDigest?: boolean;
    requireUntrustedOrigin?: boolean;
    allowUntrusted?: boolean;
    requiredTags?: readonly string[];
  }
): TaintVerificationResult {
  if (metadata === undefined || metadata === null) {
    return fail('TAINT_METADATA_MISSING', 'taint metadata is missing');
  }
  if (!isPlainRecord(metadata)) {
    return fail('TAINT_METADATA_INVALID', 'taint metadata must be a plain object');
  }
  for (const key of Object.keys(metadata)) {
    if (!EXPECTED_TAINT_KEYS.has(key)) {
      return fail('TAINT_METADATA_INVALID', `unexpected taint field "${key}"`);
    }
  }
  const schemaVersion = hasOwn(metadata, 'schemaVersion')
    ? metadata.schemaVersion
    : undefined;
  if (schemaVersion !== TAINT_SCHEMA_VERSION) {
    return fail(
      'TAINT_METADATA_INVALID',
      `unsupported taint schemaVersion: ${String(schemaVersion)}`
    );
  }

  const tierVal = hasOwn(metadata, 'trustTier') ? metadata.trustTier : undefined;
  if (typeof tierVal !== 'string' || !VALID_TRUST_TIERS.has(tierVal)) {
    return fail('TAINT_METADATA_INVALID', 'invalid trustTier');
  }
  const trustTier = tierVal as TaintTrustTier;

  const untrustedVal = hasOwn(metadata, 'untrustedOrigin')
    ? metadata.untrustedOrigin
    : undefined;
  if (typeof untrustedVal !== 'boolean') {
    return fail('TAINT_METADATA_INVALID', 'untrustedOrigin must be a boolean');
  }
  const untrustedOrigin = untrustedVal;

  const rawTags = hasOwn(metadata, 'tags') ? metadata.tags : undefined;
  if (!Array.isArray(rawTags)) {
    return fail('TAINT_METADATA_INVALID', 'tags must be an array');
  }
  if (rawTags.length > limits.maxTags) {
    return fail(
      'TAINT_LIMIT_EXCEEDED',
      `tags length ${rawTags.length} exceeds limit of ${limits.maxTags}`
    );
  }
  const tags: string[] = [];
  const tagSet = new Set<string>();
  for (const rawTag of rawTags) {
    const checked = validateTag(rawTag, limits.maxTagLength);
    if (!checked.ok) return checked.result;
    if (tagSet.has(checked.value)) {
      return fail('TAINT_METADATA_INVALID', `duplicate taint tag "${checked.value}"`);
    }
    tagSet.add(checked.value);
    tags.push(checked.value);
  }

  const rawOrigins = hasOwn(metadata, 'origins') ? metadata.origins : undefined;
  if (!Array.isArray(rawOrigins)) {
    return fail('TAINT_METADATA_INVALID', 'origins must be an array');
  }
  if (rawOrigins.length > limits.maxOrigins) {
    return fail(
      'TAINT_LIMIT_EXCEEDED',
      `origins length ${rawOrigins.length} exceeds limit of ${limits.maxOrigins}`
    );
  }
  const origins: TaintOriginRecord[] = [];
  const seenOrigins = new Set<string>();
  let maxOriginTier: TaintTrustTier | null = null;
  for (const rawOrigin of rawOrigins) {
    const checked = verifyOriginRecord(rawOrigin, limits);
    if (!checked.ok) return checked.result;
    const originKey = serializeOriginCanonical(checked.value);
    if (seenOrigins.has(originKey)) {
      return fail('TAINT_METADATA_INVALID', 'duplicate origin provenance record');
    }
    seenOrigins.add(originKey);
    origins.push(checked.value);
    maxOriginTier = maxOriginTier
      ? maxTrustTier(maxOriginTier, checked.value.trustTier)
      : checked.value.trustTier;
  }

  const rawHops = hasOwn(metadata, 'hops') ? metadata.hops : undefined;
  if (!Array.isArray(rawHops) || rawHops.length === 0) {
    return fail('TAINT_HOP_CHAIN_INVALID', 'hops must be a non-empty array');
  }
  if (rawHops.length > limits.maxHops) {
    return fail(
      'TAINT_LIMIT_EXCEEDED',
      `hops length ${rawHops.length} exceeds limit of ${limits.maxHops}`
    );
  }
  const hops: TaintHop[] = [];
  for (let i = 0; i < rawHops.length; i++) {
    const checked = verifyHopRecord(rawHops[i], i + 1, limits);
    if (!checked.ok) return checked.result;
    hops.push(checked.value);
  }
  if (hops.length > 1 && hops[hops.length - 1]!.prevDigest === null) {
    return fail(
      'TAINT_HOP_CHAIN_INVALID',
      'latest hop in multi-hop chain must link a non-null prevDigest'
    );
  }

  if (origins.length === 0) {
    return fail(
      'TAINT_METADATA_MISSING',
      'origins must contain at least one provenance entry'
    );
  }

  const hasUntrustedTag = tagSet.has(UNTRUSTED_ORIGIN_TAG);
  if (trustTier !== 'untrusted' && (untrustedOrigin || hasUntrustedTag)) {
    return fail(
      'TAINT_TRUST_FORGERY_DENIED',
      `claimed trustTier "${trustTier}" conflicts with untrusted_origin taint`,
      { trustTier, untrustedOrigin }
    );
  }
  if (maxOriginTier !== null && trustRank(maxOriginTier) > trustRank(trustTier)) {
    return fail(
      'TAINT_TRUST_FORGERY_DENIED',
      `claimed trustTier "${trustTier}" is higher-trust than origin record "${maxOriginTier}"`,
      { trustTier, untrustedOrigin }
    );
  }
  if (trustTier === 'untrusted' && (!untrustedOrigin || !hasUntrustedTag)) {
    return fail(
      'TAINT_ORIGIN_DOWNGRADE_DENIED',
      `untrusted payload must set untrustedOrigin=true and include "${UNTRUSTED_ORIGIN_TAG}" tag`,
      { trustTier, untrustedOrigin }
    );
  }

  const payloadDigestCheck = validateOptionalHexDigest(
    hasOwn(metadata, 'payloadDigest') ? metadata.payloadDigest : undefined,
    'payloadDigest'
  );
  if (!payloadDigestCheck.ok) return payloadDigestCheck.result;
  const payloadDigest = payloadDigestCheck.value;

  const actualDigestCheck = validateOptionalHexDigest(
    hasOwn(metadata, 'digest') ? metadata.digest : undefined,
    'digest'
  );
  if (!actualDigestCheck.ok || actualDigestCheck.value === null) {
    return fail(
      'TAINT_METADATA_INVALID',
      'digest must be a 64-character lowercase hex SHA-256 string'
    );
  }

  const expectedDigest = computeTaintDigest({
    schemaVersion: TAINT_SCHEMA_VERSION,
    trustTier,
    untrustedOrigin,
    tags,
    origins,
    hops,
    payloadDigest,
  });
  if (actualDigestCheck.value !== expectedDigest) {
    return fail(
      'TAINT_DIGEST_MISMATCH',
      'taint metadata digest does not match canonical provenance fields',
      { trustTier, untrustedOrigin }
    );
  }

  if (options?.requirePayloadDigest && payloadDigest === null) {
    return fail(
      'TAINT_METADATA_MISSING',
      'payloadDigest is required by policy',
      { trustTier, untrustedOrigin }
    );
  }

  if (options?.hasPayload) {
    if (payloadDigest !== null) {
      if (options.payload === undefined) {
        return fail(
          'TAINT_DIGEST_MISMATCH',
          'bound payloadDigest cannot be verified against undefined payload',
          { trustTier, untrustedOrigin }
        );
      }
      let computedPayload: string;
      try {
        computedPayload = computePayloadDigest(options.payload, limits);
      } catch (err) {
        if (err instanceof TaintVerificationError) {
          return err.result;
        }
        return fail('TAINT_METADATA_INVALID', 'failed to digest payload');
      }
      if (computedPayload !== payloadDigest) {
        return fail(
          'TAINT_DIGEST_MISMATCH',
          'payloadDigest does not match actual payload contents',
          { trustTier, untrustedOrigin }
        );
      }
    }

    // Always inspect provided payload for embedded trust forgery (B4).
    const scan = scanNestedTaint(options.payload, limits);
    if (scan.invalidNodeReason) {
      return fail(
        scan.invalidNodeCode ??
          (scan.limitExceeded ? 'TAINT_LIMIT_EXCEEDED' : 'TAINT_METADATA_INVALID'),
        scan.invalidNodeReason
      );
    }
    if (trustTier !== 'untrusted') {
      if (scan.foundUntrustedEnvelope) {
        return fail(
          'TAINT_TRUST_FORGERY_DENIED',
          `payload claiming trustTier "${trustTier}" contains untrusted envelope markers`,
          { trustTier, untrustedOrigin: false }
        );
      }
      if (
        scan.maxTrustTier !== null &&
        trustRank(scan.maxTrustTier) > trustRank(trustTier)
      ) {
        return fail(
          'TAINT_TRUST_FORGERY_DENIED',
          `payload claiming trustTier "${trustTier}" embeds "${scan.maxTrustTier}" tainted content`,
          { trustTier, untrustedOrigin: false }
        );
      }
    }
  }

  if (options?.previous !== undefined) {
    const prevCheck = verifyTaintMetadataCore(options.previous, limits, {
      hasPayload: false,
    });
    if (!prevCheck.valid) {
      return fail(
        prevCheck.code ?? 'TAINT_METADATA_INVALID',
        `previous taint metadata invalid: ${prevCheck.reason}`
      );
    }
    const transitionErr = checkMonotonicTransition(options.previous, {
      schemaVersion: TAINT_SCHEMA_VERSION,
      trustTier,
      untrustedOrigin,
      tags,
      origins,
      hops,
      payloadDigest,
      digest: expectedDigest,
    });
    if (transitionErr) {
      return transitionErr;
    }
  }

  if (options?.requireUntrustedOrigin && (!untrustedOrigin || !hasUntrustedTag)) {
    return fail(
      'TAINT_ORIGIN_DOWNGRADE_DENIED',
      `policy requires "${UNTRUSTED_ORIGIN_TAG}" taint metadata`,
      { trustTier, untrustedOrigin }
    );
  }

  if (options?.allowUntrusted === false && (trustTier === 'untrusted' || untrustedOrigin)) {
    return fail(
      'TAINT_ORIGIN_DOWNGRADE_DENIED',
      'untrusted_origin payload rejected at privileged trusted-only boundary',
      { trustTier, untrustedOrigin }
    );
  }

  if (options?.requiredTags !== undefined) {
    if (!Array.isArray(options.requiredTags)) {
      return fail(
        'TAINT_METADATA_INVALID',
        'requiredTags must be an array of strings'
      );
    }
    for (const reqTag of options.requiredTags) {
      if (!tagSet.has(reqTag)) {
        return fail(
          'TAINT_ORIGIN_DOWNGRADE_DENIED',
          `missing required taint tag "${reqTag}"`,
          { trustTier, untrustedOrigin }
        );
      }
    }
  }

  return {
    valid: true,
    trustTier,
    untrustedOrigin,
  };
}

/**
 * Fail-closed verifier for `TaintMetadata`.
 * Validates schema, invariants, anti-spoofing rules, canonical digest, limits, and
 * optional monotonic transition / payload forgery / policy gates.
 */
export function verifyTaintMetadata(
  metadata: unknown,
  options?: VerifyTaintOptions
): TaintVerificationResult {
  const limitsRes = resolveLimits(options);
  if (!limitsRes.ok) {
    return limitsRes.result;
  }
  const hasPayload = Boolean(options && hasOwn(options, 'payload'));
  return verifyTaintMetadataCore(metadata, limitsRes.value, {
    hasPayload,
    payload: hasPayload ? options!.payload : undefined,
    previous: options?.previous,
    requirePayloadDigest: options?.requirePayloadDigest,
    requireUntrustedOrigin: options?.requireUntrustedOrigin,
    allowUntrusted: options?.allowUntrusted,
    requiredTags: options?.requiredTags,
  });
}

/**
 * Fail-closed verifier for a `{ payload, taint }` envelope.
 * Rejects extra wrapper fields, prototype-inherited fields, digest mismatches, and embedded trust forgery.
 */
export function verifyTaintedPayload(
  value: unknown,
  options?: VerifyTaintOptions
): TaintVerificationResult {
  const limitsRes = resolveLimits(options);
  if (!limitsRes.ok) {
    return limitsRes.result;
  }
  if (!isPlainRecord(value)) {
    return fail(
      'TAINT_METADATA_MISSING',
      'tainted payload must be a plain object with payload and taint'
    );
  }
  for (const key of Object.keys(value)) {
    if (!EXPECTED_WRAPPER_KEYS.has(key)) {
      return fail(
        'TAINT_METADATA_INVALID',
        `unexpected wrapper field "${key}" on tainted payload`
      );
    }
  }
  if (!hasOwn(value, 'taint') || value.taint === undefined || value.taint === null) {
    return fail(
      'TAINT_METADATA_MISSING',
      'tainted payload is missing required taint metadata'
    );
  }
  if (!hasOwn(value, 'payload')) {
    return fail(
      'TAINT_METADATA_INVALID',
      'tainted payload is missing payload field'
    );
  }

  return verifyTaintMetadataCore(value.taint, limitsRes.value, {
    hasPayload: true,
    payload: value.payload,
    previous: options?.previous,
    requirePayloadDigest: options?.requirePayloadDigest,
    requireUntrustedOrigin: options?.requireUntrustedOrigin,
    allowUntrusted: options?.allowUntrusted,
    requiredTags: options?.requiredTags,
  });
}

/**
 * Throws `TaintVerificationError` if `metadata` fails verification. Returns typed `TaintMetadata`.
 */
export function assertTaintMetadata(
  metadata: unknown,
  options?: VerifyTaintOptions
): TaintMetadata {
  const result = verifyTaintMetadata(metadata, options);
  if (!result.valid) {
    throw new TaintVerificationError(result);
  }
  return metadata as TaintMetadata;
}

/**
 * Throws `TaintVerificationError` if `value` fails tainted-payload verification.
 */
export function assertTaintedPayload<T = unknown>(
  value: unknown,
  options?: VerifyTaintOptions
): TaintedPayload<T> {
  const result = verifyTaintedPayload(value, options);
  if (!result.valid) {
    throw new TaintVerificationError(result);
  }
  return value as TaintedPayload<T>;
}

/**
 * Enforces a fail-closed monotonic taint transition from `previous` to `next`.
 */
export function assertTaintTransition(
  previous: TaintMetadata,
  next: TaintMetadata,
  options?: Omit<VerifyTaintOptions, 'previous'>
): TaintMetadata {
  const result = verifyTaintMetadata(next, {
    ...options,
    previous,
  });
  if (!result.valid) {
    throw new TaintVerificationError(result);
  }
  return next;
}

/**
 * Convenience predicate returning `true` when `value` carries valid or hinted `untrusted_origin` taint
 * anywhere inside it, or fails closed (`true`) on depth overflow, circular refs, or invalid nested taint.
 */
export function isUntrustedTainted(value: unknown): boolean {
  if (typeof value === 'string') {
    return hasUntrustedEnvelopeMarker(value);
  }
  if (
    value === null ||
    value === undefined ||
    typeof value === 'boolean' ||
    typeof value === 'number' ||
    typeof value === 'bigint'
  ) {
    return false;
  }
  if (typeof value !== 'object') {
    return true;
  }
  if (Array.isArray(value)) {
    const scan = scanNestedTaint(value);
    return (
      scan.limitExceeded === true ||
      scan.invalidNodeReason !== undefined ||
      scan.foundUntrustedEnvelope ||
      scan.maxTrustTier === 'untrusted'
    );
  }
  if (!isPlainRecord(value)) {
    return true;
  }
  if (hasOwn(value, 'taint') && isPlainRecord(value.taint)) {
    for (const key of Object.keys(value)) {
      if (!EXPECTED_WRAPPER_KEYS.has(key)) {
        return true;
      }
    }
    if (hasUntrustedTaintHint(value.taint)) {
      return true;
    }
    const scan = scanNestedTaint(hasOwn(value, 'payload') ? value.payload : undefined);
    return (
      scan.limitExceeded === true ||
      scan.invalidNodeReason !== undefined ||
      scan.foundUntrustedEnvelope ||
      scan.maxTrustTier === 'untrusted'
    );
  }
  if (hasUntrustedTaintHint(value)) {
    return true;
  }
  const scan = scanNestedTaint(value);
  return (
    scan.limitExceeded === true ||
    scan.invalidNodeReason !== undefined ||
    scan.foundUntrustedEnvelope ||
    scan.maxTrustTier === 'untrusted'
  );
}

/**
 * Formats a verified `TaintMetadata` record as a deterministic single-line canonical header.
 */
export function formatTaintHeader(metadata: TaintMetadata): string {
  const verified = assertTaintMetadata(metadata);
  const shortDigest = verified.digest.slice(0, 12);
  return `[TAINT trust=${verified.trustTier} tags=${verified.tags.join(',') || 'none'} origins=${verified.origins.length} hops=${verified.hops.length} digest=${shortDigest}]`;
}
