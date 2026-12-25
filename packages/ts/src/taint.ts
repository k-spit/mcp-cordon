/**
 * Multi-bot `untrusted_origin` taint-propagation tagging with monotonic provenance
 * preservation, tamper-evident canonical SHA-256 digests, and fail-closed verification.
 *
 * Strictly zero runtime dependencies.
 */

import { createHash } from 'node:crypto';
import { encodeCanonicalJsonString } from './audit.js';
import { MCP_CORDON_BLOCKED_CODE } from './policy.js';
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
  /** Optional previous taint metadata to enforce monotonic transition (no downgrade, dropped tags/origins/hops). */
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
}

export interface NestedTaintScanResult {
  readonly foundUntrustedEnvelope: boolean;
  readonly taintedNodes: readonly TaintMetadata[];
  readonly maxTrustTier: TaintTrustTier | null;
  readonly invalidNodeReason?: string;
  readonly limitExceeded?: boolean;
}

export class TaintVerificationError extends Error {
  public readonly valid = false as const;
  public readonly code: TaintDenyCode;
  public readonly rpcCode: number = MCP_CORDON_BLOCKED_CODE;
  public readonly reason: string;
  public readonly result: TaintVerificationResult;

  constructor(result: TaintVerificationResult) {
    const code: TaintDenyCode = result.code ?? 'TAINT_METADATA_INVALID';
    const reason = result.reason ?? 'Blocked by fail-closed taint verification';
    super(`Blocked by mcp-cordon taint verification (${code}): ${reason}`);
    this.name = 'TaintVerificationError';
    this.code = code;
    this.reason = reason;
    this.result = {
      ...result,
      valid: false,
      code,
      reason,
    };
  }
}

const HEX64_LOWER_RE = /^[0-9a-f]{64}$/;
const ISO_8601_TIMESTAMP_RE =
  /^\d{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\d|3[01])T(?:[01]\d|2[0-3]):[0-5]\d:(?:[0-5]\d|60)(?:\.\d{1,9})?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/;
const VALID_TAINT_TAG_RE = /^[a-z][a-z0-9_.:-]{0,63}$/;
const UNTRUSTED_DATA_TAG_RE = /<\s*\/?\s*untrusted_data(?=[\s/>\x00-\x1f\x7f]|$)/i;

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

interface ResolvedLimits {
  maxDepth: number;
  maxHops: number;
  maxOrigins: number;
  maxTags: number;
  maxFieldLength: number;
  maxTagLength: number;
  maxNonceLength: number;
}

function resolveLimits(limits?: TaintLimits): ResolvedLimits {
  return {
    maxDepth: limits?.maxDepth ?? DEFAULT_MAX_TAINT_DEPTH,
    maxHops: limits?.maxHops ?? DEFAULT_MAX_TAINT_HOPS,
    maxOrigins: limits?.maxOrigins ?? DEFAULT_MAX_TAINT_ORIGINS,
    maxTags: limits?.maxTags ?? DEFAULT_MAX_TAINT_TAGS,
    maxFieldLength: limits?.maxFieldLength ?? DEFAULT_MAX_TAINT_FIELD_LENGTH,
    maxTagLength: limits?.maxTagLength ?? DEFAULT_MAX_TAG_LENGTH,
    maxNonceLength: limits?.maxNonceLength ?? DEFAULT_MAX_NONCE_LENGTH,
  };
}

function compareAscii(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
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
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function hasControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function hasSpoofCharacters(value: string): boolean {
  if (hasControlChar(value) || hasInvisibleCharacters(value)) {
    return true;
  }
  if (value.includes('<') || value.includes('>')) {
    return true;
  }
  if (value.includes(UNTRUSTED_ENVELOPE_HEADER)) {
    return true;
  }
  return false;
}

function hasUntrustedEnvelopeMarker(text: string): boolean {
  if (!text) {
    return false;
  }
  if (text.includes(UNTRUSTED_ENVELOPE_HEADER)) {
    return true;
  }
  if (text.includes('<') && UNTRUSTED_DATA_TAG_RE.test(text)) {
    return true;
  }
  return false;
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
  };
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

function validateTimestamp(
  raw: unknown,
  fieldName: string
): { ok: true; value: string } | { ok: false; result: TaintVerificationResult } {
  if (typeof raw !== 'string' || !ISO_8601_TIMESTAMP_RE.test(raw)) {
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
  if (rawTags) {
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
  const sorted = Array.from(seen).sort(compareAscii);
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
  if (typeof value === 'object') {
    if (seen.has(value)) {
      throw new TaintVerificationError(
        fail('TAINT_LIMIT_EXCEEDED', 'payload contains circular reference')
      );
    }
    seen.add(value);
    const rec = value as Record<string, unknown>;
    const keys = Object.keys(rec)
      .filter((k) => rec[k] !== undefined && typeof rec[k] !== 'function')
      .sort(compareAscii);
    const entries = keys.map(
      (k) =>
        `${encodeCanonicalJsonString(k)}:${serializeCanonicalJsonValue(
          rec[k],
          depth + 1,
          maxDepth,
          seen
        )}`
    );
    seen.delete(value);
    return `{${entries.join(',')}}`;
  }
  throw new TaintVerificationError(
    fail('TAINT_METADATA_INVALID', `unsupported payload type: ${typeof value}`)
  );
}

/**
 * Computes a deterministic 64-hex lowercase SHA-256 digest over a JSON-serializable payload.
 * Fails closed on circular references, non-finite floats, or depth overflow.
 */
export function computePayloadDigest(
  payload: unknown,
  limits?: Pick<TaintLimits, 'maxDepth'>
): string {
  const maxDepth = limits?.maxDepth ?? DEFAULT_MAX_TAINT_DEPTH;
  const canonical = serializeCanonicalJsonValue(
    payload,
    0,
    maxDepth,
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

function buildFinalMetadata(
  base: Omit<TaintMetadata, 'digest'>
): TaintMetadata {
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
    .sort(([a], [b]) => compareAscii(a, b))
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
    'schemaVersion' in value &&
    'trustTier' in value &&
    'untrustedOrigin' in value &&
    'tags' in value &&
    'origins' in value &&
    'hops' in value &&
    'digest' in value
  );
}

function hasUntrustedTaintHint(value: Record<string, unknown>): boolean {
  if (value.untrustedOrigin === true || value.untrusted_origin === true) {
    return true;
  }
  if (value.trustTier === 'untrusted' || value.trust_tier === 'untrusted') {
    return true;
  }
  if (value.trust === 'untrusted') {
    return true;
  }
  if (Array.isArray(value.tags) && value.tags.includes(UNTRUSTED_ORIGIN_TAG)) {
    return true;
  }
  return false;
}

/**
 * Recursively scans a payload value (bounded depth, cycle-safe) for nested tainted objects
 * or untrusted envelope markers (`UNTRUSTED_ENVELOPE_HEADER` / `<untrusted_data>`).
 */
export function scanNestedTaint(
  value: unknown,
  limits?: Pick<TaintLimits, 'maxDepth'> & TaintLimits
): NestedTaintScanResult {
  const resolved = resolveLimits(limits);
  const taintedNodes: TaintMetadata[] = [];
  const seenDigest = new Set<string>();
  const visiting = new WeakSet<object>();
  let foundUntrustedEnvelope = false;
  let maxTier: TaintTrustTier | null = null;
  let invalidNodeReason: string | undefined;
  let limitExceeded = false;

  const visit = (node: unknown, depth: number): void => {
    if (limitExceeded || invalidNodeReason) {
      return;
    }
    if (depth > resolved.maxDepth) {
      limitExceeded = true;
      invalidNodeReason = `payload nesting depth exceeds limit of ${resolved.maxDepth}`;
      return;
    }
    if (typeof node === 'string') {
      if (hasUntrustedEnvelopeMarker(node)) {
        foundUntrustedEnvelope = true;
        maxTier = maxTier ? maxTrustTier(maxTier, 'untrusted') : 'untrusted';
      }
      return;
    }
    if (node === null || typeof node !== 'object') {
      return;
    }
    if (visiting.has(node)) {
      limitExceeded = true;
      invalidNodeReason = 'payload contains circular reference';
      return;
    }
    visiting.add(node);

    if (Array.isArray(node)) {
      for (const item of node) {
        visit(item, depth + 1);
      }
      visiting.delete(node);
      return;
    }

    const rec = node as Record<string, unknown>;
    if (isPlainRecord(rec.taint) && isExactTaintMetadataShape(rec.taint)) {
      const check = verifyTaintMetadata(rec.taint, resolved);
      if (!check.valid) {
        invalidNodeReason = `nested taint metadata invalid (${check.code}): ${check.reason}`;
        visiting.delete(node);
        return;
      }
      const verified = rec.taint as unknown as TaintMetadata;
      if (!seenDigest.has(verified.digest)) {
        seenDigest.add(verified.digest);
        taintedNodes.push(verified);
      }
      maxTier = maxTier
        ? maxTrustTier(maxTier, verified.trustTier)
        : verified.trustTier;
    } else if (isExactTaintMetadataShape(rec)) {
      const check = verifyTaintMetadata(rec, resolved);
      if (!check.valid) {
        invalidNodeReason = `nested taint metadata invalid (${check.code}): ${check.reason}`;
        visiting.delete(node);
        return;
      }
      const verified = rec as unknown as TaintMetadata;
      if (!seenDigest.has(verified.digest)) {
        seenDigest.add(verified.digest);
        taintedNodes.push(verified);
      }
      maxTier = maxTier
        ? maxTrustTier(maxTier, verified.trustTier)
        : verified.trustTier;
    } else if (hasUntrustedTaintHint(rec)) {
      foundUntrustedEnvelope = true;
      maxTier = maxTier ? maxTrustTier(maxTier, 'untrusted') : 'untrusted';
    }

    for (const key of Object.keys(rec)) {
      if (key === 'taint' && isPlainRecord(rec.taint) && isExactTaintMetadataShape(rec.taint)) {
        continue;
      }
      visit(rec[key], depth + 1);
    }
    visiting.delete(node);
  };

  visit(value, 0);

  return {
    foundUntrustedEnvelope,
    taintedNodes,
    maxTrustTier: maxTier,
    ...(invalidNodeReason !== undefined ? { invalidNodeReason } : {}),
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
  const limits = resolveLimits(options);
  const source = validateProvenanceString(
    options.source,
    'source',
    limits.maxFieldLength
  );
  if (!source.ok) throw new TaintVerificationError(source.result);

  if (!VALID_ORIGIN_KINDS.has(options.channel)) {
    throw new TaintVerificationError(
      fail('TAINT_METADATA_INVALID', `invalid origin channel "${String(options.channel)}"`)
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
  const limits = resolveLimits(options);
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
      fail('TAINT_METADATA_INVALID', `invalid trusted origin channel "${String(channel)}"`)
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
  if (scan.limitExceeded) {
    throw new TaintVerificationError(
      fail('TAINT_LIMIT_EXCEEDED', scan.invalidNodeReason ?? 'payload limit exceeded')
    );
  }
  if (scan.invalidNodeReason) {
    throw new TaintVerificationError(
      fail('TAINT_METADATA_INVALID', scan.invalidNodeReason)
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
  if (isPlainRecord(input) && 'taint' in input && 'payload' in input) {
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
  const sortedDigests = inputs.map((item) => item.digest).sort(compareAscii);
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
  const limits = resolveLimits(options);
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

  if (options.extraTags) {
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

  const tags = Array.from(tagSet).sort(compareAscii);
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
    .sort(([a], [b]) => compareAscii(a, b))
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
  const limits = resolveLimits(options);
  const collected: (TaintMetadata | TaintedPayload<unknown>)[] = [...inputs];
  let extraTags: string[] = options.extraTags ? [...options.extraTags] : [];
  let syntheticUntrustedPayload: TaintMetadata | null = null;

  if (options.scanPayload ?? true) {
    const scan = scanNestedTaint(nextPayload, limits);
    if (scan.limitExceeded) {
      throw new TaintVerificationError(
        fail('TAINT_LIMIT_EXCEEDED', scan.invalidNodeReason ?? 'payload limit exceeded')
      );
    }
    if (scan.invalidNodeReason) {
      throw new TaintVerificationError(
        fail('TAINT_METADATA_INVALID', scan.invalidNodeReason)
      );
    }
    for (const node of scan.taintedNodes) {
      collected.push(node);
    }
    if (scan.foundUntrustedEnvelope && !collected.some((c) => {
      if (isPlainRecord(c) && 'taint' in c && isPlainRecord(c.taint)) {
        return c.taint.untrustedOrigin === true;
      }
      return isPlainRecord(c) && c.untrustedOrigin === true;
    })) {
      const ts = options.timestamp ?? new Date().toISOString();
      syntheticUntrustedPayload = tagUntrustedOrigin(null, {
        source: `embedded:${options.actor}`,
        channel: 'other',
        actor: options.actor,
        operation: 'detect_embedded_untrusted',
        retrievedAt: ts,
        ...limits,
      }).taint;
      collected.push(syntheticUntrustedPayload);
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
  const limits = resolveLimits(options);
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
      result: fail('TAINT_METADATA_INVALID', 'origin record must be an object'),
    };
  }
  const keys = Object.keys(raw);
  for (const key of keys) {
    if (!EXPECTED_ORIGIN_KEYS.has(key)) {
      return {
        ok: false,
        result: fail('TAINT_METADATA_INVALID', `unexpected origin field "${key}"`),
      };
    }
  }
  const source = validateProvenanceString(raw.source, 'origin.source', limits.maxFieldLength);
  if (!source.ok) return source;

  if (typeof raw.channel !== 'string' || !VALID_ORIGIN_KINDS.has(raw.channel)) {
    return {
      ok: false,
      result: fail('TAINT_METADATA_INVALID', 'invalid origin.channel'),
    };
  }
  if (typeof raw.trustTier !== 'string' || !VALID_TRUST_TIERS.has(raw.trustTier)) {
    return {
      ok: false,
      result: fail('TAINT_METADATA_INVALID', 'invalid origin.trustTier'),
    };
  }
  const retrievedAt = validateTimestamp(raw.retrievedAt, 'origin.retrievedAt');
  if (!retrievedAt.ok) return retrievedAt;

  const nonce = validateOptionalNonce(raw.nonce, limits.maxNonceLength);
  if (!nonce.ok) return nonce;

  const digest = validateOptionalHexDigest(raw.digest, 'origin.digest');
  if (!digest.ok) return digest;

  return {
    ok: true,
    value: {
      source: source.value,
      channel: raw.channel as TaintOriginKind,
      trustTier: raw.trustTier as TaintTrustTier,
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
      result: fail('TAINT_HOP_CHAIN_INVALID', 'hop entry must be an object'),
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
  if (!Number.isSafeInteger(raw.hop) || raw.hop !== expectedHopNumber) {
    return {
      ok: false,
      result: fail(
        'TAINT_HOP_CHAIN_INVALID',
        `hop number mismatch: expected ${expectedHopNumber}, got ${String(raw.hop)}`
      ),
    };
  }
  const actor = validateProvenanceString(raw.actor, 'hop.actor', limits.maxFieldLength);
  if (!actor.ok) return actor;

  const operation = validateProvenanceString(
    raw.operation,
    'hop.operation',
    limits.maxFieldLength
  );
  if (!operation.ok) return operation;

  const timestamp = validateTimestamp(raw.timestamp, 'hop.timestamp');
  if (!timestamp.ok) return timestamp;

  if (!Number.isSafeInteger(raw.inputCount) || (raw.inputCount as number) < 1) {
    return {
      ok: false,
      result: fail('TAINT_HOP_CHAIN_INVALID', 'hop.inputCount must be a positive integer'),
    };
  }
  const prevDigest = validateOptionalHexDigest(raw.prevDigest, 'hop.prevDigest');
  if (!prevDigest.ok) {
    return {
      ok: false,
      result: fail('TAINT_HOP_CHAIN_INVALID', 'hop.prevDigest must be a 64-hex SHA-256 string or null'),
    };
  }

  return {
    ok: true,
    value: {
      hop: expectedHopNumber,
      actor: actor.value,
      operation: operation.value,
      timestamp: timestamp.value,
      inputCount: raw.inputCount as number,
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
  return null;
}

/**
 * Fail-closed verifier for `TaintMetadata`.
 * Validates schema, invariants, anti-spoofing rules, canonical digest, limits, and
 * optional monotonic transition / policy gates.
 */
export function verifyTaintMetadata(
  metadata: unknown,
  options?: VerifyTaintOptions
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
  if (metadata.schemaVersion !== TAINT_SCHEMA_VERSION) {
    return fail(
      'TAINT_METADATA_INVALID',
      `unsupported taint schemaVersion: ${String(metadata.schemaVersion)}`
    );
  }

  const limits = resolveLimits(options);

  if (typeof metadata.trustTier !== 'string' || !VALID_TRUST_TIERS.has(metadata.trustTier)) {
    return fail('TAINT_METADATA_INVALID', 'invalid trustTier');
  }
  const trustTier = metadata.trustTier as TaintTrustTier;

  if (typeof metadata.untrustedOrigin !== 'boolean') {
    return fail('TAINT_METADATA_INVALID', 'untrustedOrigin must be a boolean');
  }
  const untrustedOrigin = metadata.untrustedOrigin;

  if (!Array.isArray(metadata.tags)) {
    return fail('TAINT_METADATA_INVALID', 'tags must be an array');
  }
  if (metadata.tags.length > limits.maxTags) {
    return fail(
      'TAINT_LIMIT_EXCEEDED',
      `tags length ${metadata.tags.length} exceeds limit of ${limits.maxTags}`
    );
  }
  const tags: string[] = [];
  const tagSet = new Set<string>();
  for (const rawTag of metadata.tags) {
    const checked = validateTag(rawTag, limits.maxTagLength);
    if (!checked.ok) return checked.result;
    if (tagSet.has(checked.value)) {
      return fail('TAINT_METADATA_INVALID', `duplicate taint tag "${checked.value}"`);
    }
    tagSet.add(checked.value);
    tags.push(checked.value);
  }

  if (!Array.isArray(metadata.origins)) {
    return fail('TAINT_METADATA_INVALID', 'origins must be an array');
  }
  if (metadata.origins.length > limits.maxOrigins) {
    return fail(
      'TAINT_LIMIT_EXCEEDED',
      `origins length ${metadata.origins.length} exceeds limit of ${limits.maxOrigins}`
    );
  }
  const origins: TaintOriginRecord[] = [];
  let maxOriginTier: TaintTrustTier | null = null;
  for (const rawOrigin of metadata.origins) {
    const checked = verifyOriginRecord(rawOrigin, limits);
    if (!checked.ok) return checked.result;
    origins.push(checked.value);
    maxOriginTier = maxOriginTier
      ? maxTrustTier(maxOriginTier, checked.value.trustTier)
      : checked.value.trustTier;
  }

  if (!Array.isArray(metadata.hops) || metadata.hops.length === 0) {
    return fail('TAINT_HOP_CHAIN_INVALID', 'hops must be a non-empty array');
  }
  if (metadata.hops.length > limits.maxHops) {
    return fail(
      'TAINT_LIMIT_EXCEEDED',
      `hops length ${metadata.hops.length} exceeds limit of ${limits.maxHops}`
    );
  }
  const hops: TaintHop[] = [];
  for (let i = 0; i < metadata.hops.length; i++) {
    const checked = verifyHopRecord(metadata.hops[i], i + 1, limits);
    if (!checked.ok) return checked.result;
    hops.push(checked.value);
  }

  if (origins.length === 0) {
    return fail('TAINT_METADATA_MISSING', 'origins must contain at least one provenance entry');
  }

  // Enforce trust/taint invariants (anti-forgery and anti-downgrade).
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
    metadata.payloadDigest,
    'payloadDigest'
  );
  if (!payloadDigestCheck.ok) return payloadDigestCheck.result;
  const payloadDigest = payloadDigestCheck.value;

  const actualDigestCheck = validateOptionalHexDigest(metadata.digest, 'digest');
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

  if (options && 'payload' in options && options.payload !== undefined && payloadDigest !== null) {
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

  if (options?.previous) {
    const prevCheck = verifyTaintMetadata(options.previous, limits);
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

  if (options?.requiredTags) {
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
 * Fail-closed verifier for a `{ payload, taint }` envelope.
 * Verifies metadata integrity AND checks `payload` for embedded trust forgery
 * (untrusted envelope markers or higher-tainted nested objects inside a claimed trusted payload).
 */
export function verifyTaintedPayload(
  value: unknown,
  options?: VerifyTaintOptions
): TaintVerificationResult {
  if (!isPlainRecord(value)) {
    return fail('TAINT_METADATA_MISSING', 'tainted payload must be an object with payload and taint');
  }
  if (!('taint' in value) || value.taint === undefined || value.taint === null) {
    return fail('TAINT_METADATA_MISSING', 'tainted payload is missing required taint metadata');
  }
  if (!('payload' in value)) {
    return fail('TAINT_METADATA_INVALID', 'tainted payload is missing payload field');
  }

  const limits = resolveLimits(options);
  const metaCheck = verifyTaintMetadata(value.taint, {
    ...options,
    payload: value.payload,
  });
  if (!metaCheck.valid) {
    return metaCheck;
  }

  const scan = scanNestedTaint(value.payload, limits);
  if (scan.limitExceeded) {
    return fail('TAINT_LIMIT_EXCEEDED', scan.invalidNodeReason ?? 'payload limit exceeded');
  }
  if (scan.invalidNodeReason) {
    return fail('TAINT_METADATA_INVALID', scan.invalidNodeReason);
  }

  const outerTier = metaCheck.trustTier!;
  if (outerTier !== 'untrusted') {
    if (scan.foundUntrustedEnvelope) {
      return fail(
        'TAINT_TRUST_FORGERY_DENIED',
        `payload claiming trustTier "${outerTier}" contains untrusted envelope markers`,
        { trustTier: outerTier, untrustedOrigin: false }
      );
    }
    if (scan.maxTrustTier !== null && trustRank(scan.maxTrustTier) > trustRank(outerTier)) {
      return fail(
        'TAINT_TRUST_FORGERY_DENIED',
        `payload claiming trustTier "${outerTier}" embeds "${scan.maxTrustTier}" tainted content`,
        { trustTier: outerTier, untrustedOrigin: false }
      );
    }
  }

  return metaCheck;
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
 * Convenience predicate returning `true` when `value` carries valid or hinted `untrusted_origin` taint.
 * Fails closed (`true`) when an object looks like a tainted payload with untrusted markers.
 */
export function isUntrustedTainted(value: unknown): boolean {
  if (typeof value === 'string') {
    return hasUntrustedEnvelopeMarker(value);
  }
  if (!isPlainRecord(value)) {
    return false;
  }
  if (isPlainRecord(value.taint)) {
    const taint = value.taint;
    if (
      taint.untrustedOrigin === true ||
      taint.trustTier === 'untrusted' ||
      (Array.isArray(taint.tags) && taint.tags.includes(UNTRUSTED_ORIGIN_TAG))
    ) {
      return true;
    }
    const scan = scanNestedTaint(value.payload);
    if (scan.foundUntrustedEnvelope || scan.maxTrustTier === 'untrusted') {
      return true;
    }
    return false;
  }
  return hasUntrustedTaintHint(value);
}

/**
 * Formats a verified `TaintMetadata` record as a deterministic single-line canonical header.
 */
export function formatTaintHeader(metadata: TaintMetadata): string {
  const verified = assertTaintMetadata(metadata);
  const shortDigest = verified.digest.slice(0, 12);
  return `[TAINT trust=${verified.trustTier} tags=${verified.tags.join(',') || 'none'} origins=${verified.origins.length} hops=${verified.hops.length} digest=${shortDigest}]`;
}
