/**
 * Outbound network / URL allowlist policy, SSRF protection (IPv4/IPv6 normalization & CIDR filtering),
 * compile-time policy validation & canonical hashing, injectable DNS-resolution validation,
 * and safe redirect-hop re-validation.
 *
 * Strictly zero runtime dependencies (Node built-in `node:crypto` only) and zero network I/O.
 */

import { createHash } from 'node:crypto';
import { resolveRecoveryHint } from './recovery.js';

export type IpBlockCategory =
  | 'loopback'
  | 'unspecified'
  | 'private'
  | 'link_local'
  | 'cgnat'
  | 'multicast'
  | 'reserved'
  | 'custom_blocked_cidr';

export type OutboundUrlDenyReason =
  | 'invalid_url'
  | 'encoding_smuggling'
  | 'userinfo_not_allowed'
  | 'protocol_not_allowed'
  | 'protocol_downgrade'
  | 'invalid_host'
  | 'ssrf_blocked'
  | 'host_blocked'
  | 'port_not_allowed'
  | 'domain_not_allowed'
  | 'dns_resolution_empty'
  | 'invalid_ip'
  | 'max_redirects_exceeded'
  | 'redirect_loop';

export interface ParsedIpAddress {
  version: 4 | 6;
  /** Canonical dotted-quad IPv4 or RFC 5952 IPv6 string (without brackets or zone ID). */
  canonical: string;
  /** Unsigned integer value (32-bit for IPv4, 128-bit for IPv6). */
  value: bigint;
  /** Zone identifier if present (e.g. `eth0`). */
  zoneId?: string;
  /** Dotted-quad IPv4 extracted from an IPv4-mapped IPv6 address (`::ffff:0:0/96`). */
  mappedIpv4?: string;
  /** 32-bit integer value of `mappedIpv4`. */
  mappedIpv4Value?: bigint;
}

export interface ParsedCidr {
  raw: string;
  version: 4 | 6;
  prefixLength: number;
  network: bigint;
  mask: bigint;
}

export interface IpCheckOptions {
  /** Allow private/loopback/link-local/reserved IPs. Defaults to `false` (fail-closed SSRF protection). */
  allowPrivateNetworks?: boolean;
  /** Additional IPv4 or IPv6 CIDR ranges (or single IPs) to block even if public. */
  blockedCidrs?: readonly string[];
}

export interface IpCheckResult {
  allowed: boolean;
  parsed?: ParsedIpAddress;
  category?: IpBlockCategory;
  ruleId?: string;
  matchedCidr?: string;
  recoveryHint?: string;
}

export interface OutboundUrlPolicy {
  /**
   * Explicit allowlist of permitted domains / host patterns (deny-by-default when omitted or empty).
   * Supports exact hostnames (`api.example.com`) and dot-boundary-safe wildcard subdomains (`*.example.com`).
   */
  allowedDomains?: readonly string[];
  /** Permitted URL protocols (normalized lowercase with trailing `:`). Defaults to `['https:']`. */
  allowedProtocols?: readonly string[];
  /**
   * Permitted destination ports.
   * Defaults to the standard port for the matched protocol (`443` for `https:`, `80` for `http:`).
   */
  allowedPorts?: readonly number[];
  /** Custom blocked hostnames or wildcard patterns (`*.internal.corp`). Always overrides `allowedDomains`. */
  blockedHosts?: readonly string[];
  /** Custom blocked IPv4/IPv6 CIDR ranges (e.g. `['192.168.50.0/24']`). */
  blockedCidrs?: readonly string[];
  /** Allow private/loopback/link-local/metadata IPs and localhost names. Defaults to `false`. */
  allowPrivateNetworks?: boolean;
  /** Block sensitive governance/military/education/international TLDs (`.gov`, `.mil`, `.edu`, `.int`). Defaults to `false`. */
  blockSensitiveTlds?: boolean;
  /** Maximum redirect hops allowed in redirect validators. Defaults to `5`. */
  maxRedirects?: number;
  /** Allow redirects from `https:` to `http:` when `http:` is in `allowedProtocols`. Defaults to `false`. */
  allowHttpsDowngrade?: boolean;
  /** Allow relative or protocol-relative redirect `Location` headers resolved against `currentUrl`. Defaults to `true`. Set `false` to fail closed on non-absolute redirects. */
  allowRelativeRedirects?: boolean;
  /** Maximum URL length (checked both raw and post-NFKC). Defaults to `8192`. */
  maxUrlLength?: number;
}

export type PolicyCompileErrorCode =
  | 'invalid_policy'
  | 'malformed_domain_pattern'
  | 'malformed_blocked_host'
  | 'invalid_cidr'
  | 'invalid_protocol'
  | 'invalid_port'
  | 'invalid_max_redirects'
  | 'invalid_max_url_length'
  | 'allow_deny_conflict'
  | 'allow_private_conflict'
  | 'allow_sensitive_tld_conflict';

export interface PolicyCompileError {
  code: PolicyCompileErrorCode;
  field: string;
  message: string;
  value?: string;
  conflictWith?: string;
}

export interface NormalizedOutboundUrlPolicy {
  allowedDomains: readonly string[];
  allowedProtocols: readonly string[];
  allowedPorts?: readonly number[];
  blockedHosts: readonly string[];
  blockedCidrs: readonly string[];
  allowPrivateNetworks: boolean;
  blockSensitiveTlds: boolean;
  maxRedirects: number;
  allowHttpsDowngrade: boolean;
  allowRelativeRedirects: boolean;
  maxUrlLength: number;
}

export interface CompiledOutboundPolicyResult {
  ok: boolean;
  errors: readonly PolicyCompileError[];
  normalizedPolicy?: NormalizedOutboundUrlPolicy;
  canonicalPolicyHash?: string;
}

export interface CompiledOutboundPolicySuccess {
  ok: true;
  errors: readonly [];
  normalizedPolicy: NormalizedOutboundUrlPolicy;
  canonicalPolicyHash: string;
}

export interface CompileOutboundPolicyOptions {
  /** When `true`, throws `OutboundPolicyCompileError` if compilation fails. Defaults to `false`. */
  strict?: boolean;
}

export class OutboundPolicyCompileError extends Error {
  public readonly code = 'MCP_CORDON_POLICY_COMPILE_ERROR';
  public readonly errors: readonly PolicyCompileError[];

  constructor(errors: readonly PolicyCompileError[]) {
    const summary = errors
      .map((e) => `[${e.code}] ${e.field}: ${e.message}`)
      .join('; ');
    super(
      `mcp-cordon: outbound policy compilation failed (${errors.length} error(s)): ${summary}`
    );
    this.name = 'OutboundPolicyCompileError';
    this.errors = errors;
  }
}

export interface OutboundUrlCheckResult {
  allowed: boolean;
  reason?: OutboundUrlDenyReason;
  ruleId?: string;
  normalizedUrl?: string;
  protocol?: string;
  hostname?: string;
  port?: number;
  isIpLiteral?: boolean;
  canonicalIp?: string;
  blockedIp?: string;
  ssrfCategory?: IpBlockCategory;
  /** Canonical IP addresses validated for this host (for IP-pinned socket connections). */
  validatedIps?: readonly string[];
  /** Actionable, zero-echo SteerGen recovery hint populated on denials. */
  recoveryHint?: string;
}

export interface ResolvedAddressCheckOptions {
  /** Optional CNAME chain targets resolved for the hostname (validated against SSRF & blockedHosts). */
  cnameChain?: readonly string[];
}

export interface RedirectHopInput {
  location: string;
  resolvedIps?: readonly string[];
  cnameChain?: readonly string[];
}

export interface RedirectHopCheckOptions {
  /** Current zero-based hop index (0 for the first redirect). Defaults to `0`. */
  hopIndex?: number;
  /** Optional resolved IPs for the redirect target host (for DNS-rebinding defense). */
  resolvedIps?: readonly string[];
  /** Optional CNAME chain for the redirect target host. */
  cnameChain?: readonly string[];
  /** Previously visited normalized URLs to detect redirect loops. */
  visitedUrls?: ReadonlySet<string>;
}

export interface RedirectChainCheckOptions {
  /** Optional DNS-resolved IPs for the initial URL. */
  initialResolvedIps?: readonly string[];
  /** Optional CNAME chain for the initial URL. */
  initialCnameChain?: readonly string[];
}

export interface RedirectChainCheckResult {
  allowed: boolean;
  finalUrl?: string;
  hops: OutboundUrlCheckResult[];
  blockedAtHop?: number;
  reason?: OutboundUrlDenyReason;
  ruleId?: string;
  initialValidatedIps?: readonly string[];
  recoveryHint?: string;
}

export interface HttpHeaderValidationResult {
  valid: boolean;
  reason?: 'invalid_header_name' | 'invalid_header_value';
  ruleId?: string;
  headerName?: string;
  recoveryHint?: string;
}

export interface UrlViolationFinding {
  fieldPath: string;
  reason: OutboundUrlDenyReason | 'max_depth_exceeded';
  ruleId: string;
  recoveryHint?: string;
}

export const DEFAULT_ALLOWED_PROTOCOLS: readonly string[] = ['https:'];
export const DEFAULT_MAX_REDIRECTS = 5;
export const DEFAULT_MAX_URL_LENGTH = 8192;
export const DEFAULT_MAX_URL_INSPECT_DEPTH = 64;
export const SENSITIVE_TLDS: readonly string[] = ['.gov', '.mil', '.edu', '.int'];

const SENSITIVE_TLD_LABELS = new Set(['gov', 'mil', 'edu', 'int']);
const PROTOCOL_PATTERN_RE = /^[a-zA-Z][a-zA-Z0-9+.-]*:?$/;
const STRICT_CIDR_PREFIX_RE = /^(?:0|[1-9][0-9]{0,2})$/;

const PROTOCOL_DEFAULT_PORTS: Readonly<Record<string, number>> = {
  'https:': 443,
  'http:': 80,
};

const DEFAULT_BLOCKED_EXACT_HOSTS = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata',
  'metadata.google.internal',
  'metadata.goog',
  'metadata.azure.com',
  'metadata.tencentyun.com',
  'metadata.aliyun.internal',
  'metadata.packet.net',
  'metadata.platformequinix.com',
  'instance-data',
  'instance-data.ec2.internal',
]);

const DEFAULT_BLOCKED_HOST_SUFFIXES: readonly string[] = [
  '.localhost',
  '.local',
  '.internal',
  '.localdomain',
  '.home.arpa',
];

interface BuiltinCidrRule {
  cidr: ParsedCidr;
  category: IpBlockCategory;
}

const IPV4_MAX = 0xffffffffn;
const IPV6_MAX = (1n << 128n) - 1n;
const IPV4_MAPPED_PREFIX = 0xffffn << 32n;
const IPV4_MAPPED_MASK = IPV6_MAX ^ IPV4_MAX;

const ASCII_WHITESPACE_OR_CONTROL_RE = /[\x00-\x20\x7f-\x9f\u2028\u2029]/;
const CONTROL_OR_LINE_BREAK_RE = /[\x00-\x1f\x7f-\x9f\u2028\u2029]/;
const PRINTABLE_ASCII_ONLY_RE = /^[\x21-\x7e]+$/;
const MALFORMED_PERCENT_RE = /%(?![0-9a-fA-F]{2})/;
const PERCENT_RUN_RE = /(?:%[0-9a-fA-F]{2})+/g;
const MULTI_PERCENT_RUN_RE = /(?:%[0-9a-fA-F]{2}){2,}/g;
const ASCII_PERCENT_RE = /%([0-7][0-9a-fA-F])/g;
const SMUGGLED_CONTROL_PERCENT_RE =
  /%(?:25)*(?:0[0-9a-fA-F]|1[0-9a-fA-F]|7[fF]|c[01]|c2%(?:25)*[89][0-9a-fA-F]|e2%(?:25)*80%(?:25)*a[89])/i;
const URL_SCHEME_RE = /^([a-zA-Z][a-zA-Z0-9+.-]*):(.*)$/;
const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const IPV6_GROUP_RE = /^[0-9a-fA-F]{1,4}$/;
const PORT_DIGITS_RE = /^[1-9][0-9]{0,4}$/;
const HTTP_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const HTTP_HEADER_VALUE_RE = /^[\x20-\x7e]*$/;
const SENSITIVE_REDIRECT_HEADERS = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'host',
]);
const PUNYCODE_DISALLOWED_CHAR_RE = /[\x00-\x20\x7f-\x9f\u2028\u2029\/\\@:?#%[\].\u3002\uff0e\uff61]/;
const UTF8_FATAL_DECODER = new TextDecoder('utf-8', { fatal: true });

const PUNY_BASE = 36;
const PUNY_TMIN = 1;
const PUNY_TMAX = 26;
const PUNY_SKEW = 38;
const PUNY_DAMP = 700;
const PUNY_INITIAL_BIAS = 72;
const PUNY_INITIAL_N = 128;
const PUNY_MAX_INT = 0x7fffffff;
const UNICODE_MAX_CP = 0x10ffff;

function punycodeAdapt(delta: number, numPoints: number, firstTime: boolean): number {
  let d = firstTime ? Math.floor(delta / PUNY_DAMP) : delta >> 1;
  d += Math.floor(d / numPoints);
  let k = 0;
  const threshold = ((PUNY_BASE - PUNY_TMIN) * PUNY_TMAX) >> 1;
  while (d > threshold) {
    d = Math.floor(d / (PUNY_BASE - PUNY_TMIN));
    k += PUNY_BASE;
  }
  return k + Math.floor(((PUNY_BASE - PUNY_TMIN + 1) * d) / (d + PUNY_SKEW));
}

function punycodeDigitToValue(code: number): number {
  if (code >= 0x61 && code <= 0x7a) return code - 0x61; // a-z -> 0..25
  if (code >= 0x30 && code <= 0x39) return code - 0x30 + 26; // 0-9 -> 26..35
  return -1;
}

function punycodeValueToDigit(digit: number): string {
  return digit < 26
    ? String.fromCharCode(0x61 + digit)
    : String.fromCharCode(0x30 + (digit - 26));
}

function encodePunycodeCodePoints(codePoints: readonly number[]): string | null {
  const output: string[] = [];
  for (const cp of codePoints) {
    if (cp < 0x80) {
      output.push(String.fromCharCode(cp));
    }
  }
  const basicLength = output.length;
  let handled = basicLength;
  if (basicLength > 0) {
    output.push('-');
  }
  let n = PUNY_INITIAL_N;
  let delta = 0;
  let bias = PUNY_INITIAL_BIAS;

  while (handled < codePoints.length) {
    let m = UNICODE_MAX_CP + 1;
    for (const cp of codePoints) {
      if (cp >= n && cp < m) {
        m = cp;
      }
    }
    if (m - n > Math.floor((PUNY_MAX_INT - delta) / (handled + 1))) {
      return null;
    }
    delta += (m - n) * (handled + 1);
    n = m;

    for (const cp of codePoints) {
      if (cp < n) {
        delta++;
        if (delta > PUNY_MAX_INT) return null;
      } else if (cp === n) {
        let q = delta;
        for (let k = PUNY_BASE; ; k += PUNY_BASE) {
          const t =
            k <= bias
              ? PUNY_TMIN
              : k >= bias + PUNY_TMAX
                ? PUNY_TMAX
                : k - bias;
          if (q < t) break;
          output.push(punycodeValueToDigit(t + ((q - t) % (PUNY_BASE - t))));
          q = Math.floor((q - t) / (PUNY_BASE - t));
        }
        output.push(punycodeValueToDigit(q));
        bias = punycodeAdapt(delta, handled + 1, handled === basicLength);
        delta = 0;
        handled++;
      }
    }
    delta++;
    n++;
  }
  return output.join('');
}

/**
 * Strictly decodes an RFC 3492 punycode payload (the part after `xn--`).
 * Verifies overflow safety, valid Unicode scalar values, at least one non-ASCII code point,
 * and canonical round-trip equivalence.
 */
function decodePunycodeLabel(encoded: string): string | null {
  if (!encoded || encoded.length > 59) return null;
  const output: number[] = [];
  const delim = encoded.lastIndexOf('-');
  let pos = 0;
  if (delim === 0) {
    // Leading hyphen with zero basic code points is non-canonical in RFC 3492.
    return null;
  }
  if (delim > 0) {
    for (let j = 0; j < delim; j++) {
      const cp = encoded.charCodeAt(j);
      if (cp >= 0x80) return null;
      output.push(cp);
    }
    pos = delim + 1;
    if (pos >= encoded.length) {
      // Trailing delimiter with no non-ASCII deltas is invalid for an A-label.
      return null;
    }
  }

  let n = PUNY_INITIAL_N;
  let i = 0;
  let bias = PUNY_INITIAL_BIAS;
  let nonAsciiCount = 0;

  while (pos < encoded.length) {
    const oldi = i;
    let w = 1;
    for (let k = PUNY_BASE; ; k += PUNY_BASE) {
      if (pos >= encoded.length) return null;
      const digit = punycodeDigitToValue(encoded.charCodeAt(pos++));
      if (digit < 0) return null;
      if (digit > Math.floor((PUNY_MAX_INT - i) / w)) return null;
      i += digit * w;
      const t =
        k <= bias
          ? PUNY_TMIN
          : k >= bias + PUNY_TMAX
            ? PUNY_TMAX
            : k - bias;
      if (digit < t) break;
      if (w > Math.floor(PUNY_MAX_INT / (PUNY_BASE - t))) return null;
      w *= PUNY_BASE - t;
    }

    const outLen = output.length + 1;
    bias = punycodeAdapt(i - oldi, outLen, oldi === 0);
    const nDelta = Math.floor(i / outLen);
    if (nDelta > UNICODE_MAX_CP - n) return null;
    n += nDelta;
    i %= outLen;

    // Reject ASCII values encoded via delta, surrogates, and out-of-range code points.
    if (n < 0x80 || (n >= 0xd800 && n <= 0xdfff) || n > UNICODE_MAX_CP) {
      return null;
    }
    output.splice(i, 0, n);
    nonAsciiCount++;
    i++;
    if (output.length > 63) return null;
  }

  if (nonAsciiCount === 0) return null;

  // Enforce canonical RFC 3492 round-trip encoding.
  const reencoded = encodePunycodeCodePoints(output);
  if (reencoded !== encoded) {
    return null;
  }

  return String.fromCodePoint(...output);
}

function decodePercentRunsStrictUtf8(input: string, multiPass = false): string | null {
  let failed = false;
  const pattern = multiPass ? MULTI_PERCENT_RUN_RE : PERCENT_RUN_RE;
  let decoded = input.replace(pattern, (run) => {
    if (failed) return run;
    const byteLen = run.length / 3;
    const bytes = new Uint8Array(byteLen);
    for (let i = 0; i < byteLen; i++) {
      bytes[i] = parseInt(run.slice(i * 3 + 1, i * 3 + 3), 16);
    }
    try {
      return UTF8_FATAL_DECODER.decode(bytes);
    } catch {
      failed = true;
      return run;
    }
  });
  if (failed) return null;
  if (multiPass) {
    // On pass >= 2 (after `%25` decoded to literal `%`), decode single ASCII escapes
    // (`%0a`, `%0d`, `%00`, `%25`) while avoiding false positives on literal `%` + word
    // like `?q=100%25facade` -> `?q=100%facade` (`%fa` = 0xFA >= 0x80).
    decoded = decoded.replace(ASCII_PERCENT_RE, (_, hex: string) =>
      String.fromCharCode(parseInt(hex, 16))
    );
  }
  return decoded;
}

function hasSmuggledOrInvalidPercentEncoding(input: string): boolean {
  if (MALFORMED_PERCENT_RE.test(input)) {
    return true;
  }
  if (SMUGGLED_CONTROL_PERCENT_RE.test(input)) {
    return true;
  }
  if (!input.includes('%')) {
    return false;
  }

  let current = input;
  for (let pass = 0; pass < 5; pass++) {
    const decoded = decodePercentRunsStrictUtf8(current, pass > 0);
    if (decoded === null) {
      return true;
    }
    if (CONTROL_OR_LINE_BREAK_RE.test(decoded)) {
      return true;
    }
    if (decoded === current) {
      break;
    }
    current = decoded;
  }
  return false;
}

function validateUrlLength(
  rawUrl: string,
  maxUrlLength: number
): { ok: true } | { ok: false; ruleId: string } {
  if (
    typeof maxUrlLength !== 'number' ||
    !Number.isFinite(maxUrlLength) ||
    maxUrlLength < 0
  ) {
    return { ok: false, ruleId: 'egress_invalid_max_url_length' };
  }
  if (rawUrl.length > maxUrlLength) {
    return { ok: false, ruleId: 'egress_url_too_long' };
  }
  if (rawUrl.normalize('NFKC').length > maxUrlLength) {
    return { ok: false, ruleId: 'egress_url_too_long' };
  }
  return { ok: true };
}

function formatIpv4(val: bigint): string {
  const a = Number((val >> 24n) & 0xffn);
  const b = Number((val >> 16n) & 0xffn);
  const c = Number((val >> 8n) & 0xffn);
  const d = Number(val & 0xffn);
  return `${a}.${b}.${c}.${d}`;
}

function formatIpv6Canonical(val: bigint): string {
  if ((val & IPV4_MAPPED_MASK) === IPV4_MAPPED_PREFIX) {
    return `::ffff:${formatIpv4(val & IPV4_MAX)}`;
  }

  const groups: number[] = [];
  for (let shift = 112n; shift >= 0n; shift -= 16n) {
    groups.push(Number((val >> shift) & 0xffffn));
  }

  // RFC 5952: compress the longest run of >= 2 consecutive zero groups (leftmost wins ties).
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;

  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (curStart === -1) {
        curStart = i;
        curLen = 1;
      } else {
        curLen++;
      }
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }

  if (bestLen < 2) {
    return groups.map((g) => g.toString(16)).join(':');
  }

  const left = groups
    .slice(0, bestStart)
    .map((g) => g.toString(16))
    .join(':');
  const right = groups
    .slice(bestStart + bestLen)
    .map((g) => g.toString(16))
    .join(':');
  return `${left}::${right}`;
}

function parseIpv4Part(part: string): bigint | null {
  if (!part || part.length > 64) return null;
  if (/^0[xX][0-9a-fA-F]+$/.test(part)) {
    const significant = part.slice(2).replace(/^0+/, '');
    if (significant.length > 8) return null;
    return significant ? BigInt(`0x${significant}`) : 0n;
  }
  if (/^0[0-7]+$/.test(part)) {
    const significant = part.replace(/^0+/, '');
    if (significant.length > 11) return null;
    return significant ? BigInt(`0o${significant}`) : 0n;
  }
  if (/^(?:0|[1-9][0-9]*)$/.test(part)) {
    if (part.length > 10) return null;
    return BigInt(part);
  }
  return null;
}

function parseIpv4StrictQuad(input: string): bigint | null {
  const parts = input.split('.');
  if (parts.length !== 4) return null;
  let val = 0n;
  for (const part of parts) {
    if (!/^(?:0|[1-9][0-9]{0,2})$/.test(part)) return null;
    const num = Number(part);
    if (num > 255) return null;
    val = (val << 8n) | BigInt(num);
  }
  return val;
}

function parseIpv4Legacy(input: string): ParsedIpAddress | null {
  if (!input || input.startsWith('.') || input.endsWith('.')) {
    return null;
  }
  const parts = input.split('.');
  if (parts.length < 1 || parts.length > 4) {
    return null;
  }

  const nums: bigint[] = [];
  for (const part of parts) {
    const parsed = parseIpv4Part(part);
    if (parsed === null) {
      return null;
    }
    nums.push(parsed);
  }

  let value: bigint;
  if (nums.length === 1) {
    if (nums[0]! > IPV4_MAX) return null;
    value = nums[0]!;
  } else if (nums.length === 2) {
    if (nums[0]! > 255n || nums[1]! > 0xffffffn) return null;
    value = (nums[0]! << 24n) | nums[1]!;
  } else if (nums.length === 3) {
    if (nums[0]! > 255n || nums[1]! > 255n || nums[2]! > 0xffffn) return null;
    value = (nums[0]! << 24n) | (nums[1]! << 16n) | nums[2]!;
  } else {
    if (
      nums[0]! > 255n ||
      nums[1]! > 255n ||
      nums[2]! > 255n ||
      nums[3]! > 255n
    ) {
      return null;
    }
    value =
      (nums[0]! << 24n) | (nums[1]! << 16n) | (nums[2]! << 8n) | nums[3]!;
  }

  return {
    version: 4,
    canonical: formatIpv4(value),
    value,
  };
}

function looksLikeMalformedIpv4(host: string): boolean {
  if (!host || host.includes(':')) return false;
  const parts = host.split('.');
  if (parts.length < 1 || parts.length > 4) return false;
  // In WHATWG URL / RFC 1123, an all-numeric final label (or hex 0x... / octal 08... parts)
  // indicates an IPv4 parsing attempt that failed bounds/radix validation and must fail closed.
  return parts.every((p) => /^(?:0[xX][0-9a-fA-F]*|[0-9]+)$/.test(p));
}

function parseIpv6(input: string): ParsedIpAddress | null {
  let body = input;
  if (body.startsWith('[') || body.endsWith(']')) {
    if (!body.startsWith('[') || !body.endsWith(']')) {
      return null;
    }
    body = body.slice(1, -1);
  }

  if (!body || !body.includes(':')) {
    return null;
  }

  let zoneId: string | undefined;
  const percentIdx = body.indexOf('%');
  if (percentIdx !== -1) {
    const rawZone = body.slice(percentIdx + 1);
    body = body.slice(0, percentIdx);
    if (
      !rawZone ||
      ASCII_WHITESPACE_OR_CONTROL_RE.test(rawZone) ||
      !PRINTABLE_ASCII_ONLY_RE.test(rawZone)
    ) {
      return null;
    }
    zoneId =
      rawZone.length > 2 && rawZone.slice(0, 2) === '25'
        ? rawZone.slice(2)
        : rawZone;
    if (!zoneId) {
      return null;
    }
  }

  // Handle embedded dotted-quad IPv4 suffix (e.g. ::ffff:127.0.0.1)
  if (body.includes('.')) {
    const lastColon = body.lastIndexOf(':');
    if (lastColon === -1) return null;
    const ipv4Suffix = body.slice(lastColon + 1);
    const v4Val = parseIpv4StrictQuad(ipv4Suffix);
    if (v4Val === null) return null;
    const hi = Number((v4Val >> 16n) & 0xffffn).toString(16);
    const lo = Number(v4Val & 0xffffn).toString(16);
    body = `${body.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleColonParts = body.split('::');
  if (doubleColonParts.length > 2) {
    return null;
  }

  let groups: string[];
  if (doubleColonParts.length === 2) {
    const left = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
    const right = doubleColonParts[1] ? doubleColonParts[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) {
      return null;
    }
    groups = [...left, ...new Array<string>(missing).fill('0'), ...right];
  } else {
    groups = body.split(':');
    if (groups.length !== 8) {
      return null;
    }
  }

  let value = 0n;
  for (const grp of groups) {
    if (!IPV6_GROUP_RE.test(grp)) {
      return null;
    }
    value = (value << 16n) | BigInt(parseInt(grp, 16));
  }

  const isMapped = (value & IPV4_MAPPED_MASK) === IPV4_MAPPED_PREFIX;
  const mappedIpv4Value = isMapped ? value & IPV4_MAX : undefined;
  const mappedIpv4 =
    mappedIpv4Value !== undefined ? formatIpv4(mappedIpv4Value) : undefined;

  return {
    version: 6,
    canonical: formatIpv6Canonical(value),
    value,
    ...(zoneId !== undefined ? { zoneId } : {}),
    ...(mappedIpv4 !== undefined ? { mappedIpv4, mappedIpv4Value } : {}),
  };
}

/**
 * Parses and normalizes an IPv4 (including decimal, hex, octal, and short forms)
 * or IPv6 (compressed, full, bracketed, IPv4-mapped, and zone-ID forms) address.
 * Returns `null` if the input is not a valid IP literal.
 */
export function parseIpAddress(input: string): ParsedIpAddress | null {
  if (typeof input !== 'string' || !input || ASCII_WHITESPACE_OR_CONTROL_RE.test(input)) {
    return null;
  }
  if (input.includes(':') || input.startsWith('[') || input.endsWith(']')) {
    return parseIpv6(input);
  }
  return parseIpv4Legacy(input);
}

/**
 * Parses an IPv4 or IPv6 CIDR range (or bare IP treated as `/32` or `/128`).
 * Throws an `Error` if malformed.
 */
export function parseCidr(cidrInput: string): ParsedCidr {
  if (typeof cidrInput !== 'string' || !cidrInput.trim()) {
    throw new Error(`mcp-cordon: invalid CIDR "${String(cidrInput)}"`);
  }
  const trimmed = cidrInput.trim();
  const slashIdx = trimmed.indexOf('/');
  const ipPart = slashIdx === -1 ? trimmed : trimmed.slice(0, slashIdx);
  const prefixPart = slashIdx === -1 ? undefined : trimmed.slice(slashIdx + 1);

  const parsedIp = parseIpAddress(ipPart);
  if (!parsedIp || parsedIp.zoneId !== undefined) {
    throw new Error(`mcp-cordon: invalid IP in CIDR "${cidrInput}"`);
  }

  const totalBits = parsedIp.version === 4 ? 32 : 128;
  let prefixLength = totalBits;
  if (prefixPart !== undefined) {
    if (!/^[0-9]{1,3}$/.test(prefixPart)) {
      throw new Error(`mcp-cordon: invalid prefix length in CIDR "${cidrInput}"`);
    }
    prefixLength = Number(prefixPart);
    if (prefixLength < 0 || prefixLength > totalBits) {
      throw new Error(`mcp-cordon: prefix length out of range in CIDR "${cidrInput}"`);
    }
  }

  const allOnes = parsedIp.version === 4 ? IPV4_MAX : IPV6_MAX;
  const hostBits = BigInt(totalBits - prefixLength);
  const mask =
    prefixLength === 0 ? 0n : allOnes ^ ((1n << hostBits) - 1n);

  return {
    raw: `${parsedIp.canonical}/${prefixLength}`,
    version: parsedIp.version,
    prefixLength,
    network: parsedIp.value & mask,
    mask,
  };
}

function ipValueMatchesCidr(value: bigint, version: 4 | 6, cidr: ParsedCidr): boolean {
  if (cidr.version !== version) return false;
  return (value & cidr.mask) === cidr.network;
}

const DEFAULT_BLOCKED_IPV4_CIDRS: readonly BuiltinCidrRule[] = [
  { cidr: parseCidr('0.0.0.0/8'), category: 'unspecified' },
  { cidr: parseCidr('10.0.0.0/8'), category: 'private' },
  { cidr: parseCidr('100.64.0.0/10'), category: 'cgnat' },
  { cidr: parseCidr('127.0.0.0/8'), category: 'loopback' },
  { cidr: parseCidr('169.254.0.0/16'), category: 'link_local' },
  { cidr: parseCidr('172.16.0.0/12'), category: 'private' },
  { cidr: parseCidr('192.0.0.0/24'), category: 'reserved' },
  { cidr: parseCidr('192.0.2.0/24'), category: 'reserved' },
  { cidr: parseCidr('192.88.99.0/24'), category: 'reserved' },
  { cidr: parseCidr('192.168.0.0/16'), category: 'private' },
  { cidr: parseCidr('198.18.0.0/15'), category: 'reserved' },
  { cidr: parseCidr('198.51.100.0/24'), category: 'reserved' },
  { cidr: parseCidr('203.0.113.0/24'), category: 'reserved' },
  { cidr: parseCidr('224.0.0.0/4'), category: 'multicast' },
  { cidr: parseCidr('240.0.0.0/4'), category: 'reserved' },
];

const DEFAULT_BLOCKED_IPV6_CIDRS: readonly BuiltinCidrRule[] = [
  { cidr: parseCidr('::/128'), category: 'unspecified' },
  { cidr: parseCidr('::1/128'), category: 'loopback' },
  { cidr: parseCidr('::/96'), category: 'reserved' },
  { cidr: parseCidr('::ffff:0:0:0/96'), category: 'reserved' },
  { cidr: parseCidr('64:ff9b::/96'), category: 'reserved' },
  { cidr: parseCidr('64:ff9b:1::/48'), category: 'reserved' },
  { cidr: parseCidr('100::/64'), category: 'reserved' },
  { cidr: parseCidr('2001::/32'), category: 'reserved' },
  { cidr: parseCidr('2001:2::/48'), category: 'reserved' },
  { cidr: parseCidr('2001:10::/28'), category: 'reserved' },
  { cidr: parseCidr('2001:20::/28'), category: 'reserved' },
  { cidr: parseCidr('2001:db8::/32'), category: 'reserved' },
  { cidr: parseCidr('2002::/16'), category: 'reserved' },
  { cidr: parseCidr('3fff::/20'), category: 'reserved' },
  { cidr: parseCidr('5f00::/16'), category: 'reserved' },
  { cidr: parseCidr('fc00::/7'), category: 'private' },
  { cidr: parseCidr('fe80::/10'), category: 'link_local' },
  { cidr: parseCidr('fec0::/10'), category: 'private' },
  { cidr: parseCidr('ff00::/8'), category: 'multicast' },
];

const IPV6_GLOBAL_UNICAST_CIDR = parseCidr('2000::/3');

function withIpRecoveryHint(res: IpCheckResult): IpCheckResult {
  if (res.allowed || res.recoveryHint !== undefined) {
    return res;
  }
  return {
    ...res,
    recoveryHint: resolveRecoveryHint({
      category: 'egress',
      reason: res.parsed ? 'ssrf_blocked' : 'invalid_ip',
      ruleId: res.ruleId,
    }),
  };
}

function withUrlRecoveryHint(res: OutboundUrlCheckResult): OutboundUrlCheckResult {
  if (res.allowed || res.recoveryHint !== undefined) {
    return res;
  }
  return {
    ...res,
    recoveryHint: resolveRecoveryHint({
      category: 'egress',
      reason: res.reason,
      ruleId: res.ruleId,
    }),
  };
}

/**
 * Checks whether an IP literal is permitted under default SSRF block ranges and optional custom CIDRs.
 */
export function checkIpAddress(
  ipInput: string,
  options?: IpCheckOptions
): IpCheckResult {
  return withIpRecoveryHint(checkIpAddressCore(ipInput, options));
}

function checkIpAddressCore(
  ipInput: string,
  options?: IpCheckOptions
): IpCheckResult {
  const parsed = parseIpAddress(ipInput);
  if (!parsed) {
    return {
      allowed: false,
      ruleId: 'egress_invalid_ip',
    };
  }

  const customCidrs = (options?.blockedCidrs ?? []).map(parseCidr);

  // Check custom blocked CIDRs first (applies even when allowPrivateNetworks is true).
  for (const cidr of customCidrs) {
    if (ipMatchesCidrSymmetric(parsed, cidr)) {
      return {
        allowed: false,
        parsed,
        category: 'custom_blocked_cidr',
        ruleId: `egress_blocked_cidr:${cidr.raw}`,
        matchedCidr: cidr.raw,
      };
    }
  }

  if (options?.allowPrivateNetworks) {
    if (parsed.zoneId !== undefined) {
      return {
        allowed: false,
        parsed,
        ruleId: 'egress_ipv6_zone_id_not_allowed',
      };
    }
    return { allowed: true, parsed };
  }

  if (parsed.version === 4) {
    for (const rule of DEFAULT_BLOCKED_IPV4_CIDRS) {
      if (ipValueMatchesCidr(parsed.value, 4, rule.cidr)) {
        return {
          allowed: false,
          parsed,
          category: rule.category,
          ruleId: `egress_ssrf_${rule.category}:${rule.cidr.raw}`,
          matchedCidr: rule.cidr.raw,
        };
      }
    }
    return { allowed: true, parsed };
  }

  // IPv6: if IPv4-mapped (::ffff:0:0/96), apply full IPv4 SSRF checks to the embedded IPv4 address.
  if (parsed.mappedIpv4Value !== undefined) {
    for (const rule of DEFAULT_BLOCKED_IPV4_CIDRS) {
      if (ipValueMatchesCidr(parsed.mappedIpv4Value, 4, rule.cidr)) {
        return {
          allowed: false,
          parsed,
          category: rule.category,
          ruleId: `egress_ssrf_${rule.category}:${rule.cidr.raw}`,
          matchedCidr: rule.cidr.raw,
        };
      }
    }
    return { allowed: true, parsed };
  }

  for (const rule of DEFAULT_BLOCKED_IPV6_CIDRS) {
    if (ipValueMatchesCidr(parsed.value, 6, rule.cidr)) {
      return {
        allowed: false,
        parsed,
        category: rule.category,
        ruleId: `egress_ssrf_${rule.category}:${rule.cidr.raw}`,
        matchedCidr: rule.cidr.raw,
      };
    }
  }

  // Block unassigned / non-global-unicast IPv6 ranges outside IANA 2000::/3.
  if (!ipValueMatchesCidr(parsed.value, 6, IPV6_GLOBAL_UNICAST_CIDR)) {
    return {
      allowed: false,
      parsed,
      category: 'reserved',
      ruleId: 'egress_ssrf_reserved:non_global_ipv6',
    };
  }

  // Reject IPv6 zone IDs on public literals as well so direct checkIpAddress matches URL/DNS flows.
  if (parsed.zoneId !== undefined) {
    return {
      allowed: false,
      parsed,
      ruleId: 'egress_ipv6_zone_id_not_allowed',
    };
  }

  return { allowed: true, parsed };
}

function isDefaultBlockedHostname(hostLower: string): string | undefined {
  const stripped = hostLower.replace(/\.+$/, '');
  if (!stripped) return undefined;
  if (DEFAULT_BLOCKED_EXACT_HOSTS.has(stripped)) {
    return stripped;
  }
  for (const suffix of DEFAULT_BLOCKED_HOST_SUFFIXES) {
    if (stripped.endsWith(suffix) && stripped.length > suffix.length) {
      return `*${suffix}`;
    }
  }
  return undefined;
}

function normalizeHostPattern(pattern: string): string | null {
  const trimmed = pattern.trim().toLowerCase();
  if (!trimmed || ASCII_WHITESPACE_OR_CONTROL_RE.test(trimmed)) {
    return null;
  }
  // Strip optional brackets around IPv6 patterns.
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    const parsed = parseIpAddress(trimmed);
    return parsed ? parsed.canonical : null;
  }
  // Reject unsafe bare wildcards or malformed wildcard placements.
  if (trimmed === '*' || trimmed === '*.' || trimmed === '**') {
    return null;
  }
  if (trimmed.startsWith('*.')) {
    const suffix = trimmed.slice(2);
    if (
      !suffix ||
      suffix.includes('*') ||
      suffix.startsWith('.') ||
      suffix.endsWith('.') ||
      suffix.includes('..')
    ) {
      return null;
    }
    return `*.${suffix}`;
  }
  if (trimmed.includes('*')) {
    return null;
  }
  const asIp = parseIpAddress(trimmed);
  if (asIp) {
    return asIp.canonical;
  }
  if (trimmed.startsWith('.') || trimmed.endsWith('.') || trimmed.includes('..')) {
    return null;
  }
  return trimmed;
}

function stripTrailingDots(input: string): string {
  let end = input.length;
  while (end > 0 && input.charCodeAt(end - 1) === 0x2e) {
    end--;
  }
  return end === input.length ? input : input.slice(0, end);
}

function ipMatchesCidrSymmetric(parsed: ParsedIpAddress, cidr: ParsedCidr): boolean {
  if (ipValueMatchesCidr(parsed.value, parsed.version, cidr)) {
    return true;
  }
  if (
    parsed.mappedIpv4Value !== undefined &&
    ipValueMatchesCidr(parsed.mappedIpv4Value, 4, cidr)
  ) {
    return true;
  }
  if (
    parsed.version === 4 &&
    cidr.version === 6 &&
    ipValueMatchesCidr(IPV4_MAPPED_PREFIX | parsed.value, 6, cidr)
  ) {
    return true;
  }
  return false;
}

function matchSensitiveTld(hostLower: string): string | undefined {
  const stripped = stripTrailingDots(hostLower);
  if (!stripped) return undefined;
  const lastDot = stripped.lastIndexOf('.');
  const tldLabel = lastDot === -1 ? stripped : stripped.slice(lastDot + 1);
  return SENSITIVE_TLD_LABELS.has(tldLabel) ? `.${tldLabel}` : undefined;
}

function formatCanonicalCidr(cidr: ParsedCidr): string {
  const ipStr =
    cidr.version === 4
      ? formatIpv4(cidr.network)
      : formatIpv6Canonical(cidr.network);
  return `${ipStr}/${cidr.prefixLength}`;
}

function parseStrictCidr(raw: string): ParsedCidr | null {
  if (
    typeof raw !== 'string' ||
    raw.length === 0 ||
    !PRINTABLE_ASCII_ONLY_RE.test(raw) ||
    raw.includes('[') ||
    raw.includes(']')
  ) {
    return null;
  }
  const firstSlash = raw.indexOf('/');
  const lastSlash = raw.lastIndexOf('/');
  if (firstSlash !== lastSlash) {
    return null;
  }
  const ipPart = firstSlash === -1 ? raw : raw.slice(0, firstSlash);
  const prefixPart = firstSlash === -1 ? undefined : raw.slice(firstSlash + 1);
  const parsedIp = parseIpAddress(ipPart);
  if (!parsedIp || parsedIp.zoneId !== undefined) {
    return null;
  }
  const totalBits = parsedIp.version === 4 ? 32 : 128;
  let prefixLength = totalBits;
  if (prefixPart !== undefined) {
    if (!STRICT_CIDR_PREFIX_RE.test(prefixPart)) {
      return null;
    }
    prefixLength = Number(prefixPart);
    if (prefixLength < 0 || prefixLength > totalBits) {
      return null;
    }
  }
  const allOnes = parsedIp.version === 4 ? IPV4_MAX : IPV6_MAX;
  const hostBits = BigInt(totalBits - prefixLength);
  const mask = prefixLength === 0 ? 0n : allOnes ^ ((1n << hostBits) - 1n);
  const network = parsedIp.value & mask;
  return {
    raw: `${parsedIp.version === 4 ? formatIpv4(network) : formatIpv6Canonical(network)}/${prefixLength}`,
    version: parsedIp.version,
    prefixLength,
    network,
    mask,
  };
}

function ipToHostCidr(ip: ParsedIpAddress): ParsedCidr {
  const prefixLength = ip.version === 4 ? 32 : 128;
  const mask = ip.version === 4 ? IPV4_MAX : IPV6_MAX;
  return {
    raw: `${ip.canonical}/${prefixLength}`,
    version: ip.version,
    prefixLength,
    network: ip.value,
    mask,
  };
}

function cidrsOverlapSameVersion(a: ParsedCidr, b: ParsedCidr): boolean {
  if (a.version !== b.version) return false;
  const commonMask = a.prefixLength <= b.prefixLength ? a.mask : b.mask;
  return (a.network & commonMask) === (b.network & commonMask);
}

function liftIpv4CidrToMappedIpv6(v4: ParsedCidr): ParsedCidr {
  const prefixLength = 96 + v4.prefixLength;
  const mask = IPV4_MAPPED_MASK | v4.mask;
  const network = IPV4_MAPPED_PREFIX | v4.network;
  return {
    raw: `${formatIpv6Canonical(network)}/${prefixLength}`,
    version: 6,
    prefixLength,
    network,
    mask,
  };
}

function cidrsOverlap(a: ParsedCidr, b: ParsedCidr): boolean {
  if (a.version === b.version) {
    return cidrsOverlapSameVersion(a, b);
  }
  if (a.version === 6 && b.version === 4) {
    return cidrsOverlapSameVersion(a, liftIpv4CidrToMappedIpv6(b));
  }
  return cidrsOverlapSameVersion(liftIpv4CidrToMappedIpv6(a), b);
}

function cidrContainedIn(inner: ParsedCidr, outer: ParsedCidr): boolean {
  if (inner.version !== outer.version) return false;
  if (inner.prefixLength < outer.prefixLength) return false;
  return (inner.network & outer.mask) === outer.network;
}

const IPV4_MAPPED_IPV6_CIDR: ParsedCidr = {
  raw: '::ffff:0.0.0.0/96',
  version: 6,
  prefixLength: 96,
  network: IPV4_MAPPED_PREFIX,
  mask: IPV4_MAPPED_MASK,
};

function hostMatchesPattern(normalizedHost: string, rawPattern: string): boolean {
  const trimmed = rawPattern.trim();
  if (trimmed.includes('/')) {
    const cidr = parseStrictCidr(trimmed);
    if (!cidr) return false;
    const hostIp = parseIpAddress(normalizedHost);
    if (!hostIp || hostIp.zoneId !== undefined) return false;
    return ipMatchesCidrSymmetric(hostIp, cidr);
  }
  const pattern = normalizeHostPattern(rawPattern);
  if (!pattern) return false;
  if (pattern.startsWith('*.')) {
    const suffix = pattern.slice(1); // '.example.com'
    // Strict dot-boundary subdomain match: must have at least one non-empty label before suffix.
    return (
      normalizedHost.endsWith(suffix) &&
      normalizedHost.length > suffix.length
    );
  }
  if (normalizedHost === pattern) {
    return true;
  }
  const hostIp = parseIpAddress(normalizedHost);
  const patternIp = parseIpAddress(pattern);
  if (
    hostIp &&
    patternIp &&
    hostIp.zoneId === undefined &&
    patternIp.zoneId === undefined
  ) {
    return (
      hostIp.canonical === patternIp.canonical ||
      hostIp.mappedIpv4 === patternIp.canonical ||
      patternIp.mappedIpv4 === hostIp.canonical
    );
  }
  return false;
}

function normalizeProtocolList(protocols?: readonly string[]): Set<string> {
  const src = protocols && protocols.length > 0 ? protocols : DEFAULT_ALLOWED_PROTOCOLS;
  const out = new Set<string>();
  for (const p of src) {
    const clean = p.trim().toLowerCase();
    if (!clean) continue;
    out.add(clean.endsWith(':') ? clean : `${clean}:`);
  }
  return out;
}

function isValidDnsHostname(hostLower: string): boolean {
  if (!hostLower || hostLower.length > 253) return false;
  if (hostLower.startsWith('.') || hostLower.endsWith('.') || hostLower.includes('..')) {
    return false;
  }
  const labels = hostLower.split('.');
  return labels.every((label) => DNS_LABEL_RE.test(label));
}

function validatePunycodeHostname(
  hostLower: string,
  policy: OutboundUrlPolicy
): { ok: true } | { ok: false; reason: OutboundUrlDenyReason; ruleId: string } {
  const labels = hostLower.split('.');
  let hasPunycode = false;
  const decodedLabels: string[] = [];

  for (const label of labels) {
    if (label.startsWith('xn--')) {
      hasPunycode = true;
      const decoded = decodePunycodeLabel(label.slice(4));
      if (decoded === null) {
        return {
          ok: false,
          reason: 'invalid_host',
          ruleId: 'egress_invalid_punycode',
        };
      }
      const nfkc = decoded.normalize('NFKC');
      const nfkd = decoded.normalize('NFKD');
      if (
        PUNYCODE_DISALLOWED_CHAR_RE.test(decoded) ||
        PUNYCODE_DISALLOWED_CHAR_RE.test(nfkc) ||
        PUNYCODE_DISALLOWED_CHAR_RE.test(nfkd) ||
        nfkc.length > 63
      ) {
        return {
          ok: false,
          reason: 'invalid_host',
          ruleId: 'egress_punycode_disallowed_char',
        };
      }
      decodedLabels.push(nfkc.toLowerCase());
    } else {
      decodedLabels.push(label);
    }
  }

  if (!hasPunycode) {
    return { ok: true };
  }

  const decodedHost = decodedLabels.join('.');
  const asIp = parseIpAddress(decodedHost);
  if (asIp) {
    const ipCheck = checkIpAddress(decodedHost, {
      allowPrivateNetworks: policy.allowPrivateNetworks,
      blockedCidrs: policy.blockedCidrs,
    });
    if (!ipCheck.allowed) {
      return {
        ok: false,
        reason: 'ssrf_blocked',
        ruleId: ipCheck.ruleId ?? 'egress_ssrf_blocked',
      };
    }
    return {
      ok: false,
      reason: 'invalid_host',
      ruleId: 'egress_punycode_ip_literal',
    };
  }
  if (looksLikeMalformedIpv4(decodedHost)) {
    return {
      ok: false,
      reason: 'invalid_host',
      ruleId: 'egress_punycode_ip_literal',
    };
  }
  if (!policy.allowPrivateNetworks) {
    const blockedName = isDefaultBlockedHostname(decodedHost);
    if (blockedName) {
      return {
        ok: false,
        reason: 'ssrf_blocked',
        ruleId: `egress_ssrf_hostname:${blockedName}`,
      };
    }
  }
  if (policy.blockSensitiveTlds) {
    const sensitiveTld = matchSensitiveTld(decodedHost);
    if (sensitiveTld) {
      return {
        ok: false,
        reason: 'host_blocked',
        ruleId: `egress_sensitive_tld:${sensitiveTld}`,
      };
    }
  }
  if (policy.blockedHosts && policy.blockedHosts.length > 0) {
    for (const pattern of policy.blockedHosts) {
      if (hostMatchesPattern(decodedHost, pattern)) {
        return {
          ok: false,
          reason: 'host_blocked',
          ruleId: `egress_host_blocked:${pattern}`,
        };
      }
    }
  }
  return { ok: true };
}

function canonicalizeUrlRest(rest: string): string {
  if (rest === '') {
    return '/';
  }
  let pathEnd = rest.length;
  for (let i = 0; i < rest.length; i++) {
    const ch = rest[i]!;
    if (ch === '?' || ch === '#') {
      pathEnd = i;
      break;
    }
  }
  const rawPath = rest.slice(0, pathEnd);
  const suffix = rest.slice(pathEnd);
  const canonicalPath =
    rawPath === '' ? '/' : resolveRelativePath('/', rawPath);
  return `${canonicalPath}${suffix}`;
}

function formatNormalizedUrl(
  protocol: string,
  normalizedHost: string,
  isIpv6: boolean,
  port: number,
  rest: string
): string {
  const hostPart = isIpv6 ? `[${normalizedHost}]` : normalizedHost;
  const defaultPort = PROTOCOL_DEFAULT_PORTS[protocol];
  const portPart = defaultPort === port ? '' : `:${port}`;
  const pathPart = canonicalizeUrlRest(rest);
  return `${protocol}//${hostPart}${portPart}${pathPart}`;
}

/**
 * Evaluates an outbound URL against deny-by-default domain/protocol/port policies,
 * URL-smuggling hygiene checks, and built-in SSRF protections.
 */
export function checkOutboundUrl(
  rawUrl: string,
  policy: OutboundUrlPolicy = {}
): OutboundUrlCheckResult {
  return withUrlRecoveryHint(checkOutboundUrlCore(rawUrl, policy));
}

function checkOutboundUrlCore(
  rawUrl: string,
  policy: OutboundUrlPolicy = {}
): OutboundUrlCheckResult {
  if (typeof rawUrl !== 'string' || rawUrl.length === 0) {
    return {
      allowed: false,
      reason: 'invalid_url',
      ruleId: 'egress_invalid_url',
    };
  }

  // 0. Enforce URL length bounds (raw and post-NFKC) before parsing.
  const maxUrlLength = policy.maxUrlLength ?? DEFAULT_MAX_URL_LENGTH;
  const lengthCheck = validateUrlLength(rawUrl, maxUrlLength);
  if (!lengthCheck.ok) {
    return {
      allowed: false,
      reason: 'invalid_url',
      ruleId: lengthCheck.ruleId,
    };
  }

  // 1. Reject raw whitespace, ASCII control chars, and backslashes before any URL parsing.
  if (ASCII_WHITESPACE_OR_CONTROL_RE.test(rawUrl) || rawUrl.includes('\\')) {
    return {
      allowed: false,
      reason: 'invalid_url',
      ruleId: 'egress_invalid_url',
    };
  }

  // 2. Reject malformed/overlong UTF-8 percent escapes and encoded control/line-break smuggling.
  if (hasSmuggledOrInvalidPercentEncoding(rawUrl)) {
    return {
      allowed: false,
      reason: 'encoding_smuggling',
      ruleId: 'egress_encoding_smuggling',
    };
  }

  // 3. Extract and validate protocol against allowlist (defaults to https: only).
  const schemeMatch = URL_SCHEME_RE.exec(rawUrl);
  if (!schemeMatch) {
    return {
      allowed: false,
      reason: 'invalid_url',
      ruleId: 'egress_invalid_url',
    };
  }
  const protocol = `${schemeMatch[1]!.toLowerCase()}:`;
  const afterScheme = schemeMatch[2]!;
  const allowedProtocols = normalizeProtocolList(policy.allowedProtocols);
  if (!allowedProtocols.has(protocol)) {
    return {
      allowed: false,
      reason: 'protocol_not_allowed',
      ruleId: 'egress_protocol_not_allowed',
      protocol,
    };
  }

  // 4. Require hierarchical authority (`scheme://authority...`).
  if (!afterScheme.startsWith('//')) {
    return {
      allowed: false,
      reason: 'invalid_url',
      ruleId: 'egress_invalid_url',
      protocol,
    };
  }

  const afterSlashes = afterScheme.slice(2);
  let authorityEnd = afterSlashes.length;
  for (let i = 0; i < afterSlashes.length; i++) {
    const ch = afterSlashes[i]!;
    if (ch === '/' || ch === '?' || ch === '#') {
      authorityEnd = i;
      break;
    }
  }
  const rawAuthority = afterSlashes.slice(0, authorityEnd);
  const rest = afterSlashes.slice(authorityEnd);

  if (!rawAuthority) {
    return {
      allowed: false,
      reason: 'invalid_host',
      ruleId: 'egress_empty_host',
      protocol,
    };
  }

  // Reject non-ASCII chars in authority (prevents fullwidth-dot / homograph / UTS46 divergence).
  if (!PRINTABLE_ASCII_ONLY_RE.test(rawAuthority)) {
    return {
      allowed: false,
      reason: 'invalid_host',
      ruleId: 'egress_non_ascii_host',
      protocol,
    };
  }

  // Reject non-ASCII chars across the entire URL path/query/fragment (prevents \u010d\u010a, fullwidth, etc.).
  if (rest.length > 0 && !PRINTABLE_ASCII_ONLY_RE.test(rest)) {
    return {
      allowed: false,
      reason: 'invalid_url',
      ruleId: 'egress_non_ascii_url',
      protocol,
    };
  }

  // 5. Reject userinfo (`user:pass@host`, `@host`, or encoded `%40` in authority).
  if (rawAuthority.includes('@') || /%40/i.test(rawAuthority)) {
    return {
      allowed: false,
      reason: 'userinfo_not_allowed',
      ruleId: 'egress_userinfo_not_allowed',
      protocol,
    };
  }

  // 6. Split host and optional port strictly.
  let rawHost: string;
  let rawPort: string | undefined;
  let isBracketedIpv6 = false;

  if (rawAuthority.startsWith('[')) {
    const closeIdx = rawAuthority.indexOf(']');
    if (closeIdx === -1) {
      return {
        allowed: false,
        reason: 'invalid_host',
        ruleId: 'egress_invalid_host',
        protocol,
      };
    }
    rawHost = rawAuthority.slice(0, closeIdx + 1);
    isBracketedIpv6 = true;
    const remainder = rawAuthority.slice(closeIdx + 1);
    if (remainder.length > 0) {
      if (!remainder.startsWith(':')) {
        return {
          allowed: false,
          reason: 'invalid_host',
          ruleId: 'egress_invalid_host',
          protocol,
        };
      }
      rawPort = remainder.slice(1);
    }
  } else {
    if (rawAuthority.includes('[') || rawAuthority.includes(']')) {
      return {
        allowed: false,
        reason: 'invalid_host',
        ruleId: 'egress_invalid_host',
        protocol,
      };
    }
    const firstColon = rawAuthority.indexOf(':');
    const lastColon = rawAuthority.lastIndexOf(':');
    if (firstColon !== lastColon) {
      return {
        allowed: false,
        reason: 'invalid_host',
        ruleId: 'egress_invalid_host',
        protocol,
      };
    }
    if (firstColon !== -1) {
      rawHost = rawAuthority.slice(0, firstColon);
      rawPort = rawAuthority.slice(firstColon + 1);
    } else {
      rawHost = rawAuthority;
    }

    // Reject percent-encoding inside non-IPv6 hostname/port (prevents %2e / %6cocalhost smuggling).
    if (rawHost.includes('%') || (rawPort !== undefined && rawPort.includes('%'))) {
      return {
        allowed: false,
        reason: 'encoding_smuggling',
        ruleId: 'egress_encoding_smuggling',
        protocol,
      };
    }
  }

  if (!rawHost) {
    return {
      allowed: false,
      reason: 'invalid_host',
      ruleId: 'egress_empty_host',
      protocol,
    };
  }

  let effectivePort: number;
  if (rawPort !== undefined) {
    if (!PORT_DIGITS_RE.test(rawPort)) {
      return {
        allowed: false,
        reason: 'invalid_url',
        ruleId: 'egress_invalid_port',
        protocol,
      };
    }
    effectivePort = Number(rawPort);
    if (effectivePort < 1 || effectivePort > 65535) {
      return {
        allowed: false,
        reason: 'invalid_url',
        ruleId: 'egress_invalid_port',
        protocol,
      };
    }
  } else {
    const defaultPort = PROTOCOL_DEFAULT_PORTS[protocol];
    if (defaultPort === undefined) {
      return {
        allowed: false,
        reason: 'port_not_allowed',
        ruleId: 'egress_port_required',
        protocol,
      };
    }
    effectivePort = defaultPort;
  }

  // 7. Host normalization & SSRF check (IPv4/IPv6 literals, localhost/.local/.internal/metadata, custom CIDRs).
  let normalizedHost: string;
  let isIpLiteral = false;
  let canonicalIp: string | undefined;

  if (isBracketedIpv6) {
    const ipCheck = checkIpAddress(rawHost, {
      allowPrivateNetworks: policy.allowPrivateNetworks,
      blockedCidrs: policy.blockedCidrs,
    });
    if (!ipCheck.parsed) {
      return {
        allowed: false,
        reason: 'invalid_host',
        ruleId: 'egress_invalid_ipv6',
        protocol,
      };
    }
    if (!ipCheck.allowed) {
      if (ipCheck.ruleId === 'egress_ipv6_zone_id_not_allowed') {
        return {
          allowed: false,
          reason: 'invalid_host',
          ruleId: 'egress_ipv6_zone_id_not_allowed',
          protocol,
          hostname: ipCheck.parsed.canonical,
        };
      }
      return {
        allowed: false,
        reason: 'ssrf_blocked',
        ruleId: ipCheck.ruleId ?? 'egress_ssrf_blocked',
        protocol,
        hostname: ipCheck.parsed.canonical,
        port: effectivePort,
        isIpLiteral: true,
        canonicalIp: ipCheck.parsed.canonical,
        blockedIp: ipCheck.parsed.canonical,
        ssrfCategory: ipCheck.category,
      };
    }
    if (ipCheck.parsed.zoneId !== undefined) {
      return {
        allowed: false,
        reason: 'invalid_host',
        ruleId: 'egress_ipv6_zone_id_not_allowed',
        protocol,
        hostname: ipCheck.parsed.canonical,
      };
    }
    normalizedHost = ipCheck.parsed.canonical;
    isIpLiteral = true;
    canonicalIp = ipCheck.parsed.canonical;
  } else {
    const hostLower = rawHost.toLowerCase();
    const dotStripped = hostLower.replace(/\.+$/, '');

    // Check SSRF hostnames and IPv4 literals even when a trailing dot is present (e.g. `localhost.` or `127.0.0.1.`).
    if (!policy.allowPrivateNetworks) {
      const blockedName = isDefaultBlockedHostname(dotStripped);
      if (blockedName) {
        return {
          allowed: false,
          reason: 'ssrf_blocked',
          ruleId: `egress_ssrf_hostname:${blockedName}`,
          protocol,
          hostname: dotStripped,
          port: effectivePort,
        };
      }
    }

    const strippedIp = parseIpAddress(dotStripped);
    if (strippedIp && strippedIp.version === 4) {
      const ipCheck = checkIpAddress(dotStripped, {
        allowPrivateNetworks: policy.allowPrivateNetworks,
        blockedCidrs: policy.blockedCidrs,
      });
      if (!ipCheck.allowed) {
        return {
          allowed: false,
          reason: 'ssrf_blocked',
          ruleId: ipCheck.ruleId ?? 'egress_ssrf_blocked',
          protocol,
          hostname: strippedIp.canonical,
          port: effectivePort,
          isIpLiteral: true,
          canonicalIp: strippedIp.canonical,
          blockedIp: strippedIp.canonical,
          ssrfCategory: ipCheck.category,
        };
      }
      if (hostLower !== dotStripped) {
        return {
          allowed: false,
          reason: 'invalid_host',
          ruleId: 'egress_trailing_dot_host',
          protocol,
          hostname: hostLower,
        };
      }
      normalizedHost = strippedIp.canonical;
      isIpLiteral = true;
      canonicalIp = strippedIp.canonical;
    } else {
      if (
        hostLower.startsWith('.') ||
        hostLower.endsWith('.') ||
        hostLower.includes('..')
      ) {
        return {
          allowed: false,
          reason: 'invalid_host',
          ruleId: 'egress_invalid_host',
          protocol,
          hostname: hostLower,
        };
      }
      if (looksLikeMalformedIpv4(hostLower) || !isValidDnsHostname(hostLower)) {
        return {
          allowed: false,
          reason: 'invalid_host',
          ruleId: 'egress_invalid_host',
          protocol,
          hostname: hostLower,
        };
      }
      const punyCheck = validatePunycodeHostname(hostLower, policy);
      if (!punyCheck.ok) {
        return {
          allowed: false,
          reason: punyCheck.reason,
          ruleId: punyCheck.ruleId,
          protocol,
          hostname: hostLower,
          port: effectivePort,
        };
      }
      normalizedHost = hostLower;
    }
  }

  // 8. Sensitive TLD and custom blockedHosts checks (deny always takes precedence over allow).
  if (policy.blockSensitiveTlds && !isIpLiteral) {
    const sensitiveTld = matchSensitiveTld(normalizedHost);
    if (sensitiveTld) {
      return {
        allowed: false,
        reason: 'host_blocked',
        ruleId: `egress_sensitive_tld:${sensitiveTld}`,
        protocol,
        hostname: normalizedHost,
        port: effectivePort,
        isIpLiteral,
      };
    }
  }

  if (policy.blockedHosts && policy.blockedHosts.length > 0) {
    for (const pattern of policy.blockedHosts) {
      if (hostMatchesPattern(normalizedHost, pattern)) {
        return {
          allowed: false,
          reason: 'host_blocked',
          ruleId: `egress_host_blocked:${pattern}`,
          protocol,
          hostname: normalizedHost,
          port: effectivePort,
          isIpLiteral,
          ...(canonicalIp !== undefined ? { canonicalIp } : {}),
        };
      }
    }
  }

  // 9. Port allowlist check.
  if (policy.allowedPorts && policy.allowedPorts.length > 0) {
    if (!policy.allowedPorts.includes(effectivePort)) {
      return {
        allowed: false,
        reason: 'port_not_allowed',
        ruleId: `egress_port_not_allowed:${effectivePort}`,
        protocol,
        hostname: normalizedHost,
        port: effectivePort,
        isIpLiteral,
        ...(canonicalIp !== undefined ? { canonicalIp } : {}),
      };
    }
  } else {
    const expectedDefault = PROTOCOL_DEFAULT_PORTS[protocol];
    if (expectedDefault === undefined || effectivePort !== expectedDefault) {
      return {
        allowed: false,
        reason: 'port_not_allowed',
        ruleId: `egress_port_not_allowed:${effectivePort}`,
        protocol,
        hostname: normalizedHost,
        port: effectivePort,
        isIpLiteral,
        ...(canonicalIp !== undefined ? { canonicalIp } : {}),
      };
    }
  }

  // 10. Deny-by-default domain allowlist check.
  if (!policy.allowedDomains || policy.allowedDomains.length === 0) {
    return {
      allowed: false,
      reason: 'domain_not_allowed',
      ruleId: 'egress_allowlist_empty',
      protocol,
      hostname: normalizedHost,
      port: effectivePort,
      isIpLiteral,
      ...(canonicalIp !== undefined ? { canonicalIp } : {}),
    };
  }

  const matchedAllowed = policy.allowedDomains.some((pattern) =>
    hostMatchesPattern(normalizedHost, pattern)
  );
  if (!matchedAllowed) {
    return {
      allowed: false,
      reason: 'domain_not_allowed',
      ruleId: 'egress_domain_not_allowed',
      protocol,
      hostname: normalizedHost,
      port: effectivePort,
      isIpLiteral,
      ...(canonicalIp !== undefined ? { canonicalIp } : {}),
    };
  }

  return {
    allowed: true,
    normalizedUrl: formatNormalizedUrl(
      protocol,
      normalizedHost,
      isBracketedIpv6,
      effectivePort,
      rest
    ),
    protocol,
    hostname: normalizedHost,
    port: effectivePort,
    isIpLiteral,
    ...(canonicalIp !== undefined
      ? { canonicalIp, validatedIps: [canonicalIp] }
      : {}),
  };
}

function validateCnameChain(
  cnameChain: readonly string[],
  policy: OutboundUrlPolicy,
  urlResult: OutboundUrlCheckResult
): OutboundUrlCheckResult | null {
  if (!Array.isArray(cnameChain)) {
    return {
      allowed: false,
      reason: 'invalid_host',
      ruleId: 'egress_invalid_cname_chain',
      protocol: urlResult.protocol,
      hostname: urlResult.hostname,
      port: urlResult.port,
    };
  }

  for (const rawTarget of cnameChain) {
    if (
      typeof rawTarget !== 'string' ||
      rawTarget.length === 0 ||
      !PRINTABLE_ASCII_ONLY_RE.test(rawTarget)
    ) {
      return {
        allowed: false,
        reason: 'invalid_host',
        ruleId: 'egress_invalid_cname',
        protocol: urlResult.protocol,
        hostname: urlResult.hostname,
        port: urlResult.port,
      };
    }

    const lower = rawTarget.toLowerCase();
    // Allow a single trailing FQDN root dot in DNS CNAME records, rejecting double dots.
    const clean =
      lower.endsWith('.') && !lower.endsWith('..') ? lower.slice(0, -1) : lower;

    if (!clean) {
      return {
        allowed: false,
        reason: 'invalid_host',
        ruleId: 'egress_invalid_cname',
        protocol: urlResult.protocol,
        hostname: urlResult.hostname,
        port: urlResult.port,
      };
    }

    // Check IP literals in CNAME target (private/blocked CIDR -> ssrf_blocked; public IP -> invalid_host).
    const parsedIp = parseIpAddress(clean);
    if (parsedIp) {
      const ipCheck = checkIpAddress(clean, {
        allowPrivateNetworks: policy.allowPrivateNetworks,
        blockedCidrs: policy.blockedCidrs,
      });
      if (!ipCheck.allowed) {
        return {
          allowed: false,
          reason: 'ssrf_blocked',
          ruleId: `egress_cname_${ipCheck.ruleId ?? 'ssrf_blocked'}`,
          protocol: urlResult.protocol,
          hostname: urlResult.hostname,
          port: urlResult.port,
          blockedIp: parsedIp.canonical,
          ssrfCategory: ipCheck.category,
        };
      }
      return {
        allowed: false,
        reason: 'invalid_host',
        ruleId: 'egress_cname_ip_literal',
        protocol: urlResult.protocol,
        hostname: urlResult.hostname,
        port: urlResult.port,
      };
    }

    if (!policy.allowPrivateNetworks) {
      const blockedName = isDefaultBlockedHostname(clean);
      if (blockedName) {
        return {
          allowed: false,
          reason: 'ssrf_blocked',
          ruleId: `egress_cname_ssrf_hostname:${blockedName}`,
          protocol: urlResult.protocol,
          hostname: urlResult.hostname,
          port: urlResult.port,
        };
      }
    }

    if (looksLikeMalformedIpv4(clean) || !isValidDnsHostname(clean)) {
      return {
        allowed: false,
        reason: 'invalid_host',
        ruleId: 'egress_invalid_cname',
        protocol: urlResult.protocol,
        hostname: urlResult.hostname,
        port: urlResult.port,
      };
    }

    const punyCheck = validatePunycodeHostname(clean, policy);
    if (!punyCheck.ok) {
      const punySuffix = punyCheck.ruleId.startsWith('egress_')
        ? punyCheck.ruleId.slice('egress_'.length)
        : punyCheck.ruleId;
      return {
        allowed: false,
        reason: punyCheck.reason,
        ruleId: `egress_cname_${punySuffix}`,
        protocol: urlResult.protocol,
        hostname: urlResult.hostname,
        port: urlResult.port,
      };
    }

    if (policy.blockSensitiveTlds) {
      const sensitiveTld = matchSensitiveTld(clean);
      if (sensitiveTld) {
        return {
          allowed: false,
          reason: 'host_blocked',
          ruleId: `egress_cname_sensitive_tld:${sensitiveTld}`,
          protocol: urlResult.protocol,
          hostname: urlResult.hostname,
          port: urlResult.port,
        };
      }
    }

    if (policy.blockedHosts && policy.blockedHosts.length > 0) {
      for (const pattern of policy.blockedHosts) {
        if (hostMatchesPattern(clean, pattern)) {
          return {
            allowed: false,
            reason: 'host_blocked',
            ruleId: `egress_cname_host_blocked:${pattern}`,
            protocol: urlResult.protocol,
            hostname: urlResult.hostname,
            port: urlResult.port,
          };
        }
      }
    }
  }

  return null;
}

/**
 * Validates an outbound URL together with caller-supplied DNS-resolved IP addresses
 * and optional CNAME chain targets (preventing DNS-rebinding & CNAME-cloaking bypasses
 * without performing real network I/O).
 * Fails closed if the resolved list is empty or if ANY resolved IP or CNAME target is invalid or blocked.
 */
export function validateResolvedAddresses(
  rawUrl: string,
  resolvedIps: readonly string[],
  policy: OutboundUrlPolicy = {},
  options: ResolvedAddressCheckOptions = {}
): OutboundUrlCheckResult {
  return withUrlRecoveryHint(
    validateResolvedAddressesCore(rawUrl, resolvedIps, policy, options)
  );
}

function validateResolvedAddressesCore(
  rawUrl: string,
  resolvedIps: readonly string[],
  policy: OutboundUrlPolicy = {},
  options: ResolvedAddressCheckOptions = {}
): OutboundUrlCheckResult {
  const urlResult = checkOutboundUrl(rawUrl, policy);
  if (!urlResult.allowed) {
    return urlResult;
  }

  if (options.cnameChain !== undefined) {
    const cnameFailure = validateCnameChain(options.cnameChain, policy, urlResult);
    if (cnameFailure) {
      return cnameFailure;
    }
  }

  if (!Array.isArray(resolvedIps) || resolvedIps.length === 0) {
    return {
      allowed: false,
      reason: 'dns_resolution_empty',
      ruleId: 'egress_dns_resolution_empty',
      protocol: urlResult.protocol,
      hostname: urlResult.hostname,
      port: urlResult.port,
    };
  }

  const validatedIps: string[] = [];
  const seenIps = new Set<string>();

  for (const ip of resolvedIps) {
    const ipCheck = checkIpAddress(ip, {
      allowPrivateNetworks: policy.allowPrivateNetworks,
      blockedCidrs: policy.blockedCidrs,
    });
    if (!ipCheck.parsed) {
      return {
        allowed: false,
        reason: 'invalid_ip',
        ruleId: 'egress_invalid_resolved_ip',
        protocol: urlResult.protocol,
        hostname: urlResult.hostname,
        port: urlResult.port,
      };
    }
    if (!ipCheck.allowed) {
      if (ipCheck.ruleId === 'egress_ipv6_zone_id_not_allowed') {
        return {
          allowed: false,
          reason: 'invalid_ip',
          ruleId: 'egress_resolved_ip_zone_id_not_allowed',
          protocol: urlResult.protocol,
          hostname: urlResult.hostname,
          port: urlResult.port,
        };
      }
      return {
        allowed: false,
        reason: 'ssrf_blocked',
        ruleId: `egress_dns_${ipCheck.ruleId ?? 'ssrf_blocked'}`,
        protocol: urlResult.protocol,
        hostname: urlResult.hostname,
        port: urlResult.port,
        blockedIp: ipCheck.parsed.canonical,
        ssrfCategory: ipCheck.category,
      };
    }
    if (ipCheck.parsed.zoneId !== undefined) {
      return {
        allowed: false,
        reason: 'invalid_ip',
        ruleId: 'egress_resolved_ip_zone_id_not_allowed',
        protocol: urlResult.protocol,
        hostname: urlResult.hostname,
        port: urlResult.port,
      };
    }
    if (!seenIps.has(ipCheck.parsed.canonical)) {
      seenIps.add(ipCheck.parsed.canonical);
      validatedIps.push(ipCheck.parsed.canonical);
    }
  }

  return {
    ...urlResult,
    validatedIps,
  };
}

function resolveRelativePath(basePath: string, relativePath: string): string {
  let merged: string;
  if (relativePath.startsWith('/')) {
    merged = relativePath;
  } else {
    const lastSlash = basePath.lastIndexOf('/');
    const baseDir = lastSlash === -1 ? '/' : basePath.slice(0, lastSlash + 1);
    merged = `${baseDir}${relativePath}`;
  }

  const output: string[] = [];
  const trailingSlash =
    merged.endsWith('/') || merged.endsWith('/.') || merged.endsWith('/..');
  for (const seg of merged.split('/')) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') {
      output.pop();
    } else {
      output.push(seg);
    }
  }
  const joined = `/${output.join('/')}`;
  return trailingSlash && !joined.endsWith('/') ? `${joined}/` : joined;
}

function resolveLocationHeader(currentNormalizedUrl: string, location: string): string | null {
  if (
    typeof location !== 'string' ||
    location.length === 0 ||
    ASCII_WHITESPACE_OR_CONTROL_RE.test(location) ||
    !PRINTABLE_ASCII_ONLY_RE.test(location) ||
    location.includes('\\')
  ) {
    return null;
  }

  // Absolute URL with scheme
  if (URL_SCHEME_RE.test(location)) {
    return location;
  }

  const currentSchemeMatch = URL_SCHEME_RE.exec(currentNormalizedUrl);
  if (!currentSchemeMatch) return null;
  const currentProtocol = `${currentSchemeMatch[1]!.toLowerCase()}:`;
  const afterSlashes = currentSchemeMatch[2]!.slice(2);
  let authorityEnd = afterSlashes.length;
  for (let i = 0; i < afterSlashes.length; i++) {
    const ch = afterSlashes[i]!;
    if (ch === '/' || ch === '?' || ch === '#') {
      authorityEnd = i;
      break;
    }
  }
  const authority = afterSlashes.slice(0, authorityEnd);
  const currentRest = afterSlashes.slice(authorityEnd);

  // Protocol-relative redirect (e.g. `//cdn.example.com/path` or `//169.254.169.254/...`)
  if (location.startsWith('//')) {
    return `${currentProtocol}${location}`;
  }

  // Extract current pathname (before `?` or `#`)
  let pathEnd = currentRest.length;
  for (let i = 0; i < currentRest.length; i++) {
    if (currentRest[i] === '?' || currentRest[i] === '#') {
      pathEnd = i;
      break;
    }
  }
  const currentPath = currentRest.slice(0, pathEnd) || '/';

  if (location.startsWith('?')) {
    return `${currentProtocol}//${authority}${currentPath}${location}`;
  }
  if (location.startsWith('#')) {
    let hashIdx = currentRest.indexOf('#');
    const withoutHash = hashIdx === -1 ? currentRest : currentRest.slice(0, hashIdx);
    return `${currentProtocol}//${authority}${withoutHash || '/'}${location}`;
  }

  // Split location into path + query/fragment
  let locPathEnd = location.length;
  for (let i = 0; i < location.length; i++) {
    if (location[i] === '?' || location[i] === '#') {
      locPathEnd = i;
      break;
    }
  }
  const locPath = location.slice(0, locPathEnd);
  const locSuffix = location.slice(locPathEnd);
  const resolvedPath = resolveRelativePath(currentPath, locPath);
  return `${currentProtocol}//${authority}${resolvedPath}${locSuffix}`;
}

/**
 * Validates a single HTTP redirect hop (`Location` header) resolved against `currentUrl`,
 * enforcing `maxRedirects`, loop detection, HTTPS-downgrade protection, and full egress/SSRF/DNS checks.
 */
export function validateRedirectHop(
  currentUrl: string,
  locationHeader: string,
  policy: OutboundUrlPolicy = {},
  options: RedirectHopCheckOptions = {}
): OutboundUrlCheckResult {
  return withUrlRecoveryHint(
    validateRedirectHopCore(currentUrl, locationHeader, policy, options)
  );
}

function validateRedirectHopCore(
  currentUrl: string,
  locationHeader: string,
  policy: OutboundUrlPolicy = {},
  options: RedirectHopCheckOptions = {}
): OutboundUrlCheckResult {
  const maxRedirects = policy.maxRedirects ?? DEFAULT_MAX_REDIRECTS;
  const hopIndex = options.hopIndex ?? 0;

  if (
    typeof maxRedirects !== 'number' ||
    !Number.isFinite(maxRedirects) ||
    maxRedirects < 0
  ) {
    return {
      allowed: false,
      reason: 'max_redirects_exceeded',
      ruleId: 'egress_invalid_max_redirects',
    };
  }

  if (
    typeof hopIndex !== 'number' ||
    !Number.isFinite(hopIndex) ||
    hopIndex < 0
  ) {
    return {
      allowed: false,
      reason: 'max_redirects_exceeded',
      ruleId: 'egress_invalid_hop_index',
    };
  }

  if (hopIndex >= maxRedirects) {
    return {
      allowed: false,
      reason: 'max_redirects_exceeded',
      ruleId: `egress_max_redirects_exceeded:${maxRedirects}`,
    };
  }

  const currentCheck = checkOutboundUrl(currentUrl, policy);
  if (!currentCheck.allowed || !currentCheck.normalizedUrl) {
    return currentCheck;
  }

  if (
    policy.allowRelativeRedirects === false &&
    typeof locationHeader === 'string' &&
    locationHeader.length > 0 &&
    !ASCII_WHITESPACE_OR_CONTROL_RE.test(locationHeader) &&
    PRINTABLE_ASCII_ONLY_RE.test(locationHeader) &&
    !locationHeader.includes('\\') &&
    !/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(locationHeader)
  ) {
    return {
      allowed: false,
      reason: 'invalid_url',
      ruleId: 'egress_relative_redirect_not_allowed',
    };
  }

  const targetUrl = resolveLocationHeader(currentCheck.normalizedUrl, locationHeader);
  if (!targetUrl) {
    return {
      allowed: false,
      reason: 'invalid_url',
      ruleId: 'egress_invalid_redirect_location',
    };
  }

  const targetCheck =
    options.resolvedIps !== undefined
      ? validateResolvedAddresses(targetUrl, options.resolvedIps, policy, {
          cnameChain: options.cnameChain,
        })
      : checkOutboundUrl(targetUrl, policy);

  if (!targetCheck.allowed) {
    return targetCheck;
  }

  if (options.resolvedIps === undefined && options.cnameChain !== undefined) {
    const cnameFailure = validateCnameChain(options.cnameChain, policy, targetCheck);
    if (cnameFailure) {
      return cnameFailure;
    }
  }

  if (
    !policy.allowHttpsDowngrade &&
    currentCheck.protocol === 'https:' &&
    targetCheck.protocol === 'http:'
  ) {
    return {
      allowed: false,
      reason: 'protocol_downgrade',
      ruleId: 'egress_https_downgrade_blocked',
      normalizedUrl: targetCheck.normalizedUrl,
      protocol: targetCheck.protocol,
      hostname: targetCheck.hostname,
      port: targetCheck.port,
    };
  }

  if (
    targetCheck.normalizedUrl &&
    (targetCheck.normalizedUrl === currentCheck.normalizedUrl ||
      (options.visitedUrls !== undefined &&
        options.visitedUrls.has(targetCheck.normalizedUrl)))
  ) {
    return {
      allowed: false,
      reason: 'redirect_loop',
      ruleId: 'egress_redirect_loop',
      normalizedUrl: targetCheck.normalizedUrl,
      protocol: targetCheck.protocol,
      hostname: targetCheck.hostname,
      port: targetCheck.port,
    };
  }

  return targetCheck;
}

/**
 * Validates an initial URL and a sequence of redirect hops end-to-end,
 * re-applying protocol, allowlist, SSRF, DNS, CNAME, loop, and max-hop policies at every hop.
 */
export function validateRedirectChain(
  initialUrl: string,
  redirectHops: ReadonlyArray<string | RedirectHopInput>,
  policy: OutboundUrlPolicy = {},
  options: RedirectChainCheckOptions = {}
): RedirectChainCheckResult {
  let initialCheck: OutboundUrlCheckResult;
  if (options.initialResolvedIps !== undefined) {
    initialCheck = validateResolvedAddresses(
      initialUrl,
      options.initialResolvedIps,
      policy,
      { cnameChain: options.initialCnameChain }
    );
  } else {
    initialCheck = checkOutboundUrl(initialUrl, policy);
    if (initialCheck.allowed && options.initialCnameChain !== undefined) {
      const cnameFailure = validateCnameChain(
        options.initialCnameChain,
        policy,
        initialCheck
      );
      if (cnameFailure) {
        initialCheck = cnameFailure;
      }
    }
  }

  if (!initialCheck.allowed || !initialCheck.normalizedUrl) {
    return {
      allowed: false,
      hops: [],
      reason: initialCheck.reason,
      ruleId: initialCheck.ruleId,
      recoveryHint:
        initialCheck.recoveryHint ??
        resolveRecoveryHint({
          category: 'egress',
          reason: initialCheck.reason,
          ruleId: initialCheck.ruleId,
        }),
    };
  }

  const visited = new Set<string>([initialCheck.normalizedUrl]);
  const hops: OutboundUrlCheckResult[] = [];
  let currentUrl = initialCheck.normalizedUrl;

  for (let i = 0; i < redirectHops.length; i++) {
    const rawHop = redirectHops[i]!;
    const hop: RedirectHopInput =
      typeof rawHop === 'string' ? { location: rawHop } : rawHop;

    const hopResult = validateRedirectHop(currentUrl, hop.location, policy, {
      hopIndex: i,
      resolvedIps: hop.resolvedIps,
      cnameChain: hop.cnameChain,
      visitedUrls: visited,
    });
    hops.push(hopResult);

    if (!hopResult.allowed || !hopResult.normalizedUrl) {
      return {
        allowed: false,
        hops,
        blockedAtHop: i,
        reason: hopResult.reason,
        ruleId: hopResult.ruleId,
        recoveryHint:
          hopResult.recoveryHint ??
          resolveRecoveryHint({
            category: 'egress',
            reason: hopResult.reason,
            ruleId: hopResult.ruleId,
          }),
      };
    }

    visited.add(hopResult.normalizedUrl);
    currentUrl = hopResult.normalizedUrl;
  }

  return {
    allowed: true,
    finalUrl: currentUrl,
    hops,
    ...(initialCheck.validatedIps !== undefined
      ? { initialValidatedIps: initialCheck.validatedIps }
      : {}),
  };
}

function parseUrlOrigin(
  rawUrl: string
): { protocol: string; host: string; port: number } | null {
  if (
    typeof rawUrl !== 'string' ||
    rawUrl.length === 0 ||
    ASCII_WHITESPACE_OR_CONTROL_RE.test(rawUrl) ||
    !PRINTABLE_ASCII_ONLY_RE.test(rawUrl) ||
    rawUrl.includes('\\')
  ) {
    return null;
  }
  const schemeMatch = URL_SCHEME_RE.exec(rawUrl);
  if (!schemeMatch) return null;
  const protocol = `${schemeMatch[1]!.toLowerCase()}:`;
  const afterScheme = schemeMatch[2]!;
  if (!afterScheme.startsWith('//')) return null;

  const afterSlashes = afterScheme.slice(2);
  let authorityEnd = afterSlashes.length;
  for (let i = 0; i < afterSlashes.length; i++) {
    const ch = afterSlashes[i]!;
    if (ch === '/' || ch === '?' || ch === '#') {
      authorityEnd = i;
      break;
    }
  }
  const rawAuthority = afterSlashes.slice(0, authorityEnd);
  if (!rawAuthority || rawAuthority.includes('@') || /%40/i.test(rawAuthority)) {
    return null;
  }

  let rawHost: string;
  let rawPort: string | undefined;
  let isBracketedIpv6 = false;

  if (rawAuthority.startsWith('[')) {
    const closeIdx = rawAuthority.indexOf(']');
    if (closeIdx === -1) return null;
    rawHost = rawAuthority.slice(0, closeIdx + 1);
    isBracketedIpv6 = true;
    const remainder = rawAuthority.slice(closeIdx + 1);
    if (remainder.length > 0) {
      if (!remainder.startsWith(':')) return null;
      rawPort = remainder.slice(1);
    }
  } else {
    if (rawAuthority.includes('[') || rawAuthority.includes(']')) return null;
    const firstColon = rawAuthority.indexOf(':');
    const lastColon = rawAuthority.lastIndexOf(':');
    if (firstColon !== lastColon) return null;
    if (firstColon !== -1) {
      rawHost = rawAuthority.slice(0, firstColon);
      rawPort = rawAuthority.slice(firstColon + 1);
    } else {
      rawHost = rawAuthority;
    }
    if (rawHost.includes('%') || (rawPort !== undefined && rawPort.includes('%'))) {
      return null;
    }
  }

  if (!rawHost) return null;

  let port: number;
  if (rawPort !== undefined) {
    if (!PORT_DIGITS_RE.test(rawPort)) return null;
    port = Number(rawPort);
    if (port < 1 || port > 65535) return null;
  } else {
    const defaultPort = PROTOCOL_DEFAULT_PORTS[protocol];
    if (defaultPort === undefined) return null;
    port = defaultPort;
  }

  let normalizedHost: string;
  if (isBracketedIpv6) {
    const parsed = parseIpAddress(rawHost);
    if (!parsed || parsed.zoneId !== undefined) return null;
    normalizedHost = parsed.canonical;
  } else {
    const hostLower = rawHost.toLowerCase();
    const parsed = parseIpAddress(hostLower);
    if (parsed && parsed.version === 4) {
      normalizedHost = parsed.canonical;
    } else {
      if (!isValidDnsHostname(hostLower)) return null;
      normalizedHost = hostLower;
    }
  }

  return { protocol, host: normalizedHost, port };
}

/**
 * Strips sensitive credential and authority headers (`Authorization`, `Proxy-Authorization`,
 * `Cookie`, `Host`, case-insensitively) on any cross-origin redirect (scheme, host, or port
 * change), while preserving them on same-origin redirects. Fails closed (strips) if either URL is invalid.
 */
export function sanitizeRedirectHeaders<
  T extends Record<string, string | readonly string[]>,
>(fromUrl: string, toUrl: string, headers: T): Record<string, string | readonly string[]> {
  const fromOrigin = parseUrlOrigin(fromUrl);
  const toOrigin = parseUrlOrigin(toUrl);
  const sameOrigin =
    fromOrigin !== null &&
    toOrigin !== null &&
    fromOrigin.protocol === toOrigin.protocol &&
    fromOrigin.host === toOrigin.host &&
    fromOrigin.port === toOrigin.port;

  const out: Record<string, string | readonly string[]> = {};
  for (const [key, value] of Object.entries(headers)) {
    if (!sameOrigin && SENSITIVE_REDIRECT_HEADERS.has(key.toLowerCase())) {
      continue;
    }
    out[key] = Array.isArray(value) ? [...value] : value;
  }
  return out;
}

/**
 * Validates custom HTTP headers strictly against RFC 9110 token names and CRLF / control-char /
 * non-ASCII / Unicode line-break injection (`\r`, `\n`, `\0`, `\u0085`, `\u2028`, `\u2029`, `\u010d`, `\u010a`).
 */
export function validateHttpHeaders(
  headers: Readonly<Record<string, unknown>>
): HttpHeaderValidationResult {
  if (headers === null || typeof headers !== 'object' || Array.isArray(headers)) {
    return {
      valid: false,
      reason: 'invalid_header_name',
      ruleId: 'egress_invalid_headers_object',
      recoveryHint: resolveRecoveryHint({
        category: 'egress',
        reason: 'invalid_header_name',
        ruleId: 'egress_invalid_headers_object',
      }),
    };
  }

  for (const [name, rawVal] of Object.entries(headers)) {
    if (typeof name !== 'string' || !HTTP_HEADER_NAME_RE.test(name)) {
      return {
        valid: false,
        reason: 'invalid_header_name',
        ruleId: 'egress_invalid_header_name',
        headerName: name,
        recoveryHint: resolveRecoveryHint({
          category: 'egress',
          reason: 'invalid_header_name',
          ruleId: 'egress_invalid_header_name',
        }),
      };
    }

    const values = Array.isArray(rawVal) ? rawVal : [rawVal];
    for (const val of values) {
      if (typeof val !== 'string' || !HTTP_HEADER_VALUE_RE.test(val)) {
        return {
          valid: false,
          reason: 'invalid_header_value',
          ruleId: 'egress_invalid_header_value',
          headerName: name,
          recoveryHint: resolveRecoveryHint({
            category: 'egress',
            reason: 'invalid_header_value',
            ruleId: 'egress_invalid_header_value',
          }),
        };
      }
    }
  }

  return { valid: true };
}

const URL_LIKE_KEYS = new Set([
  'url',
  'urls',
  'uri',
  'uris',
  'endpoint',
  'endpoints',
  'webhook',
  'webhooks',
  'callback',
  'callbacks',
  'targeturl',
  'target_url',
  'targeturi',
  'target_uri',
]);

const URL_KEY_SEP_SUFFIX_RE =
  /(?:^|[_-])(?:url|urls|uri|uris|endpoint|endpoints|webhook|webhooks|callback|callbacks)$/i;

const URL_KEY_CAMEL_SUFFIX_RE =
  /(?:[a-zA-Z0-9](?:Url|Urls|Uri|Uris|Endpoint|Endpoints|Webhook|Webhooks|Callback|Callbacks)|[a-z0-9](?:URL|URLs|URI|URIs))$/;

const NETWORK_URL_CONTROL_STRIP_RE = /[\x00-\x1f\x7f\ufeff]+/g;
const NETWORK_URL_SCHEME_RE =
  /^(?:https?:[/\\]+|https?:[^\s/\\]\S*$|(?:ftp|ftps|gopher|dict|ldap|ldaps|ws|wss|telnet|ssh):\/\/)/i;

/**
 * Returns `true` when an argument key name denotes a URL/URI/endpoint/webhook/callback field.
 * Requires an exact match, a `_`/`-` separator boundary, or a camelCase / uppercase-acronym
 * boundary (`baseURL`, `redirectURL`, `callbackURI`, `APIUrl`, `targetUrl`, `resourceUri`) to
 * avoid false positives on ordinary words like `curl`, `tauri`, `missouri`, or `furl`.
 */
export function isUrlLikeKey(key: string): boolean {
  return (
    URL_LIKE_KEYS.has(key.toLowerCase()) ||
    URL_KEY_SEP_SUFFIX_RE.test(key) ||
    URL_KEY_CAMEL_SUFFIX_RE.test(key)
  );
}

/**
 * Returns `true` when a string value is an HTTP(S) URL (including WHATWG slash/backslash/
 * schemeless-slash smuggling and obfuscated control/whitespace prefixes) or a dangerous
 * non-file hierarchical network scheme (`ftp://`, `gopher://`, `dict://`, `ldap://`,
 * `ws://`, `wss://`, `telnet://`, `ssh://`, etc.), while preserving internal ASCII spaces
 * so benign prose like `"HTTP: 200 OK"` does not false-positive.
 */
export function isHttpUrlString(value: string): boolean {
  const normalized = value.replace(NETWORK_URL_CONTROL_STRIP_RE, '').trim();
  return NETWORK_URL_SCHEME_RE.test(normalized);
}

/**
 * Recursively inspects a value (e.g. MCP tool or prompt arguments) for outbound URL violations.
 * Validates any string under a URL-like key (`url`, `urls`, `uri`, `uris`, `endpoint`, `webhook`,
 * `callback`, `targetUrl`, `*Url`, `*Uri`) as well as any `http(s)://` / network-scheme string
 * value under any key. Maintains separate visited sets for plain vs URL-key contexts to prevent
 * shared-reference aliasing bypasses. Fails closed if recursion depth exceeds `maxDepth`.
 */
export function inspectValueUrls(
  value: unknown,
  policy: OutboundUrlPolicy,
  maxDepth: number = DEFAULT_MAX_URL_INSPECT_DEPTH
): UrlViolationFinding[] {
  const findings: UrlViolationFinding[] = [];
  const seenPlain = new WeakSet<object>();
  const seenUnderUrlKey = new WeakSet<object>();

  function inspectCandidateString(str: string, fieldPath: string): void {
    const res = checkOutboundUrl(str, policy);
    if (!res.allowed) {
      findings.push({
        fieldPath,
        reason: res.reason ?? 'invalid_url',
        ruleId: res.ruleId ?? 'egress_denied',
        recoveryHint:
          res.recoveryHint ??
          resolveRecoveryHint({
            category: 'egress',
            reason: res.reason,
            ruleId: res.ruleId,
          }),
      });
    }
  }

  function walk(
    node: unknown,
    fieldPath: string,
    underUrlKey: boolean,
    depth: number
  ): void {
    if (typeof node === 'string') {
      if (underUrlKey || isHttpUrlString(node)) {
        inspectCandidateString(node, fieldPath);
      }
      return;
    }

    if (node === null || typeof node !== 'object') {
      return;
    }

    if (depth > maxDepth) {
      findings.push({
        fieldPath,
        reason: 'max_depth_exceeded',
        ruleId: 'egress_max_depth_exceeded',
        recoveryHint: resolveRecoveryHint({
          category: 'egress',
          reason: 'max_depth_exceeded',
          ruleId: 'egress_max_depth_exceeded',
        }),
      });
      return;
    }

    const activeSeen = underUrlKey ? seenUnderUrlKey : seenPlain;
    if (activeSeen.has(node)) {
      return;
    }
    activeSeen.add(node);

    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) {
        const childPath = fieldPath ? `${fieldPath}[${i}]` : `[${i}]`;
        walk(node[i], childPath, underUrlKey, depth + 1);
      }
      return;
    }

    for (const [key, val] of Object.entries(node as Record<string, unknown>)) {
      const childPath = fieldPath ? `${fieldPath}.${key}` : key;
      const keyIsUrlLike = underUrlKey || isUrlLikeKey(key);
      walk(val, childPath, keyIsUrlLike, depth + 1);
    }
  }

  walk(value, '', false, 0);
  return findings;
}

type CompiledHostPattern =
  | {
      kind: 'exact_host';
      raw: string;
      canonical: string;
      host: string;
      decodedHost: string;
    }
  | {
      kind: 'wildcard';
      raw: string;
      canonical: string;
      base: string;
      decodedBase: string;
    }
  | {
      kind: 'ip';
      raw: string;
      canonical: string;
      ip: ParsedIpAddress;
      cidr: ParsedCidr;
    }
  | {
      kind: 'cidr';
      raw: string;
      canonical: string;
      cidr: ParsedCidr;
    };

function decodeAndValidatePunycodeForPattern(hostLower: string): string | null {
  const labels = hostLower.split('.');
  let hasPunycode = false;
  const decodedLabels: string[] = [];

  for (const label of labels) {
    if (label.startsWith('xn--')) {
      hasPunycode = true;
      const decoded = decodePunycodeLabel(label.slice(4));
      if (decoded === null) {
        return null;
      }
      const nfkc = decoded.normalize('NFKC');
      const nfkd = decoded.normalize('NFKD');
      if (
        PUNYCODE_DISALLOWED_CHAR_RE.test(decoded) ||
        PUNYCODE_DISALLOWED_CHAR_RE.test(nfkc) ||
        PUNYCODE_DISALLOWED_CHAR_RE.test(nfkd) ||
        nfkc.length > 63
      ) {
        return null;
      }
      decodedLabels.push(nfkc.toLowerCase());
    } else {
      decodedLabels.push(label);
    }
  }

  if (!hasPunycode) {
    return hostLower;
  }

  const decodedHost = decodedLabels.join('.');
  if (parseIpAddress(decodedHost) !== null || looksLikeMalformedIpv4(decodedHost)) {
    return null;
  }
  return decodedHost;
}

function parseStrictHostPattern(raw: unknown): CompiledHostPattern | null {
  if (typeof raw !== 'string' || raw.length === 0) {
    return null;
  }
  if (!PRINTABLE_ASCII_ONLY_RE.test(raw)) {
    return null;
  }
  if (
    raw.includes('@') ||
    raw.includes('\\') ||
    raw.includes('?') ||
    raw.includes('#') ||
    raw.includes('%') ||
    raw.includes('://')
  ) {
    return null;
  }

  if (raw.includes('/')) {
    if (raw.includes('*') || raw.includes('[') || raw.includes(']')) {
      return null;
    }
    const cidr = parseStrictCidr(raw);
    if (!cidr) {
      return null;
    }
    return {
      kind: 'cidr',
      raw,
      canonical: formatCanonicalCidr(cidr),
      cidr,
    };
  }

  if (raw.startsWith('[') || raw.endsWith(']')) {
    if (!raw.startsWith('[') || !raw.endsWith(']')) {
      return null;
    }
    const inner = raw.slice(1, -1);
    if (!inner || inner.includes('[') || inner.includes(']') || !inner.includes(':')) {
      return null;
    }
    const parsed = parseIpAddress(raw);
    if (!parsed || parsed.version !== 6 || parsed.zoneId !== undefined) {
      return null;
    }
    return {
      kind: 'ip',
      raw,
      canonical: parsed.canonical,
      ip: parsed,
      cidr: ipToHostCidr(parsed),
    };
  }

  if (raw.includes(':')) {
    const parsed = parseIpAddress(raw);
    if (!parsed || parsed.version !== 6 || parsed.zoneId !== undefined) {
      return null;
    }
    return {
      kind: 'ip',
      raw,
      canonical: parsed.canonical,
      ip: parsed,
      cidr: ipToHostCidr(parsed),
    };
  }

  const lower = raw.toLowerCase();

  if (lower.includes('*')) {
    if (!lower.startsWith('*.') || lower.length <= 2) {
      return null;
    }
    const base = lower.slice(2);
    if (
      base.includes('*') ||
      parseIpAddress(base) !== null ||
      looksLikeMalformedIpv4(base) ||
      !isValidDnsHostname(base)
    ) {
      return null;
    }
    const decodedBase = decodeAndValidatePunycodeForPattern(base);
    if (decodedBase === null) {
      return null;
    }
    return {
      kind: 'wildcard',
      raw,
      canonical: `*.${base}`,
      base,
      decodedBase,
    };
  }

  const asIp = parseIpAddress(lower);
  if (asIp && asIp.version === 4) {
    return {
      kind: 'ip',
      raw,
      canonical: asIp.canonical,
      ip: asIp,
      cidr: ipToHostCidr(asIp),
    };
  }

  if (looksLikeMalformedIpv4(lower) || !isValidDnsHostname(lower)) {
    return null;
  }

  const decodedHost = decodeAndValidatePunycodeForPattern(lower);
  if (decodedHost === null) {
    return null;
  }

  return {
    kind: 'exact_host',
    raw,
    canonical: lower,
    host: lower,
    decodedHost,
  };
}

function dnsSetsOverlap(
  aKind: 'exact_host' | 'wildcard',
  aValue: string,
  bKind: 'exact_host' | 'wildcard',
  bValue: string
): boolean {
  if (aKind === 'exact_host' && bKind === 'exact_host') {
    return aValue === bValue;
  }
  if (aKind === 'exact_host' && bKind === 'wildcard') {
    return aValue.endsWith(`.${bValue}`);
  }
  if (aKind === 'wildcard' && bKind === 'exact_host') {
    return bValue.endsWith(`.${aValue}`);
  }
  return (
    aValue === bValue ||
    aValue.endsWith(`.${bValue}`) ||
    bValue.endsWith(`.${aValue}`)
  );
}

function compiledDnsPatternsOverlap(
  a: Extract<CompiledHostPattern, { kind: 'exact_host' | 'wildcard' }>,
  b: Extract<CompiledHostPattern, { kind: 'exact_host' | 'wildcard' }>
): boolean {
  const aForms =
    a.kind === 'exact_host'
      ? a.decodedHost === a.host
        ? [a.host]
        : [a.host, a.decodedHost]
      : a.decodedBase === a.base
        ? [a.base]
        : [a.base, a.decodedBase];
  const bForms =
    b.kind === 'exact_host'
      ? b.decodedHost === b.host
        ? [b.host]
        : [b.host, b.decodedHost]
      : b.decodedBase === b.base
        ? [b.base]
        : [b.base, b.decodedBase];

  for (const af of aForms) {
    for (const bf of bForms) {
      if (dnsSetsOverlap(a.kind, af, b.kind, bf)) {
        return true;
      }
    }
  }
  return false;
}

function matchDefaultBlockedOverlap(
  entry: Extract<CompiledHostPattern, { kind: 'exact_host' | 'wildcard' }>
): string | undefined {
  const forms =
    entry.kind === 'exact_host'
      ? entry.decodedHost === entry.host
        ? [entry.host]
        : [entry.host, entry.decodedHost]
      : entry.decodedBase === entry.base
        ? [entry.base]
        : [entry.base, entry.decodedBase];

  const sortedExactHosts = sortAscii(DEFAULT_BLOCKED_EXACT_HOSTS);
  for (const form of forms) {
    for (const exact of sortedExactHosts) {
      if (dnsSetsOverlap(entry.kind, form, 'exact_host', exact)) {
        return exact;
      }
    }
    for (const suffix of DEFAULT_BLOCKED_HOST_SUFFIXES) {
      const base = suffix.slice(1);
      if (dnsSetsOverlap(entry.kind, form, 'wildcard', base)) {
        return `*${suffix}`;
      }
    }
  }
  return undefined;
}

function matchPrivateCidrOverlap(cidr: ParsedCidr): string | undefined {
  if (cidr.version === 4) {
    for (const rule of DEFAULT_BLOCKED_IPV4_CIDRS) {
      if (cidrsOverlapSameVersion(cidr, rule.cidr)) {
        return formatCanonicalCidr(rule.cidr);
      }
    }
    return undefined;
  }

  if (cidrContainedIn(cidr, IPV4_MAPPED_IPV6_CIDR)) {
    for (const rule of DEFAULT_BLOCKED_IPV4_CIDRS) {
      if (cidrsOverlapSameVersion(cidr, liftIpv4CidrToMappedIpv6(rule.cidr))) {
        return formatCanonicalCidr(rule.cidr);
      }
    }
    return undefined;
  }

  for (const rule of DEFAULT_BLOCKED_IPV6_CIDRS) {
    if (cidrsOverlapSameVersion(cidr, rule.cidr)) {
      return formatCanonicalCidr(rule.cidr);
    }
  }

  if (!cidrContainedIn(cidr, IPV6_GLOBAL_UNICAST_CIDR)) {
    return 'non_global_ipv6';
  }

  return undefined;
}

function sortAscii(values: Iterable<string>): string[] {
  return Array.from(new Set(values)).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

function computeCanonicalPolicyHash(normalized: NormalizedOutboundUrlPolicy): string {
  // Exact lexicographically sorted JSON keys matching Python json.dumps(..., sort_keys=True, separators=(',', ':')).
  // Default-omit allowRelativeRedirects when true to preserve backward compatibility with v1 ScopeBench/audit golden hashes,
  // while producing a distinct cross-language identical hash whenever allowRelativeRedirects is false.
  const canonicalPayload = {
    allowHttpsDowngrade: normalized.allowHttpsDowngrade,
    allowPrivateNetworks: normalized.allowPrivateNetworks,
    ...(normalized.allowRelativeRedirects === false
      ? { allowRelativeRedirects: false }
      : {}),
    allowedDomains: normalized.allowedDomains,
    allowedPorts:
      normalized.allowedPorts !== undefined ? normalized.allowedPorts : null,
    allowedProtocols: normalized.allowedProtocols,
    blockSensitiveTlds: normalized.blockSensitiveTlds,
    blockedCidrs: normalized.blockedCidrs,
    blockedHosts: normalized.blockedHosts,
    maxRedirects: normalized.maxRedirects,
    maxUrlLength: normalized.maxUrlLength,
  };
  const canonicalJson = JSON.stringify(canonicalPayload);
  return createHash('sha256').update(canonicalJson, 'utf8').digest('hex');
}

/**
 * Compiles and statically validates an `OutboundUrlPolicy`, failing closed on:
 * - malformed `allowedDomains` / `blockedHosts` patterns or invalid `blockedCidrs`,
 * - invalid protocols, ports, redirect limits, or URL length limits,
 * - allow-vs-deny set overlaps (`blockedHosts`, `blockedCidrs`, default private/SSRF ranges
 *   when `allowPrivateNetworks` is false, and sensitive TLDs when `blockSensitiveTlds` is true).
 *
 * Returns a normalized policy and a deterministic cross-language identical SHA-256
 * `canonicalPolicyHash` when valid. Set `{ strict: true }` to throw `OutboundPolicyCompileError`.
 */
export function compileOutboundPolicy(
  policy: OutboundUrlPolicy = {},
  options: CompileOutboundPolicyOptions = {}
): CompiledOutboundPolicyResult {
  const errors: PolicyCompileError[] = [];

  if (policy === null || typeof policy !== 'object' || Array.isArray(policy)) {
    errors.push({
      code: 'invalid_policy',
      field: 'policy',
      message: 'OutboundUrlPolicy must be a plain object.',
    });
    if (options.strict) {
      throw new OutboundPolicyCompileError(errors);
    }
    return { ok: false, errors };
  }

  const rawRecord = policy as Record<string, unknown>;

  // Validate boolean flags
  let allowPrivateNetworks = false;
  if (rawRecord['allowPrivateNetworks'] !== undefined) {
    if (typeof rawRecord['allowPrivateNetworks'] !== 'boolean') {
      errors.push({
        code: 'invalid_policy',
        field: 'allowPrivateNetworks',
        value: String(rawRecord['allowPrivateNetworks']),
        message: 'allowPrivateNetworks must be a boolean.',
      });
    } else {
      allowPrivateNetworks = rawRecord['allowPrivateNetworks'];
    }
  }

  let blockSensitiveTlds = false;
  if (rawRecord['blockSensitiveTlds'] !== undefined) {
    if (typeof rawRecord['blockSensitiveTlds'] !== 'boolean') {
      errors.push({
        code: 'invalid_policy',
        field: 'blockSensitiveTlds',
        value: String(rawRecord['blockSensitiveTlds']),
        message: 'blockSensitiveTlds must be a boolean.',
      });
    } else {
      blockSensitiveTlds = rawRecord['blockSensitiveTlds'];
    }
  }

  let allowHttpsDowngrade = false;
  if (rawRecord['allowHttpsDowngrade'] !== undefined) {
    if (typeof rawRecord['allowHttpsDowngrade'] !== 'boolean') {
      errors.push({
        code: 'invalid_policy',
        field: 'allowHttpsDowngrade',
        value: String(rawRecord['allowHttpsDowngrade']),
        message: 'allowHttpsDowngrade must be a boolean.',
      });
    } else {
      allowHttpsDowngrade = rawRecord['allowHttpsDowngrade'];
    }
  }

  let allowRelativeRedirects = true;
  if (rawRecord['allowRelativeRedirects'] !== undefined) {
    if (typeof rawRecord['allowRelativeRedirects'] !== 'boolean') {
      errors.push({
        code: 'invalid_policy',
        field: 'allowRelativeRedirects',
        value: String(rawRecord['allowRelativeRedirects']),
        message: 'allowRelativeRedirects must be a boolean.',
      });
    } else {
      allowRelativeRedirects = rawRecord['allowRelativeRedirects'];
    }
  }

  // Validate maxRedirects (IEEE-754 safe integer bounds [0, Number.MAX_SAFE_INTEGER])
  let maxRedirects = DEFAULT_MAX_REDIRECTS;
  if (rawRecord['maxRedirects'] !== undefined) {
    const val = rawRecord['maxRedirects'];
    if (typeof val !== 'number' || !Number.isSafeInteger(val) || val < 0) {
      errors.push({
        code: 'invalid_max_redirects',
        field: 'maxRedirects',
        value: String(val),
        message: 'maxRedirects must be a non-negative safe integer (0..9007199254740991).',
      });
    } else {
      maxRedirects = val;
    }
  }

  // Validate maxUrlLength (IEEE-754 safe integer bounds [0, Number.MAX_SAFE_INTEGER])
  let maxUrlLength = DEFAULT_MAX_URL_LENGTH;
  if (rawRecord['maxUrlLength'] !== undefined) {
    const val = rawRecord['maxUrlLength'];
    if (typeof val !== 'number' || !Number.isSafeInteger(val) || val < 0) {
      errors.push({
        code: 'invalid_max_url_length',
        field: 'maxUrlLength',
        value: String(val),
        message: 'maxUrlLength must be a non-negative safe integer (0..9007199254740991).',
      });
    } else {
      maxUrlLength = val;
    }
  }

  // Validate allowedProtocols
  const parsedProtocols: string[] = [];
  if (rawRecord['allowedProtocols'] !== undefined) {
    const rawProtos = rawRecord['allowedProtocols'];
    if (!Array.isArray(rawProtos)) {
      errors.push({
        code: 'invalid_protocol',
        field: 'allowedProtocols',
        message: 'allowedProtocols must be an array of scheme strings.',
      });
    } else if (rawProtos.length === 0) {
      parsedProtocols.push(...DEFAULT_ALLOWED_PROTOCOLS);
    } else {
      for (const proto of rawProtos) {
        if (typeof proto !== 'string' || !PROTOCOL_PATTERN_RE.test(proto)) {
          errors.push({
            code: 'invalid_protocol',
            field: 'allowedProtocols',
            value: String(proto),
            message: `Invalid protocol "${String(proto)}".`,
          });
        } else {
          const lower = proto.toLowerCase();
          parsedProtocols.push(lower.endsWith(':') ? lower : `${lower}:`);
        }
      }
    }
  } else {
    parsedProtocols.push(...DEFAULT_ALLOWED_PROTOCOLS);
  }

  // Validate allowedPorts
  let normalizedPorts: number[] | undefined;
  if (rawRecord['allowedPorts'] !== undefined && rawRecord['allowedPorts'] !== null) {
    const rawPorts = rawRecord['allowedPorts'];
    if (!Array.isArray(rawPorts)) {
      errors.push({
        code: 'invalid_port',
        field: 'allowedPorts',
        message: 'allowedPorts must be an array of TCP port integers (1..65535).',
      });
    } else if (rawPorts.length > 0) {
      const portSet = new Set<number>();
      for (const port of rawPorts) {
        if (
          typeof port !== 'number' ||
          !Number.isFinite(port) ||
          !Number.isInteger(port) ||
          port < 1 ||
          port > 65535
        ) {
          errors.push({
            code: 'invalid_port',
            field: 'allowedPorts',
            value: String(port),
            message: `Invalid port "${String(port)}"; expected integer in 1..65535.`,
          });
        } else {
          portSet.add(port);
        }
      }
      normalizedPorts = Array.from(portSet).sort((a, b) => a - b);
    }
  }

  // Validate allowedDomains
  const compiledAllowed: CompiledHostPattern[] = [];
  if (rawRecord['allowedDomains'] !== undefined) {
    const rawAllowed = rawRecord['allowedDomains'];
    if (!Array.isArray(rawAllowed)) {
      errors.push({
        code: 'malformed_domain_pattern',
        field: 'allowedDomains',
        message: 'allowedDomains must be an array of host, wildcard, IP, or CIDR patterns.',
      });
    } else {
      for (const entry of rawAllowed) {
        const parsed = parseStrictHostPattern(entry);
        if (!parsed) {
          errors.push({
            code: 'malformed_domain_pattern',
            field: 'allowedDomains',
            value: String(entry),
            message: `Malformed allowedDomains pattern "${String(entry)}".`,
          });
        } else {
          compiledAllowed.push(parsed);
        }
      }
    }
  }

  // Validate blockedHosts
  const compiledBlockedHosts: CompiledHostPattern[] = [];
  if (rawRecord['blockedHosts'] !== undefined) {
    const rawBlocked = rawRecord['blockedHosts'];
    if (!Array.isArray(rawBlocked)) {
      errors.push({
        code: 'malformed_blocked_host',
        field: 'blockedHosts',
        message: 'blockedHosts must be an array of host, wildcard, IP, or CIDR patterns.',
      });
    } else {
      for (const entry of rawBlocked) {
        const parsed = parseStrictHostPattern(entry);
        if (!parsed) {
          errors.push({
            code: 'malformed_blocked_host',
            field: 'blockedHosts',
            value: String(entry),
            message: `Malformed blockedHosts pattern "${String(entry)}".`,
          });
        } else {
          compiledBlockedHosts.push(parsed);
        }
      }
    }
  }

  // Validate blockedCidrs
  const compiledBlockedCidrs: ParsedCidr[] = [];
  if (rawRecord['blockedCidrs'] !== undefined) {
    const rawCidrs = rawRecord['blockedCidrs'];
    if (!Array.isArray(rawCidrs)) {
      errors.push({
        code: 'invalid_cidr',
        field: 'blockedCidrs',
        message: 'blockedCidrs must be an array of IPv4/IPv6 CIDR strings.',
      });
    } else {
      for (const entry of rawCidrs) {
        const parsed = typeof entry === 'string' ? parseStrictCidr(entry) : null;
        if (!parsed) {
          errors.push({
            code: 'invalid_cidr',
            field: 'blockedCidrs',
            value: String(entry),
            message: `Invalid CIDR entry "${String(entry)}".`,
          });
        } else {
          compiledBlockedCidrs.push(parsed);
        }
      }
    }
  }

  // Static allow-vs-deny set disjointness checks
  for (const allowEntry of compiledAllowed) {
    // 1. Check against blockedHosts
    for (const blockEntry of compiledBlockedHosts) {
      const bothDns =
        (allowEntry.kind === 'exact_host' || allowEntry.kind === 'wildcard') &&
        (blockEntry.kind === 'exact_host' || blockEntry.kind === 'wildcard');
      const bothIp =
        (allowEntry.kind === 'ip' || allowEntry.kind === 'cidr') &&
        (blockEntry.kind === 'ip' || blockEntry.kind === 'cidr');

      if (
        (bothDns && compiledDnsPatternsOverlap(allowEntry, blockEntry)) ||
        (bothIp && cidrsOverlap(allowEntry.cidr, blockEntry.cidr))
      ) {
        errors.push({
          code: 'allow_deny_conflict',
          field: 'allowedDomains',
          value: allowEntry.canonical,
          conflictWith: `blockedHosts:${blockEntry.canonical}`,
          message: `allowedDomains entry "${allowEntry.canonical}" overlaps blockedHosts entry "${blockEntry.canonical}".`,
        });
      }
    }

    // 2. Check against blockedCidrs
    if (allowEntry.kind === 'ip' || allowEntry.kind === 'cidr') {
      for (const blockedCidr of compiledBlockedCidrs) {
        if (cidrsOverlap(allowEntry.cidr, blockedCidr)) {
          const canonicalBlocked = formatCanonicalCidr(blockedCidr);
          errors.push({
            code: 'allow_deny_conflict',
            field: 'allowedDomains',
            value: allowEntry.canonical,
            conflictWith: `blockedCidrs:${canonicalBlocked}`,
            message: `allowedDomains entry "${allowEntry.canonical}" overlaps blockedCidrs entry "${canonicalBlocked}".`,
          });
        }
      }
    }

    // 3. Check against default private/reserved/SSRF ranges when allowPrivateNetworks is false
    if (!allowPrivateNetworks) {
      if (allowEntry.kind === 'exact_host' || allowEntry.kind === 'wildcard') {
        const defaultBlocked = matchDefaultBlockedOverlap(allowEntry);
        if (defaultBlocked) {
          errors.push({
            code: 'allow_private_conflict',
            field: 'allowedDomains',
            value: allowEntry.canonical,
            conflictWith: `defaultBlockedHost:${defaultBlocked}`,
            message: `allowedDomains entry "${allowEntry.canonical}" overlaps default SSRF-blocked host "${defaultBlocked}" while allowPrivateNetworks is false.`,
          });
        }
      } else {
        const privateCidr = matchPrivateCidrOverlap(allowEntry.cidr);
        if (privateCidr) {
          errors.push({
            code: 'allow_private_conflict',
            field: 'allowedDomains',
            value: allowEntry.canonical,
            conflictWith: `privateCidr:${privateCidr}`,
            message: `allowedDomains entry "${allowEntry.canonical}" overlaps private/reserved IP range "${privateCidr}" while allowPrivateNetworks is false.`,
          });
        }
      }
    }

    // 4. Check against sensitive TLDs when blockSensitiveTlds is true
    if (
      blockSensitiveTlds &&
      (allowEntry.kind === 'exact_host' || allowEntry.kind === 'wildcard')
    ) {
      const targetForm =
        allowEntry.kind === 'exact_host' ? allowEntry.host : allowEntry.base;
      const decodedForm =
        allowEntry.kind === 'exact_host'
          ? allowEntry.decodedHost
          : allowEntry.decodedBase;
      const matchedTld =
        matchSensitiveTld(targetForm) ?? matchSensitiveTld(decodedForm);
      if (matchedTld) {
        errors.push({
          code: 'allow_sensitive_tld_conflict',
          field: 'allowedDomains',
          value: allowEntry.canonical,
          conflictWith: `sensitiveTld:${matchedTld}`,
          message: `allowedDomains entry "${allowEntry.canonical}" conflicts with blockSensitiveTlds (${matchedTld}).`,
        });
      }
    }
  }

  if (errors.length > 0) {
    if (options.strict) {
      throw new OutboundPolicyCompileError(errors);
    }
    return {
      ok: false,
      errors,
    };
  }

  const normalizedPolicy: NormalizedOutboundUrlPolicy = {
    allowedDomains: sortAscii(compiledAllowed.map((e) => e.canonical)),
    allowedProtocols: sortAscii(parsedProtocols),
    ...(normalizedPorts !== undefined ? { allowedPorts: normalizedPorts } : {}),
    blockedHosts: sortAscii(compiledBlockedHosts.map((e) => e.canonical)),
    blockedCidrs: sortAscii(compiledBlockedCidrs.map(formatCanonicalCidr)),
    allowPrivateNetworks,
    blockSensitiveTlds,
    maxRedirects,
    allowHttpsDowngrade,
    allowRelativeRedirects,
    maxUrlLength,
  };

  const canonicalPolicyHash = computeCanonicalPolicyHash(normalizedPolicy);

  return {
    ok: true,
    errors: [],
    normalizedPolicy,
    canonicalPolicyHash,
  };
}

/**
 * Strict helper that compiles an `OutboundUrlPolicy` and throws `OutboundPolicyCompileError`
 * on any malformed pattern or allow-vs-deny contradiction.
 */
export function assertCompiledOutboundPolicy(
  policy: OutboundUrlPolicy = {}
): CompiledOutboundPolicySuccess {
  const result = compileOutboundPolicy(policy, { strict: true });
  return result as CompiledOutboundPolicySuccess;
}
