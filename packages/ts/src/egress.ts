/**
 * Outbound network / URL allowlist policy, SSRF protection (IPv4/IPv6 normalization & CIDR filtering),
 * injectable DNS-resolution validation, and safe redirect-hop re-validation.
 *
 * Strictly zero runtime dependencies and zero network I/O.
 */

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
  /** Maximum redirect hops allowed in redirect validators. Defaults to `5`. */
  maxRedirects?: number;
  /** Allow redirects from `https:` to `http:` when `http:` is in `allowedProtocols`. Defaults to `false`. */
  allowHttpsDowngrade?: boolean;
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
}

export interface RedirectHopInput {
  location: string;
  resolvedIps?: readonly string[];
}

export interface RedirectHopCheckOptions {
  /** Current zero-based hop index (0 for the first redirect). Defaults to `0`. */
  hopIndex?: number;
  /** Optional resolved IPs for the redirect target host (for DNS-rebinding defense). */
  resolvedIps?: readonly string[];
  /** Previously visited normalized URLs to detect redirect loops. */
  visitedUrls?: ReadonlySet<string>;
}

export interface RedirectChainCheckResult {
  allowed: boolean;
  finalUrl?: string;
  hops: OutboundUrlCheckResult[];
  blockedAtHop?: number;
  reason?: OutboundUrlDenyReason;
  ruleId?: string;
}

export const DEFAULT_ALLOWED_PROTOCOLS: readonly string[] = ['https:'];
export const DEFAULT_MAX_REDIRECTS = 5;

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
const PRINTABLE_ASCII_ONLY_RE = /^[\x21-\x7e]+$/;
const MALFORMED_PERCENT_RE = /%(?![0-9a-fA-F]{2})/;
const SMUGGLED_CONTROL_PERCENT_RE = /%(?:25)*(?:00|0[aAdD])/i;
const URL_SCHEME_RE = /^([a-zA-Z][a-zA-Z0-9+.-]*):(.*)$/;
const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const IPV6_GROUP_RE = /^[0-9a-fA-F]{1,4}$/;
const PORT_DIGITS_RE = /^[0-9]{1,5}$/;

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
    if (!rawZone || ASCII_WHITESPACE_OR_CONTROL_RE.test(rawZone)) {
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

/**
 * Checks whether an IP literal is permitted under default SSRF block ranges and optional custom CIDRs.
 */
export function checkIpAddress(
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
    if (
      ipValueMatchesCidr(parsed.value, parsed.version, cidr) ||
      (parsed.mappedIpv4Value !== undefined &&
        ipValueMatchesCidr(parsed.mappedIpv4Value, 4, cidr))
    ) {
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

function hostMatchesPattern(normalizedHost: string, rawPattern: string): boolean {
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
  return normalizedHost === pattern;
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
  const pathPart = rest === '' ? '/' : rest.startsWith('/') ? rest : `/${rest}`;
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
  if (typeof rawUrl !== 'string' || rawUrl.length === 0) {
    return {
      allowed: false,
      reason: 'invalid_url',
      ruleId: 'egress_invalid_url',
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

  // 2. Reject malformed percent escapes and encoded null/CRLF smuggling.
  if (MALFORMED_PERCENT_RE.test(rawUrl)) {
    return {
      allowed: false,
      reason: 'encoding_smuggling',
      ruleId: 'egress_encoding_smuggling',
    };
  }
  if (SMUGGLED_CONTROL_PERCENT_RE.test(rawUrl)) {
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
      ruleId: `egress_protocol_not_allowed:${protocol}`,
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
      normalizedHost = hostLower;
    }
  }

  // 8. Custom blockedHosts check (deny always takes precedence over allow).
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
    ...(canonicalIp !== undefined ? { canonicalIp } : {}),
  };
}

/**
 * Validates an outbound URL together with caller-supplied DNS-resolved IP addresses
 * (preventing DNS-rebinding bypasses without performing real network I/O).
 * Fails closed if the resolved list is empty or if ANY resolved IP is invalid or blocked.
 */
export function validateResolvedAddresses(
  rawUrl: string,
  resolvedIps: readonly string[],
  policy: OutboundUrlPolicy = {}
): OutboundUrlCheckResult {
  const urlResult = checkOutboundUrl(rawUrl, policy);
  if (!urlResult.allowed) {
    return urlResult;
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
  }

  return urlResult;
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
      ? validateResolvedAddresses(targetUrl, options.resolvedIps, policy)
      : checkOutboundUrl(targetUrl, policy);

  if (!targetCheck.allowed) {
    return targetCheck;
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
 * re-applying protocol, allowlist, SSRF, DNS, loop, and max-hop policies at every hop.
 */
export function validateRedirectChain(
  initialUrl: string,
  redirectHops: ReadonlyArray<string | RedirectHopInput>,
  policy: OutboundUrlPolicy = {}
): RedirectChainCheckResult {
  const initialCheck = checkOutboundUrl(initialUrl, policy);
  if (!initialCheck.allowed || !initialCheck.normalizedUrl) {
    return {
      allowed: false,
      hops: [],
      reason: initialCheck.reason,
      ruleId: initialCheck.ruleId,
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
      };
    }

    visited.add(hopResult.normalizedUrl);
    currentUrl = hopResult.normalizedUrl;
  }

  return {
    allowed: true,
    finalUrl: currentUrl,
    hops,
  };
}
