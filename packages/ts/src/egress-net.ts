/**
 * Zero-dependency IP-pinning DNS lookup, HTTP/HTTPS agents, and manual-redirect
 * fetch adapter for SSRF & DNS-rebinding defense.
 *
 * Uses Node.js built-ins only (`node:dns/promises`, `node:http`, `node:https`, `node:net`, `node:tls`).
 */

import type * as dns from 'node:dns';
import * as dnsPromises from 'node:dns/promises';
import * as http from 'node:http';
import * as https from 'node:https';
import type * as net from 'node:net';
import { createDownloadSizeLimiter } from './downloads.js';
import { resolveRecoveryHint, sanitizePublicRuleId } from './recovery.js';
import {
  checkOutboundUrl,
  parseIpAddress,
  sanitizeRedirectHeaders,
  validateHttpHeaders,
  validateRedirectHop,
  validateResolvedAddresses,
  type OutboundUrlCheckResult,
  type OutboundUrlPolicy,
} from './egress.js';

export interface DnsLookupAddress {
  address: string;
  family: 4 | 6;
}

export interface DnsResolverLike {
  lookup?: (
    hostname: string,
    options: { all: true; verbatim?: boolean }
  ) => Promise<readonly DnsLookupAddress[]>;
  resolveCname?: (hostname: string) => Promise<readonly string[]>;
}

export interface ResolveHostOptions {
  /** Injectable DNS resolver (defaults to Node `dns/promises`). */
  resolver?: DnsResolverLike;
  /** Whether to resolve and validate CNAME chains when `resolveCname` is available. Defaults to `true`. */
  resolveCnames?: boolean;
  /** Maximum CNAME hops to follow before failing closed. Defaults to `10`. */
  maxCnameDepth?: number;
}

export interface ResolvedHostValidationResult extends OutboundUrlCheckResult {
  validatedAddresses?: readonly DnsLookupAddress[];
  cnameChain?: readonly string[];
}

export interface PinnedFetchRequestContext {
  url: string;
  protocol: 'http:' | 'https:';
  hostname: string;
  port: number;
  path: string;
  method: string;
  headers: Record<string, string | readonly string[]>;
  body?: Uint8Array | string;
  agent: http.Agent | https.Agent;
  validatedIps: readonly string[];
  validatedAddresses: readonly DnsLookupAddress[];
  timeoutMs?: number;
}

export interface PinnedRawHttpResponse {
  statusCode: number;
  headers: Record<string, string | string[] | undefined>;
  body: Buffer;
}

export type PinnedRequestFn = (
  ctx: PinnedFetchRequestContext
) => Promise<PinnedRawHttpResponse>;

export interface PinnedFetchOptions {
  method?: string;
  headers?: Record<string, string | readonly string[]>;
  body?: Uint8Array | string;
  timeoutMs?: number;
  maxResponseBytes?: number;
  resolver?: DnsResolverLike;
  resolveCnames?: boolean;
  maxCnameDepth?: number;
  /** Optional injectable transport function for deterministic offline testing. */
  requestFn?: PinnedRequestFn;
}

export interface PinnedFetchResponse {
  statusCode: number;
  headers: Record<string, string | string[] | undefined>;
  body: Buffer;
  finalUrl: string;
  redirectCount: number;
  validatedIps: readonly string[];
}

export class EgressBlockedError extends Error {
  public readonly reason?: string;
  public readonly ruleId?: string;
  public readonly result?: OutboundUrlCheckResult;
  public readonly recoveryHint: string;
  public readonly code = 'MCP_CORDON_EGRESS_BLOCKED';

  constructor(
    message: string,
    options?: {
      reason?: string;
      ruleId?: string;
      result?: OutboundUrlCheckResult;
      recoveryHint?: string;
    }
  ) {
    super(message);
    this.name = 'EgressBlockedError';
    this.reason = options?.reason;
    this.ruleId = options?.ruleId;
    this.result = options?.result;
    this.recoveryHint =
      options?.recoveryHint ??
      options?.result?.recoveryHint ??
      resolveRecoveryHint({
        category: 'egress',
        reason: options?.reason ?? options?.result?.reason,
        ruleId: options?.ruleId ?? options?.result?.ruleId,
      });
  }
}

const REDIRECT_STATUS_CODES = new Set([301, 302, 303, 307, 308]);
const NO_CNAME_ERR_CODES = new Set(['ENODATA', 'ENOTFOUND', 'ENOENT', 'NOTFOUND']);
const DEFAULT_MAX_CNAME_DEPTH = 10;

function toLookupAddresses(
  inputs: readonly (string | DnsLookupAddress)[]
): DnsLookupAddress[] {
  if (!Array.isArray(inputs) || inputs.length === 0) {
    throw new EgressBlockedError(
      'mcp-cordon: cannot create pinned DNS lookup without validated IP addresses',
      { reason: 'dns_resolution_empty', ruleId: 'egress_dns_resolution_empty' }
    );
  }
  const normalized: DnsLookupAddress[] = [];
  const seen = new Set<string>();
  for (const item of inputs) {
    const rawAddr = typeof item === 'string' ? item : item?.address;
    const parsed = typeof rawAddr === 'string' ? parseIpAddress(rawAddr) : null;
    if (!parsed || parsed.zoneId !== undefined) {
      throw new EgressBlockedError(
        'mcp-cordon: invalid pinned IP address',
        { reason: 'invalid_ip', ruleId: 'egress_invalid_pinned_ip' }
      );
    }
    if (!seen.has(parsed.canonical)) {
      seen.add(parsed.canonical);
      normalized.push({
        address: parsed.canonical,
        family: parsed.version,
      });
    }
  }
  return normalized;
}

async function resolveCnameChainSafe(
  hostname: string,
  resolveCnameFn: (host: string) => Promise<readonly string[]>,
  maxDepth: number
): Promise<
  { ok: true; chain: string[] } | { ok: false; ruleId: string; chain?: string[] }
> {
  if (
    typeof maxDepth !== 'number' ||
    !Number.isFinite(maxDepth) ||
    !Number.isInteger(maxDepth) ||
    maxDepth < 1
  ) {
    return { ok: false, ruleId: 'egress_invalid_max_cname_depth' };
  }

  const chain: string[] = [];
  const visited = new Set<string>([hostname.toLowerCase()]);
  let current = hostname;

  for (let depth = 0; depth <= maxDepth; depth++) {
    let targets: readonly string[];
    try {
      targets = await resolveCnameFn(current);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code && NO_CNAME_ERR_CODES.has(code)) {
        break;
      }
      // Fail closed on ESERVFAIL, ETIMEOUT, EREFUSED, and all unexpected CNAME resolver errors.
      return { ok: false, ruleId: 'egress_cname_lookup_failed', chain };
    }

    if (!Array.isArray(targets) || targets.length === 0) {
      break;
    }

    if (depth === maxDepth) {
      for (const target of targets) {
        chain.push(target);
      }
      return { ok: false, ruleId: 'egress_max_cname_depth_exceeded', chain };
    }

    let nextHop: string | undefined;
    for (const target of targets) {
      const clean = target.toLowerCase().replace(/\.$/, '');
      if (visited.has(clean)) {
        return { ok: false, ruleId: 'egress_cname_loop', chain };
      }
      chain.push(target);
      visited.add(clean);
      if (!nextHop) {
        nextHop = clean;
      }
    }

    if (!nextHop) {
      break;
    }
    current = nextHop;
  }

  return { ok: true, chain };
}

/**
 * Validates an outbound URL, resolves ALL A + AAAA records (`{ all: true }`) plus optional
 * CNAME chains via the supplied (or Node built-in) DNS resolver, and fails closed if any
 * resolved IP or CNAME target violates SSRF, CIDR, or host policies.
 */
export async function resolveAndValidateHost(
  rawUrl: string,
  policy: OutboundUrlPolicy = {},
  options: ResolveHostOptions = {}
): Promise<ResolvedHostValidationResult> {
  const urlResult = checkOutboundUrl(rawUrl, policy);
  if (!urlResult.allowed || !urlResult.hostname) {
    return urlResult;
  }

  if (urlResult.isIpLiteral && urlResult.canonicalIp) {
    const family: 4 | 6 = urlResult.canonicalIp.includes(':') ? 6 : 4;
    return {
      ...urlResult,
      validatedIps: [urlResult.canonicalIp],
      validatedAddresses: [{ address: urlResult.canonicalIp, family }],
    };
  }

  const lookupFn =
    options.resolver?.lookup ??
    ((host: string, opts: { all: true; verbatim?: boolean }) =>
      dnsPromises.lookup(host, opts) as Promise<DnsLookupAddress[]>);

  const usingDefaultResolver = options.resolver === undefined;
  const shouldResolveCnames =
    options.resolveCnames ??
    (usingDefaultResolver ? true : Boolean(options.resolver?.resolveCname));

  if (
    options.resolveCnames === true &&
    !usingDefaultResolver &&
    !options.resolver?.resolveCname
  ) {
    return {
      allowed: false,
      reason: 'invalid_host',
      ruleId: 'egress_cname_resolver_missing',
      protocol: urlResult.protocol,
      hostname: urlResult.hostname,
      port: urlResult.port,
      recoveryHint: resolveRecoveryHint({
        category: 'egress',
        reason: 'invalid_host',
        ruleId: 'egress_cname_resolver_missing',
      }),
    };
  }

  const resolveCnameFn =
    options.resolver?.resolveCname ??
    (shouldResolveCnames
      ? (host: string) => dnsPromises.resolveCname(host)
      : undefined);

  let cnameChain: string[] | undefined;
  if (shouldResolveCnames && resolveCnameFn) {
    const maxCnameDepth = options.maxCnameDepth ?? DEFAULT_MAX_CNAME_DEPTH;
    const cnameRes = await resolveCnameChainSafe(
      urlResult.hostname,
      resolveCnameFn,
      maxCnameDepth
    );
    if (!cnameRes.ok) {
      if (cnameRes.chain && cnameRes.chain.length > 0) {
        // Validate collected targets first so SSRF CNAME loops/chains still surface ssrf_blocked.
        const preCheck = validateResolvedAddresses(rawUrl, ['93.184.216.34'], policy, {
          cnameChain: cnameRes.chain,
        });
        if (!preCheck.allowed && (preCheck.reason === 'ssrf_blocked' || preCheck.reason === 'host_blocked')) {
          return {
            ...preCheck,
            cnameChain: cnameRes.chain,
          };
        }
      }
      return {
        allowed: false,
        reason: 'invalid_host',
        ruleId: cnameRes.ruleId,
        protocol: urlResult.protocol,
        hostname: urlResult.hostname,
        port: urlResult.port,
        recoveryHint: resolveRecoveryHint({
          category: 'egress',
          reason: 'invalid_host',
          ruleId: cnameRes.ruleId,
        }),
      };
    }
    if (cnameRes.chain.length > 0) {
      cnameChain = cnameRes.chain;
    }
  }

  let rawAddresses: readonly DnsLookupAddress[];
  try {
    rawAddresses = await lookupFn(urlResult.hostname, {
      all: true,
      verbatim: true,
    });
  } catch {
    return {
      allowed: false,
      reason: 'dns_resolution_empty',
      ruleId: 'egress_dns_lookup_failed',
      protocol: urlResult.protocol,
      hostname: urlResult.hostname,
      port: urlResult.port,
      recoveryHint: resolveRecoveryHint({
        category: 'egress',
        reason: 'dns_resolution_empty',
        ruleId: 'egress_dns_lookup_failed',
      }),
    };
  }

  if (!Array.isArray(rawAddresses) || rawAddresses.length === 0) {
    return {
      allowed: false,
      reason: 'dns_resolution_empty',
      ruleId: 'egress_dns_resolution_empty',
      protocol: urlResult.protocol,
      hostname: urlResult.hostname,
      port: urlResult.port,
      recoveryHint: resolveRecoveryHint({
        category: 'egress',
        reason: 'dns_resolution_empty',
        ruleId: 'egress_dns_resolution_empty',
      }),
    };
  }

  const rawIps = rawAddresses.map((entry) => entry.address);
  const dnsResult = validateResolvedAddresses(rawUrl, rawIps, policy, {
    ...(cnameChain !== undefined ? { cnameChain } : {}),
  });

  if (!dnsResult.allowed || !dnsResult.validatedIps) {
    return {
      ...dnsResult,
      ...(cnameChain !== undefined ? { cnameChain } : {}),
    };
  }

  const validatedAddresses: DnsLookupAddress[] = dnsResult.validatedIps.map(
    (ip) => ({
      address: ip,
      family: ip.includes(':') ? 6 : 4,
    })
  );

  return {
    ...dnsResult,
    validatedAddresses,
    ...(cnameChain !== undefined ? { cnameChain } : {}),
  };
}

/**
 * Creates a Node `net.LookupFunction` strictly pinned to pre-validated IP addresses.
 * Never performs OS DNS resolution (eliminating TOCTOU / TTL=0 DNS rebinding).
 */
export function createPinnedLookup(
  validatedAddresses: readonly (string | DnsLookupAddress)[]
): net.LookupFunction {
  const pinned = toLookupAddresses(validatedAddresses);

  return ((
    _hostname: string,
    optionsOrCallback:
      | number
      | dns.LookupOneOptions
      | dns.LookupAllOptions
      | ((err: NodeJS.ErrnoException | null, address: string, family: number) => void),
    maybeCallback?: (
      err: NodeJS.ErrnoException | null,
      address: string | DnsLookupAddress[],
      family?: number
    ) => void
  ): void => {
    const callback =
      typeof optionsOrCallback === 'function'
        ? optionsOrCallback
        : maybeCallback;
    if (!callback) return;

    let requestedFamily = 0;
    let wantAll = false;
    if (typeof optionsOrCallback === 'number') {
      requestedFamily = optionsOrCallback;
    } else if (optionsOrCallback && typeof optionsOrCallback === 'object') {
      if (optionsOrCallback.family === 4 || optionsOrCallback.family === 6) {
        requestedFamily = optionsOrCallback.family;
      }
      if ('all' in optionsOrCallback && optionsOrCallback.all === true) {
        wantAll = true;
      }
    }

    const matching =
      requestedFamily === 4 || requestedFamily === 6
        ? pinned.filter((a) => a.family === requestedFamily)
        : pinned;

    if (matching.length === 0) {
      const err = new Error(
        `mcp-cordon: no pinned IP address available for family ${requestedFamily}`
      ) as NodeJS.ErrnoException;
      err.code = 'ENOTFOUND';
      (callback as (err: NodeJS.ErrnoException | null, address: string, family: number) => void)(
        err,
        '',
        0
      );
      return;
    }

    if (wantAll) {
      (
        callback as unknown as (
          err: NodeJS.ErrnoException | null,
          addresses: DnsLookupAddress[]
        ) => void
      )(
        null,
        matching.map((a) => ({ address: a.address, family: a.family }))
      );
      return;
    }

    const first = matching[0]!;
    (callback as (err: NodeJS.ErrnoException | null, address: string, family: number) => void)(
      null,
      first.address,
      first.family
    );
  }) as net.LookupFunction;
}

/**
 * Creates an `http.Agent` pinned to pre-validated IP addresses.
 */
export function createPinnedHttpAgent(
  validatedAddresses: readonly (string | DnsLookupAddress)[],
  agentOptions: http.AgentOptions = {}
): http.Agent {
  const lookup = createPinnedLookup(validatedAddresses);
  return new http.Agent({
    keepAlive: false,
    ...agentOptions,
    lookup,
  });
}

function isIpLiteralHostname(hostname: string): boolean {
  return parseIpAddress(hostname) !== null;
}

/**
 * Creates an `https.Agent` pinned to pre-validated IP addresses while preserving
 * TLS `servername` (SNI) and certificate hostname verification for DNS hostnames.
 * Per RFC 6066 §3, omits `servername` when `targetHostname` is an IP literal.
 */
export function createPinnedHttpsAgent(
  validatedAddresses: readonly (string | DnsLookupAddress)[],
  targetHostname: string,
  agentOptions: https.AgentOptions = {}
): https.Agent {
  if (typeof targetHostname !== 'string' || !targetHostname.trim()) {
    throw new EgressBlockedError(
      'mcp-cordon: targetHostname is required for pinned HTTPS agent SNI',
      { reason: 'invalid_host', ruleId: 'egress_invalid_sni_host' }
    );
  }
  const lookup = createPinnedLookup(validatedAddresses);
  const sniOpts: https.AgentOptions = isIpLiteralHostname(targetHostname)
    ? {}
    : { servername: targetHostname };
  return new https.Agent({
    keepAlive: false,
    ...agentOptions,
    ...sniOpts,
    lookup,
  });
}

function buildHostHeader(hostname: string, protocol: string, port: number): string {
  const hostPart = hostname.includes(':') ? `[${hostname}]` : hostname;
  const isDefault =
    (protocol === 'https:' && port === 443) ||
    (protocol === 'http:' && port === 80);
  return isDefault ? hostPart : `${hostPart}:${port}`;
}

function matchesExpectedHostHeader(
  rawValue: string | readonly string[],
  hostname: string,
  protocol: string,
  port: number
): boolean {
  if (typeof rawValue !== 'string') {
    return false;
  }
  const lower = rawValue.trim().toLowerCase();
  const hostPart = hostname.includes(':') ? `[${hostname}]` : hostname;
  const canonical = buildHostHeader(hostname, protocol, port).toLowerCase();
  const withExplicitPort = `${hostPart}:${port}`.toLowerCase();
  return lower === canonical || lower === withExplicitPort;
}

function extractRequestPath(normalizedUrl: string): string {
  const schemeIdx = normalizedUrl.indexOf('://');
  if (schemeIdx === -1) return '/';
  const afterSlashes = normalizedUrl.slice(schemeIdx + 3);
  const slashIdx = afterSlashes.indexOf('/');
  const pathWithFrag = slashIdx === -1 ? '/' : afterSlashes.slice(slashIdx);
  const hashIdx = pathWithFrag.indexOf('#');
  return hashIdx === -1 ? pathWithFrag : pathWithFrag.slice(0, hashIdx) || '/';
}

function executePinnedNodeRequest(
  ctx: PinnedFetchRequestContext,
  maxResponseBytes?: number
): Promise<PinnedRawHttpResponse> {
  return new Promise((resolve, reject) => {
    const requestModule = ctx.protocol === 'https:' ? https : http;
    const req = requestModule.request(
      {
        protocol: ctx.protocol,
        hostname: ctx.hostname,
        port: ctx.port,
        path: ctx.path,
        method: ctx.method,
        headers: ctx.headers as http.OutgoingHttpHeaders,
        agent: ctx.agent,
        ...(ctx.protocol === 'https:' && !isIpLiteralHostname(ctx.hostname)
          ? { servername: ctx.hostname }
          : {}),
        ...(ctx.timeoutMs !== undefined ? { timeout: ctx.timeoutMs } : {}),
      },
      (res) => {
        const limiter =
          maxResponseBytes !== undefined
            ? createDownloadSizeLimiter(maxResponseBytes)
            : undefined;
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer | string) => {
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          if (limiter) {
            try {
              limiter.push(buf);
            } catch (err) {
              res.destroy();
              req.destroy();
              reject(err);
              return;
            }
          }
          chunks.push(buf);
        });
        res.on('end', () => {
          resolve({
            statusCode: res.statusCode ?? 0,
            headers: { ...res.headers },
            body: Buffer.concat(chunks),
          });
        });
        res.on('error', reject);
      }
    );

    req.on('timeout', () => {
      req.destroy(new Error(`mcp-cordon: request timed out after ${ctx.timeoutMs}ms`));
    });
    req.on('error', reject);

    if (ctx.body !== undefined) {
      req.write(ctx.body);
    }
    req.end();
  });
}

/**
 * Performs an HTTP/HTTPS request with single-lookup IP-pinned sockets, preserved TLS SNI
 * and `Host` header, strict HTTP header validation, manual redirect re-validation with
 * cross-origin credential header stripping, and optional streaming response size limiting.
 */
export async function safeFetchWithPinnedDns(
  rawUrl: string,
  policy: OutboundUrlPolicy = {},
  options: PinnedFetchOptions = {}
): Promise<PinnedFetchResponse> {
  let currentMethod = (options.method ?? 'GET').toUpperCase();
  let currentHeaders: Record<string, string | readonly string[]> = options.headers
    ? { ...options.headers }
    : {};
  let currentBody = options.body;

  const initialHeaderCheck = validateHttpHeaders(currentHeaders);
  if (!initialHeaderCheck.valid) {
    throw new EgressBlockedError(
      'mcp-cordon: invalid HTTP header blocked by egress policy',
      {
        reason: initialHeaderCheck.reason,
        ruleId: initialHeaderCheck.ruleId,
        recoveryHint: initialHeaderCheck.recoveryHint,
      }
    );
  }

  let currentUrl = rawUrl;
  const visitedUrls = new Set<string>();
  let redirectCount = 0;

  while (true) {
    const resolved = await resolveAndValidateHost(currentUrl, policy, {
      resolver: options.resolver,
      resolveCnames: options.resolveCnames,
      maxCnameDepth: options.maxCnameDepth,
    });
    if (
      !resolved.allowed ||
      !resolved.normalizedUrl ||
      !resolved.hostname ||
      !resolved.protocol ||
      !resolved.port ||
      !resolved.validatedIps ||
      resolved.validatedIps.length === 0 ||
      !resolved.validatedAddresses
    ) {
      throw new EgressBlockedError(
        `mcp-cordon: outbound request blocked (${sanitizePublicRuleId(resolved.ruleId ?? resolved.reason ?? 'denied')})`,
        {
          reason: resolved.reason,
          ruleId: resolved.ruleId,
          result: resolved,
        }
      );
    }

    if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') {
      throw new EgressBlockedError(
        'mcp-cordon: unsupported protocol for HTTP fetch',
        {
          reason: 'protocol_not_allowed',
          ruleId: 'egress_protocol_not_allowed',
          result: resolved,
        }
      );
    }

    const normalizedUrl = resolved.normalizedUrl;
    visitedUrls.add(normalizedUrl);

    const expectedHost = buildHostHeader(
      resolved.hostname,
      resolved.protocol,
      resolved.port
    );
    const requestHeaders: Record<string, string | readonly string[]> = {};
    for (const [k, v] of Object.entries(currentHeaders)) {
      if (k.toLowerCase() === 'host') {
        if (
          !matchesExpectedHostHeader(
            v,
            resolved.hostname,
            resolved.protocol,
            resolved.port
          )
        ) {
          throw new EgressBlockedError(
            'mcp-cordon: Host header does not match validated destination',
            {
              reason: 'invalid_header_value',
              ruleId: 'egress_host_header_mismatch',
              result: resolved,
            }
          );
        }
        continue;
      }
      requestHeaders[k] = v;
    }
    requestHeaders['Host'] = expectedHost;

    const headerCheck = validateHttpHeaders(requestHeaders);
    if (!headerCheck.valid) {
      throw new EgressBlockedError(
        'mcp-cordon: invalid HTTP header blocked by egress policy',
        {
          reason: headerCheck.reason,
          ruleId: headerCheck.ruleId,
          recoveryHint: headerCheck.recoveryHint,
        }
      );
    }

    const agent =
      resolved.protocol === 'https:'
        ? createPinnedHttpsAgent(resolved.validatedAddresses, resolved.hostname)
        : createPinnedHttpAgent(resolved.validatedAddresses);

    let rawRes: PinnedRawHttpResponse;
    try {
      const ctx: PinnedFetchRequestContext = {
        url: normalizedUrl,
        protocol: resolved.protocol,
        hostname: resolved.hostname,
        port: resolved.port,
        path: extractRequestPath(normalizedUrl),
        method: currentMethod,
        headers: requestHeaders,
        body: currentBody,
        agent,
        validatedIps: resolved.validatedIps,
        validatedAddresses: resolved.validatedAddresses,
        timeoutMs: options.timeoutMs,
      };
      if (options.requestFn) {
        rawRes = await options.requestFn(ctx);
        if (options.maxResponseBytes !== undefined) {
          const limiter = createDownloadSizeLimiter(options.maxResponseBytes);
          limiter.push(rawRes.body);
        }
      } else {
        rawRes = await executePinnedNodeRequest(ctx, options.maxResponseBytes);
      }
    } finally {
      agent.destroy();
    }

    if (REDIRECT_STATUS_CODES.has(rawRes.statusCode)) {
      const rawLoc =
        rawRes.headers['location'] ?? rawRes.headers['Location'];
      const location = Array.isArray(rawLoc) ? rawLoc[0] : rawLoc;
      if (!location) {
        throw new EgressBlockedError(
          'mcp-cordon: redirect response missing Location header',
          {
            reason: 'invalid_url',
            ruleId: 'egress_missing_redirect_location',
          }
        );
      }

      const hopCheck = validateRedirectHop(normalizedUrl, location, policy, {
        hopIndex: redirectCount,
        visitedUrls,
      });
      if (!hopCheck.allowed || !hopCheck.normalizedUrl) {
        throw new EgressBlockedError(
          `mcp-cordon: redirect blocked (${sanitizePublicRuleId(hopCheck.ruleId ?? hopCheck.reason ?? 'denied')})`,
          {
            reason: hopCheck.reason,
            ruleId: hopCheck.ruleId,
            result: hopCheck,
          }
        );
      }

      currentHeaders = sanitizeRedirectHeaders(
        normalizedUrl,
        hopCheck.normalizedUrl,
        currentHeaders
      );
      if (
        rawRes.statusCode === 303 ||
        ((rawRes.statusCode === 301 || rawRes.statusCode === 302) &&
          currentMethod === 'POST')
      ) {
        currentMethod = 'GET';
        currentBody = undefined;
      }

      currentUrl = hopCheck.normalizedUrl;
      redirectCount++;
      continue;
    }

    return {
      statusCode: rawRes.statusCode,
      headers: rawRes.headers,
      body: rawRes.body,
      finalUrl: normalizedUrl,
      redirectCount,
      validatedIps: resolved.validatedIps,
    };
  }
}
