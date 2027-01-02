import { readFileSync } from 'node:fs';
import * as http from 'node:http';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  assertCompiledOutboundPolicy,
  checkIpAddress,
  checkOutboundUrl,
  compileOutboundPolicy,
  createPinnedHttpAgent,
  createPinnedHttpsAgent,
  createPinnedLookup,
  EgressBlockedError,
  inspectValueUrls,
  isHttpUrlString,
  isUrlLikeKey,
  OutboundPolicyCompileError,
  parseCidr,
  parseIpAddress,
  resolveAndValidateHost,
  safeFetchWithPinnedDns,
  sanitizeRedirectHeaders,
  validateHttpHeaders,
  validateRedirectChain,
  validateRedirectHop,
  validateResolvedAddresses,
  type DnsResolverLike,
  type OutboundUrlPolicy,
  type RedirectHopInput,
} from '../src/index.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '../../..');

interface IpVector {
  id: string;
  input: string;
  blockedCidrs?: string[];
  expectedAllowed: boolean;
  expectedVersion: 4 | 6;
  expectedCanonical: string;
  expectedCategory?: string;
}

interface UrlVector {
  id: string;
  url?: string;
  urlParts?: string[];
  policy: OutboundUrlPolicy;
  expectedAllowed: boolean;
  expectedReason?: string;
  expectedNormalizedUrl?: string;
}

interface DnsVector {
  id: string;
  url: string;
  resolvedIps: string[];
  cnameChain?: string[];
  policy: OutboundUrlPolicy;
  expectedAllowed: boolean;
  expectedReason?: string;
}

interface RedirectVector {
  id: string;
  initialUrl: string;
  initialResolvedIps?: string[];
  initialCnameChain?: string[];
  hops: RedirectHopInput[];
  policy: OutboundUrlPolicy;
  expectedAllowed: boolean;
  expectedFinalUrl?: string;
  expectedReason?: string;
  expectedBlockedAtHop?: number;
}

const vectors = JSON.parse(
  readFileSync(resolve(repoRoot, 'spec/corpus/egress-vectors.json'), 'utf8')
) as {
  schemaVersion: number;
  ipCases: IpVector[];
  urlCases: UrlVector[];
  dnsCases: DnsVector[];
  redirectCases: RedirectVector[];
};

describe('spec/corpus/egress-vectors.json parity', () => {
  it('passes all IP parsing and SSRF vectors', () => {
    for (const tc of vectors.ipCases) {
      const parsed = parseIpAddress(tc.input);
      expect(parsed, `Case ${tc.id}: expected parsed IP`).not.toBeNull();
      expect(parsed?.version, `Case ${tc.id} version`).toBe(tc.expectedVersion);
      expect(parsed?.canonical, `Case ${tc.id} canonical`).toBe(
        tc.expectedCanonical
      );

      const res = checkIpAddress(tc.input, {
        blockedCidrs: tc.blockedCidrs,
      });
      expect(res.allowed, `Case ${tc.id} allowed`).toBe(tc.expectedAllowed);
      if (tc.expectedCategory) {
        expect(res.category, `Case ${tc.id} category`).toBe(tc.expectedCategory);
      }
    }
  });

  it('passes all outbound URL policy and SSRF vectors', () => {
    for (const tc of vectors.urlCases) {
      const targetUrl = tc.url ?? tc.urlParts?.join('') ?? '';
      expect(targetUrl, `Case ${tc.id} missing url/urlParts`).not.toBe('');
      const res = checkOutboundUrl(targetUrl, tc.policy);
      expect(res.allowed, `Case ${tc.id} (${targetUrl}) allowed`).toBe(
        tc.expectedAllowed
      );
      if (tc.expectedReason) {
        expect(res.reason, `Case ${tc.id} reason`).toBe(tc.expectedReason);
      }
      if (tc.expectedNormalizedUrl) {
        expect(res.normalizedUrl, `Case ${tc.id} normalizedUrl`).toBe(
          tc.expectedNormalizedUrl
        );
      }
    }
  });

  it('passes all injectable DNS-resolution vectors', () => {
    for (const tc of vectors.dnsCases) {
      const res = validateResolvedAddresses(
        tc.url,
        tc.resolvedIps,
        tc.policy,
        tc.cnameChain !== undefined ? { cnameChain: tc.cnameChain } : undefined
      );
      expect(res.allowed, `Case ${tc.id} allowed`).toBe(tc.expectedAllowed);
      if (tc.expectedReason) {
        expect(res.reason, `Case ${tc.id} reason`).toBe(tc.expectedReason);
      }
    }
  });

  it('passes all redirect-chain vectors', () => {
    for (const tc of vectors.redirectCases) {
      const res = validateRedirectChain(
        tc.initialUrl,
        tc.hops,
        tc.policy,
        tc.initialResolvedIps !== undefined || tc.initialCnameChain !== undefined
          ? {
              initialResolvedIps: tc.initialResolvedIps,
              initialCnameChain: tc.initialCnameChain,
            }
          : undefined
      );
      expect(res.allowed, `Case ${tc.id} allowed`).toBe(tc.expectedAllowed);
      if (tc.expectedFinalUrl) {
        expect(res.finalUrl, `Case ${tc.id} finalUrl`).toBe(tc.expectedFinalUrl);
      }
      if (tc.expectedReason) {
        expect(res.reason, `Case ${tc.id} reason`).toBe(tc.expectedReason);
      }
      if (tc.expectedBlockedAtHop !== undefined) {
        expect(res.blockedAtHop, `Case ${tc.id} blockedAtHop`).toBe(
          tc.expectedBlockedAtHop
        );
      }
    }
  });
});

describe('adversarial egress & SSRF edge cases', () => {
  it('blocks malformed octal IPv4, fullwidth Unicode dots, percent-encoded hostnames, and bare wildcard allowlists', () => {
    expect(
      checkOutboundUrl('https://08.0.0.1/', { allowedDomains: ['08.0.0.1'] })
        .allowed
    ).toBe(false);
    expect(
      checkOutboundUrl('https://127\u30020\u30020\u30021/', {
        allowedDomains: ['127.0.0.1'],
      }).allowed
    ).toBe(false);
    expect(
      checkOutboundUrl('https://127%2e0%2e0%2e1/', {
        allowedDomains: ['127.0.0.1'],
      })
    ).toMatchObject({ allowed: false, reason: 'encoding_smuggling' });
    // Bare '*' or '*.' in allowedDomains must NEVER disable deny-by-default.
    expect(
      checkOutboundUrl('https://anything.example.com/', {
        allowedDomains: ['*', '*.', '**'],
      })
    ).toMatchObject({ allowed: false, reason: 'domain_not_allowed' });
  });

  it('blocks IPv6 zone IDs even on public IPv6 literals and enforces custom CIDRs on IPv4-mapped IPv6', () => {
    const zonePublic = checkOutboundUrl('https://[2606:4700:4700::1111%25eth0]/', {
      allowedDomains: ['2606:4700:4700::1111'],
    });
    expect(zonePublic.allowed).toBe(false);
    expect(zonePublic.reason).toBe('invalid_host');

    const mappedCustomCidr = checkIpAddress('::ffff:93.184.216.34', {
      blockedCidrs: ['93.184.216.0/24'],
    });
    expect(mappedCustomCidr.allowed).toBe(false);
    expect(mappedCustomCidr.category).toBe('custom_blocked_cidr');
  });

  it('rejects malformed CIDR definitions and invalid redirect locations fail-closed', () => {
    expect(() => parseCidr('not-an-ip/24')).toThrow();
    expect(() => parseCidr('10.0.0.1/33')).toThrow();
    expect(() => parseCidr('::1/129')).toThrow();

    const hopBackslash = validateRedirectHop(
      'https://api.example.com/start',
      '\\\\169.254.169.254\\latest',
      { allowedDomains: ['api.example.com'] }
    );
    expect(hopBackslash.allowed).toBe(false);
    expect(hopBackslash.reason).toBe('invalid_url');

    const hopInvalidIp = validateResolvedAddresses(
      'https://api.example.com/data',
      ['not-an-ip'],
      { allowedDomains: ['api.example.com'] }
    );
    expect(hopInvalidIp.allowed).toBe(false);
    expect(hopInvalidIp.reason).toBe('invalid_ip');
  });

  it('allows explicitly allowlisted public IP literals and optional HTTPS downgrade opt-in', () => {
    const pubIp = checkOutboundUrl('https://93.184.216.34/health', {
      allowedDomains: ['93.184.216.34'],
    });
    expect(pubIp.allowed).toBe(true);
    expect(pubIp.isIpLiteral).toBe(true);
    expect(pubIp.canonicalIp).toBe('93.184.216.34');

    const optInDowngrade = validateRedirectHop(
      'https://api.example.com/a',
      'http://api.example.com/b',
      {
        allowedDomains: ['api.example.com'],
        allowedProtocols: ['https:', 'http:'],
        allowHttpsDowngrade: true,
      }
    );
    expect(optInDowngrade.allowed).toBe(true);
    expect(optInDowngrade.normalizedUrl).toBe('http://api.example.com/b');
  });

  it('B5/NB6/NB7: fails closed on 5000-digit hosts, NaN/negative redirect limits, and direct self-redirects', () => {
    const hugeNumericHost = checkOutboundUrl(`https://${'9'.repeat(5000)}/`, {
      allowedDomains: ['example.com'],
    });
    expect(hugeNumericHost.allowed).toBe(false);
    expect(hugeNumericHost.reason).toBe('invalid_host');
    expect(parseIpAddress('9'.repeat(5000))).toBeNull();
    expect(parseIpAddress(`0x${'f'.repeat(100)}`)).toBeNull();

    const nanMax = validateRedirectHop(
      'https://api.example.com/a',
      '/b',
      { allowedDomains: ['api.example.com'], maxRedirects: Number.NaN },
      { hopIndex: 0 }
    );
    expect(nanMax.allowed).toBe(false);
    expect(nanMax.reason).toBe('max_redirects_exceeded');

    const negHop = validateRedirectHop(
      'https://api.example.com/a',
      '/b',
      { allowedDomains: ['api.example.com'], maxRedirects: 5 },
      { hopIndex: -1 }
    );
    expect(negHop.allowed).toBe(false);
    expect(negHop.reason).toBe('max_redirects_exceeded');

    const selfRedirect = validateRedirectHop(
      'https://api.example.com/a',
      'https://api.example.com/a',
      { allowedDomains: ['api.example.com'] }
    );
    expect(selfRedirect.allowed).toBe(false);
    expect(selfRedirect.reason).toBe('redirect_loop');
  });

  it('P0-2 & P2-7: enforces percent-encoded controls, overlong UTF-8, URL length bounds (post-NFKC), and RFC 3492 punycode', () => {
    const policy: OutboundUrlPolicy = { allowedDomains: ['*.example.com', 'api.example.com'] };

    // Percent-encoded control chars & double-encoded CRLF
    for (const badUrl of [
      'https://api.example.com/%00',
      'https://api.example.com/%09',
      'https://api.example.com/%0a',
      'https://api.example.com/%0b',
      'https://api.example.com/%0c',
      'https://api.example.com/%0d',
      'https://api.example.com/%c1%9c',
      'https://api.example.com/%250a',
      'https://api.example.com/%250d',
      'https://api.example.com/%25c0%25af',
    ]) {
      const res = checkOutboundUrl(badUrl, policy);
      expect(res.allowed, `Expected ${badUrl} blocked`).toBe(false);
      expect(res.reason).toBe('encoding_smuggling');
    }

    // Benign percent-encoded query with literal %25 stays allowed (F-05: including %25 + hex-starting word)
    expect(
      checkOutboundUrl('https://api.example.com/search?discount=50%25&q=hello%20world', policy)
        .allowed
    ).toBe(true);
    expect(
      checkOutboundUrl('https://api.example.com/?q=100%25facade', policy).allowed
    ).toBe(true);

    // URL length bounds: raw and post-NFKC (ﷺ U+FDFA expands 18x under NFKC)
    const expanded = `https://api.example.com/${'\ufdfa'.repeat(20)}`;
    expect(expanded.length).toBeLessThan(128);
    expect(expanded.normalize('NFKC').length).toBeGreaterThan(256);
    const lenRes = checkOutboundUrl(expanded, {
      ...policy,
      maxUrlLength: 256,
    });
    expect(lenRes.allowed).toBe(false);
    expect(lenRes.reason).toBe('invalid_url');
    expect(lenRes.ruleId).toBe('egress_url_too_long');

    // Default 8192 length bound blocks >8192 ASCII URL and >8192 post-NFKC URL
    const hugeAscii = `https://api.example.com/${'a'.repeat(8200)}`;
    expect(checkOutboundUrl(hugeAscii, policy)).toMatchObject({
      allowed: false,
      reason: 'invalid_url',
      ruleId: 'egress_url_too_long',
    });

    const hugeNfkc = `https://api.example.com/${'\ufdfa'.repeat(500)}`;
    expect(hugeNfkc.length).toBeLessThan(8192);
    expect(checkOutboundUrl(hugeNfkc, policy)).toMatchObject({
      allowed: false,
      reason: 'invalid_url',
      ruleId: 'egress_url_too_long',
    });

    // Strict RFC 3492 punycode validation
    expect(
      checkOutboundUrl('https://xn--zzzzzzzzzzz.example.com/', policy)
    ).toMatchObject({ allowed: false, reason: 'invalid_host' });
    expect(
      checkOutboundUrl('https://xn--9999999999.example.com/', policy)
    ).toMatchObject({ allowed: false, reason: 'invalid_host' });
    expect(
      checkOutboundUrl('https://xn--abc-.example.com/', policy)
    ).toMatchObject({ allowed: false, reason: 'invalid_host' });
    expect(
      checkOutboundUrl('https://xn---a.example.com/', policy)
    ).toMatchObject({ allowed: false, reason: 'invalid_host' });
    // Valid IDNA punycode (bücher.example.com -> xn--bcher-kva.example.com) passes
    expect(
      checkOutboundUrl('https://xn--bcher-kva.example.com/books', policy).allowed
    ).toBe(true);
    // Note: 10 'z's (xn--zzzzzzzzzz) is mathematically valid RFC 3492 punycode for CJK "衞箥糪縖"
    expect(
      checkOutboundUrl('https://xn--zzzzzzzzzz.example.com/', policy).allowed
    ).toBe(true);
  });

  it('P1-5: strips sensitive headers on cross-origin redirects and validates HTTP headers against CRLF/Unicode', () => {
    const headers = {
      Authorization: 'Bearer secret-token',
      'Proxy-Authorization': 'Basic abc',
      Cookie: 'session=xyz',
      'X-Trace-Id': 'req-123',
    };

    // Same-origin (including explicit default port :443) preserves credentials
    const sameOrigin = sanitizeRedirectHeaders(
      'https://api.example.com/v1',
      'https://api.example.com:443/v2',
      headers
    );
    expect(sameOrigin).toEqual(headers);

    // Cross-host, cross-scheme, cross-port, and invalid URL all strip credentials
    for (const target of [
      'https://cdn.example.com/v2',
      'http://api.example.com/v2',
      'https://api.example.com:8443/v2',
      'not-a-valid-url',
    ]) {
      const stripped = sanitizeRedirectHeaders(
        'https://api.example.com/v1',
        target,
        headers
      );
      expect(stripped).toEqual({ 'X-Trace-Id': 'req-123' });
    }

    // validateHttpHeaders accepts valid ASCII headers and rejects CRLF/NUL/control/Unicode line breaks
    expect(validateHttpHeaders(headers)).toEqual({ valid: true });
    expect(validateHttpHeaders({ 'Bad Header': 'val' })).toMatchObject({
      valid: false,
      reason: 'invalid_header_name',
    });
    for (const badVal of [
      'ok\r\nX-Injected: 1',
      'ok\nX-Injected: 1',
      'ok\rX-Injected: 1',
      'ok\x00null',
      'ok\x07bell',
      'ok\u0085nel',
      'ok\u2028ls',
      'ok\u2029ps',
      'ok\u010d\u010acrlf',
      'café',
    ]) {
      expect(
        validateHttpHeaders({ 'X-Custom': badVal }),
        `Expected header value ${JSON.stringify(badVal)} rejected`
      ).toMatchObject({
        valid: false,
        reason: 'invalid_header_value',
      });
    }
  });

  it('P0-1 & P1-6: validates DNS rebinding (TTL=0), mixed A/AAAA records, CNAME chains, and pinned IP agents', async () => {
    const policy: OutboundUrlPolicy = { allowedDomains: ['rebind.example.com', 'cdn.example.com'] };

    // validatedIps returned from validateResolvedAddresses
    const dnsOk = validateResolvedAddresses(
      'https://rebind.example.com/data',
      ['93.184.216.34', '2606:4700:4700::1111'],
      policy,
      { cnameChain: ['d1234.cloudfront.net.'] }
    );
    expect(dnsOk.allowed).toBe(true);
    expect(dnsOk.validatedIps).toEqual(['93.184.216.34', '2606:4700:4700::1111']);

    // TTL=0 rebinding simulation against 127.0.0.1, 0.0.0.0, and 169.254.169.254
    for (const reboundIp of ['127.0.0.1', '0.0.0.0', '169.254.169.254']) {
      let lookupCalls = 0;
      const rebindingResolver: DnsResolverLike = {
        async lookup() {
          lookupCalls++;
          return lookupCalls === 1
            ? [{ address: '93.184.216.34', family: 4 }]
            : [{ address: reboundIp, family: 4 }];
        },
      };

      const seen: {
        pinnedIp?: string;
        sni?: string;
        hostHeader?: string | readonly string[];
      } = {};

      // Request 1 resolves once (call 1 -> 93.184.216.34) and pins the HTTPS agent to that IP
      const resp = await safeFetchWithPinnedDns(
        'https://rebind.example.com/v1/resource',
        policy,
        {
          resolver: rebindingResolver,
          requestFn: async (ctx) => {
            seen.hostHeader = ctx.headers['Host'];
            seen.sni = (ctx.agent as unknown as { options?: { servername?: string } })
              .options?.servername;
            const lookupCb = (
              ctx.agent as unknown as {
                options?: {
                  lookup?: (
                    h: string,
                    o: { family?: number },
                    cb: (err: Error | null, addr: string, fam: number) => void
                  ) => void;
                };
              }
            ).options?.lookup;
            await new Promise<void>((resPromise, rejPromise) => {
              lookupCb?.('rebind.example.com', {}, (err, addr) => {
                if (err) rejPromise(err);
                else {
                  seen.pinnedIp = addr;
                  resPromise();
                }
              });
            });
            return {
              statusCode: 200,
              headers: { 'content-type': 'text/plain' },
              body: Buffer.from('ok'),
            };
          },
        }
      );

      expect(lookupCalls).toBe(1);
      expect(resp.statusCode).toBe(200);
      expect(resp.validatedIps).toEqual(['93.184.216.34']);
      expect(seen.pinnedIp).toBe('93.184.216.34');
      expect(seen.sni).toBe('rebind.example.com');
      expect(seen.hostHeader).toBe('rebind.example.com');

      // Request 2 hits call 2 (rebound private/metadata IP) and fails closed BEFORE any socket connect
      let requestCalled = false;
      await expect(
        safeFetchWithPinnedDns('https://rebind.example.com/v1/resource', policy, {
          resolver: rebindingResolver,
          requestFn: async () => {
            requestCalled = true;
            return { statusCode: 200, headers: {}, body: Buffer.alloc(0) };
          },
        })
      ).rejects.toThrow(EgressBlockedError);
      expect(requestCalled).toBe(false);
    }

    // Mixed multi-record A/AAAA via resolveAndValidateHost
    for (const mixed of [
      [
        { address: '93.184.216.34', family: 4 as const },
        { address: '127.0.0.1', family: 4 as const },
      ],
      [
        { address: '93.184.216.34', family: 4 as const },
        { address: '0.0.0.0', family: 4 as const },
      ],
      [
        { address: '93.184.216.34', family: 4 as const },
        { address: '::1', family: 6 as const },
      ],
    ]) {
      const res = await resolveAndValidateHost(
        'https://rebind.example.com/v1',
        policy,
        {
          resolver: {
            async lookup() {
              return mixed;
            },
          },
        }
      );
      expect(res.allowed).toBe(false);
      expect(res.reason).toBe('ssrf_blocked');
    }

    // CNAME validation via resolveAndValidateHost
    const cnameBlocked = await resolveAndValidateHost(
      'https://rebind.example.com/v1',
      policy,
      {
        resolver: {
          async lookup() {
            return [{ address: '93.184.216.34', family: 4 }];
          },
          async resolveCname(host) {
            return host === 'rebind.example.com' ? ['metadata.google.internal'] : [];
          },
        },
      }
    );
    expect(cnameBlocked.allowed).toBe(false);
    expect(cnameBlocked.reason).toBe('ssrf_blocked');

    // CNAME loop fails closed with invalid_host
    const cnameLoop = await resolveAndValidateHost(
      'https://rebind.example.com/v1',
      policy,
      {
        resolver: {
          async lookup() {
            return [{ address: '93.184.216.34', family: 4 }];
          },
          async resolveCname(host) {
            return host === 'rebind.example.com'
              ? ['alias.example.net']
              : ['rebind.example.com'];
          },
        },
      }
    );
    expect(cnameLoop.allowed).toBe(false);
    expect(cnameLoop.reason).toBe('invalid_host');

    // Cross-origin redirect in safeFetchWithPinnedDns strips Authorization & Cookie
    const seenAuthHeaders: Array<string | readonly string[] | undefined> = [];
    const redirectResp = await safeFetchWithPinnedDns(
      'https://rebind.example.com/start',
      policy,
      {
        headers: {
          Authorization: 'Bearer top-secret',
          Cookie: 'sid=123',
          'X-Keep': 'yes',
        },
        resolver: {
          async lookup() {
            return [{ address: '93.184.216.34', family: 4 }];
          },
        },
        requestFn: async (ctx) => {
          seenAuthHeaders.push(ctx.headers['Authorization']);
          if (ctx.hostname === 'rebind.example.com') {
            return {
              statusCode: 302,
              headers: { location: 'https://cdn.example.com/final' },
              body: Buffer.alloc(0),
            };
          }
          expect(ctx.headers['Cookie']).toBeUndefined();
          expect(ctx.headers['X-Keep']).toBe('yes');
          return {
            statusCode: 200,
            headers: {},
            body: Buffer.from('done'),
          };
        },
      }
    );
    expect(redirectResp.finalUrl).toBe('https://cdn.example.com/final');
    expect(redirectResp.redirectCount).toBe(1);
    expect(seenAuthHeaders).toEqual(['Bearer top-secret', undefined]);

    // Pinned lookup & agents directly preserve SNI and pinned IP
    const lookup = createPinnedLookup(['93.184.216.34']);
    const allAddrs = await new Promise<unknown>((resP, rejP) => {
      lookup('ignored.invalid', { all: true }, (err, addrs) =>
        err ? rejP(err) : resP(addrs)
      );
    });
    expect(allAddrs).toEqual([{ address: '93.184.216.34', family: 4 }]);
    const httpAgent = createPinnedHttpAgent(['93.184.216.34']);
    const httpsAgent = createPinnedHttpsAgent(['93.184.216.34'], 'api.example.com');
    expect(
      (httpsAgent as unknown as { options: { servername: string } }).options.servername
    ).toBe('api.example.com');
    httpAgent.destroy();
    httpsAgent.destroy();

    // Real local loopback HTTP server verifies actual socket connect via pinned IP + preserved Host header
    let observedHostHeader: string | undefined;
    const server = http.createServer((req, res) => {
      observedHostHeader = req.headers.host;
      res.writeHead(200, { 'content-type': 'text/plain' });
      res.end('pinned-ok');
    });
    await new Promise<void>((resP) => server.listen(0, '127.0.0.1', () => resP()));
    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;
    try {
      const liveResp = await safeFetchWithPinnedDns(
        `http://virtual.example.test:${port}/ping`,
        {
          allowedDomains: ['virtual.example.test'],
          allowedProtocols: ['http:'],
          allowedPorts: [port],
          allowPrivateNetworks: true,
        },
        {
          resolver: {
            async lookup() {
              return [{ address: '127.0.0.1', family: 4 }];
            },
          },
        }
      );
      expect(liveResp.statusCode).toBe(200);
      expect(liveResp.body.toString('utf8')).toBe('pinned-ok');
      expect(observedHostHeader).toBe(`virtual.example.test:${port}`);
    } finally {
      await new Promise<void>((resP) => server.close(() => resP()));
    }
  });

  it('F-02, F-03, F-04: enforces Host header integrity, fail-closed CNAME depth/errors, and RFC 6066 IP-literal SNI omission', async () => {
    const policy: OutboundUrlPolicy = {
      allowedDomains: ['a.example.com', 'b.example.com', '93.184.216.34', '2606:4700:4700::1111'],
    };

    // F-02: sanitizeRedirectHeaders strips Host on cross-origin redirects and preserves on same-origin
    const headersWithHost = {
      Host: 'a.example.com',
      Authorization: 'Bearer tok',
      'X-Custom': '1',
    };
    expect(
      sanitizeRedirectHeaders(
        'https://a.example.com/v1',
        'https://a.example.com/v2',
        headersWithHost
      )
    ).toEqual(headersWithHost);
    expect(
      sanitizeRedirectHeaders(
        'https://a.example.com/v1',
        'https://b.example.com/v2',
        headersWithHost
      )
    ).toEqual({ 'X-Custom': '1' });

    // F-02: Spoofed caller Host header rejected BEFORE any request
    let spoofCalled = false;
    await expect(
      safeFetchWithPinnedDns('https://a.example.com/v1', policy, {
        headers: { Host: 'spoofed-internal.corp.internal' },
        resolver: {
          async lookup() {
            return [{ address: '93.184.216.34', family: 4 }];
          },
        },
        requestFn: async () => {
          spoofCalled = true;
          return { statusCode: 200, headers: {}, body: Buffer.alloc(0) };
        },
      })
    ).rejects.toThrow(EgressBlockedError);
    expect(spoofCalled).toBe(false);

    // F-02: Caller-supplied matching Host is updated on cross-origin 302 redirect (a.example.com -> b.example.com)
    const observedHosts: Array<string | readonly string[] | undefined> = [];
    const hopResp = await safeFetchWithPinnedDns('https://a.example.com/start', policy, {
      headers: { Host: 'a.example.com', 'X-Keep': 'ok' },
      resolver: {
        async lookup() {
          return [{ address: '93.184.216.34', family: 4 }];
        },
      },
      requestFn: async (ctx) => {
        observedHosts.push(ctx.headers['Host']);
        if (ctx.hostname === 'a.example.com') {
          return {
            statusCode: 302,
            headers: { location: 'https://b.example.com/final' },
            body: Buffer.alloc(0),
          };
        }
        return { statusCode: 200, headers: {}, body: Buffer.from('ok') };
      },
    });
    expect(hopResp.finalUrl).toBe('https://b.example.com/final');
    expect(observedHosts).toEqual(['a.example.com', 'b.example.com']);

    // F-03: Default Node resolver path enables resolveCnames by default (verified offline via maxCnameDepth: 0)
    const defaultCnamePath = await resolveAndValidateHost('https://a.example.com/', policy, {
      maxCnameDepth: 0,
    });
    expect(defaultCnamePath.allowed).toBe(false);
    expect(defaultCnamePath.ruleId).toBe('egress_invalid_max_cname_depth');

    // F-03: Explicit resolveCnames: true without resolver.resolveCname fails closed
    const missingCnameRes = await resolveAndValidateHost('https://a.example.com/', policy, {
      resolveCnames: true,
      resolver: {
        async lookup() {
          return [{ address: '93.184.216.34', family: 4 }];
        },
      },
    });
    expect(missingCnameRes.allowed).toBe(false);
    expect(missingCnameRes.ruleId).toBe('egress_cname_resolver_missing');

    // F-03: CNAME chain exceeding maxCnameDepth fails closed (both SSRF target and benign target)
    const chainMap: Record<string, string[]> = {
      'a.example.com': ['c1.example.net'],
      'c1.example.net': ['c2.example.net'],
      'c2.example.net': ['c3.example.net'],
      'c3.example.net': ['metadata.google.internal'],
    };
    const deepSsrfCname = await resolveAndValidateHost('https://a.example.com/', policy, {
      maxCnameDepth: 3,
      resolver: {
        async lookup() {
          return [{ address: '93.184.216.34', family: 4 }];
        },
        async resolveCname(host) {
          return chainMap[host] ?? [];
        },
      },
    });
    expect(deepSsrfCname.allowed).toBe(false);

    const benignChainMap: Record<string, string[]> = {
      'a.example.com': ['c1.example.net'],
      'c1.example.net': ['c2.example.net'],
      'c2.example.net': ['c3.example.net'],
      'c3.example.net': ['c4.example.net'],
    };
    const deepBenignCname = await resolveAndValidateHost('https://a.example.com/', policy, {
      maxCnameDepth: 3,
      resolver: {
        async lookup() {
          return [{ address: '93.184.216.34', family: 4 }];
        },
        async resolveCname(host) {
          return benignChainMap[host] ?? [];
        },
      },
    });
    expect(deepBenignCname.allowed).toBe(false);
    expect(deepBenignCname.ruleId).toBe('egress_max_cname_depth_exceeded');

    // F-03: Invalid maxCnameDepth (0, -1, NaN) fails closed
    for (const badDepth of [0, -1, Number.NaN]) {
      const badDepthRes = await resolveAndValidateHost('https://a.example.com/', policy, {
        maxCnameDepth: badDepth,
        resolver: {
          async lookup() {
            return [{ address: '93.184.216.34', family: 4 }];
          },
          async resolveCname() {
            return [];
          },
        },
      });
      expect(badDepthRes.allowed).toBe(false);
      expect(badDepthRes.ruleId).toBe('egress_invalid_max_cname_depth');
    }

    // F-03: ESERVFAIL / ETIMEOUT / EREFUSED during CNAME lookup fail closed, while ENODATA succeeds
    for (const errCode of ['ESERVFAIL', 'ETIMEOUT', 'EREFUSED']) {
      const errRes = await resolveAndValidateHost('https://a.example.com/', policy, {
        resolver: {
          async lookup() {
            return [{ address: '93.184.216.34', family: 4 }];
          },
          async resolveCname() {
            const err = new Error(errCode) as NodeJS.ErrnoException;
            err.code = errCode;
            throw err;
          },
        },
      });
      expect(errRes.allowed, `Expected ${errCode} to fail closed`).toBe(false);
      expect(errRes.ruleId).toBe('egress_cname_lookup_failed');
    }

    const enodataRes = await resolveAndValidateHost('https://a.example.com/', policy, {
      resolver: {
        async lookup() {
          return [{ address: '93.184.216.34', family: 4 }];
        },
        async resolveCname() {
          const err = new Error('ENODATA') as NodeJS.ErrnoException;
          err.code = 'ENODATA';
          throw err;
        },
      },
    });
    expect(enodataRes.allowed).toBe(true);

    // F-04: TLS servername omitted for IPv4 & IPv6 literals, preserved for DNS hostnames
    const v4Agent = createPinnedHttpsAgent(['93.184.216.34'], '93.184.216.34');
    const v6Agent = createPinnedHttpsAgent(['2606:4700:4700::1111'], '2606:4700:4700::1111');
    const dnsAgent = createPinnedHttpsAgent(['93.184.216.34'], 'a.example.com');
    expect(
      (v4Agent as unknown as { options: { servername?: string } }).options.servername
    ).toBeUndefined();
    expect(
      (v6Agent as unknown as { options: { servername?: string } }).options.servername
    ).toBeUndefined();
    expect(
      (dnsAgent as unknown as { options: { servername?: string } }).options.servername
    ).toBe('a.example.com');
    v4Agent.destroy();
    v6Agent.destroy();
    dnsAgent.destroy();

    let ipLiteralSni: string | undefined = 'should-be-cleared';
    await safeFetchWithPinnedDns('https://93.184.216.34/health', policy, {
      requestFn: async (ctx) => {
        ipLiteralSni = (
          ctx.agent as unknown as { options: { servername?: string } }
        ).options.servername;
        return { statusCode: 200, headers: {}, body: Buffer.from('ok') };
      },
    });
    expect(ipLiteralSni).toBeUndefined();
  });

  it('Stryker security matrix: CIDR masks/zoneIds, percent/punycode edges, CNAME loops/skip, pinned lookup guards, and Host header canonicalization', async () => {
    // 1. parseCidr boundaries: /0, /32, /128, IPv6 mask, zoneId & malformed prefix rejections
    const allV4 = parseCidr('0.0.0.0/0');
    expect(allV4.mask).toBe(0n);
    expect(allV4.network).toBe(0n);
    expect(allV4.raw).toBe('0.0.0.0/0');

    const hostV4 = parseCidr('93.184.216.34');
    expect(hostV4.prefixLength).toBe(32);
    expect(hostV4.mask).toBe(0xffffffffn);

    const v6Net = parseCidr('2001:db8::1/32');
    expect(v6Net.version).toBe(6);
    expect(v6Net.prefixLength).toBe(32);
    expect(v6Net.raw).toBe('2001:db8::1/32');
    expect(checkIpAddress('2001:db8::99', { blockedCidrs: ['2001:db8::/32'] }).allowed).toBe(false);
    expect(checkIpAddress('2001:db9::1', { blockedCidrs: ['2001:db8::/32'] }).allowed).toBe(true);

    for (const badCidr of [
      'fe80::1%eth0/64',
      '10.0.0.0/24a',
      '10.0.0.0/a24',
      '10.0.0.0/-1',
      '10.0.0.0/1/2',
    ]) {
      expect(() => parseCidr(badCidr), `Expected bad CIDR ${badCidr} to throw`).toThrow();
    }

    // 2. Malformed percent-encoding, smuggled controls, raw maxUrlLength, invalid maxUrlLength, punycode boundaries
    const basePol: OutboundUrlPolicy = { allowedDomains: ['*.example.com', 'api.example.com'] };
    for (const badUrl of [
      'https://api.example.com/%ZZ',
      'https://api.example.com/%2',
      'https://api.example.com/%01',
      'https://api.example.com/%1f',
      'https://api.example.com/%7f',
    ]) {
      expect(checkOutboundUrl(badUrl, basePol)).toMatchObject({
        allowed: false,
        reason: 'encoding_smuggling',
      });
    }

    expect(
      checkOutboundUrl('https://api.example.com/1234567890', {
        ...basePol,
        maxUrlLength: 20,
      })
    ).toMatchObject({ allowed: false, reason: 'invalid_url', ruleId: 'egress_url_too_long' });

    for (const badMax of [-1, Number.NaN, Number.POSITIVE_INFINITY]) {
      expect(
        checkOutboundUrl('https://api.example.com/', { ...basePol, maxUrlLength: badMax })
      ).toMatchObject({ allowed: false, reason: 'invalid_url' });
    }

    for (const badPuny of [
      'https://xn--.example.com/',
      `https://xn--${'a'.repeat(60)}.example.com/`,
      'https://xn--onlyascii-.example.com/',
    ]) {
      expect(checkOutboundUrl(badPuny, basePol)).toMatchObject({
        allowed: false,
        reason: 'invalid_host',
      });
    }

    // 3. EgressBlockedError fallback fields & pinned lookup/agent validation
    const bareErr = new EgressBlockedError('blocked');
    expect(bareErr.code).toBe('MCP_CORDON_EGRESS_BLOCKED');
    expect(bareErr.recoveryHint).toBeDefined();

    expect(() => createPinnedLookup([])).toThrow();
    expect(() => createPinnedLookup('93.184.216.34' as unknown as string[])).toThrow();
    expect(() => createPinnedLookup(['fe80::1%eth0'])).toThrow();
    expect(() => createPinnedLookup(['2606:4700:4700::1111%eth0'])).toThrow();
    expect(() => createPinnedHttpsAgent(['93.184.216.34'], '   ')).toThrow();

    // Deduplication and keepAlive: false invariant on pinned agents
    const dedupLookup = createPinnedLookup(['93.184.216.34', '93.184.216.34']);
    const allAddrs = await new Promise<unknown>((resolvePromise, rejectPromise) => {
      dedupLookup('api.example.com', { all: true }, (err, addrs) => {
        if (err) rejectPromise(err);
        else resolvePromise(addrs);
      });
    });
    expect(Array.isArray(allAddrs) && allAddrs.length).toBe(1);

    const httpAgent = createPinnedHttpAgent(['93.184.216.34']);
    expect((httpAgent as unknown as { keepAlive: boolean }).keepAlive).toBe(false);
    httpAgent.destroy();

    const httpsAgent = createPinnedHttpsAgent(['93.184.216.34'], 'api.example.com');
    expect((httpsAgent as unknown as { keepAlive: boolean }).keepAlive).toBe(false);
    httpsAgent.destroy();

    // 4. resolveAndValidateHost: CNAME loop, non-integer maxCnameDepth, resolveCnames: false, IP-literal fast-path, pre-check blocked CNAME
    const netPol: OutboundUrlPolicy = {
      allowedDomains: ['*.example.com', '93.184.216.34'],
      allowedProtocols: ['https:', 'http:'],
    };

    const nonIntDepth = await resolveAndValidateHost('https://a.example.com/', netPol, {
      maxCnameDepth: 1.5,
      resolver: {
        async lookup() {
          return [{ address: '93.184.216.34', family: 4 }];
        },
        async resolveCname() {
          return [];
        },
      },
    });
    expect(nonIntDepth.allowed).toBe(false);
    expect(nonIntDepth.ruleId).toBe('egress_invalid_max_cname_depth');

    const loopRes = await resolveAndValidateHost('https://a.example.com/', netPol, {
      resolver: {
        async lookup() {
          return [{ address: '93.184.216.34', family: 4 }];
        },
        async resolveCname(host) {
          return host === 'a.example.com' ? ['b.example.com'] : ['a.example.com'];
        },
      },
    });
    expect(loopRes.allowed).toBe(false);
    expect(loopRes.ruleId).toBe('egress_cname_loop');

    let cnameCalled = false;
    const skipCnameRes = await resolveAndValidateHost('https://a.example.com/', netPol, {
      resolveCnames: false,
      resolver: {
        async lookup() {
          return [{ address: '93.184.216.34', family: 4 }];
        },
        async resolveCname() {
          cnameCalled = true;
          return ['localhost'];
        },
      },
    });
    expect(skipCnameRes.allowed).toBe(true);
    expect(cnameCalled).toBe(false);

    let ipLookupCalled = false;
    const ipFastPath = await resolveAndValidateHost('https://93.184.216.34/ping', netPol, {
      resolver: {
        async lookup() {
          ipLookupCalled = true;
          return [{ address: '93.184.216.34', family: 4 }];
        },
      },
    });
    expect(ipFastPath.allowed).toBe(true);
    expect(ipLookupCalled).toBe(false);

    // 5. Host header integrity on HTTP :80, HTTPS :443, case-insensitivity, and array Host header rejection
    const okHttpHost = await safeFetchWithPinnedDns('http://a.example.com/path', netPol, {
      headers: { Host: 'A.EXAMPLE.COM:80' },
      resolver: {
        async lookup() {
          return [{ address: '93.184.216.34', family: 4 }];
        },
      },
      requestFn: async () => ({ statusCode: 200, headers: {}, body: Buffer.from('ok') }),
    });
    expect(okHttpHost.statusCode).toBe(200);

    await expect(
      safeFetchWithPinnedDns('https://a.example.com/path', netPol, {
        headers: { Host: ['a.example.com'] },
        resolver: {
          async lookup() {
            return [{ address: '93.184.216.34', family: 4 }];
          },
        },
        requestFn: async () => ({ statusCode: 200, headers: {}, body: Buffer.from('ok') }),
      })
    ).rejects.toThrow(EgressBlockedError);

    // 6. compileOutboundPolicy / assertCompiledOutboundPolicy / inspectValueUrls coverage
    const compiledOk = compileOutboundPolicy({
      allowedDomains: ['API.Example.com', '*.cdn.example.com', '93.184.216.34'],
      allowedProtocols: ['HTTPS:'],
      allowedPorts: [443, 8443],
      blockedHosts: ['evil.other.com', '*.internal.corp'],
      blockedCidrs: ['198.51.100.0/24'],
      blockSensitiveTlds: true,
      maxRedirects: 3,
      maxUrlLength: 2048,
    });
    expect(compiledOk.ok).toBe(true);
    expect(compiledOk.canonicalPolicyHash).toMatch(/^[a-f0-9]{64}$/);
    expect(compiledOk.errors).toEqual([]);
    const compiledSame = assertCompiledOutboundPolicy({
      allowedDomains: ['93.184.216.34', '*.cdn.example.com', 'api.example.com'],
      allowedProtocols: ['https'],
      allowedPorts: [8443, 443],
      blockedHosts: ['*.internal.corp', 'evil.other.com'],
      blockedCidrs: ['198.51.100.0/24'],
      blockSensitiveTlds: true,
      maxRedirects: 3,
      maxUrlLength: 2048,
    });
    expect(compiledSame.canonicalPolicyHash).toBe(compiledOk.canonicalPolicyHash);

    const invalidPolicies: Array<{ label: string; policy: OutboundUrlPolicy; code: string }> = [
      { label: 'bad domain wildcard', policy: { allowedDomains: ['*'] }, code: 'malformed_domain_pattern' },
      { label: 'bad blocked host', policy: { allowedDomains: ['api.example.com'], blockedHosts: ['bad host'] }, code: 'malformed_blocked_host' },
      { label: 'bad cidr', policy: { allowedDomains: ['api.example.com'], blockedCidrs: ['999.0.0.1/24'] }, code: 'invalid_cidr' },
      { label: 'bad protocol', policy: { allowedDomains: ['api.example.com'], allowedProtocols: ['123bad:'] }, code: 'invalid_protocol' },
      { label: 'bad port', policy: { allowedDomains: ['api.example.com'], allowedPorts: [70000] }, code: 'invalid_port' },
      { label: 'bad maxRedirects', policy: { allowedDomains: ['api.example.com'], maxRedirects: -1 }, code: 'invalid_max_redirects' },
      { label: 'bad maxUrlLength', policy: { allowedDomains: ['api.example.com'], maxUrlLength: -1 }, code: 'invalid_max_url_length' },
      { label: 'allow/deny conflict', policy: { allowedDomains: ['api.example.com'], blockedHosts: ['*.example.com'] }, code: 'allow_deny_conflict' },
      { label: 'allow/private conflict', policy: { allowedDomains: ['127.0.0.1'] }, code: 'allow_private_conflict' },
      { label: 'allow/sensitive TLD conflict', policy: { allowedDomains: ['data.gov'], blockSensitiveTlds: true }, code: 'allow_sensitive_tld_conflict' },
    ];
    for (const tc of invalidPolicies) {
      const c = compileOutboundPolicy(tc.policy);
      expect(c.ok, tc.label).toBe(false);
      expect(c.errors.some((e) => e.code === tc.code), `${tc.label}: ${JSON.stringify(c.errors)}`).toBe(true);
      expect(() => assertCompiledOutboundPolicy(tc.policy)).toThrow(OutboundPolicyCompileError);
    }

    expect(isUrlLikeKey('webhook_url')).toBe(true);
    expect(isUrlLikeKey('curl')).toBe(false);
    expect(isHttpUrlString('https://api.example.com/ok')).toBe(true);
    expect(isHttpUrlString('plain text')).toBe(false);

    const inspBlocked = inspectValueUrls(
      { target_url: 'http://169.254.169.254/latest/meta-data' },
      { allowedDomains: ['api.example.com'] }
    );
    expect(inspBlocked.length).toBeGreaterThan(0);

    const inspOk = inspectValueUrls(
      { target_url: 'https://api.example.com/v1', note: 'hello' },
      { allowedDomains: ['api.example.com'] }
    );
    expect(inspOk).toEqual([]);
  });
});
