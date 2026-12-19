import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  checkIpAddress,
  checkOutboundUrl,
  parseCidr,
  parseIpAddress,
  validateRedirectChain,
  validateRedirectHop,
  validateResolvedAddresses,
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
}

interface DnsVector {
  id: string;
  url: string;
  resolvedIps: string[];
  policy: OutboundUrlPolicy;
  expectedAllowed: boolean;
  expectedReason?: string;
}

interface RedirectVector {
  id: string;
  initialUrl: string;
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
    }
  });

  it('passes all injectable DNS-resolution vectors', () => {
    for (const tc of vectors.dnsCases) {
      const res = validateResolvedAddresses(tc.url, tc.resolvedIps, tc.policy);
      expect(res.allowed, `Case ${tc.id} allowed`).toBe(tc.expectedAllowed);
      if (tc.expectedReason) {
        expect(res.reason, `Case ${tc.id} reason`).toBe(tc.expectedReason);
      }
    }
  });

  it('passes all redirect-chain vectors', () => {
    for (const tc of vectors.redirectCases) {
      const res = validateRedirectChain(tc.initialUrl, tc.hops, tc.policy);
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
});
