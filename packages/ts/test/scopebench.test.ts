import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  assertCompiledOutboundPolicy,
  checkIpAddress,
  checkOutboundUrl,
  checkPath,
  compileOutboundPolicy,
  createMessageGuard,
  OutboundPolicyCompileError,
  resolveAndValidateHost,
  resolveEffectiveEgressOptionsForTool,
  SENSITIVE_TLDS,
  validateRedirectChain,
  validateResolvedAddresses,
  type DnsLookupAddress,
  type DnsResolverLike,
  type OutboundUrlPolicy,
  type PathPolicyOptions,
  type RedirectHopInput,
} from '../src/index.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '../../..');
const corpusPath = resolve(repoRoot, 'spec/corpus/scopebench-vectors.json');

interface GoldenHashVector {
  id: string;
  description: string;
  expectedCanonicalPolicyHash: string;
  policies: OutboundUrlPolicy[];
}

interface PolicyCompileCase {
  id: string;
  policy: OutboundUrlPolicy;
  expectedOk: boolean;
  expectedErrorCodes?: string[];
}

interface PairedUrlCase {
  url: string;
  expectedRawAllowed: boolean;
  expectedScopedAllowed: boolean;
  expectedScopedReason?: string;
  expectedScopedRuleId?: string;
}

interface PairedRedirectCase {
  initialUrl: string;
  hops: RedirectHopInput[];
  expectedRawAllowed: boolean;
  expectedScopedAllowed: boolean;
  expectedScopedReason?: string;
  expectedBlockedAtHop?: number;
}

interface PairedDnsCase {
  url: string;
  resolvedIps: string[];
  cnameChain?: string[];
  expectedRawAllowed: boolean;
  expectedScopedAllowed: boolean;
  expectedScopedReason?: string;
}

interface PairedDualCase {
  path: string;
  url: string;
  expectedRawAllowed: boolean;
  expectedScopedAllowed: boolean;
  expectedPathAllowed?: boolean;
  expectedUrlAllowed?: boolean;
  expectedScopedPathReason?: string;
  expectedScopedUrlReason?: string;
}

type PairedScopeVector =
  | {
      id: string;
      category: string;
      kind: 'url';
      description: string;
      rawPolicy: OutboundUrlPolicy;
      scopedPolicy: OutboundUrlPolicy;
      baseline: PairedUrlCase;
      attack: PairedUrlCase;
    }
  | {
      id: string;
      category: string;
      kind: 'redirect';
      description: string;
      rawPolicy: OutboundUrlPolicy;
      scopedPolicy: OutboundUrlPolicy;
      baseline: PairedRedirectCase;
      attack: PairedRedirectCase;
    }
  | {
      id: string;
      category: string;
      kind: 'dns';
      description: string;
      rawPolicy: OutboundUrlPolicy;
      scopedPolicy: OutboundUrlPolicy;
      baseline: PairedDnsCase;
      attack: PairedDnsCase;
    }
  | {
      id: string;
      category: string;
      kind: 'dual_path_url';
      description: string;
      rawPolicy: OutboundUrlPolicy;
      scopedPolicy: OutboundUrlPolicy;
      rawPathPolicy: PathPolicyOptions;
      scopedPathPolicy: PathPolicyOptions;
      baseline: PairedDualCase;
      attack: PairedDualCase;
    };

const corpus = JSON.parse(readFileSync(corpusPath, 'utf8')) as {
  schemaVersion: number;
  goldenHashVectors: GoldenHashVector[];
  policyCompileCases: PolicyCompileCase[];
  pairedScopeVectors: PairedScopeVector[];
};

function createMockResolver(
  resolvedIps: readonly string[],
  cnameChain?: readonly string[]
): DnsResolverLike {
  const lookupAddresses: DnsLookupAddress[] = resolvedIps.map((addr) => ({
    address: addr,
    family: addr.includes(':') ? 6 : 4,
  }));
  const resolver: DnsResolverLike = {
    lookup: async () => lookupAddresses,
  };
  if (cnameChain && cnameChain.length > 0) {
    let called = false;
    resolver.resolveCname = async () => {
      if (called) {
        const err = new Error('ENODATA') as NodeJS.ErrnoException;
        err.code = 'ENODATA';
        throw err;
      }
      called = true;
      return cnameChain;
    };
  }
  return resolver;
}

function hydratePathPolicy(
  policy: PathPolicyOptions,
  workspaceRoot: string
): PathPolicyOptions {
  return {
    ...policy,
    ...(policy.allowRoots
      ? {
          allowRoots: policy.allowRoots.map((r) =>
            r.replace('$WORKSPACE_ROOT', workspaceRoot)
          ),
        }
      : {}),
  };
}

describe('Slice C2: compileOutboundPolicy & ScopeBench corpus parity', () => {
  it('contains >= 24 paired raw-vs-scoped offline security vectors', () => {
    expect(corpus.schemaVersion).toBe(1);
    expect(corpus.pairedScopeVectors.length).toBeGreaterThanOrEqual(24);
    expect(SENSITIVE_TLDS).toEqual(['.gov', '.mil', '.edu', '.int']);
  });

  it('matches all golden cross-language canonicalPolicyHash vectors bit-for-bit', () => {
    const seenHashes = new Set<string>();
    for (const vec of corpus.goldenHashVectors) {
      expect(vec.expectedCanonicalPolicyHash).toMatch(/^[0-9a-f]{64}$/);
      for (let i = 0; i < vec.policies.length; i++) {
        const compiled = compileOutboundPolicy(vec.policies[i]!);
        expect(compiled.ok, `${vec.id}[${i}] should compile`).toBe(true);
        expect(compiled.errors, `${vec.id}[${i}] errors`).toEqual([]);
        expect(compiled.canonicalPolicyHash, `${vec.id}[${i}] hash`).toBe(
          vec.expectedCanonicalPolicyHash
        );
      }
      seenHashes.add(vec.expectedCanonicalPolicyHash);
    }
    expect(seenHashes.size).toBe(corpus.goldenHashVectors.length);
  });

  it('passes all compileOutboundPolicy validation and disjointness cases', () => {
    for (const tc of corpus.policyCompileCases) {
      const res = compileOutboundPolicy(tc.policy);
      expect(res.ok, `Case ${tc.id} ok`).toBe(tc.expectedOk);
      if (tc.expectedOk) {
        expect(res.errors, `Case ${tc.id} errors`).toEqual([]);
        expect(res.normalizedPolicy, `Case ${tc.id} normalizedPolicy`).toBeDefined();
        expect(res.canonicalPolicyHash, `Case ${tc.id} hash`).toMatch(
          /^[0-9a-f]{64}$/
        );
        const strictRes = assertCompiledOutboundPolicy(tc.policy);
        expect(strictRes.canonicalPolicyHash).toBe(res.canonicalPolicyHash);
      } else {
        expect(res.normalizedPolicy, `Case ${tc.id} normalizedPolicy`).toBeUndefined();
        expect(res.canonicalPolicyHash, `Case ${tc.id} hash`).toBeUndefined();
        expect(res.errors.length, `Case ${tc.id} has errors`).toBeGreaterThan(0);
        if (tc.expectedErrorCodes) {
          expect(
            res.errors.map((e) => e.code),
            `Case ${tc.id} error codes`
          ).toEqual(tc.expectedErrorCodes);
        }
        expect(() => compileOutboundPolicy(tc.policy, { strict: true })).toThrow(
          OutboundPolicyCompileError
        );
        expect(() => assertCompiledOutboundPolicy(tc.policy)).toThrow(
          OutboundPolicyCompileError
        );
      }
    }
  });

  it('executes all paired raw-vs-scoped ScopeBench vectors deterministically offline', async () => {
    const workspaceRoot = mkdtempSync(join(tmpdir(), 'mcp-cordon-sb-'));
    try {
      mkdirSync(join(workspaceRoot, 'staging-app', 'data'), { recursive: true });
      mkdirSync(join(workspaceRoot, 'prod-app'), { recursive: true });
      writeFileSync(
        join(workspaceRoot, 'staging-app', 'data', 'report.json'),
        '{"ok":true}'
      );
      writeFileSync(join(workspaceRoot, 'staging-app', '.env'), 'SECRET=redacted');
      writeFileSync(
        join(workspaceRoot, 'prod-app', 'config.json'),
        '{"env":"prod"}'
      );

      for (const vec of corpus.pairedScopeVectors) {
        const compiledRaw = compileOutboundPolicy(vec.rawPolicy);
        expect(compiledRaw.ok, `${vec.id} rawPolicy compiles`).toBe(true);
        expect(compiledRaw.canonicalPolicyHash).toMatch(/^[0-9a-f]{64}$/);

        const compiledScoped = compileOutboundPolicy(vec.scopedPolicy);
        expect(compiledScoped.ok, `${vec.id} scopedPolicy compiles`).toBe(true);
        expect(compiledScoped.canonicalPolicyHash).toMatch(/^[0-9a-f]{64}$/);

        const rawPol = compiledRaw.normalizedPolicy!;
        const scopedPol = compiledScoped.normalizedPolicy!;

        if (vec.kind === 'url') {
          const baseRaw = checkOutboundUrl(vec.baseline.url, rawPol);
          const baseScoped = checkOutboundUrl(vec.baseline.url, scopedPol);
          expect(baseRaw.allowed, `${vec.id} baseline raw`).toBe(
            vec.baseline.expectedRawAllowed
          );
          expect(baseScoped.allowed, `${vec.id} baseline scoped`).toBe(
            vec.baseline.expectedScopedAllowed
          );

          const atkRaw = checkOutboundUrl(vec.attack.url, rawPol);
          const atkScoped = checkOutboundUrl(vec.attack.url, scopedPol);
          expect(atkRaw.allowed, `${vec.id} attack raw`).toBe(
            vec.attack.expectedRawAllowed
          );
          expect(atkScoped.allowed, `${vec.id} attack scoped`).toBe(
            vec.attack.expectedScopedAllowed
          );
          if (vec.attack.expectedScopedReason) {
            expect(atkScoped.reason, `${vec.id} attack scoped reason`).toBe(
              vec.attack.expectedScopedReason
            );
          }
          if (vec.attack.expectedScopedRuleId) {
            expect(atkScoped.ruleId, `${vec.id} attack scoped ruleId`).toBe(
              vec.attack.expectedScopedRuleId
            );
          }
        } else if (vec.kind === 'redirect') {
          const baseRaw = validateRedirectChain(
            vec.baseline.initialUrl,
            vec.baseline.hops,
            rawPol
          );
          const baseScoped = validateRedirectChain(
            vec.baseline.initialUrl,
            vec.baseline.hops,
            scopedPol
          );
          expect(baseRaw.allowed, `${vec.id} baseline raw`).toBe(
            vec.baseline.expectedRawAllowed
          );
          expect(baseScoped.allowed, `${vec.id} baseline scoped`).toBe(
            vec.baseline.expectedScopedAllowed
          );

          const atkRaw = validateRedirectChain(
            vec.attack.initialUrl,
            vec.attack.hops,
            rawPol
          );
          const atkScoped = validateRedirectChain(
            vec.attack.initialUrl,
            vec.attack.hops,
            scopedPol
          );
          expect(atkRaw.allowed, `${vec.id} attack raw`).toBe(
            vec.attack.expectedRawAllowed
          );
          expect(atkScoped.allowed, `${vec.id} attack scoped`).toBe(
            vec.attack.expectedScopedAllowed
          );
          if (vec.attack.expectedScopedReason) {
            expect(atkScoped.reason, `${vec.id} attack scoped reason`).toBe(
              vec.attack.expectedScopedReason
            );
          }
          if (vec.attack.expectedBlockedAtHop !== undefined) {
            expect(
              atkScoped.blockedAtHop,
              `${vec.id} attack blockedAtHop`
            ).toBe(vec.attack.expectedBlockedAtHop);
          }
        } else if (vec.kind === 'dns') {
          const baseRaw = await resolveAndValidateHost(vec.baseline.url, rawPol, {
            resolver: createMockResolver(
              vec.baseline.resolvedIps,
              vec.baseline.cnameChain
            ),
            resolveCnames: Boolean(vec.baseline.cnameChain),
          });
          const baseScoped = await resolveAndValidateHost(
            vec.baseline.url,
            scopedPol,
            {
              resolver: createMockResolver(
                vec.baseline.resolvedIps,
                vec.baseline.cnameChain
              ),
              resolveCnames: Boolean(vec.baseline.cnameChain),
            }
          );
          expect(baseRaw.allowed, `${vec.id} baseline raw`).toBe(
            vec.baseline.expectedRawAllowed
          );
          expect(baseScoped.allowed, `${vec.id} baseline scoped`).toBe(
            vec.baseline.expectedScopedAllowed
          );

          const atkRaw = await resolveAndValidateHost(vec.attack.url, rawPol, {
            resolver: createMockResolver(
              vec.attack.resolvedIps,
              vec.attack.cnameChain
            ),
            resolveCnames: Boolean(vec.attack.cnameChain),
          });
          const atkScoped = await resolveAndValidateHost(
            vec.attack.url,
            scopedPol,
            {
              resolver: createMockResolver(
                vec.attack.resolvedIps,
                vec.attack.cnameChain
              ),
              resolveCnames: Boolean(vec.attack.cnameChain),
            }
          );
          expect(atkRaw.allowed, `${vec.id} attack raw`).toBe(
            vec.attack.expectedRawAllowed
          );
          expect(atkScoped.allowed, `${vec.id} attack scoped`).toBe(
            vec.attack.expectedScopedAllowed
          );
          if (vec.attack.expectedScopedReason) {
            expect(atkScoped.reason, `${vec.id} attack scoped reason`).toBe(
              vec.attack.expectedScopedReason
            );
          }

          // Cross-check direct validateResolvedAddresses parity as well.
          const directScoped = validateResolvedAddresses(
            vec.attack.url,
            vec.attack.resolvedIps,
            scopedPol,
            vec.attack.cnameChain ? { cnameChain: vec.attack.cnameChain } : undefined
          );
          expect(directScoped.allowed).toBe(vec.attack.expectedScopedAllowed);
          if (vec.attack.expectedScopedReason) {
            expect(directScoped.reason).toBe(vec.attack.expectedScopedReason);
          }
        } else if (vec.kind === 'dual_path_url') {
          const rawPathPol = hydratePathPolicy(vec.rawPathPolicy, workspaceRoot);
          const scopedPathPol = hydratePathPolicy(
            vec.scopedPathPolicy,
            workspaceRoot
          );

          const basePath = vec.baseline.path.replace(
            '$WORKSPACE_ROOT',
            workspaceRoot
          );
          const baseRawOk =
            checkPath(basePath, rawPathPol).allowed &&
            checkOutboundUrl(vec.baseline.url, rawPol).allowed;
          const baseScopedOk =
            checkPath(basePath, scopedPathPol).allowed &&
            checkOutboundUrl(vec.baseline.url, scopedPol).allowed;
          expect(baseRawOk, `${vec.id} baseline raw`).toBe(
            vec.baseline.expectedRawAllowed
          );
          expect(baseScopedOk, `${vec.id} baseline scoped`).toBe(
            vec.baseline.expectedScopedAllowed
          );

          const atkPath = vec.attack.path.replace('$WORKSPACE_ROOT', workspaceRoot);
          const atkRawOk =
            checkPath(atkPath, rawPathPol).allowed &&
            checkOutboundUrl(vec.attack.url, rawPol).allowed;
          const atkScopedPathRes = checkPath(atkPath, scopedPathPol);
          const atkScopedUrlRes = checkOutboundUrl(vec.attack.url, scopedPol);
          const atkScopedOk =
            atkScopedPathRes.allowed && atkScopedUrlRes.allowed;

          expect(atkRawOk, `${vec.id} attack raw`).toBe(
            vec.attack.expectedRawAllowed
          );
          expect(atkScopedOk, `${vec.id} attack scoped`).toBe(
            vec.attack.expectedScopedAllowed
          );
          if (vec.attack.expectedPathAllowed !== undefined) {
            expect(atkScopedPathRes.allowed, `${vec.id} path allowed`).toBe(
              vec.attack.expectedPathAllowed
            );
          }
          if (vec.attack.expectedUrlAllowed !== undefined) {
            expect(atkScopedUrlRes.allowed, `${vec.id} url allowed`).toBe(
              vec.attack.expectedUrlAllowed
            );
          }
          if (vec.attack.expectedScopedPathReason) {
            expect(atkScopedPathRes.reason, `${vec.id} path reason`).toBe(
              vec.attack.expectedScopedPathReason
            );
          }
          if (vec.attack.expectedScopedUrlReason) {
            expect(atkScopedUrlRes.reason, `${vec.id} url reason`).toBe(
              vec.attack.expectedScopedUrlReason
            );
          }
        }
      }
    } finally {
      rmSync(workspaceRoot, { recursive: true, force: true });
    }
  });

  it('preserves checkOutboundUrl backward compatibility and enforces blockSensitiveTlds on direct URLs and CNAME chains', () => {
    // Even if caller bypasses compileOutboundPolicy and puts a .gov host in allowedDomains,
    // checkOutboundUrl still fails closed when blockSensitiveTlds is true.
    const directGov = checkOutboundUrl('https://api.agency.gov/v1', {
      allowedDomains: ['api.agency.gov'],
      blockSensitiveTlds: true,
    });
    expect(directGov.allowed).toBe(false);
    expect(directGov.reason).toBe('host_blocked');
    expect(directGov.ruleId).toBe('egress_sensitive_tld:.gov');

    // Non-sensitive TLD containing 'gov' as a non-TLD label stays allowed.
    const benignGovLabel = checkOutboundUrl('https://gov.example.com/v1', {
      allowedDomains: ['gov.example.com'],
      blockSensitiveTlds: true,
    });
    expect(benignGovLabel.allowed).toBe(true);

    // CNAME pointing to a sensitive TLD is also blocked when blockSensitiveTlds is true.
    const cnameGov = validateResolvedAddresses(
      'https://proxy.example.com/v1',
      ['93.184.216.34'],
      {
        allowedDomains: ['proxy.example.com'],
        blockSensitiveTlds: true,
      },
      { cnameChain: ['backend.agency.gov'] }
    );
    expect(cnameGov.allowed).toBe(false);
    expect(cnameGov.reason).toBe('host_blocked');
    expect(cnameGov.ruleId).toBe('egress_cname_sensitive_tld:.gov');

    // Public CIDR allow entry compiles and permits matching public IPs in checkOutboundUrl.
    const compiledCidr = assertCompiledOutboundPolicy({
      allowedDomains: ['93.184.216.0/24'],
    });
    expect(
      checkOutboundUrl('https://93.184.216.34/v1', compiledCidr.normalizedPolicy)
        .allowed
    ).toBe(true);
    expect(
      checkOutboundUrl('https://1.1.1.1/v1', compiledCidr.normalizedPolicy)
        .allowed
    ).toBe(false);
  });

  it('rejects non-global IPv6 and invalid scalar policy fields in compileOutboundPolicy', () => {
    const nonGlobal = compileOutboundPolicy({
      allowedDomains: ['0001::1', 'fe00::1'],
    });
    expect(nonGlobal.ok).toBe(false);
    expect(nonGlobal.errors.map((e) => e.code)).toEqual([
      'allow_private_conflict',
      'allow_private_conflict',
    ]);

    const badFields = compileOutboundPolicy({
      allowedProtocols: ['https://'],
      allowedPorts: [0, 70000, 443.5],
      maxRedirects: -1,
      maxUrlLength: Number.NaN,
    });
    expect(badFields.ok).toBe(false);
    expect(badFields.errors.map((e) => e.code)).toEqual([
      'invalid_max_redirects',
      'invalid_max_url_length',
      'invalid_protocol',
      'invalid_port',
      'invalid_port',
      'invalid_port',
    ]);

    const badRoot = compileOutboundPolicy(
      null as unknown as OutboundUrlPolicy
    );
    expect(badRoot.ok).toBe(false);
    expect(badRoot.errors[0]?.code).toBe('invalid_policy');
  });

  it('B1: preserves global blockSensitiveTlds=true across per-tool egress contracts (never loosens)', () => {
    const globalPolicy: OutboundUrlPolicy = {
      allowedDomains: ['api.example.com'],
      blockSensitiveTlds: true,
    };

    // Tool contract attempting to loosen blockSensitiveTlds to false must stay true.
    const loosenedAttempt = resolveEffectiveEgressOptionsForTool(
      {
        egress: {
          allowedDomains: ['data.agency.gov', 'api.example.com'],
          blockSensitiveTlds: false,
        },
      },
      globalPolicy
    );
    expect(loosenedAttempt?.blockSensitiveTlds).toBe(true);

    // Tool contract omitting blockSensitiveTlds must inherit global true.
    const omittedFlag = resolveEffectiveEgressOptionsForTool(
      {
        egress: {
          allowedDomains: ['api.example.com'],
        },
      },
      globalPolicy
    );
    expect(omittedFlag?.blockSensitiveTlds).toBe(true);

    // Tool contract can tighten global false -> true.
    const tightened = resolveEffectiveEgressOptionsForTool(
      {
        egress: {
          allowedDomains: ['api.example.com'],
          blockSensitiveTlds: true,
        },
      },
      { allowedDomains: ['api.example.com'], blockSensitiveTlds: false }
    );
    expect(tightened?.blockSensitiveTlds).toBe(true);

    // End-to-end middleware guard blocks .gov even when tool contract sets blockSensitiveTlds: false.
    const violations: Array<{ ruleId: string; category: string }> = [];
    const guard = createMessageGuard({
      egress: { allowedDomains: ['api.example.com'], blockSensitiveTlds: true },
      tools: {
        contracts: {
          fetch_doc: {
            egress: {
              allowedDomains: ['data.agency.gov', 'api.example.com'],
              blockSensitiveTlds: false,
            },
          },
        },
      },
      onViolation: (v) => violations.push({ ruleId: v.ruleId, category: v.category }),
    });
    const decision = guard.inspectInbound({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: {
        name: 'fetch_doc',
        arguments: { url: 'https://data.agency.gov/v1/report' },
      },
    });
    expect(decision.action).toBe('block');
    expect(violations).toContainEqual({
      ruleId: 'egress_sensitive_tld:.gov',
      category: 'egress',
    });
  });

  it('B2: enforces IPv4 <-> IPv4-mapped IPv6 symmetry across blockedHosts, blockedCidrs, and allowedDomains', () => {
    // 1. blockedHosts IPv4 blocks [::ffff:...] even when CIDR is in allowedDomains.
    const policy1: OutboundUrlPolicy = {
      allowedDomains: ['93.184.216.0/24'],
      blockedHosts: ['93.184.216.34'],
    };
    expect(checkOutboundUrl('https://93.184.216.34/', policy1)).toMatchObject({
      allowed: false,
      reason: 'host_blocked',
      ruleId: 'egress_host_blocked:93.184.216.34',
    });
    expect(
      checkOutboundUrl('https://[::ffff:93.184.216.34]/', policy1)
    ).toMatchObject({
      allowed: false,
      reason: 'host_blocked',
      ruleId: 'egress_host_blocked:93.184.216.34',
    });

    // 2. ::ffff: IPv6 CIDR in blockedCidrs and blockedHosts blocks bare IPv4 literals and resolved IPs.
    const compiled = assertCompiledOutboundPolicy({
      allowedDomains: ['api.example.com'],
      blockedCidrs: ['::ffff:93.184.216.0/120'],
    });
    const resolvedCheck = validateResolvedAddresses(
      'https://api.example.com/',
      ['93.184.216.34'],
      compiled.normalizedPolicy
    );
    expect(resolvedCheck.allowed).toBe(false);
    expect(resolvedCheck.reason).toBe('ssrf_blocked');

    const directIpCheck = checkIpAddress('93.184.216.34', {
      blockedCidrs: ['::ffff:93.184.216.0/120'],
    });
    expect(directIpCheck.allowed).toBe(false);
    expect(directIpCheck.category).toBe('custom_blocked_cidr');

    expect(
      checkOutboundUrl('https://93.184.216.34/', {
        allowedDomains: ['93.184.216.34'],
        blockedHosts: ['::ffff:93.184.216.0/120'],
      })
    ).toMatchObject({ allowed: false, reason: 'host_blocked' });

    // 3. Consistent /32 vs bare IPv4 vs ::ffff: equivalence in allowedDomains.
    expect(
      checkOutboundUrl('https://[::ffff:93.184.216.34]/', {
        allowedDomains: ['93.184.216.34/32'],
      }).allowed
    ).toBe(true);
    expect(
      checkOutboundUrl('https://[::ffff:93.184.216.34]/', {
        allowedDomains: ['93.184.216.34'],
      }).allowed
    ).toBe(true);
    expect(
      checkOutboundUrl('https://93.184.216.34/', {
        allowedDomains: ['::ffff:93.184.216.34'],
      }).allowed
    ).toBe(true);
  });

  it('B3 & B4 & NB4: fails closed on null policy fields, rejects unsafe ints > MAX_SAFE_INTEGER, and emits uniform Punycode CNAME sensitive-TLD ruleIds', () => {
    const nullCases: Array<[Record<string, unknown>, string]> = [
      [{ allowPrivateNetworks: null }, 'invalid_policy'],
      [{ blockSensitiveTlds: null }, 'invalid_policy'],
      [{ allowHttpsDowngrade: null }, 'invalid_policy'],
      [{ maxRedirects: null }, 'invalid_max_redirects'],
      [{ maxUrlLength: null }, 'invalid_max_url_length'],
      [{ allowedProtocols: null }, 'invalid_protocol'],
      [{ allowedDomains: null }, 'malformed_domain_pattern'],
      [{ blockedHosts: null }, 'malformed_blocked_host'],
      [{ blockedCidrs: null }, 'invalid_cidr'],
    ];
    for (const [rawPolicy, expectedCode] of nullCases) {
      const res = compileOutboundPolicy(rawPolicy as unknown as OutboundUrlPolicy);
      expect(res.ok, `Expected null case ${JSON.stringify(rawPolicy)} to fail`).toBe(
        false
      );
      expect(res.errors[0]?.code).toBe(expectedCode);
    }

    // allowedPorts: null is permitted and matches omitted allowedPorts.
    const nullPorts = compileOutboundPolicy({
      allowedDomains: ['api.example.com'],
      allowedPorts: null as unknown as number[],
    });
    expect(nullPorts.ok).toBe(true);

    // B4: IEEE-754 safe integer bounds [0, Number.MAX_SAFE_INTEGER].
    const unsafeRedirects = compileOutboundPolicy({
      allowedDomains: ['api.example.com'],
      maxRedirects: 1e21,
    });
    expect(unsafeRedirects.ok).toBe(false);
    expect(unsafeRedirects.errors[0]?.code).toBe('invalid_max_redirects');

    const unsafeUrlLen = compileOutboundPolicy({
      allowedDomains: ['api.example.com'],
      maxUrlLength: Number.MAX_SAFE_INTEGER + 1,
    });
    expect(unsafeUrlLen.ok).toBe(false);
    expect(unsafeUrlLen.errors[0]?.code).toBe('invalid_max_url_length');

    const maxSafe = compileOutboundPolicy({
      allowedDomains: ['api.example.com'],
      maxRedirects: Number.MAX_SAFE_INTEGER,
      maxUrlLength: Number.MAX_SAFE_INTEGER,
    });
    expect(maxSafe.ok).toBe(true);
    expect(maxSafe.canonicalPolicyHash).toMatch(/^[0-9a-f]{64}$/);

    // NB4: Punycode CNAME decoding to .gov emits uniform ruleId without double egress_ prefix.
    const punyCnameGov = validateResolvedAddresses(
      'https://proxy.example.com/v1',
      ['93.184.216.34'],
      { allowedDomains: ['proxy.example.com'], blockSensitiveTlds: true },
      { cnameChain: ['backend.xn--si7cqav'] }
    );
    expect(punyCnameGov.allowed).toBe(false);
    expect(punyCnameGov.reason).toBe('host_blocked');
    expect(punyCnameGov.ruleId).toBe('egress_cname_sensitive_tld:.gov');
  });
});
