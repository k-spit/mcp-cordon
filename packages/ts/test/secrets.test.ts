import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  loadBuiltinRulesSpec,
  redactText,
  scanText,
  scanValue,
} from '../src/index.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '../../..');

interface TruePositiveCase {
  id: string;
  description: string;
  expectedRules: string[];
  text?: string;
  textParts?: string[];
}

interface FalsePositiveCase {
  id: string;
  description: string;
  text?: string;
  textParts?: string[];
}

function resolveCaseText(tc: { id: string; text?: string; textParts?: string[] }): string {
  const text = tc.text ?? tc.textParts?.join('');
  if (!text) {
    throw new Error(`Corpus case ${tc.id} is missing text/textParts`);
  }
  return text;
}

const truePositives = JSON.parse(
  readFileSync(resolve(repoRoot, 'spec/corpus/true-positives.json'), 'utf8')
) as { schemaVersion: number; cases: TruePositiveCase[] };

const falsePositives = JSON.parse(
  readFileSync(resolve(repoRoot, 'spec/corpus/false-positives.json'), 'utf8')
) as { schemaVersion: number; cases: FalsePositiveCase[] };

describe('spec/rules.v1.json and corpus coverage', () => {
  it('loads valid v1 ruleset with >= 25 rules and full true-positive coverage', () => {
    const spec = loadBuiltinRulesSpec();
    expect(spec.schemaVersion).toBe(1);
    expect(spec.rules.length).toBeGreaterThanOrEqual(25);
    expect(truePositives.cases.length).toBeGreaterThanOrEqual(35);
    expect(falsePositives.cases.length).toBeGreaterThanOrEqual(25);

    const coveredRules = new Set<string>();
    for (const tc of truePositives.cases) {
      for (const r of tc.expectedRules) {
        coveredRules.add(r);
      }
    }

    const uncovered = spec.rules
      .map((r) => r.id)
      .filter((id) => !coveredRules.has(id));
    expect(uncovered).toEqual([]);
  });

  it('achieves 100% recall on spec/corpus/true-positives.json', () => {
    for (const tc of truePositives.cases) {
      const text = resolveCaseText(tc);
      const scan = scanText(text);
      const matchedRuleIds = scan.matches.map((m) => m.ruleId);

      expect(scan.matched, `Case ${tc.id} (${tc.description}) should match`).toBe(true);
      for (const expectedRule of tc.expectedRules) {
        expect(
          matchedRuleIds,
          `Case ${tc.id} expected rule ${expectedRule}, got [${matchedRuleIds.join(', ')}]`
        ).toContain(expectedRule);
      }

      const redacted = redactText(text);
      expect(redacted.matched).toBe(true);
      for (const expectedRule of tc.expectedRules) {
        expect(redacted.text).toContain(`[REDACTED:${expectedRule}]`);
      }

      // Match metadata must never include raw secret values
      for (const match of scan.matches) {
        expect(Object.keys(match).sort()).toEqual([
          'category',
          'confidence',
          'end',
          'ruleId',
          'start',
        ]);
      }
    }
  });

  it('achieves 0% false positives on spec/corpus/false-positives.json', () => {
    for (const fc of falsePositives.cases) {
      const text = resolveCaseText(fc);
      const scan = scanText(text);
      expect(
        scan.matches,
        `False-positive case ${fc.id} (${fc.description}) unexpectedly matched: ${JSON.stringify(scan.matches)}`
      ).toEqual([]);
      expect(scan.matched).toBe(false);
    }
  });
});

describe('redactText and scanValue behavior', () => {
  it('preserves surrounding text and replaces multiple secrets deterministically', () => {
    const input = [
      'prefix openai=',
      'sk-pr',
      'oj-TESTONLY_FakeOpenAIKey_1234567890abcdef middle gh=',
      'gh',
      'p_TESTONLYFakeToken0123456789abcdefGHI suffix',
    ].join('');
    const res = redactText(input);

    expect(res.matched).toBe(true);
    expect(res.matches).toHaveLength(2);
    expect(res.text).toBe(
      'prefix openai=[REDACTED:openai_api_key_scoped] middle gh=[REDACTED:github_token] suffix'
    );
  });

  it('handles overlapping rules deterministically by preferring higher confidence', () => {
    // Authorization: Bearer <sk-ant-...> matches both authorization_bearer (medium) and anthropic_api_key (high) on the exact token span.
    const input = [
      'Authorization: Bea',
      'rer ',
      'sk-an',
      't-api03-TESTONLY_FakeAnthropicKey_9876543210abcdefghij',
    ].join('');
    const res = redactText(input);

    expect(res.matched).toBe(true);
    expect(res.matches).toHaveLength(1);
    expect(res.matches[0]?.ruleId).toBe('anthropic_api_key');
    expect(res.text).toBe('Authorization: Bearer [REDACTED:anthropic_api_key]');
  });

  it('supports extraRules, disableRules, and allowPatterns', () => {
    const customToken = 'acme_sec_0123456789abcdef0123456789';
    const withExtra = redactText(`token=${customToken}`, {
      extraRules: [
        {
          id: 'acme_internal_secret',
          category: 'custom',
          description: 'Synthetic ACME internal token',
          pattern: '\\bacme_sec_[a-f0-9]{26}\\b',
          flags: 'g',
          confidence: 'high',
        },
      ],
    });
    expect(withExtra.matched).toBe(true);
    expect(withExtra.text).toBe('token=[REDACTED:acme_internal_secret]');

    const gh = ['gh', 'p_TESTONLYFakeToken0123456789abcdefGHI'].join('');
    expect(scanText(gh, { disableRules: ['github_token'] }).matched).toBe(false);
    expect(scanText(gh, { allowPatterns: [new RegExp(['^gh', 'p_TESTONLY'].join(''))] }).matched).toBe(false);
  });

  it('walks cyclic objects, arrays, and Error instances safely in redact, block, and audit modes', () => {
    const fakeKey = ['sk-pr', 'oj-TESTONLY_CyclicKey_0123456789abcdefghij'].join('');
    const obj: Record<string, unknown> = {
      nested: { key: fakeKey },
      list: [fakeKey, 'clean'],
    };
    obj.self = obj;
    (obj.list as unknown[]).push(obj.list);

    const redacted = scanValue(obj, { mode: 'redact' });
    expect(redacted.matched).toBe(true);
    expect(redacted.totalMatches).toBe(2);
    expect((redacted.value.nested as Record<string, string>).key).toBe(
      '[REDACTED:openai_api_key_scoped]'
    );
    expect((redacted.value.list as unknown[])[0]).toBe(
      '[REDACTED:openai_api_key_scoped]'
    );
    // Preserves cyclic reference and does not mutate original input
    expect(redacted.value.self).toBe(redacted.value);
    expect((obj.nested as Record<string, string>).key).toBe(fakeKey);

    const blocked = scanValue(obj, { mode: 'block' });
    expect(blocked.matched).toBe(true);
    expect(blocked.value).toBe(obj);

    const audited = scanValue(obj, { mode: 'audit' });
    expect(audited.matched).toBe(true);
    expect(audited.value).toBe(obj);

    const err = new Error(`Upstream failed for ${fakeKey}`);
    err.stack = `Error: Upstream failed for ${fakeKey}\n    at handler.ts:10:5`;
    const scrubbedErr = scanValue(err, { mode: 'redact' });
    expect(scrubbedErr.matched).toBe(true);
    expect(scrubbedErr.value).toBeInstanceOf(Error);
    expect(scrubbedErr.value.message).toBe(
      'Upstream failed for [REDACTED:openai_api_key_scoped]'
    );
    expect(scrubbedErr.value.stack).not.toContain(fakeKey);
    expect(scrubbedErr.value.stack).toContain('[REDACTED:openai_api_key_scoped]');
  });
});

describe('security audit regressions: ReDoS, partial overlaps, scanValue hardening, and rule coverage', () => {
  it('B1: resists quadratic ReDoS on 50 KB adversarial non-matching inputs in < 25ms', () => {
    const adversarialInputs = [
      ['-----BEGIN ', `RSA PRIVATE KEY-----\n${'\n'.repeat(50_000)}`].join(''),
      ['-----BEGIN ', `OPENSSH PRIVATE KEY-----\n${'\n'.repeat(50_000)}`].join(''),
      ['-----BEGIN ', `PGP PRIVATE KEY BLOCK-----\n${'\n'.repeat(50_000)}`].join(''),
      `password${' '.repeat(50_000)}no_colon_here`,
      `Authorization${' '.repeat(50_000)}Bearer`,
      `${'a_'.repeat(25_000)}end`,
    ];

    // Warm up JIT once
    scanText('warmup');

    for (const payload of adversarialInputs) {
      const start = performance.now();
      const res = scanText(payload);
      const elapsedMs = performance.now() - start;
      expect(res.matched).toBe(false);
      expect(elapsedMs).toBeLessThan(25);
    }
  });

  it('B2: merges partially overlapping matches so zero trailing secret characters leak', () => {
    const longOpenAiSuffix = 'A1b2C3d4E5'.repeat(16); // 160 chars
    const openAiPrefix = ['sk-pr', 'oj-'].join('');
    const longOpenAi = `${openAiPrefix}${longOpenAiSuffix}`;
    const input = `api_key=v1/${longOpenAi}`;

    const res = redactText(input);
    expect(res.matched).toBe(true);
    expect(res.matches).toHaveLength(1);
    expect(res.matches[0]?.ruleId).toBe('openai_api_key_scoped');
    expect(res.text).toBe('api_key=[REDACTED:openai_api_key_scoped]');
    // Ensure not a single trailing character of the key leaks
    expect(res.text).not.toContain(longOpenAiSuffix.slice(-10));
    expect(res.text).not.toContain(openAiPrefix);
  });

  it('N4: enforces max depth, scans object keys without leaking them in fieldPath, handles Map/Set/URL/Buffer/AggregateError/__proto__/getters', () => {
    const fakeKey = ['sk-pr', 'oj-TESTONLY_N4ContainerKey_0123456789abcdef'].join('');
    const fakeGh = ['gh', 'p_TESTONLYN4ContainerGitHub0123456789a'].join('');

    // 1. Deeply nested payload fails closed instead of throwing RangeError
    let deep: Record<string, unknown> = { leaf: fakeKey };
    for (let i = 0; i < 80; i++) {
      deep = { nested: deep };
    }
    const deepRes = scanValue(deep, { mode: 'redact', maxDepth: 32 });
    expect(deepRes.matched).toBe(true);
    expect(
      deepRes.findings.some((f) =>
        f.matches.some((m) => m.ruleId === 'max_scan_depth_exceeded')
      )
    ).toBe(true);

    // 2. Object keys containing secrets are scanned/redacted and never echoed raw in fieldPath
    const secretKeyObj = { [`key:${fakeKey}`]: `val=${fakeGh}` };
    const keyRes = scanValue(secretKeyObj, { mode: 'redact' });
    expect(keyRes.matched).toBe(true);
    expect(JSON.stringify(keyRes.value)).not.toContain(fakeKey);
    expect(JSON.stringify(keyRes.value)).not.toContain(fakeGh);
    expect(JSON.stringify(keyRes.findings)).not.toContain(fakeKey);
    expect(JSON.stringify(keyRes.findings)).not.toContain(fakeGh);
    expect(Object.keys(keyRes.value)).toEqual(['key:[REDACTED:openai_api_key_scoped]']);

    // 3. Map, Set, URL, Buffer, Uint8Array
    const secretMap = new Map<string, string>([[fakeKey, fakeGh]]);
    const mapRes = scanValue(secretMap, { mode: 'redact' });
    expect(mapRes.matched).toBe(true);
    expect(mapRes.value).toBeInstanceOf(Map);
    expect(mapRes.value.get('[REDACTED:openai_api_key_scoped]')).toBe(
      '[REDACTED:github_token]'
    );

    const secretSet = new Set<string>([fakeKey, 'clean']);
    const setRes = scanValue(secretSet, { mode: 'redact' });
    expect(setRes.matched).toBe(true);
    expect(setRes.value).toBeInstanceOf(Set);
    expect(setRes.value.has('[REDACTED:openai_api_key_scoped]')).toBe(true);
    expect(setRes.value.has(fakeKey)).toBe(false);

    const credUrl = new URL(['post', 'gres://svc', ':SynthUrl9!kM2vQ@db.internal:5432/app'].join(''));
    const urlRes = scanValue(credUrl, { mode: 'redact' });
    expect(urlRes.matched).toBe(true);
    expect(String(urlRes.value)).not.toContain('SynthUrl9!kM2vQ');

    const cleanUrl = new URL('https://example.com/safe');
    const cleanUrlRes = scanValue(cleanUrl, { mode: 'redact' });
    expect(cleanUrlRes.matched).toBe(false);
    expect(cleanUrlRes.value).toBeInstanceOf(URL);

    const buf = Buffer.from(`token=${fakeKey}`, 'utf8');
    const bufRes = scanValue(buf, { mode: 'redact' });
    expect(bufRes.matched).toBe(true);
    expect(Buffer.isBuffer(bufRes.value)).toBe(true);
    expect(bufRes.value.toString('utf8')).toBe('token=[REDACTED:openai_api_key_scoped]');

    const u8 = new TextEncoder().encode(`gh=${fakeGh}`);
    const u8Res = scanValue(u8, { mode: 'redact' });
    expect(u8Res.matched).toBe(true);
    expect(u8Res.value).toBeInstanceOf(Uint8Array);
    expect(new TextDecoder().decode(u8Res.value)).toBe('gh=[REDACTED:github_token]');

    // 4. Custom Error subclass, Error.name, and AggregateError
    class CustomApiError extends Error {
      public readonly status = 401;
      constructor(msg: string) {
        super(msg);
        this.name = `ApiError(${fakeKey})`;
      }
    }
    const customErr = new CustomApiError(`Failed with ${fakeGh}`);
    const customRes = scanValue(customErr, { mode: 'redact' });
    expect(customRes.matched).toBe(true);
    expect(customRes.value).toBeInstanceOf(CustomApiError);
    expect(customRes.value.name).toBe('ApiError([REDACTED:openai_api_key_scoped])');
    expect(customRes.value.message).toBe('Failed with [REDACTED:github_token]');
    expect(customRes.value.status).toBe(401);

    const agg = new AggregateError([new Error(`inner ${fakeKey}`)], 'outer');
    const aggRes = scanValue(agg, { mode: 'redact' });
    expect(aggRes.matched).toBe(true);
    expect(aggRes.value).toBeInstanceOf(AggregateError);
    expect((aggRes.value.errors[0] as Error).message).toBe(
      'inner [REDACTED:openai_api_key_scoped]'
    );

    // 5. JSON-parsed __proto__ key defined safely as own property without mutating prototype
    const protoObj = JSON.parse(`{"__proto__": {"secret": "${fakeKey}"}, "ok": true}`);
    const protoRes = scanValue(protoObj, { mode: 'redact' });
    expect(protoRes.matched).toBe(true);
    expect(Object.prototype.hasOwnProperty.call(protoRes.value, '__proto__')).toBe(true);
    expect(
      (Object.getOwnPropertyDescriptor(protoRes.value, '__proto__')?.value as { secret: string })
        .secret
    ).toBe('[REDACTED:openai_api_key_scoped]');

    // 6. Throwing getter does not crash scanValue
    const getterObj = {
      safe: fakeKey,
      get boom(): string {
        throw new Error('getter failed');
      },
    };
    const getterRes = scanValue(getterObj, { mode: 'redact' });
    expect(getterRes.matched).toBe(true);
    expect(getterRes.value.safe).toBe('[REDACTED:openai_api_key_scoped]');
  });

  it('N5: catches encrypted OpenSSL PEM, uppercase hex keys, your_ credentialed URIs, long/JSON Bearer tokens, prefixed/camelCase assignments, and long JWTs', () => {
    const cases: Array<{ label: string; text: string; expectedRule: string }> = [
      {
        label: 'uppercase hex without underscore',
        text: ['api_', 'key=A9F3C7E1B4D802659E7A1C3F5B8D2046'].join(''),
        expectedRule: 'generic_secret_assignment',
      },
      {
        label: 'high-confidence credentialed_uri with your_ prefix',
        text: ['post', 'gres://your_svc', ':SynthProd9#kM2vQ@db.prod:5432/app'].join(''),
        expectedRule: 'credentialed_uri',
      },
      {
        label: 'OpenSSL encrypted PEM private key',
        text: [
          '-----BEGIN ',
          'RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0123456789ABCDEF\n\nMIIEFAKE0123456789TESTONLYABCDEFGHIJKLMNOPQRSTUVWXYZ==\n-----END RSA PRIVATE KEY-----',
        ].join(''),
        expectedRule: 'pem_private_key',
      },
      {
        label: '600-char OAuth Bearer token',
        text: `Authorization: ${'Bea'}${'rer'} ${'Ab12Cd34Ef'.repeat(60)}`,
        expectedRule: 'authorization_bearer',
      },
      {
        label: 'JSON-quoted Authorization Bearer header',
        text: ['{"Authorization": "Bea', 'rer SynthJsonQuotedBearer9kM2vQ8xL4pR"}'].join(''),
        expectedRule: 'authorization_bearer',
      },
      {
        label: 'Prefixed env POSTGRES_PASSWORD',
        text: ['POSTGRES_PASS', 'WORD=SynthPg9#kM2vQ8xL4pR7nW'].join(''),
        expectedRule: 'generic_secret_assignment',
      },
      {
        label: 'camelCase clientSecret',
        text: ['const x = { client', 'Secret: "SynthCli6$kD0zA9bE2gH4jK" };'].join(''),
        expectedRule: 'generic_secret_assignment',
      },
    ];

    for (const c of cases) {
      const res = scanText(c.text);
      expect(res.matched, `${c.label} should match`).toBe(true);
      expect(res.matches.map((m) => m.ruleId)).toContain(c.expectedRule);
    }
  });

  it('R3: handles Error subclasses with getter-only name, stack, and cause without throwing TypeError', () => {
    const fakeKey = ['sk-pr', 'oj-TESTONLY_R3GetterErrorKey_0123456789abcdef'].join('');

    class GetterNameError extends Error {
      public readonly code = 'E_GETTER';
      override get name(): string {
        return 'GetterNameError';
      }
      override get cause(): unknown {
        return { leaked: fakeKey };
      }
    }

    class SecretGetterNameError extends Error {
      override get name(): string {
        return `SecretErr(${fakeKey})`;
      }
    }

    const err1 = new GetterNameError(`Failed with ${fakeKey}`);
    const res1 = scanValue(err1, { mode: 'redact' });
    expect(res1.matched).toBe(true);
    expect(res1.value).toBeInstanceOf(GetterNameError);
    expect(res1.value.name).toBe('GetterNameError');
    expect(res1.value.message).toBe('Failed with [REDACTED:openai_api_key_scoped]');
    expect(res1.value.code).toBe('E_GETTER');
    expect((res1.value as { cause?: { leaked: string } }).cause).toEqual({
      leaked: '[REDACTED:openai_api_key_scoped]',
    });

    const err2 = new SecretGetterNameError('clean message');
    const res2 = scanValue(err2, { mode: 'redact' });
    expect(res2.matched).toBe(true);
    expect(res2.value).toBeInstanceOf(SecretGetterNameError);
    expect(res2.value.name).toBe('SecretErr([REDACTED:openai_api_key_scoped])');
  });

  it('R4: eliminates repeated-header PEM and PGP backtracking (< 25ms on 55 KB / 120 KB inputs) while keeping full recall', () => {
    // Verify recall on encrypted PEM and multi-header PGP fixtures
    const encryptedPem = [
      '-----BEGIN ',
      'RSA PRIVATE KEY-----\r\nProc-Type: 4,ENCRYPTED\r\nDEK-Info: AES-256-CBC,0123456789ABCDEF0123456789ABCDEF\r\n\r\nMIIEFAKE0123456789TESTONLYABCDEFGHIJKLMNOPQRSTUVWXYZ==\r\n-----END RSA PRIVATE KEY-----',
    ].join('');
    const pgpMultiHeader = [
      '-----BEGIN ',
      'PGP PRIVATE KEY BLOCK-----\nVersion: GnuPG v2\nComment: Synthetic test armor\nHash: SHA256\n\nlQOYBFAKEKEYDATA0123456789TESTONLYABCDEFGHIJKLMNOPQRSTUVWXYZ==\n=AbCd\n-----END PGP PRIVATE KEY BLOCK-----',
    ].join('');

    expect(scanText(encryptedPem).matches.map((m) => m.ruleId)).toContain('pem_private_key');
    expect(scanText(pgpMultiHeader).matches.map((m) => m.ruleId)).toContain('pgp_private_key');

    // Warm up JIT
    scanText('warmup');

    const repeatedVectors = [
      { label: 'PEM 55 KB repeated headers', payload: ['-----BEGIN ', 'PRIVATE KEY-----\n'].join('').repeat(2000) },
      { label: 'PEM 109 KB repeated headers', payload: ['-----BEGIN ', 'PRIVATE KEY-----\n'].join('').repeat(4000) },
      {
        label: 'PGP 57 KB repeated headers',
        payload: ['-----BEGIN ', 'PGP PRIVATE KEY BLOCK-----\n'].join('').repeat(1500),
      },
      {
        label: 'PGP 114 KB repeated headers',
        payload: ['-----BEGIN ', 'PGP PRIVATE KEY BLOCK-----\n'].join('').repeat(3000),
      },
      {
        label: 'PGP 120 KB header-interleaved adversarial',
        payload: ['A: -----BEGIN ', 'PGP PRIVATE KEY BLOCK-----\n'].join('').repeat(3000),
      },
    ];

    for (const vec of repeatedVectors) {
      const start = performance.now();
      const res = scanText(vec.payload);
      const elapsedMs = performance.now() - start;
      expect(res.matched, `${vec.label} should not match`).toBe(false);
      expect(elapsedMs, `${vec.label} took ${elapsedMs.toFixed(2)}ms`).toBeLessThan(25);
    }
  });
});
