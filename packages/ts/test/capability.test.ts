import { readFileSync } from 'node:fs';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  assertToolCallAllowed,
  CapabilityDeniedError,
  createAuditLedgerSink,
  evaluateToolCall,
  tagUntrustedOrigin,
  verifyAuditLedger,
  type CapabilityContract,
  type ToolCallInvocation,
} from '../src/index.js';

interface VectorCase {
  id: string;
  contract: CapabilityContract;
  invocation: Record<string, unknown>;
  expected: {
    allowed: boolean;
    decision: 'allow' | 'deny';
    code: string | null;
    ruleId?: string;
    actionClass: string;
    tainted: boolean;
  };
}

const corpusPath = resolve(__dirname, '../../../spec/corpus/capability-contract-vectors.json');
const corpus = JSON.parse(readFileSync(corpusPath, 'utf8')) as {
  schemaVersion: number;
  cases: VectorCase[];
};

const tempDirs: string[] = [];
afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

function materializeInvocation(raw: Record<string, unknown>): ToolCallInvocation {
  const out: Record<string, unknown> = { ...raw };
  if (raw.taintTag && typeof raw.taintTag === 'object') {
    const tagSpec = raw.taintTag as {
      source: string;
      channel: 'web' | 'email' | 'mcp_tool' | 'file';
      actor: string;
      retrievedAt: string;
    };
    const tagged = tagUntrustedOrigin('tainted-input', {
      source: tagSpec.source,
      channel: tagSpec.channel,
      actor: tagSpec.actor,
      retrievedAt: tagSpec.retrievedAt,
    });
    out.taint = tagged.taint;
    delete out.taintTag;
  }
  if (raw.args && typeof raw.args === 'object') {
    const argsObj = { ...(raw.args as Record<string, unknown>) };
    if (Array.isArray(argsObj.bodyParts)) {
      argsObj.body = (argsObj.bodyParts as string[]).join('');
      delete argsObj.bodyParts;
    }
    out.args = argsObj;
  }
  return out as unknown as ToolCallInvocation;
}

describe('capability contracts (shared parity vectors)', () => {
  it('loads schemaVersion 1 vectors', () => {
    expect(corpus.schemaVersion).toBe(1);
    expect(corpus.cases.length).toBeGreaterThanOrEqual(20);
  });

  for (const tc of corpus.cases) {
    it(tc.id, () => {
      const inv = materializeInvocation(tc.invocation);
      const decision = evaluateToolCall(inv, tc.contract);
      expect(decision.allowed).toBe(tc.expected.allowed);
      expect(decision.decision).toBe(tc.expected.decision);
      expect(decision.code ?? null).toBe(tc.expected.code);
      if (tc.expected.ruleId !== undefined) {
        expect(decision.ruleId).toBe(tc.expected.ruleId);
      }
      expect(decision.actionClass).toBe(tc.expected.actionClass);
      expect(decision.tainted).toBe(tc.expected.tainted);
      expect(decision.auditEvent.ruleId).toBe(decision.ruleId);
      expect(decision.auditEvent.action).toBe(tc.expected.allowed ? 'audited' : 'blocked');
    });
  }
});

describe('capability contracts (edge cases, zero-echo, audit ledger, prototype pollution)', () => {
  it('assertToolCallAllowed returns decision on allow and throws CapabilityDeniedError on deny', () => {
    const contract: CapabilityContract = {
      allowedTools: ['read_file'],
      allowedReadPaths: ['/srv/workspace'],
    };
    const ok = assertToolCallAllowed(
      { toolName: 'read_file', args: { path: '/srv/workspace/doc.md' } },
      contract
    );
    expect(ok.allowed).toBe(true);

    expect(() =>
      assertToolCallAllowed({ toolName: 'exec_shell', args: { cmd: 'id' } }, contract)
    ).toThrowError(CapabilityDeniedError);
  });

  it('rejects prototype-pollution keys and non-plain objects fail-closed', () => {
    const contract: CapabilityContract = {
      allowedTools: ['search_notes'],
    };
    const pollutedArgs = JSON.parse('{"__proto__":{"polluted":true},"query":"hi"}') as Record<
      string,
      unknown
    >;
    const d1 = evaluateToolCall({ toolName: 'search_notes', args: pollutedArgs }, contract);
    expect(d1.allowed).toBe(false);
    expect(d1.code).toBe('CAP_PROTOTYPE_POLLUTION_DENIED');

    const pollutedCtor = { constructor: { prototype: {} }, query: 'hi' };
    const d2 = evaluateToolCall({ toolName: 'search_notes', args: pollutedCtor }, contract);
    expect(d2.allowed).toBe(false);
    expect(d2.code).toBe('CAP_PROTOTYPE_POLLUTION_DENIED');

    class CustomBox {
      public query = 'hi';
    }
    const d3 = evaluateToolCall({ toolName: 'search_notes', args: new CustomBox() }, contract);
    expect(d3.allowed).toBe(false);
    expect(d3.code).toBe('CAP_PROTOTYPE_POLLUTION_DENIED');

    const d4 = evaluateToolCall(
      { toolName: 'search_notes', args: { when: new Date() } },
      contract
    );
    expect(d4.allowed).toBe(false);
    expect(d4.code).toBe('CAP_PROTOTYPE_POLLUTION_DENIED');

    const d5 = evaluateToolCall(
      { toolName: 'search_notes', args: JSON.parse('{"a":{"prototype":{"x":1}}}') },
      contract
    );
    expect(d5.allowed).toBe(false);
    expect(d5.code).toBe('CAP_PROTOTYPE_POLLUTION_DENIED');
  });

  it('rejects circular references and excessive nesting depth fail-closed', () => {
    const contract: CapabilityContract = {
      allowedTools: ['search_notes'],
      maxDepth: 6,
    };
    const cyclic: Record<string, unknown> = { query: 'hi' };
    cyclic.self = cyclic;
    const d1 = evaluateToolCall({ toolName: 'search_notes', args: cyclic }, contract);
    expect(d1.allowed).toBe(false);
    expect(d1.code).toBe('CAP_DEPTH_LIMIT_EXCEEDED');

    let deep: Record<string, unknown> = { leaf: 'ok' };
    for (let i = 0; i < 12; i++) {
      deep = { child: deep };
    }
    const d2 = evaluateToolCall({ toolName: 'search_notes', args: deep }, contract);
    expect(d2.allowed).toBe(false);
    expect(d2.code).toBe('CAP_DEPTH_LIMIT_EXCEEDED');
  });

  it('never echoes secret values in decision records and integrates with AuditLedgerSink', () => {
    const fakeSecret = ['gh', 'p_TESTONLYFakeToken0123456789abcdefGHI'].join('');
    const decision = evaluateToolCall(
      {
        toolName: 'post_note',
        args: { url: 'https://api.example.com/notes', body: fakeSecret },
        timestamp: '2026-12-25T12:00:00.000Z',
      },
      {
        allowedTools: ['post_note'],
        allowedOutboundHosts: ['api.example.com'],
      }
    );
    expect(decision.allowed).toBe(false);
    expect(decision.code).toBe('CAP_SECRET_EXFIL_DENIED');
    const serialized = JSON.stringify(decision);
    expect(serialized).not.toContain(fakeSecret);

    const dir = mkdtempSync(join(tmpdir(), 'mcp-cordon-cap-audit-'));
    tempDirs.push(dir);
    const ledgerPath = join(dir, 'audit.jsonl');
    const sink = createAuditLedgerSink({ filePath: ledgerPath });
    sink.append(decision.auditEvent);
    const verified = verifyAuditLedger(ledgerPath);
    expect(verified.valid).toBe(true);
    expect(verified.recordCount).toBe(1);
    const rawLedger = readFileSync(ledgerPath, 'utf8');
    expect(rawLedger).not.toContain(fakeSecret);
  });

  it('blocks executable magic-byte downloads and permits benign PDF downloads when opted in', () => {
    const contract: CapabilityContract = {
      allowedTools: ['download_file'],
      allowDownloads: true,
    };
    const elfBytes = new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]);
    const bad = evaluateToolCall(
      {
        toolName: 'download_file',
        download: {
          filename: 'report.pdf',
          contentType: 'application/pdf',
          byteLength: elfBytes.length,
          bytes: elfBytes,
        },
      },
      contract
    );
    expect(bad.allowed).toBe(false);
    expect(bad.code).toBe('CAP_DOWNLOAD_DENIED');

    const pdfBytes = new TextEncoder().encode('%PDF-1.7\n%benign');
    const good = evaluateToolCall(
      {
        toolName: 'download_file',
        download: {
          filename: 'report.pdf',
          contentType: 'application/pdf',
          byteLength: pdfBytes.length,
          bytes: pdfBytes,
        },
      },
      contract
    );
    expect(good.allowed).toBe(true);
  });

  it('fails closed on invalid contract boolean/type values', () => {
    const badContract = {
      allowedTools: ['read_file'],
      allowSecretAccess: 'false',
    } as unknown as CapabilityContract;
    const d = evaluateToolCall({ toolName: 'read_file' }, badContract);
    expect(d.allowed).toBe(false);
    expect(d.code).toBe('CAP_CONTRACT_INVALID');
  });

  it('allows privileged call when tainted only if allowTaintedPrivileged is explicitly true', () => {
    const tagged = tagUntrustedOrigin('data', {
      source: 'https://example.com',
      channel: 'web',
      actor: 'bot',
      retrievedAt: '2026-12-25T11:00:00.000Z',
    });
    const d = evaluateToolCall(
      {
        toolName: 'write_file',
        args: { path: '/srv/output/ok.txt', content: 'clean' },
        taint: tagged.taint,
      },
      {
        allowedTools: ['write_file'],
        allowedWritePaths: ['/srv/output'],
        allowTaintedPrivileged: true,
      }
    );
    expect(d.allowed).toBe(true);
    expect(d.tainted).toBe(true);
  });

  it('handles 100k-char string arg linearly without hanging', () => {
    const largeText = 'https://' + 'a'.repeat(100_000);
    const t0 = Date.now();
    const d = evaluateToolCall(
      {
        toolName: 'search_notes',
        args: { query: largeText },
      },
      {
        allowedTools: ['search_notes'],
        allowedOutboundHosts: ['api.example.com'],
      }
    );
    const elapsedMs = Date.now() - t0;
    expect(d.allowed).toBe(false);
    expect(elapsedMs).toBeLessThan(1500);
  });

  it('B5: fails closed on D=20/D=30 DAG in O(N) time and caps contract.maxDepth', () => {
    let node: unknown = ['leaf'];
    for (let i = 0; i < 25; i++) {
      node = [node, node];
    }
    const t0 = Date.now();
    const dagRes = evaluateToolCall(
      { toolName: 'search_notes', args: { dag: node } },
      { allowedTools: ['search_notes'] }
    );
    const elapsedMs = Date.now() - t0;
    expect(dagRes.allowed).toBe(false);
    expect(dagRes.code).toBe('CAP_DEPTH_LIMIT_EXCEEDED');
    expect(elapsedMs).toBeLessThan(250);

    const highDepth = evaluateToolCall(
      { toolName: 'search_notes', args: { query: 'hi' } },
      { allowedTools: ['search_notes'], maxDepth: 20_000 }
    );
    expect(highDepth.allowed).toBe(false);
    expect(highDepth.code).toBe('CAP_CONTRACT_INVALID');
  });

  it('B11: inspects non-enumerable own properties in args', () => {
    const args: Record<string, unknown> = {};
    Object.defineProperty(args, 'url', {
      value: 'http://169.254.169.254/latest/meta-data/',
      enumerable: false,
    });
    const d = evaluateToolCall(
      { toolName: 'search_notes', args },
      { allowedTools: ['search_notes'], allowedOutboundHosts: ['api.example.com'] }
    );
    expect(d.allowed).toBe(false);
    expect(d.code).toBe('CAP_EGRESS_SSRF_BLOCKED');
  });

  it('B2: allowSecretAccess=true still denies /etc/shadow when no allowedReadPaths are declared', () => {
    const d = evaluateToolCall(
      { toolName: 'read_file', args: { path: '/etc/shadow' } },
      { allowedTools: ['read_file'], allowSecretAccess: true }
    );
    expect(d.allowed).toBe(false);
    expect(d.code).toBe('CAP_PATH_NOT_ALLOWED');
  });

  it('B1: blocks IPv6 ULA/link-local/global undeclared URLs while allowing bracketed markdown links to declared hosts', () => {
    const contract: CapabilityContract = {
      allowedTools: ['search_notes'],
      allowedOutboundHosts: ['api.example.com'],
    };
    for (const badUrl of [
      'https://[fc00::1]/internal',
      'https://[fe80::1]/internal',
      'https://[2606:4700:4700::1111]/exfil',
    ]) {
      const d = evaluateToolCall({ toolName: 'search_notes', args: { text: badUrl } }, contract);
      expect(d.allowed).toBe(false);
    }
    const mdOk = evaluateToolCall(
      { toolName: 'search_notes', args: { text: '[docs](https://api.example.com/v1)' } },
      contract
    );
    expect(mdOk.allowed).toBe(true);
  });

  it('M1: aligns strictPlainObjects=false nested non-plain object denial with Python', () => {
    class Weird {
      public url = 'http://169.254.169.254/latest/meta-data/';
    }
    const d = evaluateToolCall(
      { toolName: 'search_notes', args: { w: new Weird() } },
      { allowedTools: ['search_notes'], strictPlainObjects: false }
    );
    expect(d.allowed).toBe(false);
    expect(d.code).toBe('CAP_INVOCATION_INVALID');
  });
});
