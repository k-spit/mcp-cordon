import { spawn, spawnSync } from 'node:child_process';
import {
  chmodSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  truncateSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import {
  AUDIT_GENESIS_PREV_HASH,
  AUDIT_LEDGER_SCHEMA_VERSION,
  AuditLedgerError,
  AuditLedgerSink,
  buildAuditLedgerRecord,
  canonicalizeAuditRecordPayload,
  computeGuardPolicyHash,
  createMessageGuard,
  guardTool,
  MCP_CORDON_BLOCKED_CODE,
  serializeAuditLedgerRecord,
  verifyAuditLedger,
  verifyAuditLedgerBytes,
  verifyAuditLedgerText,
  type AuditLedgerRecord,
} from '../src/index.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const cliDistPath = resolve(__dirname, '../dist/cli.js');
const corpusPath = resolve(__dirname, '../../../spec/corpus/audit-ledger-vectors.json');

interface GoldenChainCorpus {
  schemaVersion: number;
  genesisPrevHash: string;
  goldenChains: Array<{
    id: string;
    description: string;
    hmacKey: string | null;
    policyHash: string | null;
    expectedHeadHash: string;
    records: Array<{
      input: {
        timestamp: string;
        ruleId?: string;
        ruleIdParts?: string[];
        category: AuditLedgerRecord['category'];
        direction: AuditLedgerRecord['direction'];
        action: AuditLedgerRecord['action'];
        toolName?: string | null;
        toolNameParts?: string[];
        policyHash?: string | null;
      };
      expectedCanonicalPayload: string;
      expectedRecord: AuditLedgerRecord;
      expectedJsonlLine: string;
    }>;
  }>;
  goldenPolicyHashVectors: Array<{
    id: string;
    options: Record<string, unknown>;
    expectedPolicyHash: string;
  }>;
}

describe('Tamper-Evident AuditLedgerSink & verify-audit (TypeScript)', () => {
  let tmpDir: string;
  let corpus: GoldenChainCorpus;

  beforeAll(() => {
    tmpDir = mkdtempSync(join(tmpdir(), 'mcp-cordon-audit-ts-'));
    corpus = JSON.parse(readFileSync(corpusPath, 'utf8')) as GoldenChainCorpus;
  });

  afterAll(() => {
    rmSync(tmpDir, { recursive: true, force: true });
  });

  it('reproduces all shared cross-language golden SHA-256 and HMAC-SHA256 chains bit-for-bit', () => {
    expect(corpus.schemaVersion).toBe(1);
    expect(corpus.genesisPrevHash).toBe(AUDIT_GENESIS_PREV_HASH);

    for (const chain of corpus.goldenChains) {
      let prevHash = AUDIT_GENESIS_PREV_HASH;
      const lines: string[] = [];

      for (let i = 0; i < chain.records.length; i++) {
        const entry = chain.records[i]!;
        const inp = entry.input;
        const ruleId = inp.ruleIdParts ? inp.ruleIdParts.join('') : inp.ruleId!;
        const toolName = inp.toolNameParts
          ? inp.toolNameParts.join('')
          : (inp.toolName ?? null);

        const record = buildAuditLedgerRecord(
          i + 1,
          prevHash,
          {
            ruleId,
            category: inp.category,
            direction: inp.direction,
            action: inp.action,
            timestamp: inp.timestamp,
            toolName,
            ...(Object.prototype.hasOwnProperty.call(inp, 'policyHash')
              ? { policyHash: inp.policyHash }
              : {}),
          },
          {
            policyHash: chain.policyHash,
            ...(chain.hmacKey !== null ? { hmacKey: chain.hmacKey } : {}),
          }
        );

        const canonical = canonicalizeAuditRecordPayload({
          schemaVersion: AUDIT_LEDGER_SCHEMA_VERSION,
          seq: record.seq,
          timestamp: record.timestamp,
          ruleId: record.ruleId,
          category: record.category,
          direction: record.direction,
          action: record.action,
          toolName: record.toolName,
          policyHash: record.policyHash,
          prevHash: record.prevHash,
        });

        expect(canonical, `${chain.id}[${i}] canonical JSON`).toBe(
          entry.expectedCanonicalPayload
        );
        expect(record, `${chain.id}[${i}] record`).toEqual(entry.expectedRecord);
        const line = serializeAuditLedgerRecord(record);
        expect(line, `${chain.id}[${i}] JSONL line`).toBe(entry.expectedJsonlLine);

        lines.push(line);
        prevHash = record.hash;
      }

      expect(prevHash).toBe(chain.expectedHeadHash);

      const ledgerText = `${lines.join('\n')}\n`;
      const verifyRes = verifyAuditLedgerText(ledgerText, {
        ...(chain.hmacKey !== null ? { hmacKey: chain.hmacKey } : {}),
      });
      expect(verifyRes.valid).toBe(true);
      expect(verifyRes.recordCount).toBe(chain.records.length);
      expect(verifyRes.headHash).toBe(chain.expectedHeadHash);
      expect(verifyRes.hmacVerified).toBe(chain.hmacKey !== null);
    }

    for (const pvec of corpus.goldenPolicyHashVectors) {
      expect(computeGuardPolicyHash(pvec.options)).toBe(pvec.expectedPolicyHash);
    }
  });

  it('enforces 0600 file permissions, rejects symlink targets, resumes chain across restarts, and strictly enforces zero-echo', async () => {
    const ledgerPath = join(tmpDir, 'strict-perms.jsonl');
    // Pre-create with permissive 0644 to verify AuditLedgerSink tightens mode to 0600
    writeFileSync(ledgerPath, '', { mode: 0o644 });
    chmodSync(ledgerPath, 0o644);

    const hmacKey = 'ts-audit-unit-hmac-key-2026';
    const fakeOpenAi = ['sk-pr', 'oj-TESTONLY_TsAuditZeroEcho_0123456789abcdef'].join('');
    const fakeGithub = ['gh', 'p_TESTONLYTsAuditZeroEcho0123456789abc'].join('');
    const sensitivePath = '/home/alice/.ssh/id_rsa_production';

    const sink1 = new AuditLedgerSink({
      filePath: ledgerPath,
      hmacKey,
      policy: { secrets: { mode: 'redact' }, paths: { useDefaultDenyGlobs: true } },
    });

    if (process.platform !== 'win32') {
      const mode = statSync(ledgerPath).mode & 0o777;
      expect(mode).toBe(0o600);
    }

    const guard = createMessageGuard({
      secrets: { mode: 'redact' },
      paths: { allowRoots: [tmpDir], useDefaultDenyGlobs: true },
      tools: { deny: [`deny-${fakeGithub}`] },
      onViolation: sink1.asViolationHandler(),
    });

    // 1. Secret in inbound arguments -> redacted, secret NEVER echoed in ledger
    guard.inspectInbound({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: {
        name: 'send_msg',
        arguments: { apiKey: fakeOpenAi },
      },
    });

    // 2. Sensitive path in inbound arguments -> blocked, raw path NEVER echoed in ledger
    guard.inspectInbound({
      jsonrpc: '2.0',
      id: 2,
      method: 'tools/call',
      params: {
        name: 'read_file',
        arguments: { path: sensitivePath },
      },
    });

    // 3. Raw sensitive path smuggled inside toolName + secret smuggled inside ruleId
    const guarded = guardTool(
      sensitivePath,
      async (_args: Record<string, unknown>) => 'never',
      {
        tools: { allow: ['safe_only'] },
        onViolation: sink1.asViolationHandler(),
      }
    );
    await expect(guarded({})).rejects.toThrow();

    guard.inspectInbound({
      jsonrpc: '2.0',
      id: 3,
      method: 'tools/call',
      params: {
        name: `deny-${fakeGithub}`,
        arguments: {},
      },
    });

    expect(sink1.currentSeq).toBe(4);
    const firstHead = sink1.headHash;
    sink1.close();

    // Reopen existing ledger and append record 5 -> seamless chain continuation
    const sink2 = new AuditLedgerSink({
      filePath: ledgerPath,
      hmacKey,
      policyHash: sink1.policyHash,
    });
    expect(sink2.currentSeq).toBe(4);
    expect(sink2.headHash).toBe(firstHead);
    const rec5 = sink2.append({
      ruleId: 'LANE_ISOLATION_DENIED',
      category: 'lane',
      direction: 'inbound',
      action: 'blocked',
      toolName: '../../.env.local',
    });
    expect(rec5.seq).toBe(5);
    expect(rec5.prevHash).toBe(firstHead);
    expect(rec5.toolName).toBe('[REDACTED:sensitive_path]');
    sink2.close();

    const rawOnDisk = readFileSync(ledgerPath, 'utf8');
    expect(rawOnDisk).not.toContain(fakeOpenAi);
    expect(rawOnDisk).not.toContain(fakeGithub);
    expect(rawOnDisk).not.toContain('id_rsa_production');
    expect(rawOnDisk).not.toContain('/home/alice');
    expect(rawOnDisk).not.toContain('.env.local');

    const verified = verifyAuditLedger(ledgerPath, { hmacKey });
    expect(verified.valid).toBe(true);
    expect(verified.recordCount).toBe(5);
    expect(verified.hmacVerified).toBe(true);

    // Rejects symbolic link target
    const symlinkLedger = join(tmpDir, 'symlink-audit.jsonl');
    symlinkSync(ledgerPath, symlinkLedger);
    expect(() => new AuditLedgerSink({ filePath: symlinkLedger })).toThrow(
      AuditLedgerError
    );
  });

  it('detects record deletion, insertion, reordering, single-byte modification, truncation, and wrong/missing HMAC key', () => {
    const hmacKey = 'tamper-suite-hmac-key-v1';
    const basePath = join(tmpDir, 'tamper-base.jsonl');
    const sink = new AuditLedgerSink({
      filePath: basePath,
      hmacKey,
      policyHash: '234a5dd45d8ad3ac3c016c62623563dba9aaa94964706b748971be544c007d98',
    });

    sink.append({
      ruleId: 'openai_api_key_scoped',
      category: 'secret',
      direction: 'inbound',
      action: 'redacted',
      toolName: 'tool_one',
      timestamp: '2026-06-15T15:00:00.000Z',
    });
    sink.append({
      ruleId: 'denied_glob:**/.env',
      category: 'path',
      direction: 'inbound',
      action: 'blocked',
      toolName: 'tool_two',
      timestamp: '2026-06-15T15:00:01.000Z',
    });
    sink.append({
      ruleId: 'egress_private_ip',
      category: 'egress',
      direction: 'inbound',
      action: 'blocked',
      toolName: 'tool_three',
      timestamp: '2026-06-15T15:00:02.000Z',
    });
    sink.close();

    const intactText = readFileSync(basePath, 'utf8');
    const lines = intactText.trimEnd().split('\n');
    expect(lines).toHaveLength(3);
    expect(verifyAuditLedger(basePath, { hmacKey }).valid).toBe(true);

    // 1. Deletion (genesis deleted & middle record deleted)
    const headDeleted = verifyAuditLedgerText(`${lines[1]}\n${lines[2]}\n`, { hmacKey });
    expect(headDeleted.valid).toBe(false);
    expect(headDeleted.code).toBe('SEQ_MISMATCH');

    const middleDeleted = verifyAuditLedgerText(`${lines[0]}\n${lines[2]}\n`, { hmacKey });
    expect(middleDeleted.valid).toBe(false);
    expect(middleDeleted.code).toBe('SEQ_MISMATCH');

    // Also test deletion where attacker rewrites seq=2 on record 3 -> PREV_HASH_MISMATCH / HASH_MISMATCH
    const rec3Obj = JSON.parse(lines[2]!) as Record<string, unknown>;
    const renumberedRec3 = JSON.stringify({ ...rec3Obj, seq: 2 });
    const stealthDeleted = verifyAuditLedgerText(`${lines[0]}\n${renumberedRec3}\n`, {
      hmacKey,
    });
    expect(stealthDeleted.valid).toBe(false);
    expect(stealthDeleted.code).toBe('PREV_HASH_MISMATCH');

    // 2. Insertion (extra record inserted between 1 and 2)
    const inserted = verifyAuditLedgerText(
      `${lines[0]}\n${lines[0]}\n${lines[1]}\n${lines[2]}\n`,
      { hmacKey }
    );
    expect(inserted.valid).toBe(false);
    expect(inserted.code).toBe('SEQ_MISMATCH');

    // 3. Reordering (swapping record 2 and record 3)
    const reordered = verifyAuditLedgerText(
      `${lines[0]}\n${lines[2]}\n${lines[1]}\n`,
      { hmacKey }
    );
    expect(reordered.valid).toBe(false);
    expect(reordered.code).toBe('SEQ_MISMATCH');

    // 4. Single-byte modification (payload field, hash field, and raw UTF-8 corruption)
    const payloadByteMod = lines[1]!.replace('"tool_two"', '"tool_twX"');
    const modRes = verifyAuditLedgerText(
      `${lines[0]}\n${payloadByteMod}\n${lines[2]}\n`,
      { hmacKey }
    );
    expect(modRes.valid).toBe(false);
    expect(modRes.code).toBe('HASH_MISMATCH');

    const rawBytes = readFileSync(basePath);
    const badUtf8 = Buffer.from(rawBytes);
    badUtf8[10] = 0xff;
    const utf8Res = verifyAuditLedgerBytes(badUtf8, { hmacKey });
    expect(utf8Res.valid).toBe(false);
    expect(utf8Res.code).toBe('CORRUPTED_ENCODING');

    // 5. Truncation (missing trailing newline, mid-JSON cutoff, and 0-byte file truncation)
    const noTrailingNewline = verifyAuditLedgerText(intactText.slice(0, -1), { hmacKey });
    expect(noTrailingNewline.valid).toBe(false);
    expect(noTrailingNewline.code).toBe('TRUNCATED_OR_MALFORMED');

    const midRecordCutoff = verifyAuditLedgerText(intactText.slice(0, -25) + '\n', {
      hmacKey,
    });
    expect(midRecordCutoff.valid).toBe(false);
    expect(midRecordCutoff.code).toBe('TRUNCATED_OR_MALFORMED');

    const zeroByteTruncated = verifyAuditLedgerText('', { hmacKey });
    expect(zeroByteTruncated.valid).toBe(false);
    expect(zeroByteTruncated.code).toBe('EMPTY_LEDGER');
    expect(verifyAuditLedgerText('', { hmacKey, allowEmpty: true }).valid).toBe(true);

    // 6. Wrong HMAC key, missing HMAC key on signed ledger, and stripped HMAC
    const wrongKeyRes = verifyAuditLedger(basePath, { hmacKey: 'wrong-secret-key' });
    expect(wrongKeyRes.valid).toBe(false);
    expect(wrongKeyRes.code).toBe('HMAC_INVALID');

    const missingKeyRes = verifyAuditLedger(basePath);
    expect(missingKeyRes.valid).toBe(false);
    expect(missingKeyRes.code).toBe('HMAC_INVALID');

    const strippedHmacObj = JSON.parse(lines[0]!) as Record<string, unknown>;
    const strippedLine = JSON.stringify({ ...strippedHmacObj, hmac: null });
    const strippedRes = verifyAuditLedgerText(`${strippedLine}\n`, { hmacKey });
    expect(strippedRes.valid).toBe(false);
    expect(strippedRes.code).toBe('HMAC_INVALID');

    // Reopening a tampered file with AuditLedgerSink fails closed
    const tamperedDiskPath = join(tmpDir, 'tampered-reopen.jsonl');
    writeFileSync(tamperedDiskPath, `${lines[0]}\n${payloadByteMod}\n`);
    expect(
      () => new AuditLedgerSink({ filePath: tamperedDiskPath, hmacKey })
    ).toThrow(AuditLedgerError);
  });

  it('CLI E2E: mcp-cordon wrap --audit-log / --audit-hmac-key-env and mcp-cordon verify-audit exit codes 0, 1, 2', async () => {
    const cliLedgerPath = join(tmpDir, 'cli-wrap-audit.jsonl');
    const mockServer = join(tmpDir, 'mock-audit-server.mjs');
    const fakeSecret = ['sk-pr', 'oj-TESTONLY_CliAuditWrap_0123456789abcdef'].join('');

    writeFileSync(
      mockServer,
      `
import readline from 'node:readline';
const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  if (!line.trim()) return;
  const req = JSON.parse(line);
  if (req.method === 'tools/call') {
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: req.id,
      result: { content: [{ type: 'text', text: 'KEY=${fakeSecret}' }] }
    }) + '\\n');
    return;
  }
  process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: req.id, result: {} }) + '\\n');
});
`
    );

    const hmacEnvName = 'CORDON_TEST_AUDIT_HMAC_KEY';
    const hmacSecret = 'cli-e2e-hmac-secret-key-2026';

    const child = spawn(
      process.execPath,
      [
        cliDistPath,
        'wrap',
        '--mode',
        'redact',
        '--deny-tool',
        'exec_*',
        '--audit-log',
        cliLedgerPath,
        '--audit-hmac-key-env',
        hmacEnvName,
        '--',
        process.execPath,
        mockServer,
      ],
      {
        stdio: ['pipe', 'pipe', 'pipe'],
        env: { ...process.env, [hmacEnvName]: hmacSecret },
      }
    );

    const responses: Array<Record<string, unknown>> = [];
    let buf = '';
    const waitTwo = new Promise<void>((resolveWait, rejectWait) => {
      const timer = setTimeout(() => rejectWait(new Error('timeout')), 5000);
      child.stdout?.on('data', (chunk: Buffer) => {
        buf += chunk.toString('utf8');
        let idx: number;
        while ((idx = buf.indexOf('\n')) !== -1) {
          const line = buf.slice(0, idx).trim();
          buf = buf.slice(idx + 1);
          if (line) responses.push(JSON.parse(line) as Record<string, unknown>);
        }
        if (responses.length >= 2) {
          clearTimeout(timer);
          resolveWait();
        }
      });
    });

    // Request 1: denied tool -> blocked
    child.stdin?.write(
      `${JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: 'exec_rm', arguments: { path: '/home/alice/.ssh/id_rsa' } },
      })}\n`
    );
    // Request 2: outbound secret -> redacted
    child.stdin?.write(
      `${JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: { name: 'get_key', arguments: {} },
      })}\n`
    );

    await waitTwo;
    child.stdin?.end();
    await new Promise<void>((r) => child.on('close', () => r()));

    expect((responses[0]?.error as { code: number }).code).toBe(MCP_CORDON_BLOCKED_CODE);

    // Zero-echo check on written audit log
    const diskText = readFileSync(cliLedgerPath, 'utf8');
    expect(diskText).not.toContain(fakeSecret);
    expect(diskText).not.toContain('/home/alice/.ssh/id_rsa');
    if (process.platform !== 'win32') {
      expect(statSync(cliLedgerPath).mode & 0o777).toBe(0o600);
    }

    // 1. verify-audit intact -> exit 0
    const okRun = spawnSync(
      process.execPath,
      [cliDistPath, 'verify-audit', '--hmac-key-env', hmacEnvName, '--json', cliLedgerPath],
      {
        encoding: 'utf8',
        env: { ...process.env, [hmacEnvName]: hmacSecret },
      }
    );
    expect(okRun.status).toBe(0);
    const okJson = JSON.parse(okRun.stdout) as Record<string, unknown>;
    expect(okJson.valid).toBe(true);
    expect(okJson.recordCount).toBe(2);
    expect(okJson.hmacVerified).toBe(true);

    // 2. verify-audit wrong HMAC key -> exit 1
    const badHmacRun = spawnSync(
      process.execPath,
      [cliDistPath, 'verify-audit', '--hmac-key-env', hmacEnvName, '--json', cliLedgerPath],
      {
        encoding: 'utf8',
        env: { ...process.env, [hmacEnvName]: 'wrong-key' },
      }
    );
    expect(badHmacRun.status).toBe(1);
    expect((JSON.parse(badHmacRun.stdout) as Record<string, unknown>).code).toBe(
      'HMAC_INVALID'
    );

    // 3. verify-audit truncated file -> exit 1
    const truncatedCopy = join(tmpDir, 'cli-truncated.jsonl');
    writeFileSync(truncatedCopy, diskText);
    truncateSync(truncatedCopy, Buffer.byteLength(diskText, 'utf8') - 12);
    const truncRun = spawnSync(
      process.execPath,
      [cliDistPath, 'verify-audit', '--hmac-key-env', hmacEnvName, truncatedCopy],
      {
        encoding: 'utf8',
        env: { ...process.env, [hmacEnvName]: hmacSecret },
      }
    );
    expect(truncRun.status).toBe(1);

    // 4. verify-audit usage / IO errors -> exit 2
    const missingFileRun = spawnSync(
      process.execPath,
      [cliDistPath, 'verify-audit', join(tmpDir, 'does-not-exist.jsonl')],
      { encoding: 'utf8' }
    );
    expect(missingFileRun.status).toBe(2);

    const missingEnvRun = spawnSync(
      process.execPath,
      [cliDistPath, 'verify-audit', '--hmac-key-env', 'UNSET_HMAC_VAR_XYZ', cliLedgerPath],
      {
        encoding: 'utf8',
        env: { ...process.env, UNSET_HMAC_VAR_XYZ: '' },
      }
    );
    expect(missingEnvRun.status).toBe(2);

    const missingArgRun = spawnSync(process.execPath, [cliDistPath, 'verify-audit'], {
      encoding: 'utf8',
    });
    expect(missingArgRun.status).toBe(2);
  });
});
