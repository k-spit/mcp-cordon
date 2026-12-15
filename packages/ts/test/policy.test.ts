import { describe, expect, it } from 'vitest';
import {
  checkToolPolicy,
  createMessageGuard,
  enforceResponseSize,
  toolGlobToRegExp,
  type ViolationEvent,
} from '../src/index.js';

describe('policy: tool allow/deny globs, payload size caps, and zero-secret telemetry', () => {
  it('enforces tool allow/deny globs with deny taking precedence over allow', () => {
    const policy = {
      allow: ['read_*', 'file_*', 'delete_temp'],
      deny: ['delete_*', '*_dangerous'],
    };

    expect(checkToolPolicy('read_file', policy)).toEqual({ allowed: true });
    expect(checkToolPolicy('file_search', policy)).toEqual({ allowed: true });

    // deny overrides allow
    const denied = checkToolPolicy('delete_temp', policy);
    expect(denied.allowed).toBe(false);
    expect(denied.ruleId).toBe('tool_denied:delete_*');

    // not in allowlist
    const notAllowed = checkToolPolicy('exec_shell', policy);
    expect(notAllowed.allowed).toBe(false);
    expect(notAllowed.ruleId).toBe('tool_not_in_allowlist');
  });

  it('truncates or blocks oversized MCP result payloads cleanly', () => {
    const largeText = 'A'.repeat(2000);
    const mcpResult = {
      content: [{ type: 'text', text: largeText }],
    };

    const truncated = enforceResponseSize(mcpResult, 300, 'truncate');
    expect(truncated.exceeded).toBe(true);
    expect(truncated.action).toBe('truncated');
    expect(Buffer.byteLength(JSON.stringify(truncated.payload), 'utf8')).toBeLessThanOrEqual(
      320
    );
    expect(truncated.payload.content[0]?.text).toContain('[TRUNCATED by mcp-cordon');

    const blocked = enforceResponseSize(mcpResult, 300, 'block');
    expect(blocked.exceeded).toBe(true);
    expect(blocked.action).toBe('blocked');

    const small = enforceResponseSize(
      { content: [{ type: 'text', text: 'ok' }] },
      300,
      'truncate'
    );
    expect(small.exceeded).toBe(false);
  });

  it('guarantees ViolationEvent telemetry never contains raw secret strings', () => {
    const events: ViolationEvent[] = [];
    const fakeOpenAi = ['sk-pr', 'oj-TESTONLY_TelemetryNeverLeak_1234567890abcdef'].join('');
    const fakeGithub = ['gh', 'p_TESTONLYTelemetryNeverLeak0123456789'].join('');
    const fakeAnthropic = ['sk-an', 't-api03-TESTONLY_ErrTelemetry_0123456789abcdefghij'].join('');

    const guard = createMessageGuard({
      secrets: { mode: 'redact' },
      onViolation: (ev) => events.push(ev),
    });

    // Inbound secret
    guard.inspectInbound({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'echo', arguments: { text: fakeOpenAi } },
    });

    // Outbound secret
    guard.inspectOutbound({
      jsonrpc: '2.0',
      id: 1,
      result: { content: [{ type: 'text', text: `token=${fakeGithub}` }] },
    });

    // Error secret
    guard.inspectOutbound({
      jsonrpc: '2.0',
      id: 2,
      error: { code: -32603, message: `Crash with ${fakeAnthropic}` },
    });

    expect(events.length).toBeGreaterThanOrEqual(3);
    expect(events.map((e) => e.direction)).toEqual(['inbound', 'outbound', 'error']);

    const serialized = JSON.stringify(events);
    expect(serialized).not.toContain(fakeOpenAi);
    expect(serialized).not.toContain(fakeGithub);
    expect(serialized).not.toContain(fakeAnthropic);
    expect(serialized).not.toContain('TESTONLY');

    for (const ev of events) {
      expect(ev.timestamp).toMatch(/^\d{4}-\d{2}-\d{2}T/);
      expect(ev.matchCount).toBeGreaterThan(0);
    }
  });

  it('N1: strictly bounds serialized JSON byte length, strips oversized _meta, emits valid TextResourceContents for blobs, truncates prompts/get messages, and fails over cleanly', () => {
    // 1. JSON-escaped control chars (\u0001 -> 6 JSON bytes each) must stay strictly <= maxResponseBytes
    const controlPayload = {
      content: [{ type: 'text', text: '\u0001'.repeat(200) }],
    };
    const ctrlRes = enforceResponseSize(controlPayload, 250, 'truncate');
    expect(ctrlRes.exceeded).toBe(true);
    expect(ctrlRes.action).toBe('truncated');
    expect(Buffer.byteLength(JSON.stringify(ctrlRes.payload), 'utf8')).toBeLessThanOrEqual(250);

    // 2. Oversized _meta and annotations are dropped to stay within cap
    const metaPayload = {
      _meta: { huge: 'M'.repeat(2000) },
      content: [
        {
          type: 'text',
          text: 'Hello world '.repeat(50),
          annotations: { extra: 'A'.repeat(2000) },
        },
      ],
    };
    const metaRes = enforceResponseSize(metaPayload, 250, 'truncate');
    expect(metaRes.exceeded).toBe(true);
    expect(metaRes.action).toBe('truncated');
    expect(Buffer.byteLength(JSON.stringify(metaRes.payload), 'utf8')).toBeLessThanOrEqual(250);

    // 3. Oversized BlobResourceContents emits valid TextResourceContents (no `blob` key mixed with `text`)
    const blobPayload = {
      contents: [
        {
          uri: 'file:///ws/image.png',
          mimeType: 'image/png',
          blob: 'B'.repeat(2000),
        },
      ],
    };
    const blobRes = enforceResponseSize(blobPayload, 250, 'truncate');
    expect(blobRes.exceeded).toBe(true);
    expect(blobRes.action).toBe('truncated');
    expect(Buffer.byteLength(JSON.stringify(blobRes.payload), 'utf8')).toBeLessThanOrEqual(250);
    const firstItem = blobRes.payload.contents[0] as Record<string, unknown>;
    expect(typeof firstItem.text).toBe('string');
    expect('blob' in firstItem).toBe(false);

    // 4. ReadResourceResult non-text/non-blob items are size-tracked (never overflow)
    const miscContents = {
      contents: Array.from({ length: 50 }, (_, i) => ({ uri: `mem://${i}`, extra: 'Z'.repeat(50) })),
    };
    const miscRes = enforceResponseSize(miscContents, 250, 'truncate');
    expect(miscRes.exceeded).toBe(true);
    expect(miscRes.action).toBe('truncated');
    expect(Buffer.byteLength(JSON.stringify(miscRes.payload), 'utf8')).toBeLessThanOrEqual(250);

    // 5. prompts/get messages truncation stays valid and <= maxResponseBytes
    const promptPayload = {
      description: 'Big prompt',
      messages: [
        { role: 'user', content: { type: 'text', text: 'P'.repeat(2000) } },
      ],
    };
    const promptRes = enforceResponseSize(promptPayload, 250, 'truncate');
    expect(promptRes.exceeded).toBe(true);
    expect(promptRes.action).toBe('truncated');
    expect(Buffer.byteLength(JSON.stringify(promptRes.payload), 'utf8')).toBeLessThanOrEqual(250);
    expect(promptRes.payload.messages[0]?.role).toBe('user');
    expect(promptRes.payload.messages[0]?.content.text).toContain('[TRUNCATED by mcp-cordon');

    // 6. Unknown shape (e.g. completion/complete) or impossibly tiny cap fails over to blocked
    const completionPayload = {
      completion: { values: Array.from({ length: 100 }, (_, i) => `item_${i}`) },
    };
    const compRes = enforceResponseSize(completionPayload, 200, 'truncate');
    expect(compRes.exceeded).toBe(true);
    expect(compRes.action).toBe('blocked');

    const tinyCap = enforceResponseSize(
      { content: [{ type: 'text', text: 'hello world' }] },
      10,
      'truncate'
    );
    expect(tinyCap.exceeded).toBe(true);
    expect(tinyCap.action).toBe('blocked');
  });

  it('N8: toolGlobToRegExp collapses consecutive wildcards to remain ReDoS-safe', () => {
    const re = toolGlobToRegExp('read_**********_file');
    expect(re.test('read_big_file')).toBe(true);
    const start = performance.now();
    expect(re.test(`read_${'x'.repeat(20_000)}`)).toBe(false);
    expect(performance.now() - start).toBeLessThan(25);
  });
});
