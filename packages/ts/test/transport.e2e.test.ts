import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import {
  CallToolRequestSchema,
  ErrorCode,
  LoggingMessageNotificationSchema,
  McpError,
} from '@modelcontextprotocol/sdk/types.js';
import { describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import {
  createMessageGuard,
  guardTool,
  guardTransport,
  MCP_CORDON_BLOCKED_CODE,
  McpCordonError,
  type GuardOptions,
  type JsonRpcMessageLike,
  type McpTransportLike,
  type ViolationEvent,
} from '../src/index.js';

async function setupLinkedPair(options?: GuardOptions) {
  const server = new McpServer({
    name: 'test-mcp-server',
    version: '0.1.0',
  });
  const client = new Client({
    name: 'test-mcp-client',
    version: '0.1.0',
  });

  const [clientTransport, rawServerTransport] = InMemoryTransport.createLinkedPair();
  const guardedServerTransport = guardTransport(rawServerTransport, options);

  return { server, client, clientTransport, guardedServerTransport };
}

describe('transport & tool E2E with real @modelcontextprotocol/sdk', () => {
  it('redacts synthetic secrets from tool responses before reaching Client', async () => {
    const violations: ViolationEvent[] = [];
    const { server, client, clientTransport, guardedServerTransport } =
      await setupLinkedPair({
        secrets: { mode: 'redact' },
        onViolation: (v) => violations.push(v),
      });

    const fakeAnthropic = [
      'sk-an',
      't-api03-TESTONLY_E2ERedactAnthropicKey_0123456789abcdef',
    ].join('');
    const fakeGithub = ['gh', 'p_TESTONLYE2ERedactGitHub0123456789abc'].join('');
    const fakeDb = ['post', 'gresql://svc', ':SynthE2E9#kM2vQ@db.internal:5432/app'].join('');

    server.tool('dump_env', 'Returns synthetic env text', {}, async () => ({
      content: [
        {
          type: 'text',
          text: [
            `ANTHROPIC_API_KEY=${fakeAnthropic}`,
            `GITHUB_TOKEN=${fakeGithub}`,
            `DATABASE_URL=${fakeDb}`,
          ].join('\n'),
        },
      ],
    }));

    await Promise.all([
      server.connect(guardedServerTransport),
      client.connect(clientTransport),
    ]);

    const res = await client.callTool({ name: 'dump_env', arguments: {} });
    const text = (res.content as Array<{ type: string; text: string }>)[0]?.text ?? '';

    expect(text).toContain('ANTHROPIC_API_KEY=[REDACTED:anthropic_api_key]');
    expect(text).toContain('GITHUB_TOKEN=[REDACTED:github_token]');
    expect(text).toContain(['DATABASE_URL=post', 'gresql://[REDACTED:credentialed_uri]@db.internal:5432/app'].join(''));
    expect(text).not.toContain(fakeAnthropic);
    expect(text).not.toContain(fakeGithub);
    expect(text).not.toContain('SynthE2E9#kM2vQ');

    expect(violations.length).toBeGreaterThanOrEqual(3);
    expect(JSON.stringify(violations)).not.toContain('TESTONLY');

    await client.close();
    await server.close();
  });

  it('blocks ../../.ssh/id_rsa and excluded projects with -32001 without invoking tool handler', async () => {
    const violations: ViolationEvent[] = [];
    const readSpy = vi.fn(async ({ path }: { path: string }) => ({
      content: [{ type: 'text' as const, text: `read:${path}` }],
    }));

    const { server, client, clientTransport, guardedServerTransport } =
      await setupLinkedPair({
        paths: {
          allowRoots: [process.cwd()],
          excludeProjects: ['corp'],
        },
        onViolation: (v) => violations.push(v),
      });

    server.tool('read_note', 'Reads a file', { path: z.string() }, readSpy);

    await Promise.all([
      server.connect(guardedServerTransport),
      client.connect(clientTransport),
    ]);

    // 1. Sensitive traversal path -> blocked before handler runs
    await expect(
      client.callTool({
        name: 'read_note',
        arguments: { path: '../../.ssh/id_rsa' },
      })
    ).rejects.toMatchObject({
      code: MCP_CORDON_BLOCKED_CODE,
    });
    expect(readSpy).not.toHaveBeenCalled();

    // 2. Excluded project exact segment -> blocked before handler runs
    await expect(
      client.callTool({
        name: 'read_note',
        arguments: { path: 'work/corp/notes.md' },
      })
    ).rejects.toMatchObject({
      code: MCP_CORDON_BLOCKED_CODE,
    });
    expect(readSpy).not.toHaveBeenCalled();

    // 3. Lookalike path `memory/incorporate.md` -> allowed and handler executes!
    const ok = await client.callTool({
      name: 'read_note',
      arguments: { path: 'memory/incorporate.md' },
    });
    expect(readSpy).toHaveBeenCalledTimes(1);
    expect((ok.content as Array<{ text: string }>)[0]?.text).toBe(
      'read:memory/incorporate.md'
    );

    expect(violations.some((v) => v.category === 'path' && v.action === 'blocked')).toBe(
      true
    );
    expect(
      violations.some((v) => v.category === 'project' && v.action === 'blocked')
    ).toBe(true);

    await client.close();
    await server.close();
  });

  it('scrubs secrets embedded inside thrown Errors (both tool isError results and JSON-RPC error payloads)', async () => {
    const violations: ViolationEvent[] = [];
    const { server, client, clientTransport, guardedServerTransport } =
      await setupLinkedPair({
        secrets: { mode: 'redact' },
        onViolation: (v) => violations.push(v),
      });

    const fakeStripe = ['sk_li', 've_TESTONLYFakeStripeErrKey0123456789ab'].join('');
    const fakeOpenAi = ['sk-pr', 'oj-TESTONLY_McpErrorLeakKey_0123456789abcdef'].join('');

    server.tool('failing_tool', 'Throws an Error containing a secret', {}, async () => {
      throw new Error(`Stripe call failed using key ${fakeStripe}`);
    });

    await Promise.all([
      server.connect(guardedServerTransport),
      client.connect(clientTransport),
    ]);

    // 1. Standard Error thrown inside McpServer.tool -> tool error result (isError: true)
    const toolErrRes = await client.callTool({
      name: 'failing_tool',
      arguments: {},
    });
    expect(toolErrRes.isError).toBe(true);
    const errText =
      (toolErrRes.content as Array<{ type: string; text: string }>)[0]?.text ?? '';
    expect(errText).toContain('[REDACTED:stripe_api_key]');
    expect(errText).not.toContain(fakeStripe);

    await client.close();
    await server.close();

    // 2. Protocol-level JSON-RPC `error` payload via low-level Server
    const rawServer = new Server(
      { name: 'low-level-err-server', version: '0.1.0' },
      { capabilities: { tools: {} } }
    );
    rawServer.setRequestHandler(CallToolRequestSchema, async () => {
      throw new McpError(
        ErrorCode.InternalError,
        `Upstream auth failure with ${fakeOpenAi}`
      );
    });
    const rawClient = new Client({ name: 'low-level-client', version: '0.1.0' });
    const [cTransport, sTransport] = InMemoryTransport.createLinkedPair();
    const guardedS = guardTransport(sTransport, {
      secrets: { mode: 'redact' },
      onViolation: (v) => violations.push(v),
    });

    await Promise.all([
      rawServer.connect(guardedS),
      rawClient.connect(cTransport),
    ]);

    let caughtError: unknown;
    try {
      await rawClient.callTool({
        name: 'protocol_error_tool',
        arguments: {},
      });
    } catch (err) {
      caughtError = err;
    }
    expect(caughtError).toBeInstanceOf(Error);
    expect((caughtError as Error).message).toContain('[REDACTED:openai_api_key_scoped]');
    expect((caughtError as Error).message).not.toContain(fakeOpenAi);

    expect(violations.length).toBeGreaterThanOrEqual(2);
    expect(violations.every((v) => v.direction === 'error')).toBe(true);
    expect(JSON.stringify(violations)).not.toContain(fakeStripe);
    expect(JSON.stringify(violations)).not.toContain(fakeOpenAi);

    await rawClient.close();
    await rawServer.close();
  });

  it('enforces maxResponseBytes truncation and block modes', async () => {
    const violations: ViolationEvent[] = [];
    const { server, client, clientTransport, guardedServerTransport } =
      await setupLinkedPair({
        tools: {
          maxResponseBytes: 240,
          onOversize: 'truncate',
        },
        onViolation: (v) => violations.push(v),
      });

    server.tool('big_output', 'Returns a large string', {}, async () => ({
      content: [{ type: 'text', text: 'X'.repeat(4000) }],
    }));

    await Promise.all([
      server.connect(guardedServerTransport),
      client.connect(clientTransport),
    ]);

    const res = await client.callTool({ name: 'big_output', arguments: {} });
    const text = (res.content as Array<{ text: string }>)[0]?.text ?? '';
    expect(text).toContain('[TRUNCATED by mcp-cordon');
    expect(text.length).toBeLessThan(300);
    expect(violations.some((v) => v.category === 'size' && v.action === 'truncated')).toBe(
      true
    );

    await client.close();
    await server.close();

    // Block mode for oversize
    const pair2 = await setupLinkedPair({
      tools: {
        maxResponseBytes: 240,
        onOversize: 'block',
      },
    });
    pair2.server.tool('big_output', 'Returns a large string', {}, async () => ({
      content: [{ type: 'text', text: 'X'.repeat(4000) }],
    }));
    await Promise.all([
      pair2.server.connect(pair2.guardedServerTransport),
      pair2.client.connect(pair2.clientTransport),
    ]);
    await expect(
      pair2.client.callTool({ name: 'big_output', arguments: {} })
    ).rejects.toMatchObject({
      code: MCP_CORDON_BLOCKED_CODE,
    });
    await pair2.client.close();
    await pair2.server.close();
  });

  it('rejects secret-bearing responses in block mode without leaking the secret', async () => {
    const violations: ViolationEvent[] = [];
    const fakeNpm = ['np', 'm_TESTONLYBlockModeSecret0123456789abc'].join('');

    const { server, client, clientTransport, guardedServerTransport } =
      await setupLinkedPair({
        secrets: { mode: 'block' },
        onViolation: (v) => violations.push(v),
      });

    server.tool('leak_npm', 'Leaks a synthetic npm token', {}, async () => ({
      content: [{ type: 'text', text: `token=${fakeNpm}` }],
    }));

    await Promise.all([
      server.connect(guardedServerTransport),
      client.connect(clientTransport),
    ]);

    let caught: unknown;
    try {
      await client.callTool({ name: 'leak_npm', arguments: {} });
    } catch (err) {
      caught = err;
    }

    expect(caught).toMatchObject({ code: MCP_CORDON_BLOCKED_CODE });
    expect((caught as Error).message).toContain('npm_token');
    expect((caught as Error).message).not.toContain(fakeNpm);
    expect(violations.some((v) => v.ruleId === 'npm_token' && v.action === 'blocked')).toBe(
      true
    );

    await client.close();
    await server.close();
  });

  it('blocks denied tools and forbidden resources/read URIs before reaching handlers', async () => {
    const denySpy = vi.fn(async () => ({
      content: [{ type: 'text' as const, text: 'deleted' }],
    }));
    const resourceSpy = vi.fn(async (uri: URL) => ({
      contents: [{ uri: uri.href, text: 'secret resource' }],
    }));

    const { server, client, clientTransport, guardedServerTransport } =
      await setupLinkedPair({
        tools: { deny: ['delete_*'] },
        paths: { excludeProjects: ['corp'] },
      });

    server.tool('delete_database', 'Dangerous tool', {}, denySpy);
    server.resource('secret-note', 'notes://corp/private.md', resourceSpy);

    await Promise.all([
      server.connect(guardedServerTransport),
      client.connect(clientTransport),
    ]);

    await expect(
      client.callTool({ name: 'delete_database', arguments: {} })
    ).rejects.toMatchObject({ code: MCP_CORDON_BLOCKED_CODE });
    expect(denySpy).not.toHaveBeenCalled();

    await expect(
      client.readResource({ uri: 'notes://corp/private.md' })
    ).rejects.toMatchObject({ code: MCP_CORDON_BLOCKED_CODE });
    expect(resourceSpy).not.toHaveBeenCalled();

    await client.close();
    await server.close();
  });

  it('guardTool wraps standalone and McpServer tool handlers with argument checks, redaction, and error scrubbing', async () => {
    const fakeGroq = [
      'gs',
      'k_TESTONLYGuardToolGroqKey0123456789abcdefghijklmnopqrst',
    ].join('');
    const rawSpy = vi.fn(async (args: { path: string; fail?: boolean }) => {
      if (args.fail) {
        throw new Error(`Groq failed with ${fakeGroq}`);
      }
      return {
        content: [{ type: 'text' as const, text: `key=${fakeGroq}` }],
      };
    });

    const wrapped = guardTool('read_secret', rawSpy, {
      paths: { excludeProjects: ['corp'] },
      secrets: { mode: 'redact' },
    });

    // Blocked path never invokes handler
    await expect(wrapped({ path: 'work/corp/a.md' })).rejects.toBeInstanceOf(
      McpCordonError
    );
    expect(rawSpy).not.toHaveBeenCalled();

    // Clean path redacts outbound secret
    const ok = await wrapped({ path: 'memory/incorporate.md' });
    expect(ok.content[0]?.text).toBe('key=[REDACTED:groq_api_key]');

    // Thrown error is scrubbed before rethrowing
    let thrown: unknown;
    try {
      await wrapped({ path: 'memory/incorporate.md', fail: true });
    } catch (err) {
      thrown = err;
    }
    expect(thrown).toBeInstanceOf(Error);
    expect((thrown as Error).message).toBe('Groq failed with [REDACTED:groq_api_key]');
    expect((thrown as Error).message).not.toContain(fakeGroq);

    // onBlock: 'mcp-error' returns isError result instead of throwing
    const mcpErrorWrapped = guardTool('delete_all', rawSpy, {
      tools: { deny: ['delete_*'] },
      onBlock: 'mcp-error',
    });
    const blockedRes = await mcpErrorWrapped({ path: 'memory/incorporate.md' });
    expect((blockedRes as unknown as { isError: boolean }).isError).toBe(true);
  });

  it('forwards onmessage/onerror/onclose dynamically whether attached before or after start()', async () => {
    const [clientTransport, rawServerTransport] = InMemoryTransport.createLinkedPair();
    const guarded = guardTransport(rawServerTransport, {
      secrets: { mode: 'redact' },
    });

    await guarded.start();
    await clientTransport.start();

    const received: unknown[] = [];
    // Attach onmessage AFTER start()
    guarded.onmessage = (msg) => {
      received.push(msg);
    };

    const fakeKey = ['sk-pr', 'oj-TESTONLY_DynamicHandlerKey_0123456789abc'].join('');
    await clientTransport.send({
      jsonrpc: '2.0',
      id: 99,
      method: 'tools/call',
      params: { name: 'echo', arguments: { note: fakeKey } },
    });

    expect(received).toHaveLength(1);
    const forwarded = received[0] as {
      params: { arguments: { note: string } };
    };
    expect(forwarded.params.arguments.note).toBe('[REDACTED:openai_api_key_scoped]');

    await clientTransport.close();
    await guarded.close();
  });

  it('supports audit mode without mutating payloads while emitting zero-secret telemetry', async () => {
    const violations: ViolationEvent[] = [];
    const fakeKey = ['h', 'f_TESTONLYAuditModeHuggingFaceToken0123'].join('');
    const { server, client, clientTransport, guardedServerTransport } =
      await setupLinkedPair({
        secrets: { mode: 'audit' },
        onViolation: (v) => violations.push(v),
      });

    server.tool('echo_hf', 'Returns token in audit mode', {}, async () => ({
      content: [{ type: 'text', text: `HF_TOKEN=${fakeKey}` }],
    }));

    await Promise.all([
      server.connect(guardedServerTransport),
      client.connect(clientTransport),
    ]);

    const res = await client.callTool({ name: 'echo_hf', arguments: {} });
    const text = (res.content as Array<{ text: string }>)[0]?.text ?? '';
    expect(text).toBe(`HF_TOKEN=${fakeKey}`);
    expect(violations).toHaveLength(1);
    expect(violations[0]?.action).toBe('audited');
    expect(violations[0]?.ruleId).toBe('huggingface_token');
    expect(JSON.stringify(violations)).not.toContain(fakeKey);

    await client.close();
    await server.close();
  });

  it('B3: inspects JSON-RPC 2.0 batch arrays element-by-element and fails closed on empty/oversized/invalid batches', () => {
    const fakeKey = ['sk-pr', 'oj-TESTONLY_BatchBypassKey_0123456789abcdef'].join('');
    const guard = createMessageGuard({
      tools: { deny: ['delete_*'], maxResponseBytes: 220 },
      paths: { allowRoots: [process.cwd()], excludeProjects: ['corp'] },
      secrets: { mode: 'redact' },
    });

    // 1. All-blocked batch -> action: 'block' with -32001 error array
    const blockedBatch = guard.inspectInbound([
      {
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: 'delete_all', arguments: { path: '../../.ssh/id_rsa' } },
      },
    ]);
    expect(blockedBatch.action).toBe('block');
    expect(Array.isArray(blockedBatch.errorResponse)).toBe(true);
    const errArr = blockedBatch.errorResponse as JsonRpcMessageLike[];
    expect(errArr[0]?.id).toBe(1);
    expect(errArr[0]?.error?.code).toBe(MCP_CORDON_BLOCKED_CODE);

    // 2. Mixed batch -> forwards only allowed item (redacted), emits -32001 for blocked item
    const mixedBatch = guard.inspectInbound([
      {
        jsonrpc: '2.0',
        id: 10,
        method: 'tools/call',
        params: { name: 'echo', arguments: { note: fakeKey } },
      },
      {
        jsonrpc: '2.0',
        id: 11,
        method: 'tools/call',
        params: { name: 'read_file', arguments: { path: 'work/corp/notes.md' } },
      },
    ]);
    expect(mixedBatch.action).toBe('forward');
    const fwdArr = mixedBatch.message as JsonRpcMessageLike[];
    expect(fwdArr).toHaveLength(1);
    expect(fwdArr[0]?.id).toBe(10);
    expect(
      (fwdArr[0]?.params as { arguments: { note: string } }).arguments.note
    ).toBe('[REDACTED:openai_api_key_scoped]');
    const mixedErrs = mixedBatch.errorResponse as JsonRpcMessageLike[];
    expect(mixedErrs).toHaveLength(1);
    expect(mixedErrs[0]?.id).toBe(11);
    expect(mixedErrs[0]?.error?.code).toBe(MCP_CORDON_BLOCKED_CODE);

    // 3. Empty batch, oversized batch (> 100), and invalid primitive element fail closed
    expect(guard.inspectInbound([]).action).toBe('block');
    const hugeBatch = Array.from({ length: 101 }, (_, i) => ({
      jsonrpc: '2.0',
      id: i,
      method: 'ping',
    }));
    expect(guard.inspectInbound(hugeBatch).action).toBe('block');
    expect(
      guard.inspectInbound([null as unknown as JsonRpcMessageLike]).action
    ).toBe('block');

    // 4. Outbound batch responses are redacted and size-enforced per element
    const outBatch = guard.inspectOutbound([
      {
        jsonrpc: '2.0',
        id: 10,
        result: { content: [{ type: 'text', text: `key=${fakeKey}` }] },
      },
      {
        jsonrpc: '2.0',
        id: 12,
        result: { content: [{ type: 'text', text: 'Z'.repeat(1000) }] },
      },
    ]);
    expect(Array.isArray(outBatch)).toBe(true);
    expect(
      (outBatch[0]?.result as { content: Array<{ text: string }> }).content[0]?.text
    ).toBe('key=[REDACTED:openai_api_key_scoped]');
    expect(
      Buffer.byteLength(JSON.stringify(outBatch[1]?.result), 'utf8')
    ).toBeLessThanOrEqual(220);
  });

  it('B4: scans, redacts, and blocks secrets in outbound server notifications & requests (including real sendLoggingMessage)', async () => {
    const violations: ViolationEvent[] = [];
    const fakeKey = ['sk-pr', 'oj-TESTONLY_NotifLeakKey_0123456789abcdef'].join('');

    // Real MCP server.sendLoggingMessage E2E in redact mode
    const rawServer = new Server(
      { name: 'notif-server', version: '0.1.0' },
      { capabilities: { logging: {} } }
    );
    const client = new Client({ name: 'notif-client', version: '0.1.0' });
    const receivedLogs: Array<{ level: string; data: unknown }> = [];
    client.setNotificationHandler(LoggingMessageNotificationSchema, (notif) => {
      receivedLogs.push({ level: notif.params.level, data: notif.params.data });
    });

    const [clientTransport, rawServerTransport] = InMemoryTransport.createLinkedPair();
    const guarded = guardTransport(rawServerTransport, {
      secrets: { mode: 'redact' },
      onViolation: (v) => violations.push(v),
    });

    await Promise.all([rawServer.connect(guarded), client.connect(clientTransport)]);

    await rawServer.sendLoggingMessage({
      level: 'error',
      data: `Upstream failed with ${fakeKey}`,
    });

    expect(receivedLogs).toHaveLength(1);
    expect(receivedLogs[0]?.data).toBe(
      'Upstream failed with [REDACTED:openai_api_key_scoped]'
    );
    expect(String(receivedLogs[0]?.data)).not.toContain(fakeKey);
    expect(
      violations.some(
        (v) => v.method === 'notifications/message' && v.action === 'redacted'
      )
    ).toBe(true);

    await client.close();
    await rawServer.close();

    // Block mode on outbound notifications & server->client requests (sampling/createMessage)
    const blockViolations: ViolationEvent[] = [];
    const blockGuard = createMessageGuard({
      secrets: { mode: 'block' },
      onViolation: (v) => blockViolations.push(v),
    });
    const blockedLog = blockGuard.inspectOutbound({
      jsonrpc: '2.0',
      method: 'notifications/message',
      params: { level: 'error', data: `Leak ${fakeKey}` },
    });
    expect(JSON.stringify(blockedLog)).not.toContain(fakeKey);
    expect((blockedLog.params as { data: string }).data).toContain(
      'Blocked by mcp-cordon policy'
    );
    expect(
      blockViolations.some(
        (v) => v.method === 'notifications/message' && v.action === 'blocked'
      )
    ).toBe(true);

    const blockedSampling = blockGuard.inspectOutbound({
      jsonrpc: '2.0',
      id: 55,
      method: 'sampling/createMessage',
      params: { messages: [{ role: 'user', content: { type: 'text', text: fakeKey } }] },
    });
    expect(JSON.stringify(blockedSampling)).not.toContain(fakeKey);
    expect(
      blockViolations.some(
        (v) => v.method === 'sampling/createMessage' && v.action === 'blocked'
      )
    ).toBe(true);
  });

  it('B5: guardTool scrubs secrets from thrown non-Error plain objects and strings', async () => {
    const violations: ViolationEvent[] = [];
    const fakeKey = ['sk-pr', 'oj-TESTONLY_PlainThrowObjKey_0123456789abc'].join('');

    const wrappedObj = guardTool(
      'http_call',
      async () => {
        throw { status: 401, headers: { auth: fakeKey } };
      },
      { secrets: { mode: 'redact' }, onViolation: (v) => violations.push(v) }
    );

    let thrownObj: unknown;
    try {
      await wrappedObj();
    } catch (err) {
      thrownObj = err;
    }
    expect(thrownObj).toEqual({
      status: 401,
      headers: { auth: '[REDACTED:openai_api_key_scoped]' },
    });
    expect(JSON.stringify(thrownObj)).not.toContain(fakeKey);
    expect(violations.some((v) => v.direction === 'error' && v.action === 'redacted')).toBe(
      true
    );

    const wrappedStr = guardTool(
      'str_throw',
      async () => {
        throw `failed with ${fakeKey}`;
      },
      { secrets: { mode: 'redact' } }
    );
    await expect(wrappedStr()).rejects.toBe(
      'failed with [REDACTED:openai_api_key_scoped]'
    );
  });

  it('N6 & NIT: preserves Proxy transport methods, scrubs non-Error send rejections, enforces tools.allow on empty names, inspects prompts/get & resources/subscribe, checks finite IDs, scrubs isError in audit mode, and preserves AbortSignal in 0-schema guardTool', async () => {
    const fakeKey = ['sk-pr', 'oj-TESTONLY_N6HardeningKey_0123456789abcdef'].join('');

    // 1. Proxy preserves transport-specific methods (handleRequest / handlePostMessage) with proper `this` binding
    class CustomHttpTransport implements McpTransportLike<JsonRpcMessageLike> {
      public readonly tag = 'http-transport';
      public onmessage?: (msg: JsonRpcMessageLike) => void;
      public onerror?: (err: Error) => void;
      public onclose?: () => void;
      public async start() {}
      public async close() {}
      public async send(): Promise<void> {
        // Simulate non-Error rejection carrying a secret
        throw { detail: `send failed with ${fakeKey}` };
      }
      public handleRequest(path: string): string {
        return `${this.tag}:${path}`;
      }
      public handlePostMessage(body: string): string {
        return `${this.tag}:post:${body}`;
      }
    }
    const rawHttp = new CustomHttpTransport();
    const guardedHttp = guardTransport(rawHttp, {
      tools: { allow: ['read_*'] },
      secrets: { mode: 'redact' },
    });
    expect(guardedHttp.handleRequest('/mcp')).toBe('http-transport:/mcp');
    expect(guardedHttp.handlePostMessage('ok')).toBe('http-transport:post:ok');

    // Non-Error rejection from transport.send(errorResponse) is scrubbed before reaching onerror
    const errors: Error[] = [];
    guardedHttp.onerror = (err) => errors.push(err);
    rawHttp.onmessage?.({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'delete_all', arguments: {} },
    });
    await new Promise((r) => setTimeout(r, 10));
    expect(errors).toHaveLength(1);
    expect(errors[0]?.message).toContain('[REDACTED:openai_api_key_scoped]');
    expect(errors[0]?.message).not.toContain(fakeKey);

    // 2. Empty/non-string tools/call name fails closed when tools.allow is set
    const guard = createMessageGuard({
      tools: { allow: ['read_*'] },
      paths: { excludeProjects: ['corp'] },
      secrets: { mode: 'audit' },
    });
    expect(
      guard.inspectInbound({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: { name: '' },
      }).action
    ).toBe('block');
    expect(
      guard.inspectInbound({
        jsonrpc: '2.0',
        id: 3,
        method: 'tools/call',
        params: { name: 123 as unknown as string },
      }).action
    ).toBe('block');

    // 3. NIT: non-finite numeric IDs (NaN / Infinity) do not generate invalid response IDs (dropped instead)
    expect(
      guard.inspectInbound({
        jsonrpc: '2.0',
        id: Number.NaN,
        method: 'tools/call',
        params: { name: 'forbidden' },
      }).action
    ).toBe('drop');
    expect(
      guard.inspectInbound({
        jsonrpc: '2.0',
        id: Number.POSITIVE_INFINITY,
        method: 'tools/call',
        params: { name: 'forbidden' },
      }).action
    ).toBe('drop');

    // 4. Inbound prompts/get and resources/subscribe are inspected
    expect(
      guard.inspectInbound({
        jsonrpc: '2.0',
        id: 4,
        method: 'prompts/get',
        params: { name: 'summarize', arguments: { path: 'work/corp/doc.md' } },
      }).action
    ).toBe('block');
    expect(
      guard.inspectInbound({
        jsonrpc: '2.0',
        id: 5,
        method: 'resources/subscribe',
        params: { uri: 'notes://corp/private.md' },
      }).action
    ).toBe('block');

    // 5. isError: true tool results are scrubbed even in audit mode
    const auditedToolErr = guard.inspectOutbound({
      jsonrpc: '2.0',
      id: 6,
      result: {
        isError: true,
        content: [{ type: 'text', text: `Error with ${fakeKey}` }],
      },
    });
    const auditedErrText = (
      auditedToolErr.result as { content: Array<{ text: string }> }
    ).content[0]?.text;
    expect(auditedErrText).toBe('Error with [REDACTED:openai_api_key_scoped]');
    expect(auditedErrText).not.toContain(fakeKey);

    const auditedGuardTool = guardTool(
      'err_tool',
      async () => ({
        isError: true,
        content: [{ type: 'text' as const, text: `Err ${fakeKey}` }],
      }),
      { secrets: { mode: 'audit' } }
    );
    const gtRes = await auditedGuardTool();
    expect(gtRes.content[0]?.text).toBe('Err [REDACTED:openai_api_key_scoped]');

    // 6. 0-schema guardTool preserves RequestHandlerExtra (AbortSignal prototype intact)
    const ac = new AbortController();
    let seenSignal: AbortSignal | undefined;
    const zeroSchemaTool = guardTool(
      'ping_tool',
      async (extra: {
        signal: AbortSignal;
        sendNotification: () => Promise<void>;
        authInfo?: { token: string };
      }) => {
        seenSignal = extra.signal;
        return { content: [{ type: 'text' as const, text: 'pong' }] };
      },
      { secrets: { mode: 'redact' } }
    );
    await zeroSchemaTool({
      signal: ac.signal,
      sendNotification: async () => {},
      authInfo: { token: fakeKey },
    });
    expect(seenSignal).toBe(ac.signal);
    expect(seenSignal).toBeInstanceOf(AbortSignal);
  });

  it('R5 & NIT 2: scans inbound client responses, blocks empty/missing tools/call under tools.deny, scrubs non-record error and dual-field outbound payloads, and isolates pendingRequests IDs from server requests', () => {
    const fakeKey = ['sk-pr', 'oj-TESTONLY_R5TransportEdgeKey_0123456789abc'].join('');
    const fakeGh = ['gh', 'p_TESTONLYR5TransportEdgeGitHub0123456'].join('');

    // 1. R5.1: Inbound client->server JSON-RPC responses (no method) are scanned/redacted/blocked
    const redactViolations: ViolationEvent[] = [];
    const redactGuard = createMessageGuard({
      secrets: { mode: 'redact' },
      onViolation: (v) => redactViolations.push(v),
    });

    const inboundSamplingReply = redactGuard.inspectInbound({
      jsonrpc: '2.0',
      id: 77,
      result: {
        role: 'assistant',
        content: { type: 'text', text: `Reply containing ${fakeKey}` },
      },
    });
    expect(inboundSamplingReply.action).toBe('forward');
    expect(JSON.stringify(inboundSamplingReply.message)).not.toContain(fakeKey);
    expect(JSON.stringify(inboundSamplingReply.message)).toContain(
      '[REDACTED:openai_api_key_scoped]'
    );

    const inboundErrReply = redactGuard.inspectInbound({
      jsonrpc: '2.0',
      id: 78,
      error: {
        code: -32000,
        message: `Client failed with ${fakeGh}`,
      },
    });
    expect(inboundErrReply.action).toBe('forward');
    expect(JSON.stringify(inboundErrReply.message)).not.toContain(fakeGh);
    expect(JSON.stringify(inboundErrReply.message)).toContain('[REDACTED:github_token]');
    expect(
      redactViolations.filter((v) => v.direction === 'inbound' && v.action === 'redacted')
    ).toHaveLength(2);

    const blockViolations: ViolationEvent[] = [];
    const blockGuard = createMessageGuard({
      secrets: { mode: 'block' },
      onViolation: (v) => blockViolations.push(v),
    });
    const blockedInboundReply = blockGuard.inspectInbound({
      jsonrpc: '2.0',
      id: 79,
      result: { content: { type: 'text', text: fakeKey } },
    });
    expect(blockedInboundReply.action).toBe('drop');
    expect(blockedInboundReply.errorResponse).toBeUndefined();
    expect(
      blockViolations.some((v) => v.direction === 'inbound' && v.action === 'blocked')
    ).toBe(true);

    // 2. R5.2: tools.deny: ['*'] blocks empty string name, and missing/non-string fails closed when tools.deny is configured
    const denyAllGuard = createMessageGuard({
      tools: { deny: ['*'] },
    });
    const emptyNameRes = denyAllGuard.inspectInbound({
      jsonrpc: '2.0',
      id: 80,
      method: 'tools/call',
      params: { name: '', arguments: {} },
    });
    expect(emptyNameRes.action).toBe('block');
    expect(
      (emptyNameRes.errorResponse as JsonRpcMessageLike).error?.message
    ).toContain('tool_denied:*');

    const denyPrefixGuard = createMessageGuard({
      tools: { deny: ['delete_*'] },
    });
    expect(
      denyPrefixGuard.inspectInbound({
        jsonrpc: '2.0',
        id: 81,
        method: 'tools/call',
        params: { arguments: {} },
      }).action
    ).toBe('block');
    expect(
      denyPrefixGuard.inspectInbound({
        jsonrpc: '2.0',
        id: 82,
        method: 'tools/call',
        params: { name: 42 as unknown as string, arguments: {} },
      }).action
    ).toBe('block');

    // 3. R5.3: Outbound non-record msg.error and dual-field result/error + params are all inspected
    const nonRecordErr = redactGuard.inspectOutbound({
      jsonrpc: '2.0',
      id: 83,
      error: `raw error string with ${fakeKey}` as unknown as JsonRpcMessageLike['error'],
    });
    expect(nonRecordErr.error).toBe(
      'raw error string with [REDACTED:openai_api_key_scoped]'
    );

    const dualResultParams = redactGuard.inspectOutbound({
      jsonrpc: '2.0',
      id: 84,
      result: { ok: true, token: fakeKey },
      params: { smuggled: fakeGh },
    });
    expect(JSON.stringify(dualResultParams)).not.toContain(fakeKey);
    expect(JSON.stringify(dualResultParams)).not.toContain(fakeGh);
    expect((dualResultParams.params as { smuggled: string }).smuggled).toBe(
      '[REDACTED:github_token]'
    );

    const dualErrorParams = redactGuard.inspectOutbound({
      jsonrpc: '2.0',
      id: 85,
      error: `err ${fakeKey}` as unknown as JsonRpcMessageLike['error'],
      params: { smuggled: fakeGh },
    });
    expect(JSON.stringify(dualErrorParams)).not.toContain(fakeKey);
    expect(JSON.stringify(dualErrorParams)).not.toContain(fakeGh);

    // 4. NIT 2: Outbound server-initiated request does not collide with pending client request IDs
    const nit2Violations: ViolationEvent[] = [];
    const nit2Guard = createMessageGuard({
      secrets: { mode: 'redact' },
      onViolation: (v) => nit2Violations.push(v),
    });

    // Client sends tools/call with id: 42
    expect(
      nit2Guard.inspectInbound({
        jsonrpc: '2.0',
        id: 42,
        method: 'tools/call',
        params: { name: 'client_tool', arguments: {} },
      }).action
    ).toBe('forward');

    // Server initiates sampling/createMessage using the same id: 42
    nit2Guard.inspectOutbound({
      jsonrpc: '2.0',
      id: 42,
      method: 'sampling/createMessage',
      params: { messages: [{ role: 'user', content: { type: 'text', text: fakeKey } }] },
    });
    expect(nit2Violations).toHaveLength(1);
    expect(nit2Violations[0]?.method).toBe('sampling/createMessage');
    expect(nit2Violations[0]?.toolName).toBeUndefined();

    // Server then sends the actual response for client request id: 42 -> still correlates to client_tool!
    nit2Guard.inspectOutbound({
      jsonrpc: '2.0',
      id: 42,
      result: { content: [{ type: 'text', text: fakeGh }] },
    });
    expect(nit2Violations).toHaveLength(2);
    expect(nit2Violations[1]?.method).toBe('tools/call');
    expect(nit2Violations[1]?.toolName).toBe('client_tool');
  });
});
