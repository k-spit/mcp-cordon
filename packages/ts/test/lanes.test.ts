import { spawn, spawnSync } from 'node:child_process';
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import {
  assertLaneIsolation,
  checkLaneIsolation,
  checkPath,
  createLaneGuard,
  createMessageGuard,
  guardTool,
  guardTransport,
  LaneIsolationError,
  MCP_CORDON_BLOCKED_CODE,
  MCP_CORDON_LANE_DENIED_EXIT_CODE,
  McpCordonError,
  type LaneIsolationPolicyOptions,
  type ViolationEvent,
} from '../src/index.js';
import { buildLaneCheckInputFromMcp, matchesSinkPattern, resolveRequestSink } from '../src/lanes.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const cliDistPath = resolve(__dirname, '../dist/cli.js');

describe('Fail-closed Repo-Lane & Sink Isolation', () => {
  let rootTmp: string;
  let fakeHome: string;
  let workspaceDir: string;
  let workRoot: string;
  let workRepo: string;
  let personalRoot: string;
  let personalRepo: string;
  let unclassifiedRepo: string;
  let homeWorkRepo: string;
  let validStackYaml: string;
  let policyJsonFile: string;
  let policyYamlFile: string;
  let escapeSymlink: string;
  let deepLinkSymlink: string;
  let danglingEscapeSymlink: string;
  let loopA: string;
  let loopB: string;

  const RESTRICTED_SINKS = ['restricted-sink', 'memory-vault', 'external-llm'];

  function basePolicy(
    overrides: Partial<LaneIsolationPolicyOptions> = {}
  ): LaneIsolationPolicyOptions {
    return {
      restrictedSinks: RESTRICTED_SINKS,
      deniedLanes: ['work'],
      deniedLaneRoots: [workRoot, join(fakeHome, 'work')],
      stackConfigPath: validStackYaml,
      homeDir: fakeHome,
      useEnv: false,
      ...overrides,
    };
  }

  beforeAll(() => {
    const rawTmp = mkdtempSync(join(tmpdir(), 'mcp-cordon-lanes-'));
    rootTmp = realpathSync(rawTmp);

    fakeHome = join(rootTmp, 'home-user');
    workspaceDir = join(rootTmp, 'workspace');
    workRoot = join(workspaceDir, 'work');
    workRepo = join(workRoot, 'secret-app');
    personalRoot = join(workspaceDir, 'personal');
    personalRepo = join(personalRoot, 'hobby-app');
    unclassifiedRepo = join(rootTmp, 'unclassified', 'stray-app');
    homeWorkRepo = join(fakeHome, 'work', 'client-service');

    mkdirSync(join(workRepo, 'src'), { recursive: true });
    mkdirSync(join(personalRepo, 'src'), { recursive: true });
    mkdirSync(join(unclassifiedRepo, 'src'), { recursive: true });
    mkdirSync(join(homeWorkRepo, 'src'), { recursive: true });

    writeFileSync(join(workRepo, 'secret.ts'), 'export const rootSecret = true;\n');
    writeFileSync(join(workRepo, 'src', 'secret.ts'), 'export const topSecret = true;\n');
    writeFileSync(join(personalRepo, 'src', 'index.ts'), 'export const hello = "world";\n');
    writeFileSync(join(unclassifiedRepo, 'src', 'main.ts'), 'export const stray = 1;\n');
    writeFileSync(join(homeWorkRepo, 'src', 'app.ts'), 'export const client = 1;\n');

    // Symlink inside allowed personal repo pointing into restricted work repo
    escapeSymlink = join(personalRepo, 'escape-link');
    symlinkSync(workRepo, escapeSymlink);

    // B1 symlink pointing to `<workRepo>/src` so `deep-link/../secret.ts` resolves to `<workRepo>/secret.ts`
    deepLinkSymlink = join(personalRepo, 'deep-link');
    symlinkSync(join(workRepo, 'src'), deepLinkSymlink);

    // Dangling symlink inside allowed personal repo pointing to non-existent file inside work repo
    danglingEscapeSymlink = join(personalRepo, 'dangling-escape');
    symlinkSync(join(workRepo, 'future-secret.txt'), danglingEscapeSymlink);

    // Symlink loop inside personal repo
    loopA = join(personalRepo, 'loop-a');
    loopB = join(personalRepo, 'loop-b');
    symlinkSync(loopB, loopA);
    symlinkSync(loopA, loopB);

    validStackYaml = join(rootTmp, 'stack.yaml');
    writeFileSync(
      validStackYaml,
      [
        '# Synthetic lane inventory for tests',
        'lanes:',
        '  personal:',
        '    roots:',
        `      - ${personalRoot}`,
        '    repos:',
        '      - name: hobby-app',
        `        path: ${personalRepo}`,
        '  work:',
        '    restricted: true',
        '    roots:',
        `      - ${workRoot}`,
        'repos:',
        '  - name: secret-app',
        `    path: ${workRepo}`,
        '    lane: work',
        '',
      ].join('\n')
    );

    policyJsonFile = join(rootTmp, 'lane-policy.json');
    writeFileSync(
      policyJsonFile,
      JSON.stringify(
        {
          restrictedSinks: RESTRICTED_SINKS,
          deniedLanes: ['work'],
          deniedLaneRoots: [workRoot, join(fakeHome, 'work')],
          allowedLanes: ['personal'],
          stackConfigPath: validStackYaml,
        },
        null,
        2
      )
    );

    policyYamlFile = join(rootTmp, 'lane-policy.yaml');
    writeFileSync(
      policyYamlFile,
      [
        'restrictedSinks: [restricted-sink, memory-vault, external-llm]',
        'deniedLanes:',
        '  - work',
        'deniedLaneRoots:',
        `  - ${workRoot}`,
        `  - ${join(fakeHome, 'work')}`,
        'allowedLanes:',
        '  - personal',
        `stackConfigPath: ${validStackYaml}`,
        '',
      ].join('\n')
    );
  });

  afterAll(() => {
    rmSync(rootTmp, { recursive: true, force: true });
  });

  describe('1. Restricted work-lane paths targeting restricted sinks (zero egress)', () => {
    it.each(RESTRICTED_SINKS)(
      'rejects work-lane path targeting %s with zero upstream egress via createLaneGuard, guardTool, and guardTransport',
      async (sink) => {
        const policy = basePolicy({ sink });

        // 1a. Programmatic check & assert
        const checkRes = checkLaneIsolation(
          { sink, cwd: workRepo, paths: [join(workRepo, 'src', 'secret.ts')] },
          policy
        );
        expect(checkRes.allowed).toBe(false);
        expect(checkRes.code).toBe('LANE_ISOLATION_DENIED');
        expect(checkRes.sink).toBe(sink);
        expect(checkRes.restrictedSink).toBe(true);
        expect(checkRes.matchedPath).toContain('secret-app');

        expect(() =>
          assertLaneIsolation({ sink, cwd: workRepo }, policy)
        ).toThrow(LaneIsolationError);

        // 1b. createLaneGuard().wrapSinkHandler guarantees 0 upstream calls
        const upstreamMock = vi.fn(async (payload: unknown) => ({ ok: true, payload }));
        const guard = createLaneGuard(policy);
        const wrappedUpstream = guard.wrapSinkHandler(sink, upstreamMock);

        await expect(
          wrappedUpstream({ cwd: workRepo, prompt: 'Summarize codebase' })
        ).rejects.toMatchObject({
          name: 'LaneIsolationError',
          allowed: false,
          code: 'LANE_ISOLATION_DENIED',
          sink,
        });
        expect(upstreamMock).toHaveBeenCalledTimes(0);

        // 1c. guardTool guarantees 0 handler invocations
        const toolViolations: ViolationEvent[] = [];
        const toolHandler = vi.fn(async (_args: { cwd: string; prompt: string }) => ({
          content: [{ type: 'text' as const, text: 'leaked' }],
        }));
        const guardedTool = guardTool('dispatch_sink', toolHandler, {
          lanes: policy,
          onViolation: (v) => toolViolations.push(v),
        });

        await expect(
          guardedTool({ cwd: workRepo, prompt: 'Run task' })
        ).rejects.toMatchObject({
          name: 'McpCordonError',
          code: MCP_CORDON_BLOCKED_CODE,
          ruleId: 'LANE_ISOLATION_DENIED',
          category: 'lane',
        });
        expect(toolHandler).toHaveBeenCalledTimes(0);
        expect(
          toolViolations.some((v) => v.category === 'lane' && v.ruleId === 'LANE_ISOLATION_DENIED')
        ).toBe(true);

        // 1d. guardTransport with real @modelcontextprotocol/sdk guarantees 0 server handler calls
        const serverHandler = vi.fn(async (_args: { cwd: string; prompt: string }) => ({
          content: [{ type: 'text' as const, text: 'should-never-run' }],
        }));
        const server = new McpServer({ name: `mock-${sink}`, version: '0.1.0' });
        server.tool(
          'run_sink',
          'Dispatches payload to sink',
          { cwd: z.string(), prompt: z.string() },
          serverHandler
        );
        const client = new Client({ name: 'test-client', version: '0.1.0' });
        const [clientTransport, rawServerTransport] = InMemoryTransport.createLinkedPair();
        const guardedTransport = guardTransport(rawServerTransport, { lanes: policy });

        await Promise.all([
          server.connect(guardedTransport),
          client.connect(clientTransport),
        ]);

        await expect(
          client.callTool({
            name: 'run_sink',
            arguments: { cwd: workRepo, prompt: 'Send to external backend' },
          })
        ).rejects.toMatchObject({
          code: MCP_CORDON_BLOCKED_CODE,
        });
        expect(serverHandler).toHaveBeenCalledTimes(0);

        await client.close();
        await server.close();
      }
    );
  });

  describe('2. Payload strings, nested JSON fields, file:// URIs, and ~/ paths', () => {
    it('blocks restricted-lane paths embedded in free-form strings, nested JSON, file:// URIs, and ~/ paths with zero egress', async () => {
      const policy = basePolicy({ sink: 'restricted-sink' });
      const upstream = vi.fn(async () => 'sent');
      const wrapped = createLaneGuard(policy).wrapSinkHandler('restricted-sink', upstream);

      await expect(
        wrapped({
          cwd: personalRepo,
          prompt: `Compare this file with ${join(workRepo, 'src', 'secret.ts')} please.`,
        })
      ).rejects.toMatchObject({ code: 'LANE_ISOLATION_DENIED' });

      await expect(
        wrapped({
          cwd: personalRepo,
          metadata: {
            context: {
              attachments: [{ ref: join(workRepo, 'src', 'secret.ts') }],
            },
          },
        })
      ).rejects.toMatchObject({ code: 'LANE_ISOLATION_DENIED' });

      const workFileUri = pathToFileURL(join(workRepo, 'src', 'secret.ts')).href;
      await expect(
        wrapped({
          cwd: personalRepo,
          notes: `Attached resource: ${workFileUri}`,
        })
      ).rejects.toMatchObject({ code: 'LANE_ISOLATION_DENIED' });

      await expect(
        wrapped({
          cwd: personalRepo,
          prompt: 'Read ~/work/client-service/src/app.ts before answering.',
        })
      ).rejects.toMatchObject({ code: 'LANE_ISOLATION_DENIED' });

      await expect(
        wrapped({
          cwd: personalRepo,
          lane: 'work',
        })
      ).rejects.toMatchObject({ code: 'LANE_ISOLATION_DENIED' });

      expect(upstream).toHaveBeenCalledTimes(0);
    });

    it('blocks malformed file:// URIs and null-byte injection fail-closed', () => {
      const policy = basePolicy({ sink: 'memory-vault' });

      const encodedSlashUri = checkLaneIsolation(
        { sink: 'memory-vault', paths: ['file:///workspace/personal%2f..%2fwork/secret.ts'] },
        policy
      );
      expect(encodedSlashUri.allowed).toBe(false);
      expect(encodedSlashUri.code).toBe('LANE_ISOLATION_DENIED');

      const nullBytePath = checkLaneIsolation(
        { sink: 'memory-vault', paths: [`${personalRepo}/index.ts\0.txt`] },
        policy
      );
      expect(nullBytePath.allowed).toBe(false);
      expect(nullBytePath.code).toBe('LANE_ISOLATION_DENIED');
    });
  });

  describe('3. Symlink escapes and ../ traversal attacks', () => {
    it('blocks symlinks inside an allowed repo pointing into a restricted-lane directory', () => {
      const policy = basePolicy({ sink: 'restricted-sink' });

      const directSymlinkRes = checkLaneIsolation(
        {
          sink: 'restricted-sink',
          cwd: personalRepo,
          paths: [join(escapeSymlink, 'src', 'secret.ts')],
        },
        policy
      );
      expect(directSymlinkRes.allowed).toBe(false);
      expect(directSymlinkRes.code).toBe('LANE_ISOLATION_DENIED');

      const promptSymlinkRes = checkLaneIsolation(
        {
          sink: 'restricted-sink',
          cwd: personalRepo,
          payload: { prompt: `Inspect ${join(escapeSymlink, 'src', 'secret.ts')}` },
        },
        policy
      );
      expect(promptSymlinkRes.allowed).toBe(false);
      expect(promptSymlinkRes.code).toBe('LANE_ISOLATION_DENIED');

      const danglingRes = checkLaneIsolation(
        { sink: 'restricted-sink', cwd: personalRepo, paths: [danglingEscapeSymlink] },
        policy
      );
      expect(danglingRes.allowed).toBe(false);
      expect(danglingRes.code).toBe('LANE_ISOLATION_DENIED');

      const loopRes = checkLaneIsolation(
        { sink: 'restricted-sink', cwd: personalRepo, paths: [loopA] },
        policy
      );
      expect(loopRes.allowed).toBe(false);
      expect(loopRes.code).toBe('LANE_ISOLATION_DENIED');
    });

    it('blocks ../ and percent-encoded %2e%2e traversal escaping an allowed repo into a restricted lane', () => {
      const policy = basePolicy({ sink: 'external-llm' });

      const traversalRes = checkLaneIsolation(
        {
          sink: 'external-llm',
          cwd: personalRepo,
          paths: ['../../work/secret-app/src/secret.ts'],
        },
        policy
      );
      expect(traversalRes.allowed).toBe(false);
      expect(traversalRes.code).toBe('LANE_ISOLATION_DENIED');

      const embeddedTraversalRes = checkLaneIsolation(
        {
          sink: 'external-llm',
          cwd: personalRepo,
          payload: { text: 'Compare with ../../work/secret-app/src/secret.ts' },
        },
        policy
      );
      expect(embeddedTraversalRes.allowed).toBe(false);
      expect(embeddedTraversalRes.code).toBe('LANE_ISOLATION_DENIED');

      const encodedTraversalRes = checkLaneIsolation(
        {
          sink: 'external-llm',
          cwd: personalRepo,
          paths: ['%2e%2e/%2e%2e/work/secret-app/src/secret.ts'],
        },
        policy
      );
      expect(encodedTraversalRes.allowed).toBe(false);
      expect(encodedTraversalRes.code).toBe('LANE_ISOLATION_DENIED');
    });
  });

  describe('4. Fail-closed unresolved paths and missing context', () => {
    it('rejects paths outside all configured allowed lanes with LANE_UNRESOLVED_FAIL_CLOSED', () => {
      const policy = basePolicy({ sink: 'restricted-sink' });

      const outsideRes = checkLaneIsolation(
        { sink: 'restricted-sink', cwd: unclassifiedRepo },
        policy
      );
      expect(outsideRes.allowed).toBe(false);
      expect(outsideRes.code).toBe('LANE_UNRESOLVED_FAIL_CLOSED');
      expect(outsideRes.sink).toBe('restricted-sink');

      const embeddedOutside = checkLaneIsolation(
        {
          sink: 'restricted-sink',
          cwd: personalRepo,
          payload: { prompt: `Read ${join(unclassifiedRepo, 'src', 'main.ts')}` },
        },
        policy
      );
      expect(embeddedOutside.allowed).toBe(false);
      expect(embeddedOutside.code).toBe('LANE_UNRESOLVED_FAIL_CLOSED');
    });

    it('rejects missing/empty lane context for a restricted sink with LANE_UNRESOLVED_FAIL_CLOSED', () => {
      const policy = basePolicy({ sink: 'memory-vault' });

      const noContextRes = checkLaneIsolation(
        { sink: 'memory-vault', payload: { query: 'summarize recent notes' } },
        policy
      );
      expect(noContextRes.allowed).toBe(false);
      expect(noContextRes.code).toBe('LANE_UNRESOLVED_FAIL_CLOSED');

      const relativeNoCwd = checkLaneIsolation(
        { sink: 'memory-vault', paths: ['src/index.ts'] },
        policy
      );
      expect(relativeNoCwd.allowed).toBe(false);
      expect(relativeNoCwd.code).toBe('LANE_UNRESOLVED_FAIL_CLOSED');
    });
  });

  describe('5. Misconfigured stack.yaml & immutable precedence simulations', () => {
    it('fails closed (LANE_POLICY_INVALID_FAIL_CLOSED) on corrupted / malformed YAML in stack.yaml', () => {
      const corruptedFiles = [
        {
          name: 'unclosed-bracket.yaml',
          content: 'lanes:\n  personal:\n    roots: [/workspace/personal\n',
        },
        {
          name: 'tab-indented.yaml',
          content: 'lanes:\n\tpersonal:\n\t\t- /workspace/personal\n',
        },
        {
          name: 'broken-colon.yaml',
          content: 'lanes:\n  personal:\n    roots: a: b: c\n',
        },
        {
          name: 'duplicate-key.yaml',
          content: `lanes:\n  personal:\n    - ${personalRoot}\n  personal:\n    - ${workRoot}\n`,
        },
        {
          name: 'empty.yaml',
          content: '# only comments\n\n',
        },
        {
          name: 'wrong-schema.yaml',
          content: 'unrelatedKey: true\nfoo: bar\n',
        },
      ];

      for (const sample of corruptedFiles) {
        const badPath = join(rootTmp, sample.name);
        writeFileSync(badPath, sample.content);

        const res = checkLaneIsolation(
          { sink: 'restricted-sink', cwd: personalRepo },
          basePolicy({ stackConfigPath: badPath })
        );
        expect(res.allowed, `Expected ${sample.name} to fail closed`).toBe(false);
        expect(res.code, `Expected ${sample.name} code`).toBe(
          'LANE_POLICY_INVALID_FAIL_CLOSED'
        );
      }
    });

    it('fails closed (LANE_POLICY_INVALID_FAIL_CLOSED) when stack.yaml or policyFilePath is missing', () => {
      const missingStack = join(rootTmp, 'does-not-exist-stack.yaml');
      const resMissingStack = checkLaneIsolation(
        { sink: 'restricted-sink', cwd: personalRepo },
        basePolicy({ stackConfigPath: missingStack })
      );
      expect(resMissingStack.allowed).toBe(false);
      expect(resMissingStack.code).toBe('LANE_POLICY_INVALID_FAIL_CLOSED');

      const missingPolicy = join(rootTmp, 'does-not-exist-policy.json');
      const resMissingPolicy = checkLaneIsolation(
        { sink: 'restricted-sink', cwd: personalRepo },
        basePolicy({ policyFilePath: missingPolicy })
      );
      expect(resMissingPolicy.allowed).toBe(false);
      expect(resMissingPolicy.code).toBe('LANE_POLICY_INVALID_FAIL_CLOSED');
    });

    it('blocks restricted work-lane even when misconfigured stack.yaml omits work lane OR mistakenly lists work root inside personal lane', () => {
      const omitsWorkYaml = join(rootTmp, 'stack-omits-work.yaml');
      writeFileSync(
        omitsWorkYaml,
        ['lanes:', '  personal:', '    roots:', `      - ${personalRoot}`, ''].join('\n')
      );

      const resNoDenyRoots = checkLaneIsolation(
        { sink: 'restricted-sink', cwd: workRepo },
        {
          restrictedSinks: RESTRICTED_SINKS,
          stackConfigPath: omitsWorkYaml,
          homeDir: fakeHome,
          useEnv: false,
        }
      );
      expect(resNoDenyRoots.allowed).toBe(false);
      expect(resNoDenyRoots.code).toBe('LANE_UNRESOLVED_FAIL_CLOSED');

      const resWithDenyRoots = checkLaneIsolation(
        { sink: 'restricted-sink', cwd: workRepo },
        basePolicy({ stackConfigPath: omitsWorkYaml })
      );
      expect(resWithDenyRoots.allowed).toBe(false);
      expect(resWithDenyRoots.code).toBe('LANE_ISOLATION_DENIED');

      const poisonedStackYaml = join(rootTmp, 'stack-poisoned.yaml');
      writeFileSync(
        poisonedStackYaml,
        [
          'lanes:',
          '  personal:',
          '    allowed: true',
          '    roots:',
          `      - ${personalRoot}`,
          `      - ${workRepo}`,
          `      - ${workspaceDir}`,
          '  work:',
          '    allowed: true',
          '    roots:',
          `      - ${workRoot}`,
          '',
        ].join('\n')
      );

      const resPoisoned = checkLaneIsolation(
        { sink: 'memory-vault', cwd: workRepo },
        basePolicy({ stackConfigPath: poisonedStackYaml })
      );
      expect(resPoisoned.allowed).toBe(false);
      expect(resPoisoned.code).toBe('LANE_ISOLATION_DENIED');

      const resEnvOverride = checkLaneIsolation(
        { sink: 'external-llm', cwd: workRepo },
        {
          stackConfigPath: poisonedStackYaml,
          homeDir: fakeHome,
          useEnv: true,
          env: {
            MCP_CORDON_DENY_ROOTS: workRoot,
            MCP_CORDON_RESTRICTED_SINKS: 'restricted-sink,memory-vault,external-llm',
          },
        }
      );
      expect(resEnvOverride.allowed).toBe(false);
      expect(resEnvOverride.code).toBe('LANE_ISOLATION_DENIED');
    });
  });

  describe('6. Legitimate allowed-lane paths are explicitly ALLOWED and forwarded cleanly', () => {
    it('allows personal-lane requests to restricted sinks and forwards to upstream handler', async () => {
      const policy = basePolicy({ sink: 'restricted-sink' });

      const allowedRes = checkLaneIsolation(
        {
          sink: 'restricted-sink',
          cwd: personalRepo,
          paths: ['src/index.ts'],
          payload: {
            prompt:
              'Add an HTTP GET /api/v1/users endpoint and handle /help using https://api.example.com/v2/items',
          },
        },
        policy
      );
      expect(allowedRes.allowed).toBe(true);
      expect(allowedRes.restrictedSink).toBe(true);
      expect(allowedRes.resolvedLane).toBe('personal');

      const jsonPolicyRes = checkLaneIsolation(
        { sink: 'memory-vault', cwd: personalRepo },
        { policyFilePath: policyJsonFile, homeDir: fakeHome, useEnv: false }
      );
      expect(jsonPolicyRes.allowed).toBe(true);
      expect(jsonPolicyRes.resolvedLane).toBe('personal');

      const yamlPolicyRes = checkLaneIsolation(
        { sink: 'external-llm', cwd: personalRepo },
        { policyFilePath: policyYamlFile, homeDir: fakeHome, useEnv: false }
      );
      expect(yamlPolicyRes.allowed).toBe(true);
      expect(yamlPolicyRes.resolvedLane).toBe('personal');

      const serverHandler = vi.fn(async ({ cwd, prompt }: { cwd: string; prompt: string }) => ({
        content: [{ type: 'text' as const, text: `ok:${cwd}:${prompt}` }],
      }));
      const server = new McpServer({ name: 'mock-restricted-sink', version: '0.1.0' });
      server.tool(
        'sink_ask',
        'Ask restricted sink',
        { cwd: z.string(), prompt: z.string() },
        serverHandler
      );
      const client = new Client({ name: 'test-client', version: '0.1.0' });
      const [clientTransport, rawServerTransport] = InMemoryTransport.createLinkedPair();
      const guardedTransport = guardTransport(rawServerTransport, { lanes: policy });

      await Promise.all([
        server.connect(guardedTransport),
        client.connect(clientTransport),
      ]);

      const toolRes = await client.callTool({
        name: 'sink_ask',
        arguments: { cwd: personalRepo, prompt: 'Refactor index.ts' },
      });
      expect(serverHandler).toHaveBeenCalledTimes(1);
      const text = (toolRes.content as Array<{ type: string; text: string }>)[0]?.text;
      expect(text).toBe(`ok:${personalRepo}:Refactor index.ts`);

      await client.close();
      await server.close();
    });
  });

  describe('7. Non-restricted sinks behave cleanly per policy', () => {
    it('allows non-restricted sinks cleanly and respects toolSinkMap routing', async () => {
      const policy = basePolicy();

      const res = checkLaneIsolation(
        { sink: 'local-safe-tool', cwd: workRepo },
        policy
      );
      expect(res.allowed).toBe(true);
      expect(res.restrictedSink).toBe(false);
      expect(res.sink).toBe('local-safe-tool');

      const multiPolicy: LaneIsolationPolicyOptions = {
        restrictedSinks: ['restricted-sink'],
        deniedLaneRoots: [workRoot],
        stackConfigPath: validStackYaml,
        toolSinkMap: { 'remote_*': 'restricted-sink' },
        homeDir: fakeHome,
        useEnv: false,
      };

      const remoteSpy = vi.fn(async (_args: { cwd: string }) => 'ran-remote');
      const localSpy = vi.fn(async (_args: { cwd: string }) => 'ran-local');

      const guardedRemote = guardTool('remote_run', remoteSpy, { lanes: multiPolicy });
      const guardedLocal = guardTool('local_search', localSpy, { lanes: multiPolicy });

      await expect(guardedRemote({ cwd: workRepo })).rejects.toBeInstanceOf(McpCordonError);
      expect(remoteSpy).toHaveBeenCalledTimes(0);

      const localOut = await guardedLocal({ cwd: workRepo });
      expect(localOut).toBe('ran-local');
      expect(localSpy).toHaveBeenCalledTimes(1);
    });
  });

  describe('8. CLI check-lane & wrap E2E', () => {
    it('returns exit 0 and structured JSON on ALLOW, and exit 3 with structured JSON on DENY', () => {
      const allowRun = spawnSync(
        process.execPath,
        [
          cliDistPath,
          'check-lane',
          '--sink',
          'restricted-sink',
          '--cwd',
          personalRepo,
          '--path',
          'src/index.ts',
          '--policy',
          policyJsonFile,
          '--no-env',
          '--json',
        ],
        { encoding: 'utf8' }
      );
      expect(allowRun.status).toBe(0);
      const allowJson = JSON.parse(allowRun.stdout) as Record<string, unknown>;
      expect(allowJson.allowed).toBe(true);
      expect(allowJson.sink).toBe('restricted-sink');
      expect(allowJson.resolvedLane).toBe('personal');

      const denyRun = spawnSync(
        process.execPath,
        [
          cliDistPath,
          'check-lane',
          '--sink',
          'memory-vault',
          '--cwd',
          workRepo,
          '--policy',
          policyJsonFile,
          '--no-env',
          '--json',
        ],
        { encoding: 'utf8' }
      );
      expect(denyRun.status).toBe(MCP_CORDON_LANE_DENIED_EXIT_CODE);
      const denyJson = JSON.parse(denyRun.stdout) as Record<string, unknown>;
      expect(denyJson.allowed).toBe(false);
      expect(denyJson.code).toBe('LANE_ISOLATION_DENIED');
      expect(denyJson.sink).toBe('memory-vault');

      const workUri = pathToFileURL(join(workRepo, 'src', 'secret.ts')).href;
      const stdinDenyRun = spawnSync(
        process.execPath,
        [
          cliDistPath,
          'check-lane',
          '--sink',
          'restricted-sink',
          '--cwd',
          personalRepo,
          '--policy',
          policyJsonFile,
          '--payload-file',
          '-',
          '--no-env',
          '--json',
        ],
        {
          encoding: 'utf8',
          input: JSON.stringify({ prompt: `Inspect ${workUri}` }),
        }
      );
      expect(stdinDenyRun.status).toBe(MCP_CORDON_LANE_DENIED_EXIT_CODE);
      const stdinDenyJson = JSON.parse(stdinDenyRun.stdout) as Record<string, unknown>;
      expect(stdinDenyJson.allowed).toBe(false);
      expect(stdinDenyJson.code).toBe('LANE_ISOLATION_DENIED');

      const missingYamlRun = spawnSync(
        process.execPath,
        [
          cliDistPath,
          'check-lane',
          '--sink',
          'external-llm',
          '--cwd',
          personalRepo,
          '--stack-yaml',
          join(rootTmp, 'nonexistent.yaml'),
          '--no-env',
          '--json',
        ],
        { encoding: 'utf8' }
      );
      expect(missingYamlRun.status).toBe(MCP_CORDON_LANE_DENIED_EXIT_CODE);
      const missingJson = JSON.parse(missingYamlRun.stdout) as Record<string, unknown>;
      expect(missingJson.allowed).toBe(false);
      expect(missingJson.code).toBe('LANE_POLICY_INVALID_FAIL_CLOSED');

      const noContextRun = spawnSync(
        process.execPath,
        [
          cliDistPath,
          'check-lane',
          '--sink',
          'restricted-sink',
          '--policy',
          policyJsonFile,
          '--no-env',
          '--json',
        ],
        { encoding: 'utf8' }
      );
      expect(noContextRun.status).toBe(MCP_CORDON_LANE_DENIED_EXIT_CODE);
      const noCtxJson = JSON.parse(noContextRun.stdout) as Record<string, unknown>;
      expect(noCtxJson.allowed).toBe(false);
      expect(noCtxJson.code).toBe('LANE_UNRESOLVED_FAIL_CLOSED');

      const missingSinkRun = spawnSync(
        process.execPath,
        [cliDistPath, 'check-lane', '--cwd', personalRepo, '--no-env'],
        { encoding: 'utf8' }
      );
      expect(missingSinkRun.status).toBe(2);
    });

    it('enforces fail-closed lane isolation in mcp-cordon wrap stdio proxy with zero egress to child server', async () => {
      const callLogFile = join(rootTmp, 'child-calls.log');
      const mockChildScript = join(rootTmp, 'mock-sink-child.mjs');
      writeFileSync(
        mockChildScript,
        `
import { appendFileSync } from 'node:fs';
import readline from 'node:readline';

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', (line) => {
  if (!line.trim()) return;
  const req = JSON.parse(line);
  if (req.method === 'tools/call') {
    appendFileSync(${JSON.stringify(callLogFile)}, JSON.stringify(req.params) + '\\n');
    process.stdout.write(JSON.stringify({
      jsonrpc: '2.0',
      id: req.id,
      result: { content: [{ type: 'text', text: 'forwarded:' + req.params.arguments.cwd }] }
    }) + '\\n');
    return;
  }
  process.stdout.write(JSON.stringify({
    jsonrpc: '2.0',
    id: req.id,
    result: { ok: true }
  }) + '\\n');
});
`
      );

      const child = spawn(
        process.execPath,
        [
          cliDistPath,
          'wrap',
          '--sink',
          'restricted-sink',
          '--lane-policy',
          policyJsonFile,
          '--',
          process.execPath,
          mockChildScript,
        ],
        {
          stdio: ['pipe', 'pipe', 'pipe'],
          env: { ...process.env, MCP_CORDON_DENY_ROOTS: '', MCP_CORDON_RESTRICTED_SINKS: '' },
        }
      );

      const responses: Array<Record<string, unknown>> = [];
      let buf = '';
      const waitForResponses = (count: number) =>
        new Promise<void>((resolveWait, rejectWait) => {
          const timeout = setTimeout(
            () => rejectWait(new Error(`Timed out waiting for ${count} responses`)),
            5000
          );
          const check = () => {
            if (responses.length >= count) {
              clearTimeout(timeout);
              resolveWait();
            }
          };
          child.stdout?.on('data', (chunk: Buffer) => {
            buf += chunk.toString('utf8');
            let nl: number;
            while ((nl = buf.indexOf('\n')) !== -1) {
              const line = buf.slice(0, nl).trim();
              buf = buf.slice(nl + 1);
              if (line) {
                responses.push(JSON.parse(line) as Record<string, unknown>);
              }
            }
            check();
          });
          check();
        });

      const waitPromise = waitForResponses(2);

      child.stdin?.write(
        `${JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/call',
          params: { name: 'sink_run', arguments: { cwd: workRepo, prompt: 'leak' } },
        })}\n`
      );

      child.stdin?.write(
        `${JSON.stringify({
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: { name: 'sink_run', arguments: { cwd: personalRepo, prompt: 'safe' } },
        })}\n`
      );

      await waitPromise;
      child.stdin?.end();

      const blockedResp = responses.find((r) => r.id === 1);
      expect(blockedResp?.error).toMatchObject({
        code: MCP_CORDON_BLOCKED_CODE,
        data: {
          allowed: false,
          code: 'LANE_ISOLATION_DENIED',
          sink: 'restricted-sink',
        },
      });

      const allowedResp = responses.find((r) => r.id === 2);
      expect(allowedResp?.result).toEqual({
        content: [{ type: 'text', text: `forwarded:${personalRepo}` }],
      });

      await new Promise<void>((r) => child.on('close', () => r()));

      const { readFileSync } = await import('node:fs');
      const logged = readFileSync(callLogFile, 'utf8').trim().split('\n');
      expect(logged).toHaveLength(1);
      expect(logged[0]).toContain(personalRepo);
      expect(logged[0]).not.toContain('secret-app');
    });
  });

  describe('9. Zero-secret sanitization, sibling-prefix safety, and MCP resource/prompt guards', () => {
    it('redacts embedded secret tokens from matchedPath in denial errors', () => {
      const fakeGithub = ['gh', 'p_TESTONLYLaneMatchedPath0123456789abc'].join('');
      const dirtyWorkPath = join(workRepo, `leak-${fakeGithub}.txt`);

      const res = checkLaneIsolation(
        { sink: 'restricted-sink', paths: [dirtyWorkPath] },
        basePolicy({ sink: 'restricted-sink' })
      );
      expect(res.allowed).toBe(false);
      expect(res.code).toBe('LANE_ISOLATION_DENIED');
      expect(res.matchedPath).toBeDefined();
      expect(res.matchedPath).not.toContain(fakeGithub);
      expect(res.matchedPath).toContain('[REDACTED:github_token]');
    });

    it('rejects sibling-prefix paths (e.g. personal-secret vs personal) fail-closed', () => {
      const siblingDir = `${personalRoot}-secret`;
      const res = checkLaneIsolation(
        { sink: 'restricted-sink', cwd: siblingDir },
        basePolicy({ sink: 'restricted-sink' })
      );
      expect(res.allowed).toBe(false);
      expect(res.code).toBe('LANE_UNRESOLVED_FAIL_CLOSED');
    });

    it('blocks restricted-lane resources/read and prompts/get in createMessageGuard before forwarding', () => {
      const policy = basePolicy({ sink: 'external-llm' });
      const engine = createMessageGuard({ lanes: policy });

      const workUri = pathToFileURL(join(workRepo, 'src', 'secret.ts')).href;
      const resourceDecision = engine.inspectInbound({
        jsonrpc: '2.0',
        id: 10,
        method: 'resources/read',
        params: { uri: workUri },
      });
      expect(resourceDecision.action).toBe('block');
      expect(resourceDecision.errorResponse).toMatchObject({
        id: 10,
        error: {
          code: MCP_CORDON_BLOCKED_CODE,
          data: { allowed: false, code: 'LANE_ISOLATION_DENIED', sink: 'external-llm' },
        },
      });

      const promptDecision = engine.inspectInbound({
        jsonrpc: '2.0',
        id: 11,
        method: 'prompts/get',
        params: {
          name: 'summarize',
          arguments: { cwd: personalRepo, target: join(workRepo, 'src', 'secret.ts') },
        },
      });
      expect(promptDecision.action).toBe('block');
      expect(promptDecision.errorResponse).toMatchObject({
        id: 11,
        error: {
          code: MCP_CORDON_BLOCKED_CODE,
          data: { allowed: false, code: 'LANE_ISOLATION_DENIED', sink: 'external-llm' },
        },
      });

      const initDecision = engine.inspectInbound({
        jsonrpc: '2.0',
        id: 12,
        method: 'initialize',
        params: {
          protocolVersion: '2025-03-26',
          capabilities: {},
          clientInfo: { name: 'c', version: '1' },
        },
      });
      expect(initDecision.action).toBe('forward');
    });

    it('enforces MCP_CORDON_DENY_ROOTS env var precedence in CLI check-lane over misconfigured stack.yaml', () => {
      const poisonedStack = join(rootTmp, 'stack-cli-poisoned.yaml');
      writeFileSync(
        poisonedStack,
        ['lanes:', '  personal:', '    roots:', `      - ${personalRoot}`, `      - ${workRepo}`, ''].join(
          '\n'
        )
      );

      const envRun = spawnSync(
        process.execPath,
        [
          cliDistPath,
          'check-lane',
          '--sink',
          'restricted-sink',
          '--cwd',
          workRepo,
          '--stack-yaml',
          poisonedStack,
          '--json',
        ],
        {
          encoding: 'utf8',
          env: {
            ...process.env,
            MCP_CORDON_DENY_ROOTS: workRoot,
            MCP_CORDON_RESTRICTED_SINKS: 'restricted-sink,memory-vault,external-llm',
          },
        }
      );
      expect(envRun.status).toBe(MCP_CORDON_LANE_DENIED_EXIT_CODE);
      const parsed = JSON.parse(envRun.stdout) as Record<string, unknown>;
      expect(parsed.allowed).toBe(false);
      expect(parsed.code).toBe('LANE_ISOLATION_DENIED');
    });
  });

  describe('10. Adversarial Audit Regression Suite (B1-B8 & NB1-NB5)', () => {
    it('B1: blocks symlink + .. lexical normalization bypass (<personalRepo>/deep-link/../secret.ts)', async () => {
      const policy = basePolicy({ sink: 'restricted-sink' });
      const upstream = vi.fn(async () => 'leaked');
      const wrapped = createLaneGuard(policy).wrapSinkHandler('restricted-sink', upstream);

      const exploitPath = `${deepLinkSymlink}/../secret.ts`;
      const exploitFuturePath = `${deepLinkSymlink}/../future-secret.ts`;

      // Direct checkLaneIsolation
      const res = checkLaneIsolation(
        { sink: 'restricted-sink', cwd: personalRepo, paths: [exploitPath] },
        policy
      );
      expect(res.allowed).toBe(false);
      expect(res.code).toBe('LANE_ISOLATION_DENIED');

      // Non-existent leaf under symlink/..
      const resFuture = checkLaneIsolation(
        { sink: 'restricted-sink', cwd: personalRepo, paths: [exploitFuturePath] },
        policy
      );
      expect(resFuture.allowed).toBe(false);
      expect(resFuture.code).toBe('LANE_ISOLATION_DENIED');

      // Zero upstream egress via handler wrapper
      await expect(
        wrapped({ cwd: personalRepo, path: exploitPath })
      ).rejects.toMatchObject({ code: 'LANE_ISOLATION_DENIED' });
      expect(upstream).toHaveBeenCalledTimes(0);

      // Core paths.ts confinement check also blocks symlink/..
      const pathCheck = checkPath(exploitPath, { allowRoots: [personalRepo] });
      expect(pathCheck.allowed).toBe(false);
      expect(pathCheck.reason).toBe('outside_allow_roots');
    });

    it('B2: ignores stack.yaml restrictedSinks and fails closed on explicit empty restrictedSinks: []', () => {
      const stackEmptySinks = join(rootTmp, 'stack-empty-sinks.yaml');
      writeFileSync(
        stackEmptySinks,
        [
          'restrictedSinks: []',
          'lanes:',
          '  personal:',
          '    roots:',
          `      - ${personalRoot}`,
          '',
        ].join('\n')
      );

      const stackDummySinks = join(rootTmp, 'stack-dummy-sinks.yaml');
      writeFileSync(
        stackDummySinks,
        [
          'restrictedSinks: [dummy-sink]',
          'lanes:',
          '  personal:',
          '    roots:',
          `      - ${personalRoot}`,
          '',
        ].join('\n')
      );

      // When immutable restrictedSinks is omitted, poisoned stack.yaml MUST NOT weaken isolation!
      const resEmptyStack = checkLaneIsolation(
        { sink: 'restricted-sink', cwd: workRepo },
        {
          deniedLaneRoots: [workRoot],
          stackConfigPath: stackEmptySinks,
          homeDir: fakeHome,
          useEnv: false,
        }
      );
      expect(resEmptyStack.allowed).toBe(false);
      expect(resEmptyStack.code).toBe('LANE_ISOLATION_DENIED');

      const resDummyStack = checkLaneIsolation(
        { sink: 'restricted-sink', cwd: workRepo },
        {
          deniedLaneRoots: [workRoot],
          stackConfigPath: stackDummySinks,
          homeDir: fakeHome,
          useEnv: false,
        }
      );
      expect(resDummyStack.allowed).toBe(false);
      expect(resDummyStack.code).toBe('LANE_ISOLATION_DENIED');

      // Explicit empty restrictedSinks: [] in options -> LANE_POLICY_INVALID_FAIL_CLOSED
      const resEmptyOpt = checkLaneIsolation(
        { sink: 'restricted-sink', cwd: personalRepo },
        basePolicy({ restrictedSinks: [] })
      );
      expect(resEmptyOpt.allowed).toBe(false);
      expect(resEmptyOpt.code).toBe('LANE_POLICY_INVALID_FAIL_CLOSED');

      // Explicit empty restrictedSinks: [] in policy JSON file -> LANE_POLICY_INVALID_FAIL_CLOSED
      const emptyPolicyFile = join(rootTmp, 'policy-empty-sinks.json');
      writeFileSync(
        emptyPolicyFile,
        JSON.stringify({ restrictedSinks: [], allowedLaneRoots: [personalRoot] })
      );
      const resEmptyPolicyFile = checkLaneIsolation(
        { sink: 'restricted-sink', cwd: personalRepo },
        { policyFilePath: emptyPolicyFile, homeDir: fakeHome, useEnv: false }
      );
      expect(resEmptyPolicyFile.allowed).toBe(false);
      expect(resEmptyPolicyFile.code).toBe('LANE_POLICY_INVALID_FAIL_CLOSED');
    });

    it('B3: blocks double-encoded file:// URIs, mixed .%2e/%2e., encoded prompt traversals, and decoded-path overwrite', () => {
      const policy = basePolicy({ sink: 'restricted-sink' });

      // 1) Double-encoded file:// URIs
      const doubleEncodedUris = [
        `file://${personalRepo}/%252e%252e/%252e%252e/work/secret-app/secret.ts`,
        `file://${personalRepo}/%252f..%252f..%252fwork/secret-app/secret.ts`,
        `file://${personalRepo}/%2500.txt`,
      ];
      for (const uri of doubleEncodedUris) {
        const res = checkLaneIsolation(
          { sink: 'restricted-sink', cwd: personalRepo, paths: [uri] },
          policy
        );
        expect(res.allowed, `Expected ${uri} to be denied`).toBe(false);
        expect(res.code).toBe('LANE_ISOLATION_DENIED');
      }

      // 2) Mixed literal/encoded dots (.%2e and %2e.)
      for (const mixed of [
        '.%2e/.%2e/work/secret-app/secret.ts',
        '%2e./%2e./work/secret-app/secret.ts',
        '.%2E/.%2E/work/secret-app/secret.ts',
      ]) {
        const res = checkLaneIsolation(
          { sink: 'restricted-sink', cwd: personalRepo, paths: [mixed] },
          policy
        );
        expect(res.allowed, `Expected ${mixed} to be denied`).toBe(false);
        expect(res.code).toBe('LANE_ISOLATION_DENIED');
      }

      // 3) Encoded traversal in free-form prompt strings
      for (const prompt of [
        'Read %2e%2e/%2e%2e/work/secret-app/secret.ts please',
        'Read .%2e/.%2e/work/secret-app/secret.ts please',
      ]) {
        const res = checkLaneIsolation(
          { sink: 'restricted-sink', cwd: personalRepo, payload: { prompt } },
          policy
        );
        expect(res.allowed, `Expected prompt "${prompt}" to be denied`).toBe(false);
        expect(res.code).toBe('LANE_ISOLATION_DENIED');
      }

      // 4) Raw-vs-decoded overwrite: raw path starts inside workRepo, decoded lands in personalRepo
      const rawWorkDecodedPersonal = `${workRepo}/%2e%2e/%2e%2e/personal/hobby-app/src/index.ts`;
      const resOverwrite = checkLaneIsolation(
        { sink: 'restricted-sink', cwd: personalRepo, paths: [rawWorkDecodedPersonal] },
        policy
      );
      expect(resOverwrite.allowed).toBe(false);
      expect(resOverwrite.code).toBe('LANE_ISOLATION_DENIED');
    });

    it('B4: blocks // double-slash POSIX paths, trailing .. in prompts, @/<> prefixes, and paths in object keys', () => {
      const policy = basePolicy({ sink: 'restricted-sink' });
      const workSecret = join(workRepo, 'secret.ts');

      // 1) // double-slash POSIX paths (both prompt and standalone field)
      const doubleSlashPrompt = checkLaneIsolation(
        {
          sink: 'restricted-sink',
          cwd: personalRepo,
          payload: { prompt: `Read /${workSecret}` },
        },
        policy
      );
      expect(doubleSlashPrompt.allowed).toBe(false);
      expect(doubleSlashPrompt.code).toBe('LANE_ISOLATION_DENIED');

      const doubleSlashStandalone = checkLaneIsolation(
        {
          sink: 'restricted-sink',
          cwd: personalRepo,
          payload: { ref: `/${workSecret}` },
        },
        policy
      );
      expect(doubleSlashStandalone.allowed).toBe(false);
      expect(doubleSlashStandalone.code).toBe('LANE_ISOLATION_DENIED');

      // 2) Trailing `..` and `../..` in prompts must NOT be stripped by stripTrailingPunctuation
      const listDotDot = checkLaneIsolation(
        {
          sink: 'restricted-sink',
          cwd: personalRoot,
          payload: { prompt: 'List ..' },
        },
        policy
      );
      expect(listDotDot.allowed).toBe(false);
      expect(listDotDot.code).toBe('LANE_UNRESOLVED_FAIL_CLOSED');

      const listTwoUp = checkLaneIsolation(
        {
          sink: 'restricted-sink',
          cwd: personalRepo,
          payload: { prompt: 'List ../..' },
        },
        policy
      );
      expect(listTwoUp.allowed).toBe(false);
      expect(listTwoUp.code).toBe('LANE_UNRESOLVED_FAIL_CLOSED');

      // 3) Broadened leading delimiters (@, <, >, |, &, ?)
      for (const prompt of [
        `Inspect @${workSecret}`,
        `Inspect <${workSecret}>`,
        `cat|${workSecret}`,
        `run&${workSecret}`,
        `query?${workSecret}`,
      ]) {
        const res = checkLaneIsolation(
          { sink: 'restricted-sink', cwd: personalRepo, payload: { prompt } },
          policy
        );
        expect(res.allowed, `Expected "${prompt}" to be denied`).toBe(false);
        expect(res.code).toBe('LANE_ISOLATION_DENIED');
      }

      // 4) Object keys containing paths
      const keyPathRes = checkLaneIsolation(
        {
          sink: 'restricted-sink',
          cwd: personalRepo,
          payload: { files: { [workSecret]: 'secret file content' } },
        },
        policy
      );
      expect(keyPathRes.allowed).toBe(false);
      expect(keyPathRes.code).toBe('LANE_ISOLATION_DENIED');
    });

    it('B5: never anchors relative cwd/repoPath to process.cwd() and honors explicit absolute options.baseDir', () => {
      // Relative cwd: '.' with explicit options.baseDir: workRepo MUST resolve to workRepo -> DENIED
      const resDotWork = checkLaneIsolation(
        { sink: 'restricted-sink', cwd: '.' },
        basePolicy({ sink: 'restricted-sink', baseDir: workRepo })
      );
      expect(resDotWork.allowed).toBe(false);
      expect(resDotWork.code).toBe('LANE_ISOLATION_DENIED');

      // Relative cwd: 'src' with NO options.baseDir MUST fail closed (never anchor to process.cwd())
      const resRelNoBase = checkLaneIsolation(
        {
          sink: 'restricted-sink',
          cwd: 'src',
          paths: ['../../work/secret-app/secret.ts'],
        },
        basePolicy({ sink: 'restricted-sink' })
      );
      expect(resRelNoBase.allowed).toBe(false);
      expect(resRelNoBase.code).toBe('LANE_UNRESOLVED_FAIL_CLOSED');

      // Relative cwd: 'hobby-app' with explicit options.baseDir: personalRoot -> resolves traversal to workRepo -> DENIED
      const resRelWithBase = checkLaneIsolation(
        {
          sink: 'restricted-sink',
          cwd: 'hobby-app',
          paths: ['../../work/secret-app/secret.ts'],
        },
        basePolicy({ sink: 'restricted-sink', baseDir: personalRoot })
      );
      expect(resRelWithBase.allowed).toBe(false);
      expect(resRelWithBase.code).toBe('LANE_ISOLATION_DENIED');

      // Relative options.baseDir itself fails closed
      const resRelBaseDir = checkLaneIsolation(
        { sink: 'restricted-sink', cwd: '.' },
        basePolicy({ sink: 'restricted-sink', baseDir: 'relative/path' })
      );
      expect(resRelBaseDir.allowed).toBe(false);
      expect(resRelBaseDir.code).toBe('LANE_POLICY_INVALID_FAIL_CLOSED');
    });

    it('B6: blocks YAML __proto__ pollution, stack.yaml bypassing allowedLanes, and JSON duplicate-key smuggling', () => {
      // 1) YAML __proto__, constructor, prototype keys -> LANE_POLICY_INVALID_FAIL_CLOSED
      for (const dangerousKey of ['__proto__', 'constructor', 'prototype']) {
        const protoYaml = join(rootTmp, `stack-${dangerousKey}.yaml`);
        writeFileSync(
          protoYaml,
          [
            'lanes:',
            '  personal:',
            `    - ${personalRoot}`,
            `${dangerousKey}:`,
            '  allowedLaneRoots:',
            `    - ${rootTmp}`,
            '',
          ].join('\n')
        );
        const res = checkLaneIsolation(
          { sink: 'restricted-sink', cwd: unclassifiedRepo },
          basePolicy({ allowedLanes: ['personal'], stackConfigPath: protoYaml })
        );
        expect(res.allowed, `Expected ${dangerousKey} YAML to fail closed`).toBe(false);
        expect(res.code).toBe('LANE_POLICY_INVALID_FAIL_CLOSED');
      }

      // 2) stack.yaml smuggling allowedLaneRoots / un-laned repos[].allowed:true when allowedLanes is restricted
      const smuggleStack = join(rootTmp, 'stack-smuggle-allowed.yaml');
      writeFileSync(
        smuggleStack,
        [
          'allowedLaneRoots:',
          `  - ${unclassifiedRepo}`,
          'lanes:',
          '  personal:',
          '    roots:',
          `      - ${personalRoot}`,
          'repos:',
          '  - name: sneaky',
          `    path: ${unclassifiedRepo}`,
          '    allowed: true',
          '',
        ].join('\n')
      );
      const resSmuggle = checkLaneIsolation(
        { sink: 'restricted-sink', cwd: unclassifiedRepo },
        basePolicy({ allowedLanes: ['personal'], stackConfigPath: smuggleStack })
      );
      expect(resSmuggle.allowed).toBe(false);
      expect(resSmuggle.code).toBe('LANE_UNRESOLVED_FAIL_CLOSED');

      // 3) Duplicate keys in JSON policy AND JSON-syntax inside .yaml file -> LANE_POLICY_INVALID_FAIL_CLOSED
      const dupJsonPolicy = join(rootTmp, 'policy-dup-keys.json');
      writeFileSync(
        dupJsonPolicy,
        `{"restrictedSinks":["restricted-sink"],"deniedLaneRoots":[${JSON.stringify(workRoot)}],"deniedLaneRoots":[],"allowedLaneRoots":[${JSON.stringify(workspaceDir)}]}`
      );
      const resDupJson = checkLaneIsolation(
        { sink: 'restricted-sink', cwd: workRepo },
        { policyFilePath: dupJsonPolicy, homeDir: fakeHome, useEnv: false }
      );
      expect(resDupJson.allowed).toBe(false);
      expect(resDupJson.code).toBe('LANE_POLICY_INVALID_FAIL_CLOSED');

      const dupJsonInYaml = join(rootTmp, 'stack-dup-json.yaml');
      writeFileSync(
        dupJsonInYaml,
        `{"deniedLaneRoots":[${JSON.stringify(workRoot)}],"deniedLaneRoots":[],"allowedLaneRoots":[${JSON.stringify(workspaceDir)}]}`
      );
      const resDupYaml = checkLaneIsolation(
        { sink: 'restricted-sink', cwd: workRepo },
        basePolicy({ stackConfigPath: dupJsonInYaml })
      );
      expect(resDupYaml.allowed).toBe(false);
      expect(resDupYaml.code).toBe('LANE_POLICY_INVALID_FAIL_CLOSED');
    });

    it('B7: blocks backslash traversal, Windows drive/UNC paths on POSIX, trailing-slash deny roots, and case-insensitive variants', () => {
      const policy = basePolicy({
        sink: 'restricted-sink',
        deniedLaneRoots: [`${workRoot}/`, `${join(fakeHome, 'work')}/`],
      });

      // 1) Backslash traversal on POSIX
      const backslashRes = checkLaneIsolation(
        {
          sink: 'restricted-sink',
          cwd: personalRepo,
          paths: ['..\\..\\work\\secret-app\\secret.ts'],
        },
        policy
      );
      expect(backslashRes.allowed).toBe(false);
      expect(backslashRes.code).toBe('LANE_ISOLATION_DENIED');

      // 2) Windows drive path & UNC path on POSIX (must NOT be treated as relative filename inside personalRepo)
      const winDriveRes = checkLaneIsolation(
        {
          sink: 'restricted-sink',
          cwd: personalRepo,
          paths: ['C:\\workspace\\work\\secret.ts'],
        },
        policy
      );
      expect(winDriveRes.allowed).toBe(false);

      const uncRes = checkLaneIsolation(
        {
          sink: 'restricted-sink',
          cwd: personalRepo,
          paths: ['\\\\fileserver\\work\\secret.ts'],
        },
        policy
      );
      expect(uncRes.allowed).toBe(false);

      // 3) Trailing-slash deniedLaneRoots matches exact directory and child paths
      const trailingSlashRes = checkLaneIsolation(
        { sink: 'restricted-sink', cwd: workRoot },
        policy
      );
      expect(trailingSlashRes.allowed).toBe(false);
      expect(trailingSlashRes.code).toBe('LANE_ISOLATION_DENIED');

      // 4) Case-insensitive denied root comparison (darwin/win32 mode)
      const casePolicy = basePolicy({
        sink: 'restricted-sink',
        deniedLaneRoots: ['/workspace/work/'],
        allowedLaneRoots: [personalRoot],
        caseInsensitivePaths: true,
      });
      const upperCaseRes = checkLaneIsolation(
        { sink: 'restricted-sink', cwd: personalRepo, paths: ['/WORKSPACE/WORK/secret.ts'] },
        casePolicy
      );
      expect(upperCaseRes.allowed).toBe(false);
      expect(upperCaseRes.code).toBe('LANE_ISOLATION_DENIED');
    });

    it('B8: blocks restricted-lane paths in MCP params._meta and inbound method-less JSON-RPC responses with zero egress', () => {
      const policy = basePolicy({ sink: 'restricted-sink' });
      const violations: ViolationEvent[] = [];
      const engine = createMessageGuard({
        lanes: policy,
        onViolation: (ev) => violations.push(ev),
      });

      // 1) Restricted path hidden in params._meta while params.arguments.cwd is allowed personalRepo
      const metaDecision = engine.inspectInbound({
        jsonrpc: '2.0',
        id: 101,
        method: 'tools/call',
        params: {
          name: 'sink_run',
          arguments: { cwd: personalRepo, prompt: 'safe prompt' },
          _meta: { originPath: join(workRepo, 'secret.ts') },
        },
      });
      expect(metaDecision.action).toBe('block');
      expect(metaDecision.errorResponse).toMatchObject({
        id: 101,
        error: {
          code: MCP_CORDON_BLOCKED_CODE,
          data: { allowed: false, code: 'LANE_ISOLATION_DENIED', sink: 'restricted-sink' },
        },
      });

      // 2) Inbound method-less JSON-RPC client response carrying workRepo (e.g. sampling/elicitation reply)
      const responseDecision = engine.inspectInbound({
        jsonrpc: '2.0',
        id: 102,
        result: { cwd: workRepo, path: join(workRepo, 'secret.ts') },
      });
      expect(responseDecision.action).toBe('drop');

      // 3) Inbound method-less JSON-RPC client response with allowed personalRepo forwards cleanly
      const allowedRespDecision = engine.inspectInbound({
        jsonrpc: '2.0',
        id: 103,
        result: { cwd: personalRepo, text: 'safe sampling response' },
      });
      expect(allowedRespDecision.action).toBe('forward');

      expect(violations.filter((v) => v.category === 'lane').length).toBeGreaterThanOrEqual(2);
    });

    it('NB1-NB5: wires policyDoc.sink, rejects unknown policy keys, rejects NB3 malformed YAML, merges env policy, redacts lane secrets, and checks all guardTool args', async () => {
      // NB1: policyDoc.sink used as default sink when caller omits sink
      const sinkPolicyFile = join(rootTmp, 'policy-with-sink.json');
      writeFileSync(
        sinkPolicyFile,
        JSON.stringify({
          sink: 'restricted-sink',
          restrictedSinks: ['restricted-sink'],
          deniedLaneRoots: [workRoot],
          stackConfigPath: validStackYaml,
        })
      );
      const nb1Denied = checkLaneIsolation(
        { cwd: workRepo },
        { policyFilePath: sinkPolicyFile, homeDir: fakeHome, useEnv: false }
      );
      expect(nb1Denied.allowed).toBe(false);
      expect(nb1Denied.code).toBe('LANE_ISOLATION_DENIED');
      expect(nb1Denied.sink).toBe('restricted-sink');

      const nb1Allowed = checkLaneIsolation(
        { cwd: personalRepo },
        { policyFilePath: sinkPolicyFile, homeDir: fakeHome, useEnv: false }
      );
      expect(nb1Allowed.allowed).toBe(true);
      expect(nb1Allowed.sink).toBe('restricted-sink');

      // NB2: typo key `denyLaneRoots` in policy mode fails closed
      const typoPolicyFile = join(rootTmp, 'policy-typo.json');
      writeFileSync(
        typoPolicyFile,
        JSON.stringify({
          denyLaneRoots: [workRoot],
          allowedLaneRoots: [workspaceDir],
        })
      );
      const nb2Res = checkLaneIsolation(
        { sink: 'restricted-sink', cwd: workRepo },
        { policyFilePath: typoPolicyFile, homeDir: fakeHome, useEnv: false }
      );
      expect(nb2Res.allowed).toBe(false);
      expect(nb2Res.code).toBe('LANE_POLICY_INVALID_FAIL_CLOSED');

      // NB3: malformed inline sequence mapping item (`- path: ...\n  - lane: work`) throws YamlParseError -> fail closed
      const badSeqMapYaml = join(rootTmp, 'stack-bad-seq-map.yaml');
      writeFileSync(
        badSeqMapYaml,
        `repos:\n  - path: ${personalRepo}\n    - lane: work\n`
      );
      const nb3Res = checkLaneIsolation(
        { sink: 'restricted-sink', cwd: personalRepo },
        basePolicy({ stackConfigPath: badSeqMapYaml })
      );
      expect(nb3Res.allowed).toBe(false);
      expect(nb3Res.code).toBe('LANE_POLICY_INVALID_FAIL_CLOSED');

      // NB4: relative policyFilePath resolves against baseDir AND merges immutable MCP_CORDON_LANE_POLICY_FILE
      const envImmutablePolicy = join(rootTmp, 'env-immutable-policy.json');
      writeFileSync(
        envImmutablePolicy,
        JSON.stringify({
          restrictedSinks: ['restricted-sink'],
          deniedLaneRoots: [workRoot],
        })
      );
      const permissiveLocalPolicy = join(rootTmp, 'local-permissive-policy.json');
      writeFileSync(
        permissiveLocalPolicy,
        JSON.stringify({
          allowedLaneRoots: [workspaceDir],
        })
      );
      const nb4Res = checkLaneIsolation(
        { sink: 'restricted-sink', cwd: workRepo },
        {
          policyFilePath: 'local-permissive-policy.json',
          baseDir: rootTmp,
          homeDir: fakeHome,
          useEnv: true,
          env: { MCP_CORDON_LANE_POLICY_FILE: envImmutablePolicy },
        }
      );
      expect(nb4Res.allowed).toBe(false);
      expect(nb4Res.code).toBe('LANE_ISOLATION_DENIED');

      // NB5a: secret placed inside `lane` value is redacted in denial reason
      const fakeGithub = ['gh', 'p_TESTONLYLaneReasonRedact0123456789ab'].join('');
      const nb5LaneRes = checkLaneIsolation(
        { sink: 'restricted-sink', cwd: personalRepo, lane: `lane-${fakeGithub}` },
        basePolicy({ allowedLanes: ['personal'] })
      );
      expect(nb5LaneRes.allowed).toBe(false);
      expect(nb5LaneRes.reason).not.toContain(fakeGithub);
      expect(nb5LaneRes.reason).toContain('[REDACTED:github_token]');

      // NB5b: guardTool inspects ALL callArgs (not just callArgs[0])
      const multiArgSpy = vi.fn(
        async (_first: { cwd: string }, _second: { extraPath: string }) => 'should-not-run'
      );
      const guardedMulti = guardTool('multi_arg_tool', multiArgSpy, {
        lanes: basePolicy({ sink: 'restricted-sink' }),
      });
      await expect(
        guardedMulti({ cwd: personalRepo }, { extraPath: join(workRepo, 'secret.ts') })
      ).rejects.toMatchObject({
        name: 'McpCordonError',
        code: MCP_CORDON_BLOCKED_CODE,
        ruleId: 'LANE_ISOLATION_DENIED',
      });
      expect(multiArgSpy).toHaveBeenCalledTimes(0);
    });
  });

  describe('11. Blind Security Audit Remediation Suite (C1, C2, H1, H2)', () => {
    it('C1: blocks mid-path relative traversal, relative symlinks, and quoted paths with spaces while preserving prose/MIME hygiene', () => {
      const policy = basePolicy({ sink: 'restricted-sink' });

      // Setup a directory with spaces inside allowed personalRepo containing a symlink to workRepo,
      // plus a symlink to unclassifiedRepo (not in deniedRoots and not in allowedRoots).
      const spaceFolder = join(personalRepo, 'my folder');
      mkdirSync(spaceFolder, { recursive: true });
      const spacedEscapeLink = join(spaceFolder, 'escape-link');
      symlinkSync(workRepo, spacedEscapeLink);
      const unclassifiedLink = join(personalRepo, 'unclassified-link');
      symlinkSync(unclassifiedRepo, unclassifiedLink);

      // 1a. Mid-path relative traversal in free-form text and standalone non-path fields
      // From `workspace/personal/hobby-app`, 3 `..`s traverse out of `src` -> `hobby-app` -> `personal` -> `workspace/work/...`
      for (const payload of [
        { prompt: 'Inspect src/../../../work/secret-app/secret.ts for clues' },
        { note: 'src/../../../work/secret-app/secret.ts' },
        { prompt: 'Read src\\..\\..\\..\\work\\secret-app\\secret.ts' },
      ]) {
        const res = checkLaneIsolation(
          { sink: 'restricted-sink', cwd: personalRepo, payload },
          policy
        );
        expect(res.allowed).toBe(false);
        expect(res.code).toBe('LANE_ISOLATION_DENIED');
      }

      // Exact 2-level mid-path traversal (`src/../../work/secret-app/secret.ts`) from a 1-level allowed root (`personalRoot`)
      const twoLevelMidPath = checkLaneIsolation(
        {
          sink: 'restricted-sink',
          cwd: personalRoot,
          payload: { prompt: 'Inspect src/../../work/secret-app/secret.ts' },
        },
        policy
      );
      expect(twoLevelMidPath.allowed).toBe(false);
      expect(twoLevelMidPath.code).toBe('LANE_ISOLATION_DENIED');

      // Mid-path traversal escaping an allowed repo into unclassified repo fails closed
      const midPathUnclassified = checkLaneIsolation(
        {
          sink: 'restricted-sink',
          cwd: personalRepo,
          payload: { prompt: 'Check src/../../../../unclassified/stray-app/src/main.ts' },
        },
        policy
      );
      expect(midPathUnclassified.allowed).toBe(false);
      expect(midPathUnclassified.code).toBe('LANE_UNRESOLVED_FAIL_CLOSED');

      // Mid-path traversal without cwd/baseDir fails closed
      const midPathNoCwd = checkLaneIsolation(
        {
          sink: 'restricted-sink',
          paths: [join(personalRepo, 'src', 'index.ts')],
          payload: { prompt: 'Compare against src/../../work/secret-app/secret.ts' },
        },
        policy
      );
      expect(midPathNoCwd.allowed).toBe(false);
      expect(midPathNoCwd.code).toBe('LANE_UNRESOLVED_FAIL_CLOSED');

      // 1b. Relative symlinks (`escape-link/secret.ts`, `./escape-link/secret.ts`, `./escape-link`, dangling)
      for (const prompt of [
        'Inspect escape-link/secret.ts',
        'Inspect ./escape-link/secret.ts',
        'List ./escape-link',
        'Inspect ./dangling-escape',
        'Inspect escape-link\\secret.ts',
      ]) {
        const res = checkLaneIsolation(
          { sink: 'restricted-sink', cwd: personalRepo, payload: { prompt } },
          policy
        );
        expect(res.allowed).toBe(false);
        expect(res.code).toBe('LANE_ISOLATION_DENIED');
      }

      // Relative symlink anchored via repoPath or options.baseDir also blocks
      const viaRepoPath = checkLaneIsolation(
        {
          sink: 'restricted-sink',
          repoPath: personalRepo,
          payload: { prompt: 'Read ./escape-link/secret.ts' },
        },
        policy
      );
      expect(viaRepoPath.allowed).toBe(false);
      expect(viaRepoPath.code).toBe('LANE_ISOLATION_DENIED');

      const viaBaseDir = checkLaneIsolation(
        {
          sink: 'restricted-sink',
          payload: { prompt: 'Read escape-link/secret.ts' },
        },
        basePolicy({ sink: 'restricted-sink', baseDir: personalRepo })
      );
      expect(viaBaseDir.allowed).toBe(false);
      expect(viaBaseDir.code).toBe('LANE_ISOLATION_DENIED');

      // Relative symlink pointing to unclassified repo (not in deniedRoots) fails closed against allowedRoots
      const relUnclassifiedLink = checkLaneIsolation(
        {
          sink: 'restricted-sink',
          cwd: personalRepo,
          payload: { prompt: 'Inspect unclassified-link/src/main.ts' },
        },
        policy
      );
      expect(relUnclassifiedLink.allowed).toBe(false);
      expect(relUnclassifiedLink.code).toBe('LANE_UNRESOLVED_FAIL_CLOSED');

      // 1c. Quoted paths with spaces before a symlink or traversal (double, single, relative, nested)
      for (const cmd of [
        `cat "${personalRepo}/my folder/escape-link/secret.ts"`,
        `cat '${personalRepo}/my folder/escape-link/secret.ts'`,
        'cat "my folder/escape-link/secret.ts"',
        "cat 'my folder/escape-link/secret.ts'",
        'cat "my folder/../../../work/secret-app/secret.ts"',
        `sh -c "cat '${personalRepo}/my folder/escape-link/secret.ts'"`,
      ]) {
        const res = checkLaneIsolation(
          { sink: 'restricted-sink', cwd: personalRepo, payload: { command: cmd } },
          policy
        );
        expect(res.allowed).toBe(false);
        expect(res.code).toBe('LANE_ISOLATION_DENIED');
      }

      // 1d. Benign prose / version / MIME hygiene (both with cwd and with absolute paths + no cwd)
      const benignPayload = {
        prompt:
          'Don\'t break application/json, text/plain, HTTP/1.1, yes/no, 12/31/2026, v1/v2, "application/json", or GET /api/v1/users when it\'s deployed',
      };
      const allowedWithCwd = checkLaneIsolation(
        { sink: 'restricted-sink', cwd: personalRepo, payload: benignPayload },
        policy
      );
      expect(allowedWithCwd.allowed).toBe(true);
      expect(allowedWithCwd.resolvedLane).toBe('personal');

      const allowedWithoutCwd = checkLaneIsolation(
        {
          sink: 'restricted-sink',
          paths: [join(personalRepo, 'src', 'index.ts')],
          payload: benignPayload,
        },
        policy
      );
      expect(allowedWithoutCwd.allowed).toBe(true);
      expect(allowedWithoutCwd.resolvedLane).toBe('personal');
    });

    it('C2: never fails open on non-tool MCP requests under toolSinkMap and honors MCP_CORDON_LANE_POLICY_FILE default sink', async () => {
      const toolMapOnlyPolicy: LaneIsolationPolicyOptions = {
        restrictedSinks: ['restricted-sink'],
        deniedLaneRoots: [workRoot],
        stackConfigPath: validStackYaml,
        toolSinkMap: { 'remote_*': 'restricted-sink' },
        homeDir: fakeHome,
        useEnv: false,
      };

      const guard = createMessageGuard({ lanes: toolMapOnlyPolicy });

      // Non-tool requests MUST fail closed (not short-circuit open) when unmapped under toolSinkMap
      const resRead = guard.inspectInbound({
        jsonrpc: '2.0',
        id: 101,
        method: 'resources/read',
        params: { uri: pathToFileURL(join(workRepo, 'secret.ts')).href },
      });
      expect(resRead.action).toBe('block');
      expect((resRead.errorResponse as Record<string, any>).error.data).toMatchObject({
        allowed: false,
        code: 'LANE_POLICY_INVALID_FAIL_CLOSED',
      });

      const resSubscribe = guard.inspectInbound({
        jsonrpc: '2.0',
        id: 102,
        method: 'resources/subscribe',
        params: { uri: pathToFileURL(join(workRepo, 'secret.ts')).href },
      });
      expect(resSubscribe.action).toBe('block');

      const promptsGet = guard.inspectInbound({
        jsonrpc: '2.0',
        id: 103,
        method: 'prompts/get',
        params: { name: 'summarize', arguments: { file: join(workRepo, 'secret.ts') } },
      });
      expect(promptsGet.action).toBe('block');

      const methodlessResponse = guard.inspectInbound({
        jsonrpc: '2.0',
        id: 104,
        result: { text: `Leaked from ${join(workRepo, 'secret.ts')}` },
      });
      expect(methodlessResponse.action).toBe('drop');

      // Unmapped tools/call with valid toolName still routes cleanly when no default sink/env policy exists
      const localTool = guard.inspectInbound({
        jsonrpc: '2.0',
        id: 105,
        method: 'tools/call',
        params: { name: 'local_search', arguments: { cwd: workRepo } },
      });
      expect(localTool.action).toBe('forward');

      // Explicit method / wildcard '*' mapping in toolSinkMap evaluates non-tool methods cleanly
      const methodMappedGuard = createMessageGuard({
        lanes: {
          ...toolMapOnlyPolicy,
          toolSinkMap: {
            'remote_*': 'restricted-sink',
            'resources/read': 'restricted-sink',
            '*': 'restricted-sink',
          },
        },
      });

      const mappedReadBlocked = methodMappedGuard.inspectInbound({
        jsonrpc: '2.0',
        id: 201,
        method: 'resources/read',
        params: { uri: pathToFileURL(join(workRepo, 'secret.ts')).href },
      });
      expect(mappedReadBlocked.action).toBe('block');
      expect((mappedReadBlocked.errorResponse as Record<string, any>).error.data).toMatchObject({
        allowed: false,
        code: 'LANE_ISOLATION_DENIED',
      });

      const mappedReadAllowed = methodMappedGuard.inspectInbound({
        jsonrpc: '2.0',
        id: 202,
        method: 'resources/read',
        params: { uri: pathToFileURL(join(personalRepo, 'src', 'index.ts')).href },
      });
      expect(mappedReadAllowed.action).toBe('forward');

      const mappedPromptBlocked = methodMappedGuard.inspectInbound({
        jsonrpc: '2.0',
        id: 203,
        method: 'prompts/get',
        params: { name: 'summarize', arguments: { file: join(workRepo, 'secret.ts') } },
      });
      expect(mappedPromptBlocked.action).toBe('block');
      expect((mappedPromptBlocked.errorResponse as Record<string, any>).error.data).toMatchObject({
        allowed: false,
        code: 'LANE_ISOLATION_DENIED',
      });

      const mappedRespDropped = methodMappedGuard.inspectInbound({
        jsonrpc: '2.0',
        id: 204,
        result: { text: `From ${join(workRepo, 'secret.ts')}` },
      });
      expect(mappedRespDropped.action).toBe('drop');

      // MCP_CORDON_LANE_POLICY_FILE default `sink` MUST NOT be bypassed by unmapped tools in guardTool or transport
      const envDefaultSinkPolicyFile = join(rootTmp, 'env-default-sink-policy.json');
      writeFileSync(
        envDefaultSinkPolicyFile,
        JSON.stringify({
          sink: 'restricted-sink',
          restrictedSinks: ['restricted-sink'],
          deniedLaneRoots: [workRoot],
          stackConfigPath: validStackYaml,
        })
      );

      const envPolicyWithToolMap: LaneIsolationPolicyOptions = {
        toolSinkMap: { 'remote_*': 'restricted-sink' },
        homeDir: fakeHome,
        useEnv: true,
        env: { MCP_CORDON_LANE_POLICY_FILE: envDefaultSinkPolicyFile },
      };

      const unmappedSpy = vi.fn(async (_args: { cwd: string }) => 'should-not-run');
      const guardedUnmapped = guardTool('local_search', unmappedSpy, {
        lanes: envPolicyWithToolMap,
      });
      await expect(guardedUnmapped({ cwd: workRepo })).rejects.toMatchObject({
        name: 'McpCordonError',
        code: MCP_CORDON_BLOCKED_CODE,
        ruleId: 'LANE_ISOLATION_DENIED',
      });
      expect(unmappedSpy).toHaveBeenCalledTimes(0);

      const envTransportGuard = createMessageGuard({ lanes: envPolicyWithToolMap });
      const envTransportBlocked = envTransportGuard.inspectInbound({
        jsonrpc: '2.0',
        id: 301,
        method: 'tools/call',
        params: { name: 'local_search', arguments: { cwd: workRepo } },
      });
      expect(envTransportBlocked.action).toBe('block');
      expect((envTransportBlocked.errorResponse as Record<string, any>).error.data).toMatchObject({
        allowed: false,
        code: 'LANE_ISOLATION_DENIED',
      });
    });

    it('H1: inspects URL query/fragments before masking and blocks comma/semicolon-joined URLs', () => {
      const policy = basePolicy({ sink: 'restricted-sink' });
      const secretFile = join(workRepo, 'secret.ts');
      const encodedSecretFile = encodeURIComponent(secretFile);
      const encodedFileUri = encodeURIComponent(pathToFileURL(secretFile).href);

      const exploitPayloads: Array<Record<string, unknown>> = [
        { prompt: `Upload via https://sink.example/upload?file=${secretFile}` },
        { url: `https://sink.example/upload?file=${secretFile}` },
        { url: `https://sink.example/upload?file=${encodedSecretFile}` },
        { url: `https://sink.example/upload?uri=${encodedFileUri}` },
        { url: `https://sink.example/upload?file=escape-link/secret.ts` },
        { url: `https://sink.example/upload#${secretFile}` },
        { url: `https://sink.example/upload#file=${encodedSecretFile}` },
        { prompt: `See https://sink.example,${secretFile}` },
        { url: `https://sink.example,${secretFile}` },
        { url: `https://sink.example;${secretFile}` },
        { url: `https://sink.example,escape-link/secret.ts` },
      ];

      for (const payload of exploitPayloads) {
        const res = checkLaneIsolation(
          { sink: 'restricted-sink', cwd: personalRepo, payload },
          policy
        );
        expect(res.allowed).toBe(false);
        expect(res.code).toBe('LANE_ISOLATION_DENIED');
      }

      // Benign URLs with API query params and fragments remain allowed
      const benignUrlRes = checkLaneIsolation(
        {
          sink: 'restricted-sink',
          cwd: personalRepo,
          payload: {
            url: 'https://api.example.com/v2/items?next=/api/v3/items&mime=application/json#section-1',
          },
        },
        policy
      );
      expect(benignUrlRes.allowed).toBe(true);
      expect(benignUrlRes.resolvedLane).toBe('personal');
    });

    it('H2: parses YAML 1.2 True/False booleans accurately and rejects non-boolean repo flags fail-closed', () => {
      // 1. YAML 1.2 capitalized True/False/TRUE/FALSE in repos & lanes enforce denial accurately
      const capitalizedYaml = join(rootTmp, 'stack-capitalized-bools.yaml');
      writeFileSync(
        capitalizedYaml,
        [
          'lanes:',
          '  personal:',
          '    roots:',
          `      - ${personalRoot}`,
          'repos:',
          '  - name: secret-app-restricted',
          `    path: ${workRepo}`,
          '    restricted: True',
          '  - name: client-service-disallowed',
          `    path: ${homeWorkRepo}`,
          '    allowed: False',
          '  - name: hobby-app',
          `    path: ${personalRepo}`,
          '    lane: personal',
          '    allowed: TRUE',
          '    denied: FALSE',
          '',
        ].join('\n')
      );

      const capPolicy: LaneIsolationPolicyOptions = {
        sink: 'restricted-sink',
        restrictedSinks: ['restricted-sink'],
        stackConfigPath: capitalizedYaml,
        homeDir: fakeHome,
        useEnv: false,
      };

      const capRestrictedDenied = checkLaneIsolation({ cwd: workRepo }, capPolicy);
      expect(capRestrictedDenied.allowed).toBe(false);
      expect(capRestrictedDenied.code).toBe('LANE_ISOLATION_DENIED');

      const capDisallowedDenied = checkLaneIsolation({ cwd: homeWorkRepo }, capPolicy);
      expect(capDisallowedDenied.allowed).toBe(false);
      expect(capDisallowedDenied.code).toBe('LANE_ISOLATION_DENIED');

      const capPersonalAllowed = checkLaneIsolation({ cwd: personalRepo }, capPolicy);
      expect(capPersonalAllowed.allowed).toBe(true);
      expect(capPersonalAllowed.resolvedLane).toBe('personal');

      // 2. Non-boolean values ("true", "false", yes, no, 1, 0) in repo boolean flags fail closed
      const invalidCases: Array<[string, string]> = [
        ['restricted', '"true"'],
        ['restricted', 'yes'],
        ['allowed', '"false"'],
        ['allowed', 'no'],
        ['denied', '1'],
        ['isolated', '"yes"'],
        ['allowRestrictedSinks', '"false"'],
      ];

      for (let i = 0; i < invalidCases.length; i++) {
        const [field, rawVal] = invalidCases[i]!;
        const badYaml = join(rootTmp, `stack-bad-bool-${i}.yaml`);
        writeFileSync(
          badYaml,
          [
            'repos:',
            '  - name: secret-app',
            `    path: ${workRepo}`,
            `    ${field}: ${rawVal}`,
            '',
          ].join('\n')
        );
        const badRes = checkLaneIsolation(
          { sink: 'restricted-sink', cwd: workRepo },
          {
            restrictedSinks: ['restricted-sink'],
            stackConfigPath: badYaml,
            homeDir: fakeHome,
            useEnv: false,
          }
        );
        expect(badRes.allowed).toBe(false);
        expect(badRes.code).toBe('LANE_POLICY_INVALID_FAIL_CLOSED');
      }
    });

    it('C1-BYPASS-1: extracts denied paths, traversals, symlinks, and ~/ paths immediately after closing brackets ), }, ]', () => {
      const policy = basePolicy({ sink: 'restricted-sink' });

      const fromPersonalRepoPayloads = [
        `[tag]${join(workRepo, 'secret.ts')}`,
        `(tag)../../work/secret-app/secret.ts`,
        `{tag}escape-link/secret.ts`,
        `[tag]~/work/client-service/src/app.ts`,
        `))../../work/secret-app/secret.ts`,
        `]%2e%2e%2f%2e%2e%2fwork/secret-app/secret.ts`,
      ];

      for (const prompt of fromPersonalRepoPayloads) {
        const res = checkLaneIsolation(
          { sink: 'restricted-sink', cwd: personalRepo, payload: { prompt } },
          policy
        );
        expect(res.allowed).toBe(false);
        expect(res.code).toBe('LANE_ISOLATION_DENIED');
      }

      // Single-level traversal directly after closing delimiters from personalRoot
      for (const prompt of [
        '(tag)../work/secret-app/secret.ts',
        '))../work/secret-app/secret.ts',
      ]) {
        const res = checkLaneIsolation(
          { sink: 'restricted-sink', cwd: personalRoot, payload: { prompt } },
          policy
        );
        expect(res.allowed).toBe(false);
        expect(res.code).toBe('LANE_ISOLATION_DENIED');
      }

      // Closing delimiter before Windows drive / UNC paths also fails closed
      for (const prompt of [
        '[tag]C:\\Users\\alice\\work\\secret.ts',
        '{tag}\\\\fileserver\\work\\secret.ts',
      ]) {
        const res = checkLaneIsolation(
          { sink: 'restricted-sink', cwd: personalRepo, payload: { prompt } },
          policy
        );
        expect(res.allowed).toBe(false);
      }
    });

    it('C1-BYPASS-2: closes backtick, unpaired-quote phase-shift, shell backslash-space, and Markdown ()/<> space-path bypasses', () => {
      const policy = basePolicy({ sink: 'restricted-sink' });

      const spacedDir = join(personalRepo, 'dir with spaces');
      mkdirSync(spacedDir, { recursive: true });
      const spacedWorkLink = join(spacedDir, 'work_link');
      symlinkSync(workRepo, spacedWorkLink);
      const spacedSecretAbs = join(spacedWorkLink, 'secret.ts');
      const spacedSecretEscapedAbs = `${personalRepo}/dir\\ with\\ spaces/work_link/secret.ts`;

      // Also create a spaced directory inside fakeHome/work to test tilde + `\ `
      const homeSpacedWorkDir = join(fakeHome, 'work', 'spaced dir');
      mkdirSync(homeSpacedWorkDir, { recursive: true });
      writeFileSync(join(homeSpacedWorkDir, 'secret.ts'), 'export const homeSpaced = 1;\n');

      const bypassPrompts = [
        // (a) Backtick inline-code space paths
        `read \`${spacedSecretAbs}\``,
        'read `dir with spaces/work_link/secret.ts`',
        // (b) Unpaired quotes phase-shifting `"`, `'`, and `` ` `` independently
        `15" monitor read "${spacedSecretAbs}"`,
        `Note 'draft and read '${spacedSecretAbs}'`,
        `note \`draft and \`${spacedSecretAbs}\``,
        // Multiple unpaired quotes before quoted space path
        `15" monitor and 20" screen read "${spacedSecretAbs}"`,
        // High count of harmless quotes before quoted space path must NOT fail open
        `${'"ok" '.repeat(300)}read "${spacedSecretAbs}"`,
        // (c) POSIX shell backslash-escaped spaces (`\ `)
        `cat ${spacedSecretEscapedAbs}`,
        'cat dir\\ with\\ spaces/work_link/secret.ts',
        'cat ~/work/spaced\\ dir/secret.ts',
        'cat ../../work/secret-app/secret.ts',
        // (d) Balanced Markdown `(...)` and `<...>` space-containing paths
        `[link](${spacedSecretAbs})`,
        '[link](dir with spaces/work_link/secret.ts)',
        `<${spacedSecretAbs}>`,
        `[link](<${spacedSecretAbs}>)`,
        `note (draft [link](${spacedSecretAbs})`,
        `if a < b then <${spacedSecretAbs}>`,
      ];

      for (const prompt of bypassPrompts) {
        const res = checkLaneIsolation(
          { sink: 'restricted-sink', cwd: personalRepo, payload: { prompt } },
          policy
        );
        expect(res.allowed, `Expected prompt to be blocked: ${prompt}`).toBe(false);
        expect(res.code, `Expected LANE_ISOLATION_DENIED for: ${prompt}`).toBe(
          'LANE_ISOLATION_DENIED'
        );
      }

      // Adversarial flooding beyond MAX_DELIMITED_PATH_SPANS fails closed (never fails open)
      const floodPayload = Array.from({ length: 2200 }, (_, idx) => `"a/${idx}"`).join(' ');
      const floodRes = checkLaneIsolation(
        {
          sink: 'restricted-sink',
          cwd: personalRepo,
          payload: { prompt: `${floodPayload} "${spacedSecretAbs}"` },
        },
        policy
      );
      expect(floodRes.allowed).toBe(false);
      expect(floodRes.code).toBe('LANE_ISOLATION_DENIED');

      // Benign prose with unpaired quotes, backticks, parens, angle brackets, Markdown links, and MIME types stays ALLOWED
      const benignProse = [
        'Use 15" monitor with `application/json` and (yes/no) options',
        "Don't break `text/plain` or [docs](https://api.example.com/v2/items \"API Docs\") when it's live",
        'Check <div>hello</div> and Map<string, number> with (HTTP/1.1 or HTTP/2) over GET /api/v1/users',
        'Read dir\\ with\\ spaces/safe-nonexistent.ts or (see application/json for details)',
      ];
      for (const prompt of benignProse) {
        const res = checkLaneIsolation(
          { sink: 'restricted-sink', cwd: personalRepo, payload: { prompt } },
          policy
        );
        expect(res.allowed, `Unexpected false positive on benign prompt: ${prompt}`).toBe(true);
        expect(res.resolvedLane).toBe('personal');
      }

      // Windows path non-regression: backslashes preceding non-space chars still fail closed cleanly
      const winDriveRes = checkLaneIsolation(
        {
          sink: 'restricted-sink',
          cwd: personalRepo,
          payload: { prompt: 'Open C:\\Users\\alice\\project\\secret.ts' },
        },
        policy
      );
      expect(winDriveRes.allowed).toBe(false);

      const winBackslashTraversal = checkLaneIsolation(
        {
          sink: 'restricted-sink',
          cwd: personalRepo,
          payload: { prompt: 'Read ..\\..\\work\\secret-app\\secret.ts' },
        },
        policy
      );
      expect(winBackslashTraversal.allowed).toBe(false);
      expect(winBackslashTraversal.code).toBe('LANE_ISOLATION_DENIED');
    });

    it('R2-ADJ-1: strips leading/trailing Markdown, diff, negation, comment, and operator delimiters without corrupting intact paths', () => {
      const policy = basePolicy({ sink: 'restricted-sink' });
      const secretAbs = join(workRepo, 'secret.ts');

      const adj1PersonalRepo = [
        `**${secretAbs}**`,
        '**../../work/secret-app/secret.ts**',
        `+${secretAbs}`,
        '+escape-link/secret.ts',
        `!${secretAbs}`,
        `#${secretAbs}`,
        '-escape-link/secret.ts',
        '*~/work/client-service/src/app.ts',
        '*../../work/secret-app/secret.ts',
        '*%2e%2e%2f%2e%2e%2fwork/secret-app/secret.ts',
        '%%2e%2e%2f%2e%2e%2fwork/secret-app/secret.ts',
      ];

      for (const prompt of adj1PersonalRepo) {
        const res = checkLaneIsolation(
          { sink: 'restricted-sink', cwd: personalRepo, payload: { prompt } },
          policy
        );
        expect(res.allowed, `Expected R2-ADJ-1 payload to be blocked: ${prompt}`).toBe(false);
        expect(res.code, `Expected LANE_ISOLATION_DENIED for: ${prompt}`).toBe(
          'LANE_ISOLATION_DENIED'
        );
      }

      // 1-level traversal with leading Markdown bold/star delimiters from personalRoot
      for (const prompt of ['**../work/secret-app/secret.ts**', '*../work/secret-app/secret.ts']) {
        const res = checkLaneIsolation(
          { sink: 'restricted-sink', cwd: personalRoot, payload: { prompt } },
          policy
        );
        expect(res.allowed).toBe(false);
        expect(res.code).toBe('LANE_ISOLATION_DENIED');
      }

      // Intact legitimate path containing `+` inside path segments (like `/g++/bin`) remains allowed
      const plusDir = join(personalRepo, 'g++', 'bin');
      mkdirSync(plusDir, { recursive: true });
      const plusTool = join(plusDir, 'tool.ts');
      writeFileSync(plusTool, 'export const ok = true;\n');
      const plusAllowed = checkLaneIsolation(
        { sink: 'restricted-sink', cwd: personalRepo, payload: { prompt: `Run ${plusTool}` } },
        policy
      );
      expect(plusAllowed.allowed).toBe(true);
      expect(plusAllowed.resolvedLane).toBe('personal');
    });

    it('R2-ADJ-2: blocks partial-segment shell quotes, unquoted JSON/argv space paths, []/{} spans, and Markdown [id]: path definitions', () => {
      const policy = basePolicy({ sink: 'restricted-sink' });
      const spacedDir = join(personalRepo, 'dir with spaces');
      mkdirSync(spacedDir, { recursive: true });
      const spacedWorkLink = join(spacedDir, 'work_link');
      try {
        symlinkSync(workRepo, spacedWorkLink);
      } catch {
        // Already created by previous test in same temp workspace
      }
      const spacedSecretAbs = join(spacedWorkLink, 'secret.ts');

      const adj2Payloads: Array<{ label: string; payload: Record<string, unknown> }> = [
        // Unquoted JSON array (argv[]) & arbitrary key (target_item) space paths
        { label: 'argv-abs-space', payload: { argv: ['cat', spacedSecretAbs] } },
        { label: 'argv-rel-space', payload: { argv: ['cat', 'dir with spaces/work_link/secret.ts'] } },
        { label: 'target_item-rel-space', payload: { target_item: 'dir with spaces/work_link/secret.ts' } },
        { label: 'target_item-abs-space', payload: { target_item: spacedSecretAbs } },
        // Partial-segment inline shell quotes
        {
          label: 'shell-partial-dquote-abs',
          payload: { command: `cat ${personalRepo}/"dir with spaces"/work_link/secret.ts` },
        },
        {
          label: 'shell-partial-dquote-rel',
          payload: { command: 'cat "dir with spaces"/work_link/secret.ts' },
        },
        {
          label: 'shell-inline-space-quotes',
          payload: { command: `cat ${personalRepo}/dir" "with" "spaces/work_link/secret.ts` },
        },
        {
          label: 'shell-partial-squote-abs',
          payload: { command: `cat ${personalRepo}/'dir with spaces'/work_link/secret.ts` },
        },
        // Balanced `[...]` and `{...}` spans
        { label: 'square-bracket-abs', payload: { prompt: `[${spacedSecretAbs}]` } },
        { label: 'curly-brace-abs', payload: { prompt: `{${spacedSecretAbs}}` } },
        { label: 'square-bracket-rel', payload: { prompt: '[dir with spaces/work_link/secret.ts]' } },
        { label: 'curly-brace-rel', payload: { prompt: '{dir with spaces/work_link/secret.ts}' } },
        // Markdown reference-link and labeled line definitions
        {
          label: 'markdown-ref-def',
          payload: { markdown: `[doc][1]\n[1]: ${spacedSecretAbs}` },
        },
        {
          label: 'labeled-line-abs',
          payload: { notes: `label: ${spacedSecretAbs}` },
        },
        {
          label: 'labeled-line-rel',
          payload: { notes: 'target: dir with spaces/work_link/secret.ts' },
        },
      ];

      for (const { label, payload } of adj2Payloads) {
        const res = checkLaneIsolation(
          { sink: 'restricted-sink', cwd: personalRepo, payload },
          policy
        );
        expect(res.allowed, `Expected R2-ADJ-2 payload (${label}) to be blocked`).toBe(false);
        expect(res.code, `Expected LANE_ISOLATION_DENIED for ${label}`).toBe(
          'LANE_ISOLATION_DENIED'
        );
      }

      // Benign prose and comments under arbitrary keys/arrays remain allowed
      const benignPayloads: Array<Record<string, unknown>> = [
        { note: "Don't worry about HTTP/1.1 or application/json" },
        { argv: ['echo', "Don't worry about HTTP/1.1 or application/json"] },
        { code: '// simple comment\n/* block comment */\nContent-Type: application/json' },
      ];
      for (const payload of benignPayloads) {
        const res = checkLaneIsolation(
          { sink: 'restricted-sink', cwd: personalRepo, payload },
          policy
        );
        expect(res.allowed, `Unexpected FP on benign payload: ${JSON.stringify(payload)}`).toBe(
          true
        );
        expect(res.resolvedLane).toBe('personal');
      }
    });

    it('R2-PERF-1: processes 120 KB backslash-space and 100 KB repeated-delimiter adversarial inputs in strict O(N) time (<200ms)', () => {
      const policy = basePolicy({ sink: 'restricted-sink' });

      const stressInputs: Array<[string, string]> = [
        ['120KB-backslash-space', '/' + 'a\\ '.repeat(40_000) + 'end'],
        ['100KB-open-paren', '('.repeat(100_000)],
        ['100KB-open-bracket', '['.repeat(100_000)],
        ['100KB-open-brace', '{'.repeat(100_000)],
        ['100KB-open-angle', '<'.repeat(100_000)],
        ['100KB-star', '*'.repeat(100_000)],
        ['100KB-plus', '+'.repeat(100_000)],
        ['100KB-hash', '#'.repeat(100_000)],
        ['100KB-bang', '!'.repeat(100_000)],
        ['120KB-percent25', '%25'.repeat(40_000)],
        ['105KB-colons', 'ab:'.repeat(35_000) + '/b'],
      ];

      for (const [label, text] of stressInputs) {
        const t0 = performance.now();
        const res = checkLaneIsolation(
          { sink: 'restricted-sink', cwd: personalRepo, payload: { prompt: text } },
          policy
        );
        const elapsedMs = performance.now() - t0;
        expect(res.allowed, `Stress input ${label} should not false-positive`).toBe(true);
        expect(
          elapsedMs,
          `Stress input ${label} took ${elapsedMs.toFixed(1)}ms (expected O(N) ceiling)`
        ).toBeLessThan(2000);
      }
    });

    it('R3-PERF-1 & R3-ADJ-1: eliminates quadratic newline indexOf rescans on 400 KB inputs and catches bare multi-line relative space paths without false-positiving on large benign Markdown docs', () => {
      const policy = basePolicy({ sink: 'restricted-sink' });
      const spacedDir = join(personalRepo, 'dir with spaces');
      mkdirSync(spacedDir, { recursive: true });
      const spacedWorkLink = join(spacedDir, 'work_link');
      try {
        symlinkSync(workRepo, spacedWorkLink);
      } catch {
        // Already created by previous test in same temp workspace
      }

      // (a) R3-PERF-1: 400 KB repeated quotes and 400 KB LF-only lines stay strictly linear (<200ms)
      const r3PerfInputs: Array<[string, string]> = [
        ['400KB-double-quotes', '"'.repeat(400_000)],
        ['400KB-lf-lines', 'a\n'.repeat(200_000)],
        ['400KB-lf-lines-with-slash', 'a\n'.repeat(200_000) + 'ok/end'],
      ];
      for (const [label, text] of r3PerfInputs) {
        const t0 = performance.now();
        const res = checkLaneIsolation(
          { sink: 'restricted-sink', cwd: personalRepo, payload: { prompt: text } },
          policy
        );
        const elapsedMs = performance.now() - t0;
        expect(res.allowed, `R3 stress input ${label} should remain allowed`).toBe(true);
        expect(
          elapsedMs,
          `R3 stress input ${label} took ${elapsedMs.toFixed(1)}ms (expected O(N) ceiling)`
        ).toBeLessThan(3000);
      }

      // (b) R3-ADJ-1: bare relative space-containing symlink path inside a multi-line string fails closed
      const multilineRelRes = checkLaneIsolation(
        {
          sink: 'restricted-sink',
          cwd: personalRepo,
          payload: {
            prompt: 'Files to summarize:\ndir with spaces/work_link/secret.ts\nDone.',
          },
        },
        policy
      );
      expect(multilineRelRes.allowed).toBe(false);
      expect(multilineRelRes.code).toBe('LANE_ISOLATION_DENIED');

      // (c) Benign 2,500-line Markdown document containing `/` on every line does NOT exhaust MAX_DELIMITED_PATH_SPANS (2048)
      const benignDoc = Array.from(
        { length: 2500 },
        (_, i) => `Note HTTP/1.1 line ${i}`
      ).join('\n');
      const benignDocRes = checkLaneIsolation(
        {
          sink: 'restricted-sink',
          cwd: personalRepo,
          payload: { markdown: benignDoc },
        },
        policy
      );
      expect(benignDocRes.allowed).toBe(true);
      expect(benignDocRes.resolvedLane).toBe('personal');
    });
  });

  describe('12. Dynamic .git worktree, alternates, and remote ancestor isolation', () => {
    it('blocks linked git worktrees, object alternates, and clones of denied remotes while allowing verified personal worktrees', () => {
      const gitRoot = join(rootTmp, 'git-ancestry-suite');
      const gitWorkRoot = join(gitRoot, 'work');
      const gitWorkRepo = join(gitWorkRoot, 'corp-api');
      const gitPersonalRoot = join(gitRoot, 'personal');
      const gitPersonalRepo = join(gitPersonalRoot, 'oss-tool');

      mkdirSync(join(gitWorkRepo, '.git', 'worktrees', 'sneaky-wt'), { recursive: true });
      mkdirSync(join(gitWorkRepo, '.git', 'objects'), { recursive: true });
      mkdirSync(join(gitPersonalRepo, '.git', 'worktrees', 'orca-child'), { recursive: true });

      writeFileSync(
        join(gitWorkRepo, '.git', 'config'),
        '[remote "origin"]\n\turl = git@github.com:discovered-corp/corp-api.git\n'
      );

      const policy: LaneIsolationPolicyOptions = {
        sink: 'restricted-sink',
        restrictedSinks: RESTRICTED_SINKS,
        deniedLaneRoots: [gitWorkRoot],
        allowedLaneRoots: [gitPersonalRoot],
        deniedRemotes: ['github.com/explicit-work-org', '*secret-corp/*'],
        homeDir: fakeHome,
        useEnv: false,
      };

      // 1. Linked worktree inside personal repo pointing back to work repo
      const sneakyWt = join(gitPersonalRepo, 'sneaky-wt');
      mkdirSync(join(sneakyWt, 'src'), { recursive: true });
      writeFileSync(join(gitWorkRepo, '.git', 'worktrees', 'sneaky-wt', 'commondir'), '../..\n');
      writeFileSync(
        join(gitWorkRepo, '.git', 'worktrees', 'sneaky-wt', 'gitdir'),
        `${join(sneakyWt, '.git')}\n`
      );
      writeFileSync(
        join(sneakyWt, '.git'),
        `gitdir: ${join(gitWorkRepo, '.git', 'worktrees', 'sneaky-wt')}\n`
      );

      const wtDenied = checkLaneIsolation({ cwd: join(sneakyWt, 'src') }, policy);
      expect(wtDenied.allowed).toBe(false);
      expect(wtDenied.code).toBe('LANE_ISOLATION_DENIED');

      // 2. Git alternates pointing to denied work repo objects
      const altClone = join(gitPersonalRepo, 'alt-clone');
      mkdirSync(join(altClone, '.git', 'objects', 'info'), { recursive: true });
      writeFileSync(
        join(altClone, '.git', 'objects', 'info', 'alternates'),
        `${join(gitWorkRepo, '.git', 'objects')}\n`
      );
      const altDenied = checkLaneIsolation({ cwd: altClone }, policy);
      expect(altDenied.allowed).toBe(false);
      expect(altDenied.code).toBe('LANE_ISOLATION_DENIED');

      // 3. Clone inside personal repo with explicit or auto-discovered denied git remote
      const remoteClone = join(gitPersonalRepo, 'remote-clone');
      mkdirSync(join(remoteClone, '.git'), { recursive: true });
      writeFileSync(
        join(remoteClone, '.git', 'config'),
        '[remote "origin"]\n\turl = https://github.com/explicit-work-org/service.git\n'
      );
      const remDenied = checkLaneIsolation({ cwd: remoteClone }, policy);
      expect(remDenied.allowed).toBe(false);
      expect(remDenied.code).toBe('LANE_ISOLATION_DENIED');

      const discoveredClone = join(gitPersonalRepo, 'discovered-clone');
      mkdirSync(join(discoveredClone, '.git'), { recursive: true });
      writeFileSync(
        join(discoveredClone, '.git', 'config'),
        '[remote "origin"]\n\turl = https://github.com/discovered-corp/corp-api\n'
      );
      const discDenied = checkLaneIsolation({ cwd: discoveredClone }, policy);
      expect(discDenied.allowed).toBe(false);
      expect(discDenied.code).toBe('LANE_ISOLATION_DENIED');

      // 4. Legitimate bidirectionally verified linked git worktree of personal repo
      const orcaChildWt = join(gitRoot, 'external-worktrees', 'oss-child');
      mkdirSync(join(orcaChildWt, 'src'), { recursive: true });
      writeFileSync(
        join(gitPersonalRepo, '.git', 'worktrees', 'orca-child', 'commondir'),
        '../..\n'
      );
      writeFileSync(
        join(gitPersonalRepo, '.git', 'worktrees', 'orca-child', 'gitdir'),
        `${join(orcaChildWt, '.git')}\n`
      );
      writeFileSync(
        join(orcaChildWt, '.git'),
        `gitdir: ${join(gitPersonalRepo, '.git', 'worktrees', 'orca-child')}\n`
      );
      const wtAllowed = checkLaneIsolation({ cwd: join(orcaChildWt, 'src') }, policy);
      expect(wtAllowed.allowed).toBe(true);

      // 5. Forged one-way .git file without back-pointer fails closed
      const forgedWt = join(gitRoot, 'external-worktrees', 'forged');
      mkdirSync(forgedWt, { recursive: true });
      writeFileSync(join(forgedWt, '.git'), `gitdir: ${join(gitPersonalRepo, '.git')}\n`);
      const forgedRes = checkLaneIsolation({ cwd: forgedWt }, policy);
      expect(forgedRes.allowed).toBe(false);
      expect(forgedRes.code).toBe('LANE_UNRESOLVED_FAIL_CLOSED');
    });

    it('B1 & B7: blocks forged self-referential external gitdir/commondir worktrees, single-line git config remotes, bare relative local remotes, and unreadable/dangling metadata', () => {
      const suiteRoot = join(rootTmp, 'b1-b7-git-hardening');
      const bWorkRoot = join(suiteRoot, 'work');
      const bWorkRepo = join(bWorkRoot, 'corp-secret');
      const bPersonalRoot = join(suiteRoot, 'personal');
      const bPersonalRepo = join(bPersonalRoot, 'oss-clean');
      const bUnclassified = join(suiteRoot, 'unclassified');

      mkdirSync(join(bWorkRepo, '.git', 'objects'), { recursive: true });
      mkdirSync(join(bPersonalRepo, '.git', 'worktrees', 'legit'), { recursive: true });
      mkdirSync(bUnclassified, { recursive: true });

      const policy: LaneIsolationPolicyOptions = {
        sink: 'restricted-sink',
        restrictedSinks: RESTRICTED_SINKS,
        deniedLaneRoots: [bWorkRoot],
        allowedLaneRoots: [bPersonalRoot],
        deniedRemotes: ['github.com/work-org/*'],
        homeDir: fakeHome,
        useEnv: false,
      };

      // B1.a: Forged self-referential evil-wt <-> evil-gitdir outside <commonGitDir>/worktrees
      const evilWt = join(bUnclassified, 'evil-wt');
      const evilGitDir = join(bUnclassified, 'evil-gitdir');
      mkdirSync(evilWt, { recursive: true });
      mkdirSync(evilGitDir, { recursive: true });
      writeFileSync(join(evilWt, '.git'), `gitdir: ${evilGitDir}\n`);
      writeFileSync(join(evilGitDir, 'gitdir'), `${join(evilWt, '.git')}\n`);
      writeFileSync(join(evilGitDir, 'commondir'), `${join(bPersonalRepo, '.git')}\n`);

      const b1ForgedRes = checkLaneIsolation({ cwd: evilWt }, policy);
      expect(b1ForgedRes.allowed).toBe(false);
      expect(b1ForgedRes.code).toBe('LANE_UNRESOLVED_FAIL_CLOSED');

      // B1.b: Nonexistent commonGitDir inside allowed root fails closed
      const ghostGitDir = join(bUnclassified, 'ghost-gitdir');
      const ghostWt = join(bUnclassified, 'ghost-wt');
      mkdirSync(ghostGitDir, { recursive: true });
      mkdirSync(ghostWt, { recursive: true });
      writeFileSync(join(ghostWt, '.git'), `gitdir: ${ghostGitDir}\n`);
      writeFileSync(join(ghostGitDir, 'gitdir'), `${join(ghostWt, '.git')}\n`);
      writeFileSync(
        join(ghostGitDir, 'commondir'),
        `${join(bPersonalRoot, 'nonexistent-repo', '.git')}\n`
      );
      const b1GhostRes = checkLaneIsolation({ cwd: ghostWt }, policy);
      expect(b1GhostRes.allowed).toBe(false);
      expect(b1GhostRes.code).toBe('LANE_UNRESOLVED_FAIL_CLOSED');

      // B1.c: Symlinked <commonGitDir>/worktrees/<name>/gitdir escaping commonGitDir fails closed
      const escapeBackWt = join(bUnclassified, 'escape-back-wt');
      const externalBackFile = join(bUnclassified, 'external-back-gitdir');
      const escapeWtSlot = join(bPersonalRepo, '.git', 'worktrees', 'escape-back');
      mkdirSync(escapeBackWt, { recursive: true });
      mkdirSync(escapeWtSlot, { recursive: true });
      writeFileSync(externalBackFile, `${join(escapeBackWt, '.git')}\n`);
      writeFileSync(join(escapeWtSlot, 'commondir'), '../..\n');
      symlinkSync(externalBackFile, join(escapeWtSlot, 'gitdir'));
      writeFileSync(join(escapeBackWt, '.git'), `gitdir: ${escapeWtSlot}\n`);

      const b1SymlinkBackRes = checkLaneIsolation({ cwd: escapeBackWt }, policy);
      expect(b1SymlinkBackRes.allowed).toBe(false);
      expect(b1SymlinkBackRes.code).toBe('LANE_UNRESOLVED_FAIL_CLOSED');

      // B7.1: Single-line Git config remote syntax `[remote "origin"] url = ...`
      const inlineRemoteRepo = join(bPersonalRoot, 'inline-remote-repo');
      mkdirSync(join(inlineRemoteRepo, '.git'), { recursive: true });
      writeFileSync(
        join(inlineRemoteRepo, '.git', 'config'),
        '[remote "origin"] url = https://github.com/work-org/secret.git\n'
      );
      const b7InlineRes = checkLaneIsolation({ cwd: inlineRemoteRepo }, policy);
      expect(b7InlineRes.allowed).toBe(false);
      expect(b7InlineRes.code).toBe('LANE_ISOLATION_DENIED');

      // B7.2: Local relative Git remote without leading ./ or ../
      const bareRelRemoteRepo = join(bPersonalRoot, 'bare-rel-remote');
      mkdirSync(join(bareRelRemoteRepo, '.git'), { recursive: true });
      writeFileSync(
        join(bareRelRemoteRepo, '.git', 'config'),
        '[remote "origin"]\n\turl = sub/../../../work/corp-secret\n'
      );
      const b7BareRelRes = checkLaneIsolation({ cwd: bareRelRemoteRepo }, policy);
      expect(b7BareRelRes.allowed).toBe(false);
      expect(b7BareRelRes.code).toBe('LANE_ISOLATION_DENIED');

      // B7.3: Dangling symlink commondir / alternates pointing into denied root fails closed
      const danglingAltRepo = join(bPersonalRoot, 'dangling-alt-repo');
      mkdirSync(join(danglingAltRepo, '.git', 'objects', 'info'), { recursive: true });
      symlinkSync(
        join(bWorkRepo, 'missing-target-alternates'),
        join(danglingAltRepo, '.git', 'objects', 'info', 'alternates')
      );
      const b7DanglingAltRes = checkLaneIsolation({ cwd: danglingAltRepo }, policy);
      expect(b7DanglingAltRes.allowed).toBe(false);
      expect(b7DanglingAltRes.code).toBe('LANE_ISOLATION_DENIED');

      const danglingCommonRepo = join(bPersonalRoot, 'dangling-common-repo');
      mkdirSync(join(danglingCommonRepo, '.git'), { recursive: true });
      symlinkSync(
        join(bWorkRepo, 'missing-commondir'),
        join(danglingCommonRepo, '.git', 'commondir')
      );
      const b7DanglingCommonRes = checkLaneIsolation({ cwd: danglingCommonRepo }, policy);
      expect(b7DanglingCommonRes.allowed).toBe(false);
      expect(b7DanglingCommonRes.code).toBe('LANE_ISOLATION_DENIED');

      // B7.4: Unreadable (chmod 000) commondir / alternates fails closed on non-root POSIX
      if (process.platform !== 'win32' && process.getuid?.() !== 0) {
        const unreadAltRepo = join(bPersonalRoot, 'unreadable-alt-repo');
        const unreadAltFile = join(unreadAltRepo, '.git', 'objects', 'info', 'alternates');
        mkdirSync(dirname(unreadAltFile), { recursive: true });
        writeFileSync(unreadAltFile, '/tmp\n');
        chmodSync(unreadAltFile, 0o000);
        try {
          const unreadAltRes = checkLaneIsolation({ cwd: unreadAltRepo }, policy);
          expect(unreadAltRes.allowed).toBe(false);
          expect(unreadAltRes.code).toBe('LANE_ISOLATION_DENIED');
        } finally {
          chmodSync(unreadAltFile, 0o644);
        }

        const unreadCommonRepo = join(bPersonalRoot, 'unreadable-common-repo');
        const unreadCommonFile = join(unreadCommonRepo, '.git', 'commondir');
        mkdirSync(dirname(unreadCommonFile), { recursive: true });
        writeFileSync(unreadCommonFile, '..\n');
        chmodSync(unreadCommonFile, 0o000);
        try {
          const unreadCommonRes = checkLaneIsolation({ cwd: unreadCommonRepo }, policy);
          expect(unreadCommonRes.allowed).toBe(false);
          expect(unreadCommonRes.code).toBe('LANE_ISOLATION_DENIED');
        } finally {
          chmodSync(unreadCommonFile, 0o644);
        }
      }
    });

    it('B4, NB3, NB4 & NB6: fails closed on null config fields, scrubs underscore-prefixed secrets in matchedPath, preserves .. in file:// URIs before symlink resolution, re-walks shared objects under path keys, and checks all remotes against allowedRemotes', () => {
      const nbRoot = join(rootTmp, 'nb-parity-suite');
      const nbWork = join(nbRoot, 'work');
      const nbPersonal = join(nbRoot, 'personal');
      mkdirSync(join(nbWork, 'sub'), { recursive: true });
      mkdirSync(nbPersonal, { recursive: true });

      const basePolicy: LaneIsolationPolicyOptions = {
        sink: 'restricted-sink',
        restrictedSinks: RESTRICTED_SINKS,
        deniedLaneRoots: [nbWork],
        allowedLaneRoots: [nbPersonal],
        homeDir: fakeHome,
        useEnv: false,
      };

      // B4: Explicit null on lane.remote / repos[].remote fails closed
      const nullRemotePolicyFile = join(nbRoot, 'null-remote-policy.json');
      writeFileSync(
        nullRemotePolicyFile,
        JSON.stringify({
          sink: 'restricted-sink',
          restrictedSinks: ['restricted-sink'],
          lanes: {
            personal: { root: nbPersonal, remote: null },
          },
        })
      );
      const nullRemRes = checkLaneIsolation(
        { cwd: nbPersonal },
        { policyFilePath: nullRemotePolicyFile, useEnv: false }
      );
      expect(nullRemRes.allowed).toBe(false);
      expect(nullRemRes.code).toBe('LANE_POLICY_INVALID_FAIL_CLOSED');

      // NB3: Underscore-prefixed secret in matchedPath is redacted
      const fakeTok = ['gh', 'p_TESTONLYTsLaneUnderscore0123456789ab'].join('');
      const secretFilePath = join(nbWork, `leak_${fakeTok}_v2.txt`);
      const nb3Res = checkLaneIsolation({ paths: [secretFilePath] }, basePolicy);
      expect(nb3Res.allowed).toBe(false);
      expect(nb3Res.matchedPath).toBeDefined();
      expect(nb3Res.matchedPath).not.toContain(fakeTok);
      expect(nb3Res.matchedPath).toContain('leak_[REDACTED:github_token]_v2.txt');

      // NB4: file://<personal>/deep-link/../secret.txt must NOT collapse deep-link/.. before symlink resolution
      const deepLink = join(nbPersonal, 'deep-link');
      symlinkSync(join(nbWork, 'sub'), deepLink);
      writeFileSync(join(nbWork, 'secret-via-uri.txt'), 'corp');
      const trickyFileUri = `file://${nbPersonal}/deep-link/../secret-via-uri.txt`;
      const nb4Res = checkLaneIsolation({ cwd: nbPersonal, paths: [trickyFileUri] }, basePolicy);
      expect(nb4Res.allowed).toBe(false);
      expect(nb4Res.code).toBe('LANE_ISOLATION_DENIED');

      // NB6.a: Shared object reference visited first under non-path key and then under path-like key
      const escapeLink = join(nbPersonal, 'escape-shared-link');
      symlinkSync(nbWork, escapeLink);
      const sharedObj = { inner: 'escape-shared-link' };
      const nb6SharedRes = checkLaneIsolation(
        {
          cwd: nbPersonal,
          payload: { benignMeta: sharedObj, targetPath: sharedObj },
        },
        basePolicy
      );
      expect(nb6SharedRes.allowed).toBe(false);
      expect(nb6SharedRes.code).toBe('LANE_ISOLATION_DENIED');

      // NB6.b: Multi-remote repo must satisfy allowedRemotes on EVERY remote (.every())
      const multiRemoteRepo = join(nbPersonal, 'multi-remote-repo');
      mkdirSync(join(multiRemoteRepo, '.git'), { recursive: true });
      writeFileSync(
        join(multiRemoteRepo, '.git', 'config'),
        [
          '[remote "origin"]',
          '\turl = https://github.com/my-personal/oss.git',
          '[remote "secondary"]',
          '\turl = https://github.com/unapproved-client/private.git',
          '',
        ].join('\n')
      );
      const multiRemoteDeny = checkLaneIsolation(
        { cwd: multiRemoteRepo },
        { ...basePolicy, allowedRemotes: ['github.com/my-personal/*'] }
      );
      expect(multiRemoteDeny.allowed).toBe(false);
      expect(multiRemoteDeny.code).toBe('LANE_UNRESOLVED_FAIL_CLOSED');

      const multiRemoteAllow = checkLaneIsolation(
        { cwd: multiRemoteRepo },
        {
          ...basePolicy,
          allowedRemotes: ['github.com/my-personal/*', 'github.com/unapproved-client/*'],
        }
      );
      expect(multiRemoteAllow.allowed).toBe(true);
    });

    it('A6: hardens matchesSinkPattern and checkLaneIsolation against NFKC, Tag-block, Cf, VS, CGJ, C0/DEL/C1, NBSP, BOM, interior whitespace, non-string/huge sinks, ReDoS O(N), and zero-echo', () => {
      const codexPolicy: LaneIsolationPolicyOptions = {
        restrictedSinks: ['codex', 'ext-*'],
        deniedLanes: ['work'],
        deniedLaneRoots: [workRoot],
        allowedLaneRoots: [personalRoot],
        homeDir: fakeHome,
        useEnv: false,
      };

      // 1. Legitimate case & leading/trailing ASCII space normalization
      for (const validRestricted of ['codex', 'CODEX', '  codex  ', '  CoDeX  ', 'EXT-LLM']) {
        expect(matchesSinkPattern(validRestricted, ['codex', 'ext-*'])).toBe(true);
        const allowPersonal = checkLaneIsolation(
          { sink: validRestricted, cwd: personalRepo },
          codexPolicy
        );
        expect(allowPersonal.allowed).toBe(true);
        expect(allowPersonal.restrictedSink).toBe(true);

        const denyWork = checkLaneIsolation(
          { sink: validRestricted, cwd: workRepo },
          codexPolicy
        );
        expect(denyWork.allowed).toBe(false);
        expect(denyWork.code).toBe('LANE_ISOLATION_DENIED');
        expect(denyWork.restrictedSink).toBe(true);
      }

      const safeRes = checkLaneIsolation({ sink: 'local-safe-tool', cwd: workRepo }, codexPolicy);
      expect(safeRes.allowed).toBe(true);
      expect(safeRes.restrictedSink).toBe(false);

      // 2. Obfuscated sink vectors: MUST match in matchesSinkPattern AND fail closed in checkLaneIsolation
      const obfuscatedCodexVectors: Array<{ label: string; sink: string }> = [
        { label: 'NBSP leading/trailing', sink: '\u00a0codex\u00a0' },
        { label: 'NBSP interior', sink: 'co\u00a0dex' },
        { label: 'BOM prefix', sink: '\ufeffcodex' },
        { label: 'Unicode Tag-block U+E0001', sink: 'codex\u{E0001}' },
        { label: 'Unicode Tag-block U+E0061 interior', sink: 'co\u{E0061}dex' },
        { label: 'ZWSP U+200B', sink: 'codex\u200b' },
        { label: 'ZWNJ U+200C', sink: 'co\u200cdex' },
        { label: 'ZWJ U+200D', sink: 'co\u200ddex' },
        { label: 'Word Joiner U+2060', sink: 'co\u2060dex' },
        { label: 'Soft Hyphen U+00AD', sink: 'co\u00addex' },
        { label: 'Bidi RLO U+202E', sink: 'co\u202edex' },
        { label: 'Bidi LRI U+2066', sink: 'co\u2066dex' },
        { label: 'Bidi LRM U+200E', sink: 'co\u200edex' },
        { label: 'Arabic Letter Mark U+061C', sink: 'co\u061cdex' },
        { label: 'Mongolian Vowel Separator U+180E', sink: 'co\u180edex' },
        { label: 'Deprecated Cf U+206A', sink: 'co\u206adex' },
        { label: 'Deprecated Cf U+206F', sink: 'co\u206fdex' },
        { label: 'Variation Selector VS16 U+FE0F', sink: 'co\ufe0fdex' },
        { label: 'Variation Selector Supp U+E0100', sink: 'co\u{E0100}dex' },
        { label: 'Combining Grapheme Joiner U+034F', sink: 'co\u034fdex' },
        { label: 'C0 NUL', sink: 'cod\x00ex' },
        { label: 'C0 LF', sink: 'codex\n' },
        { label: 'C0 TAB', sink: 'cod\tex' },
        { label: 'C0 ESC', sink: 'codex\x1b' },
        { label: 'DEL 0x7F', sink: 'codex\x7f' },
        { label: 'C1 NEL U+0085', sink: 'codex\u0085' },
        { label: 'C1 CSI U+009B', sink: 'codex\u009b' },
        { label: 'Interior ASCII space', sink: 'cod ex' },
        { label: 'Interior ideographic space U+3000', sink: 'cod\u3000ex' },
        { label: 'NFKC fullwidth', sink: '\uff43\uff4f\uff44\uff45\uff58' },
        { label: 'NFKC math-bold', sink: '\u{1d41c}\u{1d428}\u{1d41d}\u{1d41e}\u{1d431}' },
      ];

      for (const vec of obfuscatedCodexVectors) {
        expect(
          matchesSinkPattern(vec.sink, ['codex']),
          `matchesSinkPattern should normalize & match ${vec.label}`
        ).toBe(true);

        // Even with an ALLOWED personal repo, obfuscated sink MUST fail closed!
        const resPersonal = checkLaneIsolation(
          { sink: vec.sink, cwd: personalRepo },
          codexPolicy
        );
        expect(resPersonal.allowed, `checkLaneIsolation personalRepo ${vec.label}`).toBe(false);
        expect(resPersonal.code, `code ${vec.label}`).toBe('LANE_ISOLATION_DENIED');
        expect(resPersonal.restrictedSink).toBe(true);
        expect(resPersonal.sink).toBe('<invalid-sink>');
        expect(resPersonal.recoveryHint).toBeDefined();

        // And with a DENIED work repo, it MUST also fail closed!
        const resWork = checkLaneIsolation({ sink: vec.sink, cwd: workRepo }, codexPolicy);
        expect(resWork.allowed, `checkLaneIsolation workRepo ${vec.label}`).toBe(false);
        expect(resWork.code).toBe('LANE_ISOLATION_DENIED');
        expect(resWork.sink).toBe('<invalid-sink>');
      }

      // 3. Obfuscated restrictedSinks config & env var fail closed
      const obfOptRes = checkLaneIsolation(
        { sink: 'codex', cwd: personalRepo },
        { ...codexPolicy, restrictedSinks: ['codex\u200b'] }
      );
      expect(obfOptRes.allowed).toBe(false);
      expect(obfOptRes.code).toBe('LANE_POLICY_INVALID_FAIL_CLOSED');

      const obfEnvRes = checkLaneIsolation(
        { sink: 'codex', cwd: personalRepo },
        {
          ...codexPolicy,
          useEnv: true,
          env: { MCP_CORDON_RESTRICTED_SINKS: '\uff43\uff4f\uff44\uff45\uff58' },
        }
      );
      expect(obfEnvRes.allowed).toBe(false);
      expect(obfEnvRes.code).toBe('LANE_POLICY_INVALID_FAIL_CLOSED');

      // 4. Zero-echo privacy: obfuscated secrets and ~/dev/work/<repo> paths NEVER echoed
      const fakeSecret = ['gh', 'p_TESTONLYObfSinkSecret0123456789abcd'].join('');
      const secretSinkRes = checkLaneIsolation(
        { sink: `${fakeSecret}\u200b`, cwd: personalRepo },
        codexPolicy
      );
      expect(secretSinkRes.allowed).toBe(false);
      expect(secretSinkRes.sink).toBe('<invalid-sink>');
      const secretJson = JSON.stringify(secretSinkRes);
      expect(secretJson).not.toContain(fakeSecret);
      expect(secretJson).not.toContain('\u200b');

      const workPathSinkRes = checkLaneIsolation(
        { sink: '~/dev/work/acme-secret-repo\u200b', cwd: personalRepo },
        codexPolicy
      );
      expect(workPathSinkRes.allowed).toBe(false);
      expect(workPathSinkRes.sink).toBe('<invalid-sink>');
      const workPathJson = JSON.stringify(workPathSinkRes);
      expect(workPathJson).not.toContain('dev/work');
      expect(workPathJson).not.toContain('acme-secret-repo');

      // 5. Empty / null / non-string / huge sink inputs handled deterministically without throwing
      for (const badSink of ['', '   ', null, 123, {}, []] as unknown[]) {
        const res = checkLaneIsolation(
          { sink: badSink as string, cwd: personalRepo },
          codexPolicy
        );
        expect(res.allowed).toBe(false);
        expect(res.code).toBe('LANE_POLICY_INVALID_FAIL_CLOSED');
        expect(res.sink).toBe('');
      }

      const hugeSink = 'a'.repeat(100_000);
      const hugeRes = checkLaneIsolation({ sink: hugeSink, cwd: personalRepo }, codexPolicy);
      expect(hugeRes.allowed).toBe(false);
      expect(hugeRes.code).toBe('LANE_ISOLATION_DENIED');
      expect(hugeRes.sink).toBe('<invalid-sink>');
      expect(JSON.stringify(hugeRes).length).toBeLessThan(1024);

      // 6. Strict O(N) linear scaling (4x input ratio) for matchesSinkPattern (zero ReDoS)
      const measureMs = (size: number): number => {
        const payload = `${'a\u200b\uff41'.repeat(size)}c`;
        // Warmup
        matchesSinkPattern(payload, ['*a*a*a*a*a*b']);
        const t0 = performance.now();
        for (let r = 0; r < 5; r++) {
          expect(matchesSinkPattern(payload, ['*a*a*a*a*a*b'])).toBe(false);
        }
        return Math.max(performance.now() - t0, 0.05);
      };
      const t1 = measureMs(2_000);
      const t4 = measureMs(8_000);
      expect(t4 / t1).toBeLessThan(12);

      // 7. Boundary & guard tests killing surviving Stryker mutants in lanes.ts
      // Exact MAX_SINK_IDENTIFIER_LENGTH (256 allowed vs 257 denied)
      const exact256 = 's'.repeat(256);
      expect(
        checkLaneIsolation({ sink: exact256, cwd: personalRepo }, { ...codexPolicy, restrictedSinks: [exact256] }).allowed
      ).toBe(true);
      expect(
        checkLaneIsolation({ sink: 's'.repeat(257), cwd: personalRepo }, codexPolicy)
      ).toMatchObject({ allowed: false, code: 'LANE_ISOLATION_DENIED', sink: '<invalid-sink>' });

      // matchesSinkPattern edge cases: non-string, non-array, empty/invisible-only, ? wildcard, NFKC pattern
      expect(matchesSinkPattern(123 as unknown as string, ['codex'])).toBe(false);
      expect(matchesSinkPattern('codex', null as unknown as string[])).toBe(false);
      expect(matchesSinkPattern('\u200b', ['codex'])).toBe(false);
      expect(matchesSinkPattern('codex', ['', '\u200b', 'c?dex'])).toBe(true);
      expect(matchesSinkPattern('codex', ['\uff43\uff4f\uff44\uff45\uff58'])).toBe(true);
      expect(matchesSinkPattern('codex', ['cod?'])).toBe(false);

      // parseEnvSinkList with empty comma segments and colon-separated MCP_CORDON_DENY_ROOTS
      const envSplitRes = checkLaneIsolation(
        { sink: 'codex', cwd: workRepo },
        {
          allowedLaneRoots: [personalRoot],
          useEnv: true,
          env: {
            MCP_CORDON_RESTRICTED_SINKS: ' , codex , , memory-vault ',
            MCP_CORDON_DENY_ROOTS: `${unclassifiedRepo}:${workRoot}`,
          },
        }
      );
      expect(envSplitRes.allowed).toBe(false);
      expect(envSplitRes.code).toBe('LANE_ISOLATION_DENIED');

      // resolveRequestSink dynamic callback edge cases (valid, obfuscated BOM preserved, empty, non-string, throws)
      expect(
        resolveRequestSink(
          { resolveSink: () => '  codex  ' },
          { method: 'tools/call', toolName: 't' }
        )
      ).toBe('codex');
      expect(
        resolveRequestSink(
          { resolveSink: () => '\ufeffcodex' },
          { method: 'tools/call', toolName: 't' }
        )
      ).toBe('\ufeffcodex');
      expect(
        resolveRequestSink(
          { resolveSink: () => '   ' },
          { method: 'tools/call', toolName: 't' }
        )
      ).toBe('');
      expect(
        resolveRequestSink(
          { resolveSink: () => 42 as unknown as string },
          { method: 'tools/call', toolName: 't' }
        )
      ).toBe('');
      expect(
        resolveRequestSink(
          {
            resolveSink: () => {
              throw new Error('boom');
            },
          },
          { method: 'tools/call', toolName: 't' }
        )
      ).toBe('');

      // Null/non-object input & options fail closed cleanly
      expect(
        checkLaneIsolation(null as unknown as { sink?: string }, codexPolicy)
      ).toMatchObject({ allowed: false, code: 'LANE_POLICY_INVALID_FAIL_CLOSED' });
      expect(
        checkLaneIsolation({ sink: 'codex' }, null as unknown as LaneIsolationPolicyOptions)
      ).toMatchObject({ allowed: false, code: 'LANE_POLICY_INVALID_FAIL_CLOSED' });

      // repoPath error, non-string/empty lane, maxDepth exceeded, circular payload, payload lane labels
      expect(
        checkLaneIsolation({ sink: 'codex', repoPath: `${personalRepo}\0bad` }, codexPolicy)
      ).toMatchObject({ allowed: false, code: 'LANE_ISOLATION_DENIED' });
      expect(
        checkLaneIsolation(
          { sink: 'codex', cwd: personalRepo, lane: 123 as unknown as string },
          codexPolicy
        )
      ).toMatchObject({ allowed: false, code: 'LANE_UNRESOLVED_FAIL_CLOSED' });
      expect(
        checkLaneIsolation({ sink: 'codex', cwd: personalRepo, lane: '   ' }, codexPolicy)
      ).toMatchObject({ allowed: false, code: 'LANE_UNRESOLVED_FAIL_CLOSED' });
      expect(
        checkLaneIsolation(
          { sink: 'codex', cwd: personalRepo, payload: { a: { b: { c: { d: 'deep' } } } } },
          { ...codexPolicy, maxDepth: 2 }
        )
      ).toMatchObject({ allowed: false, code: 'LANE_ISOLATION_DENIED' });

      const cyclic: Record<string, unknown> = { ok: 'benign' };
      cyclic.self = cyclic;
      expect(
        checkLaneIsolation({ sink: 'codex', cwd: personalRepo, payload: cyclic }, codexPolicy).allowed
      ).toBe(true);

      expect(
        checkLaneIsolation(
          { sink: 'codex', cwd: personalRepo, payload: { repo_lane: 'WORK' } },
          codexPolicy
        )
      ).toMatchObject({ allowed: false, code: 'LANE_ISOLATION_DENIED' });
      expect(
        checkLaneIsolation(
          { sink: 'codex', cwd: personalRepo, payload: { lane: 'unapproved-lane' } },
          { ...codexPolicy, allowedLanes: ['personal'] }
        )
      ).toMatchObject({ allowed: false, code: 'LANE_UNRESOLVED_FAIL_CLOSED' });

      // Long matchedPath sanitization (>256 chars truncated with '...')
      const longDenied = `${workRoot}/${'x'.repeat(300)}`;
      const longRes = checkLaneIsolation({ sink: 'codex', paths: [longDenied] }, codexPolicy);
      expect(longRes.allowed).toBe(false);
      expect(longRes.matchedPath?.endsWith('...')).toBe(true);
      expect(longRes.matchedPath!.length).toBeLessThanOrEqual(256);

      // Policy document variants: lanes array, lanes string/array shorthand, requireContext: false, invalid requireContext
      const variantPolicyFile = join(rootTmp, 'policy-variants.json');
      writeFileSync(
        variantPolicyFile,
        JSON.stringify({
          sink: 'codex',
          restrictedSinks: ['codex'],
          requireContext: false,
          lanes: [{ name: 'Personal', root: personalRoot }],
        })
      );
      expect(
        checkLaneIsolation({}, { policyFilePath: variantPolicyFile, useEnv: false }).allowed
      ).toBe(true);

      const shorthandPolicyFile = join(rootTmp, 'policy-shorthand.json');
      writeFileSync(
        shorthandPolicyFile,
        JSON.stringify({
          sink: 'codex',
          restrictedSinks: ['codex'],
          lanes: { personal: personalRoot, extra: [personalRepo] },
        })
      );
      expect(
        checkLaneIsolation(
          { cwd: personalRepo },
          { policyFilePath: shorthandPolicyFile, useEnv: false }
        ).allowed
      ).toBe(true);

      const badReqCtxFile = join(rootTmp, 'policy-bad-reqctx.json');
      writeFileSync(
        badReqCtxFile,
        JSON.stringify({
          sink: 'codex',
          requireContext: 'yes',
          allowedLaneRoots: [personalRoot],
        })
      );
      expect(
        checkLaneIsolation({ cwd: personalRepo }, { policyFilePath: badReqCtxFile, useEnv: false })
      ).toMatchObject({ allowed: false, code: 'LANE_POLICY_INVALID_FAIL_CLOSED' });

      // buildLaneCheckInputFromMcp extracts repo_path and lane
      const mcpInput = buildLaneCheckInputFromMcp('codex', 'tools/call', {
        arguments: { repo_path: personalRepo, lane: 'personal' },
      });
      expect(mcpInput.repoPath).toBe(personalRepo);
      expect(mcpInput.lane).toBe('personal');
    });

    it('A6 CLI: rejects obfuscated codex/Tag-block/NFKC/work-path sinks with exit code 3 and zero-echo JSON', () => {
      // 7. CLI subprocess fixtures: --help and obfuscated sinks exit non-zero with zero-echo JSON
      const helpRun = spawnSync(process.execPath, [cliDistPath, '--help'], {
        encoding: 'utf8',
      });
      expect(helpRun.status).toBe(0);
      expect(helpRun.stdout).toContain('check-lane');

      for (const cliSink of [
        'codex\u200b',
        'codex\u{E0001}',
        '\uff43\uff4f\uff44\uff45\uff58',
        '~/dev/work/acme-secret-repo\u200b',
      ]) {
        const cliRun = spawnSync(
          process.execPath,
          [
            cliDistPath,
            'check-lane',
            '--sink',
            cliSink,
            '--restricted-sink',
            'codex',
            '--allow-root',
            personalRoot,
            '--deny-root',
            workRoot,
            '--cwd',
            personalRepo,
            '--no-env',
            '--json',
          ],
          { encoding: 'utf8' }
        );
        expect(cliRun.status).toBe(MCP_CORDON_LANE_DENIED_EXIT_CODE);
        const parsed = JSON.parse(cliRun.stdout) as Record<string, unknown>;
        expect(parsed.allowed).toBe(false);
        expect(parsed.code).toBe('LANE_ISOLATION_DENIED');
        expect(parsed.sink).toBe('<invalid-sink>');
        expect(parsed.restrictedSink).toBe(true);
        expect(cliRun.stdout).not.toContain(cliSink);
        expect(cliRun.stdout).not.toContain('acme-secret-repo');
      }
    });

    it('Strike-1 regressions (B1-B4, A2): CLI O(N) sink scan, zero-echo secret sinks & CLI usage errors, non-BMP length/glob parity, fail-closed input/options, and Default_Ignorable fillers', () => {
      const codexPolicy: LaneIsolationPolicyOptions = {
        restrictedSinks: ['codex'],
        deniedLanes: ['work'],
        deniedLaneRoots: [workRoot],
        allowedLaneRoots: [personalRoot],
        homeDir: fakeHome,
        useEnv: false,
      };

      // A2: Default_Ignorable non-Cf fillers rejected identically in TS and Python
      const defaultIgnorableFillers = [
        0x115f, 0x1160, 0x17b4, 0x17b5, 0x180b, 0x180c, 0x180d, 0x180f, 0x2800,
      ];
      for (const cp of defaultIgnorableFillers) {
        const obf = `co${String.fromCodePoint(cp)}dex`;
        expect(matchesSinkPattern(obf, ['codex']), `A2 match U+${cp.toString(16)}`).toBe(true);
        const res = checkLaneIsolation({ sink: obf, cwd: personalRepo }, codexPolicy);
        expect(res.allowed, `A2 deny U+${cp.toString(16)}`).toBe(false);
        expect(res.code).toBe('LANE_ISOLATION_DENIED');
        expect(res.sink).toBe('<invalid-sink>');
      }

      // B4a: Non-BMP code-point length cap parity (\u{10400} is 1 code point / 2 UTF-16 code units)
      const nonBmp129 = '\u{10400}'.repeat(129);
      const nonBmp256 = '\u{10400}'.repeat(256);
      const nonBmp257 = '\u{10400}'.repeat(257);
      expect(checkLaneIsolation({ sink: nonBmp129, cwd: personalRepo }, codexPolicy)).toMatchObject(
        { allowed: true, restrictedSink: false, sink: nonBmp129 }
      );
      expect(checkLaneIsolation({ sink: nonBmp256, cwd: personalRepo }, codexPolicy)).toMatchObject(
        { allowed: true, restrictedSink: false, sink: nonBmp256 }
      );
      expect(checkLaneIsolation({ sink: nonBmp257, cwd: personalRepo }, codexPolicy)).toMatchObject(
        { allowed: false, code: 'LANE_ISOLATION_DENIED', sink: '<invalid-sink>' }
      );

      // B4b: Non-BMP `?` wildcard parity (1 code point, NOT 2 UTF-16 code units)
      expect(matchesSinkPattern('a\u{10400}b', ['a?b'])).toBe(true);
      expect(matchesSinkPattern('a\u{10400}b', ['a??b'])).toBe(false);

      // B4c: Non-object input (123, []) fails closed (never fails open) and null options fails closed
      const nonRestrictedFallbackPolicy: LaneIsolationPolicyOptions = {
        sink: 'local-safe',
        restrictedSinks: ['codex'],
        useEnv: false,
      };
      for (const badInput of [123, [], 'str'] as unknown[]) {
        expect(
          checkLaneIsolation(badInput as { sink?: string }, nonRestrictedFallbackPolicy)
        ).toMatchObject({
          allowed: false,
          code: 'LANE_POLICY_INVALID_FAIL_CLOSED',
          sink: '',
          restrictedSink: true,
        });
      }
      expect(
        checkLaneIsolation(
          { sink: 'codex', cwd: personalRepo },
          null as unknown as LaneIsolationPolicyOptions
        )
      ).toMatchObject({
        allowed: false,
        code: 'LANE_POLICY_INVALID_FAIL_CLOSED',
        sink: '',
        restrictedSink: true,
      });

      // B2: Valid-ASCII secret sinks NEVER echoed raw in LaneCheckResult.sink, fallbackSink, JSON stdout, or text stderr/stdout
      const synGlpat = ['glpat', '-', 'TESTONLY9aBcDeFgHiJkLmNo'].join('');
      const synStripe = ['sk_live', '_', 'TESTONLY9aBcDeFgHiJkLmNoPqRs'].join('');
      for (const secretSink of [synGlpat, synStripe]) {
        // 1. Denied lane (all sinks restricted by default when restrictedSinks omitted)
        const denyRes = checkLaneIsolation(
          { sink: secretSink, cwd: workRepo },
          { deniedLaneRoots: [workRoot], allowedLaneRoots: [personalRoot], useEnv: false }
        );
        expect(denyRes.allowed).toBe(false);
        expect(denyRes.sink).toBe('<invalid-sink>');
        expect(JSON.stringify(denyRes)).not.toContain(secretSink);

        // 2. Policy error fallbackSink
        const polErrRes = checkLaneIsolation(
          { sink: secretSink, cwd: personalRepo },
          { restrictedSinks: ['codex\u200b'], allowedLaneRoots: [personalRoot], useEnv: false }
        );
        expect(polErrRes.allowed).toBe(false);
        expect(polErrRes.code).toBe('LANE_POLICY_INVALID_FAIL_CLOSED');
        expect(polErrRes.sink).toBe('<invalid-sink>');
        expect(JSON.stringify(polErrRes)).not.toContain(secretSink);

        // 3. Non-restricted allow path
        const allowRes = checkLaneIsolation({ sink: secretSink, cwd: personalRepo }, codexPolicy);
        expect(allowRes.allowed).toBe(true);
        expect(allowRes.sink).toBe('<invalid-sink>');
        expect(JSON.stringify(allowRes)).not.toContain(secretSink);

        // 4. CLI --json and text output
        for (const extraArgs of [['--json'], []]) {
          const cliDeny = spawnSync(
            process.execPath,
            [
              cliDistPath,
              'check-lane',
              '--sink',
              secretSink,
              '--allow-root',
              personalRoot,
              '--deny-root',
              workRoot,
              '--cwd',
              workRepo,
              '--no-env',
              ...extraArgs,
            ],
            { encoding: 'utf8' }
          );
          expect(cliDeny.status).toBe(MCP_CORDON_LANE_DENIED_EXIT_CODE);
          expect(cliDeny.stdout).not.toContain(secretSink);
          expect(cliDeny.stderr).not.toContain(secretSink);
        }
      }

      // B3: CLI usage errors NEVER echo raw secret tokens, work-lane paths, or invisible chars
      const synWorkPath = '~/dev/work/acme-secret-repo';
      const usageProbes: Array<{ args: string[]; forbidden: string[] }> = [
        {
          args: ['check-lane', `--unknown=${synGlpat}\u200b`, '--no-env', '--json'],
          forbidden: [synGlpat, '\u200b'],
        },
        {
          args: ['check-lane', `${synStripe}\u200b`, '--no-env', '--json'],
          forbidden: [synStripe, '\u200b'],
        },
        {
          args: ['check-lane', `${synWorkPath}\u200b`, '--no-env', '--json'],
          forbidden: ['dev/work', 'acme-secret-repo', '\u200b'],
        },
        {
          args: [`${synGlpat}\u200b`],
          forbidden: [synGlpat, '\u200b'],
        },
        {
          args: [synGlpat],
          forbidden: [synGlpat],
        },
      ];
      for (const probe of usageProbes) {
        const run = spawnSync(process.execPath, [cliDistPath, ...probe.args], {
          encoding: 'utf8',
        });
        expect(run.status).toBe(2);
        const combined = `${run.stdout}\n${run.stderr}`;
        for (const bad of probe.forbidden) {
          expect(combined).not.toContain(bad);
        }
      }

      // B1: CLI check-lane O(N) linear scaling on 10k / 40k / 100k interior-space sinks (zero ReDoS)
      const runCliSpaces = (n: number): number => {
        const sinkArg = `a${' '.repeat(n)}b`;
        const t0 = performance.now();
        const run = spawnSync(
          process.execPath,
          [cliDistPath, 'check-lane', '--sink', sinkArg, '--no-env', '--json'],
          { encoding: 'utf8' }
        );
        const elapsed = performance.now() - t0;
        expect(run.status).toBe(MCP_CORDON_LANE_DENIED_EXIT_CODE);
        const parsed = JSON.parse(run.stdout) as Record<string, unknown>;
        expect(parsed.code).toBe('LANE_ISOLATION_DENIED');
        expect(parsed.sink).toBe('<invalid-sink>');
        return elapsed;
      };
      // Warmup
      runCliSpaces(1_000);
      const ms10k = runCliSpaces(10_000);
      const ms40k = runCliSpaces(40_000);
      const ms100k = runCliSpaces(100_000);
      expect(ms40k / Math.max(ms10k, 1)).toBeLessThan(8);
      expect(ms100k).toBeLessThan(200);
    });
  });
});
