import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { guardTool, guardTransport, type ViolationEvent } from 'mcp-cordon';
import { z } from 'zod';

const workspaceRoot = process.cwd();

function logViolation(event: ViolationEvent): void {
  // ViolationEvent never includes raw secret values — safe for stderr telemetry.
  console.error('[mcp-cordon]', JSON.stringify(event));
}

async function main(): Promise<void> {
  const server = new McpServer({
    name: 'mcp-cordon-example-server',
    version: '0.1.1',
  });

  server.tool(
    'read_workspace_file',
    'Read a UTF-8 file inside the current workspace.',
    {
      path: z
        .string()
        .describe('Relative or absolute file path inside the workspace'),
    },
    guardTool(
      'read_workspace_file',
      async ({ path }) => {
        const target = resolve(workspaceRoot, path);
        const text = await readFile(target, 'utf8');
        return {
          content: [{ type: 'text' as const, text }],
        };
      },
      {
        secrets: { mode: 'redact' },
        paths: {
          allowRoots: [workspaceRoot],
          excludeProjects: ['corp'],
        },
        tools: {
          maxResponseBytes: 64 * 1024,
        },
        onViolation: logViolation,
      }
    )
  );

  const transport = guardTransport(new StdioServerTransport(), {
    secrets: { mode: 'redact' },
    paths: {
      allowRoots: [workspaceRoot],
      excludeProjects: ['corp'],
    },
    tools: {
      deny: ['delete_*'],
      maxResponseBytes: 64 * 1024,
    },
    onViolation: logViolation,
  });

  await server.connect(transport);
}

main().catch((err: unknown) => {
  console.error('[mcp-cordon-example] fatal error:', err);
  process.exit(1);
});
