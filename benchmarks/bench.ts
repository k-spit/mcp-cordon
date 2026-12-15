import os from 'node:os';
import { performance } from 'node:perf_hooks';
import {
  createMessageGuard,
  redactText,
  scanText,
} from '../packages/ts/src/index.js';

interface BenchStats {
  name: string;
  payloadBytes: number;
  iterations: number;
  opsPerSec: number;
  p50Us: number;
  p99Us: number;
  meanUs: number;
}

function makeCleanPayload(targetBytes: number): string {
  const chunk =
    'export function processRecord(id: string, path = "memory/incorporate.md") {\n' +
    '  const token = process.env.OPENAI_API_KEY;\n' +
    '  return { id, path, commit: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b", ok: Boolean(token) };\n' +
    '}\n';
  let out = '';
  while (Buffer.byteLength(out, 'utf8') < targetBytes) {
    out += chunk;
  }
  return out.slice(0, targetBytes);
}

function makeDirtyPayload(targetBytes: number): string {
  const clean = makeCleanPayload(Math.max(512, targetBytes - 420));
  const secretsBlock = [
    '\n# Synthetic benchmark tokens (not real credentials)',
    ['OPENAI_API_KEY=', 'sk-pr', 'oj-TESTONLY_BenchOpenAIKey_0123456789abcdefghij'].join(''),
    ['GITHUB_TOKEN=', 'gh', 'p_TESTONLYBenchGitHubToken0123456789'].join(''),
    ['DATABASE_URL=post', 'gresql://svc', ':SynthBench9#kM2vQ@db.internal:5432/app'].join(''),
    ['Authorization: Bea', 'rer SynthBenchBearerToken_4pR7nW3zB6kM2vQ8xL\n'].join(''),
  ].join('\n');
  return clean + secretsBlock;
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(
    sorted.length - 1,
    Math.max(0, Math.ceil((p / 100) * sorted.length) - 1)
  );
  return sorted[idx]!;
}

function runBench(
  name: string,
  payloadBytes: number,
  iterations: number,
  fn: () => void
): BenchStats {
  // Warmup JIT
  const warmup = Math.min(200, Math.max(20, Math.floor(iterations / 10)));
  for (let i = 0; i < warmup; i++) {
    fn();
  }

  const samplesMs = new Array<number>(iterations);
  const totalStart = performance.now();
  for (let i = 0; i < iterations; i++) {
    const t0 = performance.now();
    fn();
    samplesMs[i] = performance.now() - t0;
  }
  const totalSec = (performance.now() - totalStart) / 1000;

  samplesMs.sort((a, b) => a - b);
  const sumMs = samplesMs.reduce((acc, v) => acc + v, 0);

  return {
    name,
    payloadBytes,
    iterations,
    opsPerSec: Math.round(iterations / totalSec),
    p50Us: Number((percentile(samplesMs, 50) * 1000).toFixed(1)),
    p99Us: Number((percentile(samplesMs, 99) * 1000).toFixed(1)),
    meanUs: Number(((sumMs / iterations) * 1000).toFixed(1)),
  };
}

const clean4k = makeCleanPayload(4 * 1024);
const clean32k = makeCleanPayload(32 * 1024);
const dirty4k = makeDirtyPayload(4 * 1024);
const dirty32k = makeDirtyPayload(32 * 1024);

const guard = createMessageGuard({
  secrets: { mode: 'redact' },
  paths: { allowRoots: [process.cwd()], excludeProjects: ['corp'] },
});

const outboundMsg4k = {
  jsonrpc: '2.0',
  id: 1,
  result: { content: [{ type: 'text', text: dirty4k }] },
};

const results: BenchStats[] = [
  runBench('scanText (clean 4 KB)', Buffer.byteLength(clean4k), 3000, () => {
    scanText(clean4k);
  }),
  runBench('redactText (dirty 4 KB, 4 secrets)', Buffer.byteLength(dirty4k), 3000, () => {
    redactText(dirty4k);
  }),
  runBench('scanText (clean 32 KB)', Buffer.byteLength(clean32k), 1000, () => {
    scanText(clean32k);
  }),
  runBench('redactText (dirty 32 KB, 4 secrets)', Buffer.byteLength(dirty32k), 1000, () => {
    redactText(dirty32k);
  }),
  runBench(
    'guard.inspectOutbound (dirty 4 KB JSON-RPC)',
    Buffer.byteLength(JSON.stringify(outboundMsg4k)),
    2000,
    () => {
      guard.inspectOutbound(outboundMsg4k);
    }
  ),
];

const cpuModel = os.cpus()[0]?.model ?? 'unknown CPU';
console.log(
  `mcp-cordon benchmark | Node ${process.version} | ${os.platform()} ${os.arch()} | ${cpuModel}`
);
console.log('');
console.log(
  '| Benchmark | Payload | Iterations | Throughput (ops/s) | p50 (µs) | p99 (µs) | Mean (µs) |'
);
console.log(
  '| --- | ---: | ---: | ---: | ---: | ---: | ---: |'
);
for (const r of results) {
  console.log(
    `| ${r.name} | ${(r.payloadBytes / 1024).toFixed(1)} KB | ${r.iterations} | ${r.opsPerSec.toLocaleString('en-US')} | ${r.p50Us} | ${r.p99Us} | ${r.meanUs} |`
  );
}
