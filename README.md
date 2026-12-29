# mcp-cordon

**`helmet.js` for MCP servers** — zero-dependency, fail-closed secret redaction, symlink-safe path confinement, and tool-policy middleware for Model Context Protocol (MCP) servers, backed by a language-agnostic rule and test corpus.

[![npm version](https://img.shields.io/npm/v/mcp-cordon)](https://www.npmjs.com/package/mcp-cordon)
[![npm downloads](https://img.shields.io/npm/dw/mcp-cordon)](https://www.npmjs.com/package/mcp-cordon)
[![CI](https://github.com/k-spit/mcp-cordon/actions/workflows/ci.yml/badge.svg)](https://github.com/k-spit/mcp-cordon/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Node.js >= 20](https://img.shields.io/badge/node-%3E%3D20-brightgreen.svg)](https://nodejs.org)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-success.svg)](./packages/ts/package.json)

---

## Why `mcp-cordon`?

MCP servers routinely read local files, query APIs, and return rich text or error traces directly into an LLM context window. One unguarded `read_file` traversal (`../../.ssh/id_rsa`), one accidental `.env` dump, or one upstream `Error` containing a Bearer header can exfiltrate production credentials into model logs.

`mcp-cordon` gives MCP server authors and operators a **drop-in, zero-dependency, fail-closed security layer**:

- **32 ReDoS-safe secret detectors** (`spec/rules.v1.json`) with Shannon entropy checks, false-positive allowlists, and deterministic `[REDACTED:<ruleId>]` scrubbing across inbound args, outbound results, and thrown `Error` stack traces.
- **Symlink-safe path confinement** (`fs.realpathSync` + dangling-symlink & nearest-ancestor resolution), null-byte rejection, default sensitive dotfile deny globs (`.env`, `.ssh`, `.aws`, `.gnupg`, `.git/config`, `*.pem`, `*.key`, `id_rsa*`, `id_ed25519*`), and **segment-exact `excludeProjects`** (`corp` blocks `work/corp/notes.md` and `corp.md` without ever false-positiving on `memory/incorporate.md`).
- **Tool allow/deny globs & payload size caps** (`deny` always beats `allow`, plus UTF-8-safe `maxResponseBytes` truncation or `-32001` blocking).
- **Outbound network, SSRF, download & untrusted-content guardrails**: deny-by-default outbound URL/protocol/port allowlists, full IPv4/IPv6 SSRF blocking (including decimal/hex/octal/short IPv4 and IPv4-mapped IPv6), injectable DNS-resolution & redirect-chain re-validation, magic-byte download inspection (`autoExecute: false`), and structured untrusted-data envelopes with boundary escaping & ReDoS-safe prompt-injection scanning (`spec/injection-rules.v1.json`).
- **Fail-closed repo-lane & sink isolation**: config-driven path/lane enforcement (`lanes` in `GuardOptions`, `checkLaneIsolation`, `createLaneGuard`, and `mcp-cordon check-lane`) with symlink-safe canonicalization, immutable deny-root precedence (`deniedLaneRoots` / `MCP_CORDON_DENY_ROOTS`) over external `stack.yaml` inventories, and zero payload egress on denial.
- **Zero-secret telemetry**: `ViolationEvent` callbacks report rule IDs, categories, directions, field paths, and match counts — **never** the raw secret.
- **Zero runtime dependencies**: `"dependencies": {}`, ships dual ESM + CJS + `.d.ts` + standalone CLI binary with the ruleset bundled in.

---

## Quickstart

### Install

```bash
npm install mcp-cordon
```

### 1. Wrap any MCP `Transport` (3 lines)

Works with `StdioServerTransport`, `InMemoryTransport`, Streamable HTTP/SSE transports, or any custom `@modelcontextprotocol/sdk` transport:

```ts
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { guardTransport } from 'mcp-cordon';

const server = new McpServer({ name: 'my-server', version: '1.0.0' });
const transport = guardTransport(new StdioServerTransport(), {
  secrets: { mode: 'redact' },
  paths: { allowRoots: [process.cwd()], excludeProjects: ['private-client'] },
  tools: { deny: ['delete_*'], maxResponseBytes: 64 * 1024 },
  onViolation: (ev) => console.error('[mcp-cordon]', JSON.stringify(ev)),
});

await server.connect(transport);
```

### 2. Guard an individual tool handler (`guardTool`)

```ts
import { z } from 'zod';
import { guardTool } from 'mcp-cordon';

server.tool(
  'read_note',
  { path: z.string() },
  guardTool(
    'read_note',
    async ({ path }) => {
      const text = await fs.promises.readFile(path, 'utf8');
      return { content: [{ type: 'text', text }] };
    },
    {
      paths: { allowRoots: ['/srv/workspace'], excludeProjects: ['corp'] },
      secrets: { mode: 'redact' },
    }
  )
);
```

### 3. Wrap any third-party stdio MCP server with zero code changes

Use `mcp-cordon wrap` directly inside Claude Desktop, Cursor, or any MCP client config:

```bash
npx mcp-cordon wrap \
  --allow-root "$PWD" \
  --exclude-project corp \
  --deny-tool "delete_*" \
  --allow-domain api.example.com \
  --block-host internal.example.com \
  --block-cidr 192.168.50.0/24 \
  --frame-untrusted \
  --trusted-tool "internal_*" \
  -- npx -y @modelcontextprotocol/server-filesystem "$PWD"
```

Add `--block-high-injection` to block outbound tool/resource responses containing high-risk prompt injections with JSON-RPC `-32001` (while framing benign/lower-risk outputs). Note that `--block-host` and `--block-cidr` activate deny-by-default egress policy and require `--allow-domain` (or `egress.allowedDomains` in `--config`) to permit any outbound URL; `--trusted-tool` applies when `--frame-untrusted`, `--block-high-injection`, or config `untrusted` is active.

Scan or redact files / stdin in CI or local hooks:

```bash
# Exit 1 on secret findings (never prints raw secret values)
npx mcp-cordon check --json ./payload.json

# Stream redacted output cleanly to stdout
cat response.txt | npx mcp-cordon check --redact
```

### 4. Guard Outbound URLs, SSRF, Redirects, Downloads & Untrusted Content

```ts
import {
  checkOutboundUrl,
  validateResolvedAddresses,
  validateRedirectChain,
  inspectDownload,
  wrapUntrustedContent,
} from 'mcp-cordon';

const policy = {
  allowedDomains: ['api.example.com', '*.cdn.example.com'],
  blockedCidrs: ['192.168.50.0/24'],
  maxRedirects: 5,
};

// 1. Deny-by-default URL & SSRF check (blocks http:, userinfo, localhost, RFC1918, metadata, octal/hex/mapped IPs)
const urlCheck = checkOutboundUrl('https://api.example.com/v1/report', policy);

// 2. Re-validate DNS-resolved IPs before opening a socket (blocks DNS rebinding)
const dnsCheck = validateResolvedAddresses('https://api.example.com/v1/report', ['93.184.216.34'], policy);

// 3. Re-validate every redirect hop (relative targets, loops, HTTPS downgrades, SSRF)
const redirectCheck = validateRedirectChain(
  'https://api.example.com/download',
  [{ location: 'https://assets.cdn.example.com/report.pdf', resolvedIps: ['93.184.216.34'] }],
  policy
);

// 4. Inspect downloaded artifacts by extension, Content-Type, size, and leading magic bytes
const dl = inspectDownload({
  filename: 'report.pdf',
  contentType: 'application/pdf',
  bytes: new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d]),
});
// dl.verdict === 'allow' | 'quarantine' | 'block', dl.autoExecute === false (always)

// 5. Separate untrusted external data from control instructions & scan for prompt-injection patterns
const envelope = wrapUntrustedContent(fetchedText, {
  sourceKind: 'web',
  origin: 'https://api.example.com/v1/report',
});
// envelope.trust === 'untrusted', envelope.instructionsAllowed === false
// envelope.framedText escapes fake </untrusted_data> closing tags; envelope.injectionScan flags risks
```

### 5. Fail-Closed Repo-Lane & Sink Isolation

Enforce hard runtime isolation between repository lanes (e.g. `work` vs. `personal`) and restricted target sinks before any payload egress occurs:

```ts
import { checkLaneIsolation, createLaneGuard, guardTransport } from 'mcp-cordon';

const lanePolicy = {
  sink: 'restricted-sink',
  restrictedSinks: ['restricted-sink', 'memory-vault'],
  deniedLanes: ['work'],
  deniedLaneRoots: ['/workspace/work'], // immutable: always overrides stack.yaml
  stackConfigPath: '/etc/mcp-cordon/stack.yaml',
};

// Direct evaluation (returns { allowed, code, reason, sink, matchedPath })
const decision = checkLaneIsolation(
  { sink: 'restricted-sink', cwd: '/workspace/work/secret-app' },
  lanePolicy
);
// decision.allowed === false, decision.code === 'LANE_ISOLATION_DENIED'

// Wrap an MCP transport or upstream handler (0 calls on denial)
const transport = guardTransport(rawTransport, { lanes: lanePolicy });
const guard = createLaneGuard(lanePolicy);
const safeDispatch = guard.wrapSinkHandler('restricted-sink', upstreamHandler);
```

Enforce the same policy from shell hooks or external orchestrators via `mcp-cordon check-lane`:

```bash
# Exits 0 ONLY on explicit ALLOW; exits 3 with structured JSON on DENY
# (LANE_ISOLATION_DENIED | LANE_UNRESOLVED_FAIL_CLOSED | LANE_POLICY_INVALID_FAIL_CLOSED)
npx mcp-cordon check-lane \
  --sink restricted-sink \
  --cwd /workspace/personal/hobby-app \
  --policy ./lane-policy.json \
  --stack-yaml ./stack.yaml \
  --payload-file - \
  --json
```

Immutable environment variables (`MCP_CORDON_DENY_ROOTS`, `MCP_CORDON_DENY_LANES`, `MCP_CORDON_DENY_REMOTES`, `MCP_CORDON_RESTRICTED_SINKS`, `MCP_CORDON_LANE_POLICY_FILE`, `MCP_CORDON_STACK_CONFIG`) always take precedence over `stack.yaml`. Missing, unreadable, or malformed config files fail closed with `LANE_POLICY_INVALID_FAIL_CLOSED`.

### 6. Tamper-Evident Zero-Echo Audit Ledger & `verify-audit`

Record every violation event to an append-only `0600` JSONL hash-chained ledger (SHA-256 over canonical sorted-key JSON from genesis `0000...`, plus optional constant-time HMAC-SHA256 record signing) without ever echoing raw secrets or raw sensitive paths:

```ts
import { AuditLedgerSink, guardTransport, verifyAuditLedger } from 'mcp-cordon';

const auditSink = new AuditLedgerSink({
  filePath: './cordon-audit.jsonl',
  hmacKey: process.env.CORDON_AUDIT_HMAC_KEY,
});

const transport = guardTransport(rawTransport, {
  secrets: { mode: 'redact' },
  onViolation: auditSink.asViolationHandler(),
});

// Verify hash-chain continuity, sequence numbers, and HMAC signatures offline:
const report = verifyAuditLedger('./cordon-audit.jsonl', {
  hmacKey: process.env.CORDON_AUDIT_HMAC_KEY,
});
// report.valid === true, report.hmacVerified === true
```

Or enable audit logging and verification directly from the CLI:

```bash
npx mcp-cordon wrap \
  --audit-log ./cordon-audit.jsonl \
  --audit-hmac-key-env CORDON_AUDIT_HMAC_KEY \
  -- node my-mcp-server.js

# Exit 0 intact, exit 1 tampered/truncated/bad-HMAC, exit 2 usage/IO error
npx mcp-cordon verify-audit --hmac-key-env CORDON_AUDIT_HMAC_KEY --json ./cordon-audit.jsonl

# Static audit of skill manifests / MCP configs (flags prompt injection, secrets, SSRF,
# and unsafe HTTP/SSE MCP exposure such as unauthenticated 0.0.0.0/:: or plaintext HTTP bindings)
npx mcp-cordon skill-audit ./mcp.json --json
```

`skill-audit` includes the `sa_unsafe_http_mcp_exposure` rule (`category: 'outbound_url'`), which flags unauthenticated or wildcard-bound HTTP/SSE MCP launch arguments (`--host`/`--bind`/`--listen`/`--port`/`--transport http|sse|streamable-http`), `env` bindings, and plaintext non-loopback `http://` MCP endpoints (`critical` for unauthenticated wildcard bindings, `high` for non-loopback/unpinned unauthenticated exposure or wildcard with auth, `medium` for unauthenticated loopback or plaintext authenticated non-loopback endpoints). Pure `stdio` configs, loopback-bound (`127.0.0.1`/`localhost`/`::1`) authenticated setups, and `https://` endpoints with auth headers are not flagged.

---

## Examples

Runnable examples live in [`examples/`](./examples/):

- [`examples/sdk-stdio-server.ts`](./examples/sdk-stdio-server.ts) — Minimal stdio `McpServer` combining fail-closed `guardTransport` (secret redaction, `excludeProjects`, `tools.deny`, `maxResponseBytes`, and zero-secret stderr telemetry) with a `guardTool`-wrapped file reader under `process.cwd()`.
- [`examples/claude-desktop-config.json`](./examples/claude-desktop-config.json) — Ready-to-use Claude Desktop `mcpServers` config wrapping `@modelcontextprotocol/server-filesystem` via `npx -y mcp-cordon wrap`.

---

## SDK Middleware vs. External Proxy Firewalls

| Capability | `mcp-cordon` (In-Process Middleware + Zero-Daemon CLI) | External MCP Proxy / Gateway Daemon |
| --- | --- | --- |
| **Deployment footprint** | 0 daemons, 0 sidecars, 0 runtime deps (~77 KB packed / ~349 KB unpacked) | Separate reverse proxy / container / network hop |
| **Per-call latency (4 KB)** | **~25–42 µs** (p50) in-process | Milliseconds (extra IPC/HTTP serialization + proxy hops) |
| **Fail-closed before handler runs** | Blocks disallowed tools, paths, and projects with `-32001` before `tools/call`, `resources/read`, `resources/subscribe`, or `prompts/get` executes | Can inspect JSON-RPC, but cannot wrap individual in-process tool callbacks (`guardTool`) |
| **Error & stack-trace scrubbing** | Scrubs thrown Errors/objects, tool `isError: true` results, and JSON-RPC `error` payloads automatically (even in `audit` mode) | Only sees wire-level errors after server serialization |
| **Third-party servers** | `npx mcp-cordon wrap -- <cmd>` wraps any stdio server transparently | Supported via proxy routing |
| **Org-wide centralized auth / SIEM** | Emits structured zero-secret `ViolationEvent`s to your logger | Built-in central control plane & multi-tenant auth |

`mcp-cordon` complements (or replaces for local/embedded servers) external gateways the same way `helmet.js` complements a WAF.

---

## Policy Configuration Reference

All options in `GuardOptions` (passed to `guardTransport`, `guardTool`, or via `--config policy.json`):

```ts
interface GuardOptions {
  /**
   * Secret scanning & redaction. Defaults to `{ mode: 'redact' }`.
   * Set to `false` to disable secret scanning explicitly.
   */
  secrets?:
    | false
    | {
        mode?: 'redact' | 'block' | 'audit'; // default: 'redact'
        extraRules?: SecretRuleSpec[];       // append custom regex rules
        disableRules?: string[];             // disable built-in rule IDs
        allowPatterns?: Array<RegExp | string>; // suppress matching candidate tokens
      };

  /**
   * Path confinement, sensitive dotfile deny globs, and project exclusions.
   * Defaults to `{ useDefaultDenyGlobs: true }`. Set to `false` to disable.
   */
  paths?:
    | false
    | {
        allowRoots?: string[];               // resolved realpaths must stay inside >= 1 root
        denyGlobs?: string[];                // additional POSIX globs to block
        useDefaultDenyGlobs?: boolean;       // default: true (.env, .ssh, .aws, .gnupg, .git/config, *.pem, *.key, id_rsa*, id_ed25519*)
        caseSensitiveGlobs?: boolean;        // default: false (case-insensitive deny globs for macOS/Windows safety)
        excludeProjects?: string[];          // exact case-insensitive segment or basename-stem match
        baseDir?: string;                    // base dir for relative paths (default: process.cwd())
      };

  /** Top-level shorthand merged into `paths.excludeProjects`. */
  excludeProjects?: string[];

  /** Tool allow/deny globs, per-tool capability contracts, and outbound payload caps. */
  tools?: {
    allow?: string[];                        // permitted tool name globs (e.g. ['read_*'])
    deny?: string[];                         // blocked tool name globs (always overrides allow)
    maxResponseBytes?: number;               // UTF-8 byte cap on outbound tool/resource results
    onOversize?: 'truncate' | 'block';       // default: 'truncate'
    contracts?: Record<                      // per-tool capability contracts (exact tool name or glob)
      string,
      {
        allowedArgKeys?: string[];           // fail-closed argument key allowlist (rejects with ruleId 'unknown_arg_key')
        paths?: PathPolicyOptions | false;   // per-tool path policy override (`false` disables paths)
        egress?: OutboundUrlPolicy | false;  // per-tool egress URL policy override (`false` disables egress)
        untrustedOutput?: boolean | UntrustedGuardOptions; // per-tool untrusted framing/scanning override
        maxResponseBytes?: number;           // per-tool UTF-8 byte cap override
        onOversize?: 'truncate' | 'block';   // per-tool oversize action override
      }
    >;
  };

  /**
   * Opt-in inbound outbound-URL / SSRF validation policy.
   * When active, validates URL-like keys (`url`, `urls`, `uri`, `uris`, `endpoint`, `webhook`,
   * `callback`, `targetUrl`, `*Url`, `*Uri`) and `http(s)://` string values across `tools/call`,
   * `resources/read`, and `prompts/get` via `checkOutboundUrl` before execution (closing the
   * `paths` `https://` pass-through). Emits `ViolationEvent(category: 'egress', action: 'blocked')`
   * and returns JSON-RPC `-32001` on denial. Unset or `false` disables egress checks.
   */
  egress?: OutboundUrlPolicy | false;

  /**
   * Opt-in outbound untrusted-content framing and prompt-injection protection.
   * Wraps outbound `tools/call` and `resources/read` text via `wrapUntrustedContent`, skips
   * `trustedTools` globs, avoids double-wrapping genuine envelopes, emits `ViolationEvent(category: 'injection')`
   * when flagged, and blocks with `-32001` when `mode === 'block-high'` and `riskLevel === 'high'`.
   */
  untrusted?:
    | false
    | {
        enabled?: boolean;                   // default: true when object is provided
        sourceKind?: UntrustedSourceKind;    // default: 'mcp_tool'
        trustedTools?: string[];             // tool name globs exempt from framing/scanning
        mode?: 'frame' | 'block-high' | 'audit'; // default: 'frame'
        boundaryTag?: string;                // default: 'untrusted_data'
        stripInvisibleChars?: boolean;       // default: true
        redactSecrets?: boolean;             // default: false
        injectionOptions?: PromptInjectionScanOptions;
      };

  /** Fail-closed repo-lane & sink isolation policy. */
  lanes?: LaneIsolationPolicyOptions;

  /** Zero-secret telemetry callback invoked on every finding or enforcement action. */
  onViolation?: (event: ViolationEvent) => void;
}
```

### Per-Tool Capability Contracts (`tools.contracts`) Precedence

`tools.contracts` lets you bind least-privilege boundaries per exact tool name or glob pattern (`*`, `?`). Evaluation follows strict, deterministic, non-loosening precedence:

1. **Tool allow/deny always runs first**: `tools.deny` > `tools.allow` > `tools.contracts`. A tool blocked by `tools.deny` or excluded by `tools.allow` is always rejected before any contract is consulted. Missing, empty, or non-string `params.name` fails closed with `tool_invalid_name` whenever `tools.contracts` is active.
2. **Exact contract key wins over glob patterns**: Within `tools.contracts`, an exact tool-name entry (`fetch_doc`) has strictly higher precedence than any glob entry (`fetch_*`, `*`). Among multiple matching globs, specificity is ordered by:
   - More literal (non-wildcard) characters first,
   - Fewer wildcard characters (`*`, `?`) next,
   - Lexicographically earlier pattern by Unicode code point as the final deterministic tie-breaker.
   Matching contracts merge field-by-field from least-specific to most-specific without loosening deny rules (`denyGlobs`, `excludeProjects`, `useDefaultDenyGlobs`, `blockedHosts`, `blockedCidrs`, and `allowPrivateNetworks: false`).
3. **Contract fields override global `GuardOptions` defaults (non-loosening for deny rules)**: For the matched tool, contract `paths`, `egress`, `untrustedOutput`, `maxResponseBytes`, and `onOversize` override global `GuardOptions` settings, while **never loosening** global `paths.denyGlobs`, `excludeProjects` (`paths.excludeProjects` + top-level `excludeProjects`, even when `contract.paths === false`), `useDefaultDenyGlobs: true`, `egress.blockedHosts`, `egress.blockedCidrs`, or `egress.allowPrivateNetworks: false`. Setting `untrustedOutput: true` or an object on a contract overrides global `untrusted.trustedTools` (unless the contract specifies its own `trustedTools`).
4. **Fail-closed `allowedArgKeys`**: Whenever `allowedArgKeys` is declared on the winning contract (including `[]`), any unknown top-level key in `params.arguments` or non-object argument payload (including explicit `null`) is rejected before execution with `ruleId: 'unknown_arg_key'`, `category: 'tool'`, and JSON-RPC `-32001`.

### Blocked JSON-RPC Error Contract

When `mcp-cordon` blocks a request or response, it returns JSON-RPC error code **`-32001`**:

```json
{
  "jsonrpc": "2.0",
  "id": 42,
  "error": {
    "code": -32001,
    "message": "Blocked by mcp-cordon policy (rule: denied_glob:**/.ssh/**)"
  }
}
```

Error messages and `ViolationEvent` payloads only ever name the `ruleId` — never the matched secret string.

---

## Benchmarks

Measured with `npm run bench` (`benchmarks/bench.ts`) on **Node v24.15.0 · Linux x64 · AMD Ryzen 7 5700X3D 8-Core Processor**:

| Benchmark | Payload | Iterations | Throughput (ops/s) | p50 (µs) | p99 (µs) | Mean (µs) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `scanText` (clean 4 KB) | 4.0 KB | 3,000 | 37,670 | 25.5 | 43.5 | 26.4 |
| `redactText` (dirty 4 KB, 4 secrets) | 3.9 KB | 3,000 | 28,414 | 31.9 | 63.0 | 35.1 |
| `scanText` (clean 32 KB) | 32.0 KB | 1,000 | 5,031 | 194.7 | 278.3 | 198.7 |
| `redactText` (dirty 32 KB, 4 secrets) | 31.9 KB | 1,000 | 4,797 | 200.9 | 336.9 | 208.4 |
| `guard.inspectOutbound` (dirty 4 KB JSON-RPC) | 4.1 KB | 2,000 | 22,896 | 41.8 | 75.7 | 43.6 |

---

## Threat Model & Non-Goals

See [SECURITY.md](./SECURITY.md) for full details and vulnerability reporting instructions.

**What `mcp-cordon` protects against:**
- Accidental secret leakage in MCP tool arguments, tool responses, resource contents, and thrown `Error` messages/stacks.
- Path traversal (`../`), null-byte injection (`\0` / `%00`), symlink escapes (including dangling symlinks and sibling prefix tricks like `/app-secret` vs `/app`), and accidental reads of sensitive dotfiles or excluded projects.
- Unintended invocation of destructive tools (`tools.deny`) and context-window flooding (`maxResponseBytes`).

**Non-goals (use complementary controls for these):**
- OS-level sandboxing / container isolation for untrusted code execution (use containers, seccomp, or OS namespaces).
- Detecting obfuscated/encrypted exfiltration (e.g., a malicious tool deliberately base64-encoding or splitting a secret across multiple calls).
- Prompt-injection semantic classification (use policy/model-level defenses alongside `mcp-cordon`).

---

## Roadmap (`v0.2+`)

`spec/rules.v1.json` and `spec/corpus/` are deliberately **language-agnostic** so every SDK shares identical detection semantics and 100% recall / 0% false-positive conformance tests:

- **v0.1 (current):** TypeScript/Node.js (`mcp-cordon` on npm), shared `spec/rules.v1.json` + corpus, `guardTransport`, `guardTool`, and `mcp-cordon wrap` / `check` CLI.
- **v0.2:** Python package (`mcp-cordon` on PyPI for FastMCP / official Python MCP SDK) and Go middleware (`mcp-cordon-go` for `mcp-go`), both validated directly against `spec/rules.v1.json` and `spec/corpus/`.

---

## Contributing

Want to add a new secret detector rule? It takes less than 5 minutes — see [CONTRIBUTING.md](./CONTRIBUTING.md).

## License

[MIT](./LICENSE)
