# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities (such as path-confinement bypasses, symlink-escape edge cases, ReDoS patterns in `spec/rules.v1.json`, or secret leakage in telemetry/error paths).

Instead, report vulnerabilities privately via GitHub Security Advisories (**Security → Advisories → Report a vulnerability** on this repository) or email the maintainers with:

- A clear description of the issue and affected version(s).
- Minimal reproduction steps or a synthetic test fixture (never include real production credentials).
- Suggested remediation, if you have one.

We aim to acknowledge reports within **48 hours** and coordinate a fix and disclosure timeline promptly.

---

## Security Guarantees

`mcp-cordon` is designed to **fail closed** within its intended threat model:

1. **Zero-secret telemetry & errors:** `ViolationEvent` callbacks, CLI scan reports (`mcp-cordon check`), and `-32001` JSON-RPC block responses report only rule IDs, categories, field paths, and offsets — never the matched secret text.
2. **Pre-execution enforcement:** Inbound tool policy (`tools.allow` / `tools.deny`), path confinement (`allowRoots`, `denyGlobs`, `excludeProjects`), and `'block'`-mode secret checks reject violating `tools/call` and `resources/read` requests with JSON-RPC error `-32001` **before** the server tool/resource handler executes.
3. **Symlink-safe path canonicalization:** Paths (including `file://` URIs) are checked for null bytes (`\0` / `%00`), resolved via `fs.realpathSync` with nearest-existing-ancestor and dangling-symlink resolution, and checked against strict directory boundaries (preventing sibling prefix tricks such as `/workspace-secret` matching `/workspace`).
4. **Error payload scrubbing:** Outbound JSON-RPC `error` payloads and thrown `Error` instances wrapped by `guardTool` are always scrubbed when secret scanning is enabled so stack traces and upstream HTTP errors do not leak credentials.
5. **ReDoS-resistant rules:** Built-in rules in `spec/rules.v1.json` avoid catastrophic backtracking nested quantifiers and enforce bounded repetition limits.
6. **Zero runtime dependencies:** `mcp-cordon` has `"dependencies": {}` to minimize supply-chain exposure.

---

## Explicit Non-Goals

`mcp-cordon` is defense-in-depth middleware, **not** a complete isolation boundary:

- **Not an OS sandbox:** If a tool executes arbitrary shell commands or untrusted binaries, confine the process with OS containers, namespaces, or VM isolation.
- **Not a defense against adversarial/obfuscated exfiltration:** A malicious tool that intentionally encrypts, compresses, or splits secrets byte-by-byte across multiple responses can evade pattern-based DLP.
- **Not a prompt-injection classifier:** Combine `mcp-cordon` with least-privilege tool scoping and model/application-layer guardrails.
- **TOCTOU races outside the middleware:** Path checks verify the filesystem state at invocation time; if a separate local process concurrently swaps a file for a symlink after `checkPath` succeeds, OS-level file descriptor protections (`O_NOFOLLOW` / `openat2`) are required in the underlying tool implementation.
