# mcp-cordon (Python)

Zero-dependency, fail-closed security, secret-redaction, path-confinement, and tool-policy middleware for [Model Context Protocol (MCP)](https://modelcontextprotocol.io) servers in Python (`>= 3.10`).

Shares the exact `rules.v1.json` secret detection ruleset, `-32001` (`MCP_CORDON_BLOCKED_CODE`) JSON-RPC semantics, and fail-closed guarantees of the TypeScript `mcp-cordon` package.

## Installation

```bash
pip install mcp-cordon
```

## Quickstart

### 1. Decorate Sync or Async MCP Tool Handlers (`FastMCP` / `mcp` SDK)

`@guard_tool` preserves wrapped function signatures (`functools.wraps`), so schema introspection in `FastMCP` and the official `mcp` Python SDK keeps working unchanged.

```python
from mcp_cordon import guard_tool

@guard_tool(
    paths={"allow_roots": ["/srv/workspace"], "exclude_projects": ["corp"]},
    secrets={"mode": "redact"},
    tools={"deny": ["delete_*"], "max_response_bytes": 65_536},
    on_block="mcp-error",
)
async def read_note(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return {"content": [{"type": "text", "text": fh.read()}]}
```

Synchronous handlers work identically:

```python
@guard_tool(secrets={"mode": "redact"})
def summarize(text: str) -> str:
    return f"Summary: {text}"
```

### 2. Inspect JSON-RPC 2.0 Payloads Directly

```python
from mcp_cordon import create_message_guard

guard = create_message_guard({
    "paths": {"allow_roots": ["/srv/workspace"], "exclude_projects": ["corp"]},
    "secrets": {"mode": "redact"},
    "tools": {"allow": ["read_*"], "deny": ["delete_*"]},
})

decision = guard.inspect_inbound({
    "jsonrpc": "2.0",
    "id": 1,
    "method": "tools/call",
    "params": {"name": "read_file", "arguments": {"path": "../../.ssh/id_rsa"}},
})
# decision.action == "block"
# decision.error_response["error"]["code"] == -32001
```

### 3. Wrap Any Stdio MCP Server via CLI

```bash
mcp-cordon wrap \
  --mode redact \
  --allow-root /srv/workspace \
  --exclude-project corp \
  --deny-tool 'delete_*' \
  --allow-domain api.example.com \
  --block-host internal.example.com \
  --block-cidr 192.168.50.0/24 \
  --frame-untrusted \
  --trusted-tool 'internal_*' \
  --block-high-injection \
  -- python my_mcp_server.py
```

Note: `--block-host` and `--block-cidr` activate deny-by-default egress policy and require `--allow-domain` (or `egress.allowedDomains` in `--config`) to allow any outbound URL; `--trusted-tool` applies when `--frame-untrusted`, `--block-high-injection`, or config `untrusted` is active.

### Per-Tool Capability Contracts (`tools.contracts`)

`GuardOptions` also supports opt-in `egress` (`OutboundUrlPolicy | False`), opt-in `untrusted` (`UntrustedGuardOptions | False`), and per-tool capability contracts under `tools.contracts` (keyed by exact tool name or glob pattern):

- **Precedence**: `tools.deny` > `tools.allow` > `tools.contracts`. Within `tools.contracts`, exact tool-name matches override glob patterns (globs are ranked by literal character count, fewer wildcards, then lexicographically earlier Unicode code point, merging least-specific to most-specific). Contract fields (`paths`, `egress`, `untrusted_output`, `max_response_bytes`, `on_oversize`) override global `GuardOptions` defaults without loosening global `deny_globs`, `exclude_projects` (even when `paths=False`), `use_default_deny_globs=True`, `blocked_hosts`, `blocked_cidrs`, or `allow_private_networks=False`. Passing a dict mapping for `untrusted_output` inherits unspecified fields from global `untrusted`, whereas a typed `UntrustedGuardOptions` dataclass specifies all fields explicitly.
- **Fail-closed `allowed_arg_keys`**: When declared on a matched contract (including `()`), any unknown top-level argument key or non-mapping argument payload (including explicit `None`/`null`) is rejected before execution with `rule_id="unknown_arg_key"` and JSON-RPC `-32001`.

### 4. Scan or Redact Files & Stdin via CLI

```bash
# Scan a file or stdin (exits 1 if secrets are found; never prints raw secrets)
mcp-cordon check ./output.log
cat ./output.log | mcp-cordon check --json

# Print redacted text to stdout and exit 0
mcp-cordon check --redact ./output.log
```

### 5. Guard Outbound URLs, SSRF, Redirects, Downloads & Untrusted Content

```python
from mcp_cordon import (
    OutboundUrlPolicy,
    check_outbound_url,
    inspect_download,
    validate_redirect_chain,
    validate_resolved_addresses,
    wrap_untrusted_content,
)

policy = OutboundUrlPolicy(
    allowed_domains=("api.example.com", "*.cdn.example.com"),
    blocked_cidrs=("192.168.50.0/24",),
    max_redirects=5,
)

url_res = check_outbound_url("https://api.example.com/v1/report", policy)
dns_res = validate_resolved_addresses(
    "https://api.example.com/v1/report", ["93.184.216.34"], policy
)
chain_res = validate_redirect_chain(
    "https://api.example.com/download",
    [{"location": "https://assets.cdn.example.com/report.pdf", "resolved_ips": ["93.184.216.34"]}],
    policy,
)

dl = inspect_download(
    {
        "filename": "report.pdf",
        "content_type": "application/pdf",
        "data": b"%PDF-1.7\n",
    }
)
# dl.verdict in ("allow", "quarantine", "block"), dl.auto_execute is False

envelope = wrap_untrusted_content(
    fetched_text,
    source_kind="web",
    origin="https://api.example.com/v1/report",
)
# envelope.trust == "untrusted", envelope.instructions_allowed is False
```

### 6. Fail-Closed Repo-Lane Isolation & Tamper-Evident Audit Ledger

```python
from mcp_cordon import (
    AuditLedgerSink,
    check_lane_isolation,
    create_lane_guard,
    verify_audit_ledger,
)

decision = check_lane_isolation(
    {"sink": "restricted-sink", "cwd": "/workspace/work/secret-app"},
    {
        "restricted_sinks": ["restricted-sink"],
        "denied_lane_roots": ["/workspace/work"],
        "stack_config_path": "/etc/mcp-cordon/stack.yaml",
    },
)
# decision.allowed is False, decision.code == "LANE_ISOLATION_DENIED"

with AuditLedgerSink("./cordon-audit.jsonl", hmac_key=hmac_key) as audit_sink:
    audit_sink.append(
        {
            "ruleId": "LANE_ISOLATION_DENIED",
            "category": "lane",
            "direction": "inbound",
            "action": "blocked",
            "toolName": "dispatch_sink",
        }
    )

report = verify_audit_ledger("./cordon-audit.jsonl", hmac_key=hmac_key)
# report.valid is True, report.hmac_verified is True
```

CLI parity (`check-lane` exits `3` on lane violation; `verify-audit` exits `0` intact, `1` tampered/truncated/bad-HMAC, `2` usage/IO error):

```bash
mcp-cordon check-lane --sink restricted-sink --cwd /workspace/personal/app --policy ./lane-policy.json --json
mcp-cordon wrap --audit-log ./audit.jsonl --audit-hmac-key-env AUDIT_KEY -- python my_mcp_server.py
mcp-cordon verify-audit --hmac-key-env AUDIT_KEY --json ./audit.jsonl
mcp-cordon skill-audit ./mcp.json --json
```

`skill-audit` includes `sa_unsafe_http_mcp_exposure` (category `outbound_url`) to flag unauthenticated, wildcard-bound (`0.0.0.0`/`::`), unpinned HTTP/SSE MCP launch args/`env` bindings, and plaintext non-loopback `http://` MCP endpoints while allowing `stdio`, loopback + auth, and `https://` + auth configs.

## License

MIT
