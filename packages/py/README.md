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
  -- python my_mcp_server.py
```

### 4. Scan or Redact Files & Stdin via CLI

```bash
# Scan a file or stdin (exits 1 if secrets are found; never prints raw secrets)
mcp-cordon check ./output.log
cat ./output.log | mcp-cordon check --json

# Print redacted text to stdout and exit 0
mcp-cordon check --redact ./output.log
```

## License

MIT
