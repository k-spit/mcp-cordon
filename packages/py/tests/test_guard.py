"""Tests for sync/async `@guard_tool` decorator and JSON-RPC 2.0 `create_message_guard`."""

from __future__ import annotations

from dataclasses import dataclass
import inspect
import json
import math
from pathlib import Path

import pytest

from mcp_cordon import (
    MCP_CORDON_BLOCKED_CODE,
    McpCordonError,
    ViolationEvent,
    create_message_guard,
    guard_tool,
)


def test_sync_guard_tool_signature_preservation_and_enforcement() -> None:
    fake_groq = "".join(
        ["gs", "k_TESTONLYSyncGuardGroqKey0123456789abcdefghijklmnopqrst"]
    )
    called = 0
    violations: list[ViolationEvent] = []

    def raw_read(path: str, *, fail: bool = False, limit: int = 100) -> dict:
        """Read a file safely."""
        nonlocal called
        called += 1
        if fail:
            raise RuntimeError(f"Groq failed with {fake_groq}")
        return {"content": [{"type": "text", "text": f"path={path} key={fake_groq}"}]}

    decorated = guard_tool(
        paths={"exclude_projects": ["corp"]},
        secrets={"mode": "redact"},
        on_violation=violations.append,
    )(raw_read)

    # Signature, annotations, name, doc, and sync nature preserved for FastMCP introspection
    assert not inspect.iscoroutinefunction(decorated)
    assert inspect.signature(decorated) == inspect.signature(raw_read)
    assert decorated.__name__ == "raw_read"
    assert decorated.__doc__ == "Read a file safely."

    # Blocked excluded project (positional arg bound to `path`!) never runs handler
    with pytest.raises(McpCordonError) as exc_info:
        decorated("work/corp/notes.md")
    assert exc_info.value.code == MCP_CORDON_BLOCKED_CODE
    assert exc_info.value.category == "project"
    assert called == 0

    # Allowed lookalike path redacts outbound secret
    res = decorated("memory/incorporate.md")
    assert called == 1
    assert res["content"][0]["text"] == (
        "path=memory/incorporate.md key=[REDACTED:groq_api_key]"
    )
    assert fake_groq not in json.dumps(res)

    # Raised exception is scrubbed and does NOT leak unscrubbed original on __context__
    with pytest.raises(RuntimeError) as err_info:
        decorated("memory/incorporate.md", fail=True)
    assert str(err_info.value) == "Groq failed with [REDACTED:groq_api_key]"
    assert fake_groq not in str(err_info.value)
    assert err_info.value.__context__ is None


@pytest.mark.asyncio
async def test_async_guard_tool_decorator_mcp_error_and_audit_error_scrubbing() -> None:
    fake_key = "".join(["sk-pr", "oj-TESTONLY_AsyncGuardKey_0123456789abcdef"])
    called = 0

    @guard_tool(
        name="read_note",
        paths={"exclude_projects": ["corp"]},
        secrets={"mode": "audit"},
        tools={"deny": ["delete_*"]},
        on_block="mcp-error",
    )
    async def read_note(path: str, mode: str = "ok") -> dict:
        nonlocal called
        called += 1
        if mode == "raise":
            raise ValueError(f"boom {fake_key}")
        if mode == "is_error":
            return {
                "isError": True,
                "content": [{"type": "text", "text": f"err {fake_key}"}],
            }
        return {"content": [{"type": "text", "text": f"ok {fake_key}"}]}

    assert inspect.iscoroutinefunction(read_note)
    sig = inspect.signature(read_note)
    assert list(sig.parameters.keys()) == ["path", "mode"]
    assert sig.parameters["path"].annotation in (str, "str")
    assert sig.parameters["mode"].default == "ok"

    # Blocked with on_block="mcp-error" returns MCP-compatible isError dict
    blocked = await read_note("work/corp/secret.md")
    assert blocked["isError"] is True
    assert "Blocked by mcp-cordon policy" in blocked["content"][0]["text"]
    assert called == 0

    # Audit mode leaves normal result untouched
    normal = await read_note("memory/incorporate.md")
    assert normal["content"][0]["text"] == f"ok {fake_key}"

    # Audit mode STILL scrubs isError: True tool results
    err_result = await read_note("memory/incorporate.md", mode="is_error")
    assert err_result["content"][0]["text"] == "err [REDACTED:openai_api_key_scoped]"
    assert fake_key not in err_result["content"][0]["text"]

    # Audit mode STILL scrubs raised exceptions
    with pytest.raises(ValueError) as raised:
        await read_note("memory/incorporate.md", mode="raise")
    assert str(raised.value) == "boom [REDACTED:openai_api_key_scoped]"
    assert raised.value.__context__ is None


def test_direct_guard_tool_call_and_bare_decorator() -> None:
    fake_key = "".join(["gh", "p_TESTONLYDirectGuardTool0123456789abc"])

    @guard_tool
    def bare_tool(text: str) -> str:
        return f"echo:{text}"

    assert bare_tool(fake_key) == "echo:[REDACTED:github_token]"

    def raw_fn(args: dict) -> dict:
        return {"content": [{"type": "text", "text": f"got:{args['text']}"}]}

    wrapped = guard_tool("deny_me", raw_fn, {"tools": {"deny": ["deny_*"]}, "on_block": "mcp-error"})
    res = wrapped({"text": "hi"})
    assert res["isError"] is True
    assert "tool_denied:deny_*" in res["content"][0]["text"]


def test_message_guard_single_and_batch_inbound_outbound_modes() -> None:
    fake_key = "".join(["sk-pr", "oj-TESTONLY_MsgGuardBatchKey_0123456789abcdef"])
    fake_gh = "".join(["gh", "p_TESTONLYMsgGuardGitHub0123456789abcd"])

    guard = create_message_guard(
        tools={"deny": ["delete_*"], "max_response_bytes": 220},
        paths={"exclude_projects": ["corp"]},
        secrets={"mode": "redact"},
    )

    # 1. All-blocked batch -> action: 'block' with -32001 error list
    all_blocked = guard.inspect_inbound(
        [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "delete_all",
                    "arguments": {"path": "../../.ssh/id_rsa"},
                },
            }
        ]
    )
    assert all_blocked.action == "block"
    assert isinstance(all_blocked.error_response, list)
    assert all_blocked.error_response[0]["id"] == 1
    assert all_blocked.error_response[0]["error"]["code"] == MCP_CORDON_BLOCKED_CODE

    # 2. Mixed batch -> forwards redacted allowed item and returns error for blocked item
    mixed = guard.inspect_inbound(
        [
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "echo", "arguments": {"note": fake_key}},
            },
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": "work/corp/a.md"}},
            },
        ]
    )
    assert mixed.action == "forward"
    assert len(mixed.message) == 1
    assert mixed.message[0]["params"]["arguments"]["note"] == (
        "[REDACTED:openai_api_key_scoped]"
    )
    assert len(mixed.error_response) == 1
    assert mixed.error_response[0]["id"] == 11
    assert mixed.error_response[0]["error"]["code"] == MCP_CORDON_BLOCKED_CODE

    # 3. Empty / oversized / invalid batches fail closed
    assert guard.inspect_inbound([]).action == "block"
    huge = [{"jsonrpc": "2.0", "id": i, "method": "ping"} for i in range(101)]
    assert guard.inspect_inbound(huge).action == "block"
    assert guard.inspect_inbound([None]).action == "block"

    # 4. resources/read, resources/subscribe, prompts/get blocked on excluded project
    assert (
        guard.inspect_inbound(
            {
                "jsonrpc": "2.0",
                "id": 20,
                "method": "resources/read",
                "params": {"uri": "notes://corp/private.md"},
            }
        ).action
        == "block"
    )
    assert (
        guard.inspect_inbound(
            {
                "jsonrpc": "2.0",
                "id": 21,
                "method": "resources/subscribe",
                "params": {"uri": "notes://corp/private.md"},
            }
        ).action
        == "block"
    )
    assert (
        guard.inspect_inbound(
            {
                "jsonrpc": "2.0",
                "id": 22,
                "method": "prompts/get",
                "params": {
                    "name": "summarize",
                    "arguments": {"path": "work/corp/doc.md"},
                },
            }
        ).action
        == "block"
    )

    # 5. Non-finite / boolean IDs drop cleanly instead of emitting invalid response IDs
    for bad_id in (math.nan, math.inf, True):
        assert (
            guard.inspect_inbound(
                {
                    "jsonrpc": "2.0",
                    "id": bad_id,
                    "method": "tools/call",
                    "params": {"name": "delete_now"},
                }
            ).action
            == "drop"
        )

    # 6. Outbound batch responses redacted and size-capped per element
    out_batch = guard.inspect_outbound(
        [
            {
                "jsonrpc": "2.0",
                "id": 10,
                "result": {"content": [{"type": "text", "text": f"key={fake_key}"}]},
            },
            {
                "jsonrpc": "2.0",
                "id": 12,
                "result": {"content": [{"type": "text", "text": "Z" * 1000}]},
            },
        ]
    )
    assert out_batch[0]["result"]["content"][0]["text"] == (
        "key=[REDACTED:openai_api_key_scoped]"
    )
    assert (
        len(
            json.dumps(
                out_batch[1]["result"], separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
        )
        <= 220
    )

    # 7. Inbound client->server responses (no method) and dual-field outbound payloads
    client_reply = guard.inspect_inbound(
        {
            "jsonrpc": "2.0",
            "id": 77,
            "result": {"content": {"type": "text", "text": f"Reply {fake_key}"}},
        }
    )
    assert client_reply.action == "forward"
    assert fake_key not in json.dumps(client_reply.message)

    dual_out = guard.inspect_outbound(
        {
            "jsonrpc": "2.0",
            "id": 84,
            "result": {"ok": True, "token": fake_key},
            "params": {"smuggled": fake_gh},
        }
    )
    assert fake_key not in json.dumps(dual_out)
    assert fake_gh not in json.dumps(dual_out)


def test_message_guard_block_and_audit_modes_plus_notifications_and_id_isolation() -> None:
    fake_key = "".join(["sk-pr", "oj-TESTONLY_BlockNotifKey_0123456789abcdef"])
    fake_gh = "".join(["gh", "p_TESTONLYIdIsolateGitHub0123456789abc"])

    block_events: list[ViolationEvent] = []
    block_guard = create_message_guard(
        secrets={"mode": "block"},
        on_violation=block_events.append,
    )

    # Outbound result blocked -> -32001 JSON-RPC error
    blocked_res = block_guard.inspect_outbound(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "result": {"content": [{"type": "text", "text": fake_key}]},
        }
    )
    assert blocked_res["error"]["code"] == MCP_CORDON_BLOCKED_CODE
    assert fake_key not in json.dumps(blocked_res)

    # Outbound notification blocked -> sanitized data
    blocked_notif = block_guard.inspect_outbound(
        {
            "jsonrpc": "2.0",
            "method": "notifications/message",
            "params": {"level": "error", "data": f"Leak {fake_key}"},
        }
    )
    assert fake_key not in json.dumps(blocked_notif)
    assert "Blocked by mcp-cordon policy" in blocked_notif["params"]["data"]

    # Outbound server->client request (sampling/createMessage) blocked
    blocked_sampling = block_guard.inspect_outbound(
        {
            "jsonrpc": "2.0",
            "id": 55,
            "method": "sampling/createMessage",
            "params": {
                "messages": [{"role": "user", "content": {"type": "text", "text": fake_key}}]
            },
        }
    )
    assert fake_key not in json.dumps(blocked_sampling)

    # Pending ID isolation: outbound server request id=42 does not collide with client id=42
    iso_events: list[ViolationEvent] = []
    iso_guard = create_message_guard(
        secrets={"mode": "redact"},
        on_violation=iso_events.append,
    )
    assert (
        iso_guard.inspect_inbound(
            {
                "jsonrpc": "2.0",
                "id": 42,
                "method": "tools/call",
                "params": {"name": "client_tool", "arguments": {}},
            }
        ).action
        == "forward"
    )
    iso_guard.inspect_outbound(
        {
            "jsonrpc": "2.0",
            "id": 42,
            "method": "sampling/createMessage",
            "params": {"text": fake_key},
        }
    )
    assert iso_events[0].method == "sampling/createMessage"
    assert iso_events[0].tool_name is None

    iso_guard.inspect_outbound(
        {
            "jsonrpc": "2.0",
            "id": 42,
            "result": {"content": [{"type": "text", "text": fake_gh}]},
        }
    )
    assert iso_events[1].method == "tools/call"
    assert iso_events[1].tool_name == "client_tool"

    # Audit mode scrubs JSON-RPC errors and isError tool results anyway
    audit_guard = create_message_guard(secrets={"mode": "audit"})
    err_out = audit_guard.inspect_outbound(
        {
            "jsonrpc": "2.0",
            "id": 6,
            "result": {
                "isError": True,
                "content": [{"type": "text", "text": f"Error with {fake_key}"}],
            },
        }
    )
    assert err_out["result"]["content"][0]["text"] == (
        "Error with [REDACTED:openai_api_key_scoped]"
    )


def test_b6_notifications_message_level_allowlist_in_block_mode() -> None:
    fake_key = "".join(["sk-pr", "oj-TESTONLY_NotifLevelLeak_0123456789abcdef"])
    block_guard = create_message_guard(secrets={"mode": "block"})

    # Secret smuggled in params.level must NOT leak; falls back to "error"
    out = block_guard.inspect_outbound(
        {
            "jsonrpc": "2.0",
            "method": "notifications/message",
            "params": {"level": fake_key, "data": "normal"},
        }
    )
    assert out["params"]["level"] == "error"
    assert fake_key not in json.dumps(out)
    assert "Blocked by mcp-cordon policy" in out["params"]["data"]

    # Valid MCP log level is preserved when data is blocked
    out_valid = block_guard.inspect_outbound(
        {
            "jsonrpc": "2.0",
            "method": "notifications/message",
            "params": {"level": "warning", "data": f"secret={fake_key}"},
        }
    )
    assert out_valid["params"]["level"] == "warning"
    assert fake_key not in json.dumps(out_valid)


@pytest.mark.asyncio
async def test_b3_and_nb6_guard_tool_sdk_objects_async_callables_and_c_slot_errors(
    tmp_path: Path,
) -> None:
    fake_key = "".join(["sk-pr", "oj-TESTONLY_SdkGuardKey_0123456789abcdef"])
    fake_gh = "".join(["gh", "p_TESTONLYSdkGuardGitHub0123456789abcd"])

    @dataclass
    class FakeTextContent:
        type: str
        text: str

    @dataclass
    class FakeCallToolResult:
        content: list[FakeTextContent]
        isError: bool = False

    @dataclass
    class FakeSnakeErrorResult:
        content: list[FakeTextContent]
        is_error: bool = True

    @dataclass
    class PathArg:
        path: str

    # 1. @guard_tool redacts secrets in FakeCallToolResult & allows small object under max_response_bytes
    @guard_tool(
        secrets={"mode": "redact"},
        paths={"allow_roots": [str(tmp_path)]},
        tools={"max_response_bytes": 65536},
        on_block="mcp-error",
    )
    def sdk_tool(arg: PathArg, raw_p: Path | None = None, mode: str = "ok") -> FakeCallToolResult:
        if mode == "fnf":
            raise FileNotFoundError(2, "No such file", f"/tmp/{fake_key}".encode("utf-8"))
        if mode == "imp":
            raise ImportError("bad import", name=fake_key, path=f"/x/{fake_gh}.py")
        if mode == "clean":
            return FakeCallToolResult(content=[FakeTextContent("text", "tiny ok")])
        return FakeCallToolResult(content=[FakeTextContent("text", f"key={fake_key}")])

    redacted = sdk_tool(PathArg(str(tmp_path / "ok.txt")))
    assert isinstance(redacted, FakeCallToolResult)
    assert redacted.content[0].text == "key=[REDACTED:openai_api_key_scoped]"

    clean = sdk_tool(PathArg(str(tmp_path / "ok.txt")), mode="clean")
    assert isinstance(clean, FakeCallToolResult)
    assert clean.content[0].text == "tiny ok"

    # Blocks dataclass path escape and PathLike under non-path key
    blocked_dc = sdk_tool(PathArg("/etc/passwd"))
    assert blocked_dc["isError"] is True
    blocked_pl = sdk_tool(PathArg(str(tmp_path / "ok.txt")), raw_p=Path("/etc/passwd"))
    assert blocked_pl["isError"] is True

    # Scrubs FileNotFoundError(bytes filename) and ImportError(name, path)
    with pytest.raises(FileNotFoundError) as fnf_info:
        sdk_tool(PathArg(str(tmp_path / "ok.txt")), mode="fnf")
    assert fake_key not in str(fnf_info.value)
    assert fnf_info.value.filename == b"/tmp/[REDACTED:openai_api_key_scoped]"

    with pytest.raises(ImportError) as imp_info:
        sdk_tool(PathArg(str(tmp_path / "ok.txt")), mode="imp")
    assert imp_info.value.name == "[REDACTED:openai_api_key_scoped]"
    assert imp_info.value.path == "/x/[REDACTED:github_token].py"

    # 2. Audit mode scrubs FakeCallToolResult(isError=True) AND is_error=True
    @guard_tool(secrets={"mode": "audit"})
    def audit_err_tool(snake: bool = False) -> object:
        if snake:
            return FakeSnakeErrorResult(content=[FakeTextContent("text", f"err {fake_key}")])
        return FakeCallToolResult(
            content=[FakeTextContent("text", f"err {fake_key}")], isError=True
        )

    res_camel = audit_err_tool(False)
    assert res_camel.content[0].text == "err [REDACTED:openai_api_key_scoped]"
    res_snake = audit_err_tool(True)
    assert res_snake.content[0].text == "err [REDACTED:openai_api_key_scoped]"

    # 3. NB-6: Async callable object with `async def __call__`
    class AsyncCallableTool:
        async def __call__(self, text: str) -> str:
            return f"async:{text}:{fake_key}"

    wrapped_callable = guard_tool("async_callable", AsyncCallableTool(), secrets={"mode": "redact"})
    assert inspect.iscoroutinefunction(wrapped_callable)
    callable_out = await wrapped_callable("hi")
    assert callable_out == "async:hi:[REDACTED:openai_api_key_scoped]"

    # Sync factory returning an awaitable also runs _post_call & scrubs
    @guard_tool(secrets={"mode": "redact"})
    def returns_coro(text: str) -> object:
        async def _inner() -> str:
            return f"coro:{text}:{fake_gh}"

        return _inner()

    coro_out = await returns_coro("hello")
    assert coro_out == "coro:hello:[REDACTED:github_token]"


def test_nb5_violation_event_redacts_secret_dict_keys_in_guard(tmp_path: Path) -> None:
    fake_openai = "".join(["sk-pr", "oj-TESTONLY_GuardKeyLeak_0123456789abcdef"])
    events: list[ViolationEvent] = []
    guard = create_message_guard(
        paths={"allow_roots": [str(tmp_path)]},
        on_violation=events.append,
    )
    decision = guard.inspect_inbound(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "read_file",
                "arguments": {f"{fake_openai}_path": "/etc/passwd"},
            },
        }
    )
    assert decision.action == "block"
    assert events
    assert all(fake_openai not in (e.field_path or "") for e in events)
