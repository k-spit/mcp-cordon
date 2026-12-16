"""Tool policy globs, UTF-8-safe response size caps, and zero-secret telemetry tests."""

from __future__ import annotations

import json
import time
from dataclasses import asdict, dataclass

from mcp_cordon import (
    ViolationEvent,
    check_tool_policy,
    create_message_guard,
    emit_violation,
    enforce_response_size,
    tool_glob_to_regex,
)


def _utf8_json_bytes(value: object) -> int:
    return len(
        json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    )


def test_tool_allow_deny_globs_and_fail_closed_empty_non_string() -> None:
    policy = {
        "allow": ["read_*", "file_*", "delete_temp"],
        "deny": ["delete_*", "*_dangerous"],
    }

    assert check_tool_policy("read_file", policy).allowed is True
    assert check_tool_policy("file_search", policy).allowed is True

    # deny overrides allow
    denied = check_tool_policy("delete_temp", policy)
    assert denied.allowed is False
    assert denied.rule_id == "tool_denied:delete_*"

    # not in allowlist
    not_allowed = check_tool_policy("exec_shell", policy)
    assert not_allowed.allowed is False
    assert not_allowed.rule_id == "tool_not_in_allowlist"

    # Empty & non-string tool names fail closed when allow or deny rules are active
    assert check_tool_policy("", {"allow": ["read_*"]}).allowed is False
    assert check_tool_policy("", {"deny": ["delete_*"]}).allowed is False
    assert check_tool_policy("", {"deny": ["*"]}).rule_id == "tool_denied:*"
    assert check_tool_policy(123, {"allow": ["read_*"]}).allowed is False
    assert check_tool_policy(None, {"deny": ["delete_*"]}).allowed is False

    # ReDoS-safe glob collapsing
    regex = tool_glob_to_regex("read_**********_file")
    assert regex.search("read_big_file") is not None
    t0 = time.perf_counter()
    assert regex.search("read_" + ("x" * 20_000)) is None
    assert (time.perf_counter() - t0) * 1000.0 < 50.0


def test_enforce_response_size_utf8_safe_and_shapes() -> None:
    # 1. Multi-byte UTF-8 characters (emoji + CJK) never split mid-sequence
    utf8_payload = {"content": [{"type": "text", "text": "🚀日本語" * 300}]}
    res_utf8 = enforce_response_size(utf8_payload, 240, "truncate")
    assert res_utf8.exceeded is True
    assert res_utf8.action == "truncated"
    assert _utf8_json_bytes(res_utf8.payload) <= 240
    # Valid UTF-8 roundtrip without replacement chars
    text = res_utf8.payload["content"][0]["text"]
    assert "\ufffd" not in text
    assert "[TRUNCATED by mcp-cordon" in text

    # 2. Block mode
    blocked = enforce_response_size(utf8_payload, 240, "block")
    assert blocked.exceeded is True
    assert blocked.action == "blocked"

    # 3. Under cap untouched
    small = enforce_response_size({"content": [{"type": "text", "text": "ok"}]}, 240)
    assert small.exceeded is False

    # 4. Oversized _meta and annotations stripped to fit cap
    meta_payload = {
        "_meta": {"huge": "M" * 2000},
        "content": [
            {
                "type": "text",
                "text": "Hello world " * 50,
                "annotations": {"extra": "A" * 2000},
            }
        ],
    }
    meta_res = enforce_response_size(meta_payload, 250, "truncate")
    assert meta_res.exceeded is True
    assert meta_res.action == "truncated"
    assert _utf8_json_bytes(meta_res.payload) <= 250

    # 5. BlobResourceContents -> valid TextResourceContents without `blob`
    blob_payload = {
        "contents": [
            {
                "uri": "file:///ws/image.png",
                "mimeType": "image/png",
                "blob": "B" * 2000,
            }
        ]
    }
    blob_res = enforce_response_size(blob_payload, 250, "truncate")
    assert blob_res.exceeded is True
    assert blob_res.action == "truncated"
    assert _utf8_json_bytes(blob_res.payload) <= 250
    first_item = blob_res.payload["contents"][0]
    assert isinstance(first_item["text"], str)
    assert "blob" not in first_item

    # 6. prompts/get messages truncation
    prompt_payload = {
        "description": "Big prompt",
        "messages": [
            {"role": "user", "content": {"type": "text", "text": "P" * 2000}}
        ],
    }
    prompt_res = enforce_response_size(prompt_payload, 250, "truncate")
    assert prompt_res.exceeded is True
    assert prompt_res.action == "truncated"
    assert _utf8_json_bytes(prompt_res.payload) <= 250
    assert prompt_res.payload["messages"][0]["role"] == "user"

    # 7. Plain string UTF-8 truncation
    str_res = enforce_response_size("日本語🚀" * 200, 120, "truncate")
    assert str_res.exceeded is True
    assert str_res.action == "truncated"
    assert _utf8_json_bytes(str_res.payload) <= 120

    # 8. Unknown shape and impossibly tiny cap fail over to blocked
    unknown = {"completion": {"values": [f"item_{i}" for i in range(100)]}}
    assert enforce_response_size(unknown, 200, "truncate").action == "blocked"
    assert (
        enforce_response_size(
            {"content": [{"type": "text", "text": "hello"}]}, 10, "truncate"
        ).action
        == "blocked"
    )


def test_violation_event_zero_secret_guarantee() -> None:
    events: list[ViolationEvent] = []
    fake_openai = "".join(["sk-pr", "oj-TESTONLY_TelemetryNeverLeak_1234567890abcdef"])
    fake_gh = "".join(["gh", "p_TESTONLYTelemetryNeverLeak0123456789"])
    fake_ant = "".join(["sk-an", "t-api03-TESTONLY_ErrTelemetry_0123456789abcdefghij"])

    guard = create_message_guard(
        secrets={"mode": "redact"},
        on_violation=events.append,
    )

    guard.inspect_inbound(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "echo", "arguments": {"text": fake_openai}},
        }
    )
    guard.inspect_outbound(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"content": [{"type": "text", "text": f"token={fake_gh}"}]},
        }
    )
    guard.inspect_outbound(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "error": {"code": -32603, "message": f"Crash with {fake_ant}"},
        }
    )

    assert [e.direction for e in events] == ["inbound", "outbound", "error"]
    serialized = json.dumps([asdict(e) for e in events])
    assert fake_openai not in serialized
    assert fake_gh not in serialized
    assert fake_ant not in serialized
    assert "TESTONLY" not in serialized
    for ev in events:
        assert ev.timestamp.endswith("Z")
        assert ev.match_count > 0


def test_b5_and_nb7_tool_glob_newline_bypasses_and_separated_star_redos() -> None:
    # B-5: Newlines must NEVER bypass deny globs or match trailing-$ allow globs
    assert check_tool_policy("a\nb", {"deny": ["*"]}).allowed is False
    assert check_tool_policy("delete_\nfile", {"deny": ["delete_*"]}).allowed is False
    assert check_tool_policy("read_file\n", {"allow": ["read_file"]}).allowed is False
    assert tool_glob_to_regex("a?b").search("a\nb") is not None

    # NB-7: Separated-wildcard ReDoS completes in < 5ms
    pat = tool_glob_to_regex("*a" * 16 + "b")
    t0 = time.perf_counter()
    assert pat.search("a" * 24 + "c") is None
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 5.0, f"Tool glob ReDoS probe took {elapsed_ms:.2f}ms"


def test_b3_and_nb5_enforce_response_size_sdk_objects_and_field_path_redaction() -> None:
    @dataclass
    class FakeTextContent:
        type: str
        text: str

    @dataclass
    class FakeCallToolResult:
        content: list[FakeTextContent]
        isError: bool = False

    class PydanticLikeResult:
        def model_dump(self, mode: str = "python") -> dict:
            return {"content": [{"type": "text", "text": "tiny ok"}]}

    # Tiny dataclass & Pydantic-like results must NOT be falsely rejected
    tiny = FakeCallToolResult(content=[FakeTextContent(type="text", text="tiny ok")])
    res_tiny = enforce_response_size(tiny, 65536, "truncate")
    assert res_tiny.exceeded is False
    assert res_tiny.payload is tiny

    pyd_tiny = PydanticLikeResult()
    res_pyd = enforce_response_size(pyd_tiny, 65536, "truncate")
    assert res_pyd.exceeded is False
    assert res_pyd.payload is pyd_tiny

    # Oversized dataclass result truncates cleanly under cap
    big = FakeCallToolResult(content=[FakeTextContent(type="text", text="A" * 2000)])
    res_big = enforce_response_size(big, 220, "truncate")
    assert res_big.exceeded is True
    assert res_big.action == "truncated"
    assert _utf8_json_bytes(res_big.payload) <= 220

    # NB-5: emit_violation redacts secrets in field_path
    fake_openai = "".join(["sk-pr", "oj-TESTONLY_FieldPathRedact_0123456789abcdef"])
    ev = emit_violation(
        None,
        rule_id="path_outside_allow_roots",
        category="path",
        direction="inbound",
        action="blocked",
        match_count=1,
        field_path=f"{fake_openai}_path",
    )
    assert ev.field_path is not None
    assert fake_openai not in ev.field_path
    assert "[REDACTED:openai_api_key_scoped]" in ev.field_path


def test_r5_and_r7_to_jsonable_scalar_types_instance_model_dump_and_mangled_slots() -> None:
    from datetime import date, datetime, time, timedelta, timezone
    from decimal import Decimal
    from enum import Enum
    from pathlib import Path
    from uuid import UUID

    class Status(Enum):
        OK = "ok"

    @dataclass
    class RichResult:
        ts: datetime
        day: date
        clock: time
        dur: timedelta
        amount: Decimal
        req_id: UUID
        status: Status
        location: Path

    rich = RichResult(
        ts=datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc),
        day=date(2026, 1, 1),
        clock=time(12, 30, 0),
        dur=timedelta(seconds=5),
        amount=Decimal("12.34"),
        req_id=UUID("12345678-1234-5678-1234-567812345678"),
        status=Status.OK,
        location=Path("/tmp/example.txt"),
    )
    res_rich = enforce_response_size(rich, 65536, "block")
    assert res_rich.exceeded is False
    assert 0 < res_rich.byte_length < 1024

    # Instance-level model_dump in __dict__ (not on class)
    class InstanceDumpObj:
        def __init__(self) -> None:
            self.model_dump = lambda: {"content": [{"type": "text", "text": "ok"}]}

    res_inst = enforce_response_size(InstanceDumpObj(), 65536, "block")
    assert res_inst.exceeded is False
    assert 0 < res_inst.byte_length < 256

    # Name-mangled private __slots__ serialized cleanly
    class MangledSlotResult:
        __slots__ = ("__payload",)

        def __init__(self, payload: str) -> None:
            self.__payload = payload

    res_slot = enforce_response_size(MangledSlotResult("hello"), 65536, "block")
    assert res_slot.exceeded is False
    assert 0 < res_slot.byte_length < 128
