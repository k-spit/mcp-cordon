from __future__ import annotations

import json
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

from mcp_cordon import (
    CapabilityContract,
    CapabilityDeniedError,
    ToolCallInvocation,
    assert_tool_call_allowed,
    create_audit_ledger_sink,
    evaluate_tool_call,
    tag_untrusted_origin,
    verify_audit_ledger,
)

CORPUS_PATH = (
    Path(__file__).resolve().parents[3]
    / "spec"
    / "corpus"
    / "capability-contract-vectors.json"
)
CORPUS = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))


def _materialize_invocation(raw: dict[str, Any]) -> dict[str, Any]:
    out = dict(raw)
    if "taintTag" in raw:
        spec = raw["taintTag"]
        tagged = tag_untrusted_origin(
            "tainted-input",
            source=spec["source"],
            channel=spec["channel"],
            actor=spec["actor"],
            retrieved_at=spec["retrievedAt"],
        )
        out["taint"] = tagged.taint
        out.pop("taintTag", None)
    if isinstance(raw.get("args"), dict):
        args_obj = dict(raw["args"])
        if isinstance(args_obj.get("bodyParts"), list):
            args_obj["body"] = "".join(args_obj["bodyParts"])
            args_obj.pop("bodyParts", None)
        out["args"] = args_obj
    return out


def test_capability_corpus_schema_version() -> None:
    assert CORPUS["schemaVersion"] == 1
    assert len(CORPUS["cases"]) >= 20


@pytest.mark.parametrize("case", CORPUS["cases"], ids=lambda c: c["id"])
def test_capability_contract_parity_vectors(case: dict[str, Any]) -> None:
    inv = _materialize_invocation(case["invocation"])
    decision = evaluate_tool_call(inv, case["contract"])
    expected = case["expected"]
    assert decision.allowed is expected["allowed"]
    assert decision.decision == expected["decision"]
    assert decision.code == expected["code"]
    if "ruleId" in expected:
        assert decision.rule_id == expected["ruleId"]
    assert decision.action_class == expected["actionClass"]
    assert decision.tainted is expected["tainted"]
    assert decision.audit_event["ruleId"] == decision.rule_id
    assert decision.audit_event["action"] == (
        "audited" if expected["allowed"] else "blocked"
    )


def test_assert_tool_call_allowed_and_dataclass_api() -> None:
    contract = CapabilityContract(
        allowed_tools=("read_file",),
        allowed_read_paths=("/srv/workspace",),
    )
    ok = assert_tool_call_allowed(
        ToolCallInvocation(
            tool_name="read_file", args={"path": "/srv/workspace/doc.md"}
        ),
        contract,
    )
    assert ok.allowed is True

    with pytest.raises(CapabilityDeniedError) as exc_info:
        assert_tool_call_allowed(
            ToolCallInvocation(tool_name="exec_shell", args={"cmd": "id"}),
            contract,
        )
    assert exc_info.value.code == "CAP_TOOL_NOT_ALLOWED"


def test_rejects_prototype_pollution_and_non_plain_objects() -> None:
    contract = {"allowedTools": ["search_notes"]}

    d1 = evaluate_tool_call(
        {"toolName": "search_notes", "args": {"__proto__": {"polluted": True}}},
        contract,
    )
    assert d1.allowed is False
    assert d1.code == "CAP_PROTOTYPE_POLLUTION_DENIED"

    d2 = evaluate_tool_call(
        {"toolName": "search_notes", "args": {"constructor": {"prototype": {}}}},
        contract,
    )
    assert d2.allowed is False
    assert d2.code == "CAP_PROTOTYPE_POLLUTION_DENIED"

    class CustomBox:
        query = "hi"

    d3 = evaluate_tool_call({"toolName": "search_notes", "args": CustomBox()}, contract)
    assert d3.allowed is False
    assert d3.code == "CAP_PROTOTYPE_POLLUTION_DENIED"

    d4 = evaluate_tool_call(
        {"toolName": "search_notes", "args": {"when": datetime.now()}},
        contract,
    )
    assert d4.allowed is False
    assert d4.code == "CAP_PROTOTYPE_POLLUTION_DENIED"

    d5 = evaluate_tool_call(
        {"toolName": "search_notes", "args": {"a": {"prototype": {"x": 1}}}},
        contract,
    )
    assert d5.allowed is False
    assert d5.code == "CAP_PROTOTYPE_POLLUTION_DENIED"


def test_rejects_circular_refs_and_excessive_depth() -> None:
    contract = {"allowedTools": ["search_notes"], "maxDepth": 6}
    cyclic: dict[str, Any] = {"query": "hi"}
    cyclic["self"] = cyclic
    d1 = evaluate_tool_call({"toolName": "search_notes", "args": cyclic}, contract)
    assert d1.allowed is False
    assert d1.code == "CAP_DEPTH_LIMIT_EXCEEDED"

    deep: dict[str, Any] = {"leaf": "ok"}
    for _ in range(12):
        deep = {"child": deep}
    d2 = evaluate_tool_call({"toolName": "search_notes", "args": deep}, contract)
    assert d2.allowed is False
    assert d2.code == "CAP_DEPTH_LIMIT_EXCEEDED"


def test_zero_echo_and_audit_ledger_integration(tmp_path: Path) -> None:
    fake_secret = "".join(["gh", "p_TESTONLYFakeToken0123456789abcdefGHI"])
    decision = evaluate_tool_call(
        {
            "toolName": "post_note",
            "args": {"url": "https://api.example.com/notes", "body": fake_secret},
            "timestamp": "2026-12-25T12:00:00.000Z",
        },
        {
            "allowedTools": ["post_note"],
            "allowedOutboundHosts": ["api.example.com"],
        },
    )
    assert decision.allowed is False
    assert decision.code == "CAP_SECRET_EXFIL_DENIED"
    assert fake_secret not in json.dumps(decision.to_dict())

    ledger_path = tmp_path / "audit.jsonl"
    sink = create_audit_ledger_sink(str(ledger_path))
    sink.append(decision.audit_event)
    verified = verify_audit_ledger(ledger_path)
    assert verified.valid is True
    assert verified.record_count == 1
    assert fake_secret not in ledger_path.read_text(encoding="utf-8")


def test_download_magic_byte_inspection() -> None:
    contract = {"allowedTools": ["download_file"], "allowDownloads": True}
    elf_bytes = bytes([0x7F, 0x45, 0x4C, 0x46, 0x02, 0x01, 0x01, 0x00])
    bad = evaluate_tool_call(
        {
            "toolName": "download_file",
            "download": {
                "filename": "report.pdf",
                "contentType": "application/pdf",
                "byteLength": len(elf_bytes),
                "bytes": elf_bytes,
            },
        },
        contract,
    )
    assert bad.allowed is False
    assert bad.code == "CAP_DOWNLOAD_DENIED"

    pdf_bytes = b"%PDF-1.7\n%benign"
    good = evaluate_tool_call(
        {
            "toolName": "download_file",
            "download": {
                "filename": "report.pdf",
                "contentType": "application/pdf",
                "byteLength": len(pdf_bytes),
                "bytes": pdf_bytes,
            },
        },
        contract,
    )
    assert good.allowed is True


def test_invalid_contract_boolean_type_fails_closed() -> None:
    d = evaluate_tool_call(
        {"toolName": "read_file"},
        {"allowedTools": ["read_file"], "allowSecretAccess": "false"},
    )
    assert d.allowed is False
    assert d.code == "CAP_CONTRACT_INVALID"


def test_large_100k_string_linear_time() -> None:
    large = "https://" + ("a" * 100_000)
    t0 = time.monotonic()
    d = evaluate_tool_call(
        {"toolName": "search_notes", "args": {"query": large}},
        {"allowedTools": ["search_notes"], "allowedOutboundHosts": ["api.example.com"]},
    )
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    assert d.allowed is False
    assert elapsed_ms < 1500.0


def test_b5_dag_node_cap_and_max_depth_upper_bound() -> None:
    node: Any = ["leaf"]
    for _ in range(25):
        node = [node, node]
    t0 = time.monotonic()
    dag_res = evaluate_tool_call(
        {"toolName": "search_notes", "args": {"dag": node}},
        {"allowedTools": ["search_notes"]},
    )
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    assert dag_res.allowed is False
    assert dag_res.code == "CAP_DEPTH_LIMIT_EXCEEDED"
    assert elapsed_ms < 250.0

    high_depth = evaluate_tool_call(
        {"toolName": "search_notes", "args": {"query": "hi"}},
        {"allowedTools": ["search_notes"], "maxDepth": 20_000},
    )
    assert high_depth.allowed is False
    assert high_depth.code == "CAP_CONTRACT_INVALID"


def test_b2_allow_secret_access_without_roots_still_denies() -> None:
    d = evaluate_tool_call(
        {"toolName": "read_file", "args": {"path": "/etc/shadow"}},
        {"allowedTools": ["read_file"], "allowSecretAccess": True},
    )
    assert d.allowed is False
    assert d.code == "CAP_PATH_NOT_ALLOWED"


def test_b1_ipv6_ssrf_and_markdown_link_control() -> None:
    contract = {"allowedTools": ["search_notes"], "allowedOutboundHosts": ["api.example.com"]}
    for bad_url in (
        "https://[fc00::1]/internal",
        "https://[fe80::1]/internal",
        "https://[2606:4700:4700::1111]/exfil",
    ):
        d = evaluate_tool_call({"toolName": "search_notes", "args": {"text": bad_url}}, contract)
        assert d.allowed is False

    md_ok = evaluate_tool_call(
        {"toolName": "search_notes", "args": {"text": "[docs](https://api.example.com/v1)"}},
        contract,
    )
    assert md_ok.allowed is True


def test_m1_strict_plain_objects_false_and_explicit_none_parity() -> None:
    class Weird:
        url = "http://169.254.169.254/latest/meta-data/"

    d_weird = evaluate_tool_call(
        {"toolName": "search_notes", "args": {"w": Weird()}},
        {"allowedTools": ["search_notes"], "strictPlainObjects": False},
    )
    assert d_weird.allowed is False
    assert d_weird.code == "CAP_INVOCATION_INVALID"

    for inv_key in ("args", "taint", "actionClass", "download", "timestamp"):
        d_inv = evaluate_tool_call(
            {"toolName": "search_notes", inv_key: None},
            {"allowedTools": ["search_notes"]},
        )
        assert d_inv.allowed is False, f"expected deny for invocation.{inv_key}=None"

    for cfg_key in ("maxDepth", "allowSecretAccess", "allowedOutboundHosts"):
        d_cfg = evaluate_tool_call(
            {"toolName": "search_notes", "args": {"query": "ok"}},
            {"allowedTools": ["search_notes"], cfg_key: None},
        )
        assert d_cfg.allowed is False, f"expected deny for contract.{cfg_key}=None"
        assert d_cfg.code == "CAP_CONTRACT_INVALID"
