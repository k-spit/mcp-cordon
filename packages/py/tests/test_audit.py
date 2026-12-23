"""Tests for Python tamper-evident AuditLedgerSink, verify-audit CLI, and cross-language golden hash-chain vectors."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from mcp_cordon import (
    AUDIT_GENESIS_PREV_HASH,
    AUDIT_LEDGER_SCHEMA_VERSION,
    MCP_CORDON_BLOCKED_CODE,
    AuditLedgerError,
    AuditLedgerSink,
    build_audit_ledger_record,
    canonicalize_audit_record_payload,
    compute_guard_policy_hash,
    create_message_guard,
    guard_tool,
    sanitize_audit_rule_id,
    sanitize_audit_tool_name,
    serialize_audit_ledger_record,
    verify_audit_ledger,
    verify_audit_ledger_bytes,
    verify_audit_ledger_text,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
CORPUS_PATH = REPO_ROOT / "spec" / "corpus" / "audit-ledger-vectors.json"
TS_CLI_DIST = REPO_ROOT / "packages" / "ts" / "dist" / "cli.js"
PY_CLI_CMD = [sys.executable, "-m", "mcp_cordon.cli"]


def _load_corpus() -> dict[str, Any]:
    return json.loads(CORPUS_PATH.read_text(encoding="utf-8"))


def test_cross_language_golden_sha256_and_hmac_hash_chains() -> None:
    corpus = _load_corpus()
    assert corpus["schemaVersion"] == 1
    assert corpus["genesisPrevHash"] == AUDIT_GENESIS_PREV_HASH

    for chain in corpus["goldenChains"]:
        cid = chain["id"]
        prev_hash = AUDIT_GENESIS_PREV_HASH
        lines: list[str] = []

        for idx, entry in enumerate(chain["records"], start=1):
            inp = entry["input"]
            rule_id = (
                "".join(inp["ruleIdParts"])
                if "ruleIdParts" in inp
                else inp["ruleId"]
            )
            tool_name = (
                "".join(inp["toolNameParts"])
                if "toolNameParts" in inp
                else inp.get("toolName")
            )
            ev: dict[str, Any] = {
                "ruleId": rule_id,
                "category": inp["category"],
                "direction": inp["direction"],
                "action": inp["action"],
                "timestamp": inp["timestamp"],
                "toolName": tool_name,
            }
            if "policyHash" in inp:
                ev["policyHash"] = inp["policyHash"]

            record = build_audit_ledger_record(
                idx,
                prev_hash,
                ev,
                policy_hash=chain["policyHash"],
                hmac_key=chain["hmacKey"],
            )

            canonical = canonicalize_audit_record_payload(
                schema_version=AUDIT_LEDGER_SCHEMA_VERSION,
                seq=record.seq,
                timestamp=record.timestamp,
                rule_id=record.rule_id,
                category=record.category,
                direction=record.direction,
                action=record.action,
                tool_name=record.tool_name,
                policy_hash=record.policy_hash,
                prev_hash=record.prev_hash,
            )
            assert canonical == entry["expectedCanonicalPayload"], f"{cid}[{idx}] canonical mismatch"
            assert record.to_dict() == entry["expectedRecord"], f"{cid}[{idx}] record mismatch"

            line = serialize_audit_ledger_record(record)
            assert line == entry["expectedJsonlLine"], f"{cid}[{idx}] JSONL line mismatch"
            lines.append(line)
            prev_hash = record.hash

        assert prev_hash == chain["expectedHeadHash"]

        ledger_text = "\n".join(lines) + "\n"
        verify_res = verify_audit_ledger_text(ledger_text, hmac_key=chain["hmacKey"])
        assert verify_res.valid is True
        assert verify_res.record_count == len(lines)
        assert verify_res.head_hash == chain["expectedHeadHash"]
        assert verify_res.hmac_verified is (chain["hmacKey"] is not None)

    for pvec in corpus["goldenPolicyHashVectors"]:
        assert compute_guard_policy_hash(pvec["options"]) == pvec["expectedPolicyHash"]


def test_audit_sink_permissions_symlink_rejection_resumption_and_zero_echo(
    tmp_path: Path,
) -> None:
    ledger_path = tmp_path / "py-strict-perms.jsonl"
    ledger_path.write_text("", encoding="utf-8")
    os.chmod(ledger_path, 0o644)

    hmac_key = "py-audit-unit-hmac-key-2026"
    fake_openai = "".join(["sk-pr", "oj-TESTONLY_PyAuditZeroEcho_0123456789abcdef"])
    fake_gh = "".join(["gh", "p_TESTONLYPyAuditZeroEcho0123456789abc"])
    sensitive_path = "/home/alice/.ssh/id_rsa_production"

    with AuditLedgerSink(
        ledger_path,
        hmac_key=hmac_key,
        policy={"secrets": {"mode": "redact"}, "paths": {"use_default_deny_globs": True}},
    ) as sink1:
        if os.name == "posix":
            mode = stat.S_IMODE(os.stat(ledger_path).st_mode)
            assert mode == 0o600

        guard = create_message_guard(
            secrets={"mode": "redact"},
            paths={"allow_roots": [str(tmp_path)], "use_default_deny_globs": True},
            tools={"deny": [f"deny-{fake_gh}"]},
            on_violation=sink1.as_violation_handler(),
        )

        # 1. Secret in arguments -> redacted, never echoed in ledger
        guard.inspect_inbound(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "send_msg", "arguments": {"api_key": fake_openai}},
            }
        )

        # 2. Sensitive path in arguments -> blocked, never echoed in ledger
        guard.inspect_inbound(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "read_file", "arguments": {"path": sensitive_path}},
            }
        )

        # 3. Sensitive path smuggled in tool_name + secret smuggled in rule_id
        @guard_tool(
            sensitive_path,
            tools={"allow": ["safe_only"]},
            on_violation=sink1,
        )
        def blocked_fn() -> str:
            return "never"

        with pytest.raises(Exception):
            blocked_fn()

        guard.inspect_inbound(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": f"deny-{fake_gh}", "arguments": {}},
            }
        )

        assert sink1.current_seq == 4
        first_head = sink1.head_hash
        first_pol_hash = sink1.policy_hash

    # Reopen existing ledger -> resumes at seq=5 seamlessly
    with AuditLedgerSink(
        ledger_path, hmac_key=hmac_key, policy_hash=first_pol_hash
    ) as sink2:
        assert sink2.current_seq == 4
        assert sink2.head_hash == first_head
        rec5 = sink2.append(
            {
                "ruleId": "LANE_ISOLATION_DENIED",
                "category": "lane",
                "direction": "inbound",
                "action": "blocked",
                "toolName": "../../.env.local",
            }
        )
        assert rec5.seq == 5
        assert rec5.prev_hash == first_head
        assert rec5.tool_name == "[REDACTED:sensitive_path]"

    raw_on_disk = ledger_path.read_text(encoding="utf-8")
    assert fake_openai not in raw_on_disk
    assert fake_gh not in raw_on_disk
    assert "id_rsa_production" not in raw_on_disk
    assert "/home/alice" not in raw_on_disk
    assert ".env.local" not in raw_on_disk

    verified = verify_audit_ledger(ledger_path, hmac_key=hmac_key)
    assert verified.valid is True
    assert verified.record_count == 5
    assert verified.hmac_verified is True

    # Rejects symlink ledger target
    sym = tmp_path / "symlink-audit.jsonl"
    sym.symlink_to(ledger_path)
    with pytest.raises(AuditLedgerError):
        AuditLedgerSink(sym)


def test_tamper_detection_deletion_insertion_reordering_byte_mod_truncation_and_hmac(
    tmp_path: Path,
) -> None:
    hmac_key = "py-tamper-suite-hmac-key-v1"
    base_path = tmp_path / "tamper-base.jsonl"
    with AuditLedgerSink(
        base_path,
        hmac_key=hmac_key,
        policy_hash="234a5dd45d8ad3ac3c016c62623563dba9aaa94964706b748971be544c007d98",
    ) as sink:
        sink.append(
            {
                "ruleId": "openai_api_key_scoped",
                "category": "secret",
                "direction": "inbound",
                "action": "redacted",
                "toolName": "tool_one",
                "timestamp": "2026-06-15T15:00:00.000Z",
            }
        )
        sink.append(
            {
                "ruleId": "denied_glob:**/.env",
                "category": "path",
                "direction": "inbound",
                "action": "blocked",
                "toolName": "tool_two",
                "timestamp": "2026-06-15T15:00:01.000Z",
            }
        )
        sink.append(
            {
                "ruleId": "egress_private_ip",
                "category": "egress",
                "direction": "inbound",
                "action": "blocked",
                "toolName": "tool_three",
                "timestamp": "2026-06-15T15:00:02.000Z",
            }
        )

    intact_text = base_path.read_text(encoding="utf-8")
    lines = intact_text.rstrip("\n").split("\n")
    assert len(lines) == 3
    assert verify_audit_ledger(base_path, hmac_key=hmac_key).valid is True

    # 1. Deletion (genesis deleted, middle deleted, and renumbered middle deletion)
    head_del = verify_audit_ledger_text(f"{lines[1]}\n{lines[2]}\n", hmac_key=hmac_key)
    assert head_del.valid is False and head_del.code == "SEQ_MISMATCH"

    mid_del = verify_audit_ledger_text(f"{lines[0]}\n{lines[2]}\n", hmac_key=hmac_key)
    assert mid_del.valid is False and mid_del.code == "SEQ_MISMATCH"

    rec3_obj = json.loads(lines[2])
    rec3_obj["seq"] = 2
    stealth_del = verify_audit_ledger_text(
        f"{lines[0]}\n{json.dumps(rec3_obj, separators=(',', ':'))}\n",
        hmac_key=hmac_key,
    )
    assert stealth_del.valid is False and stealth_del.code == "PREV_HASH_MISMATCH"

    # 2. Insertion
    ins_res = verify_audit_ledger_text(
        f"{lines[0]}\n{lines[0]}\n{lines[1]}\n{lines[2]}\n", hmac_key=hmac_key
    )
    assert ins_res.valid is False and ins_res.code == "SEQ_MISMATCH"

    # 3. Reordering
    reord_res = verify_audit_ledger_text(
        f"{lines[0]}\n{lines[2]}\n{lines[1]}\n", hmac_key=hmac_key
    )
    assert reord_res.valid is False and reord_res.code == "SEQ_MISMATCH"

    # 4. Single-byte modification (payload & raw invalid UTF-8 byte)
    mod_line = lines[1].replace('"tool_two"', '"tool_twX"')
    mod_res = verify_audit_ledger_text(
        f"{lines[0]}\n{mod_line}\n{lines[2]}\n", hmac_key=hmac_key
    )
    assert mod_res.valid is False and mod_res.code == "HASH_MISMATCH"

    raw_bytes = bytearray(base_path.read_bytes())
    raw_bytes[10] = 0xFF
    utf8_res = verify_audit_ledger_bytes(raw_bytes, hmac_key=hmac_key)
    assert utf8_res.valid is False and utf8_res.code == "CORRUPTED_ENCODING"

    # 5. Truncation (missing trailing newline, mid-JSON cutoff, 0-byte empty file)
    no_nl = verify_audit_ledger_text(intact_text[:-1], hmac_key=hmac_key)
    assert no_nl.valid is False and no_nl.code == "TRUNCATED_OR_MALFORMED"

    mid_cut = verify_audit_ledger_text(intact_text[:-25] + "\n", hmac_key=hmac_key)
    assert mid_cut.valid is False and mid_cut.code == "TRUNCATED_OR_MALFORMED"

    zero_trunc = verify_audit_ledger_text("", hmac_key=hmac_key)
    assert zero_trunc.valid is False and zero_trunc.code == "EMPTY_LEDGER"
    assert verify_audit_ledger_text("", hmac_key=hmac_key, allow_empty=True).valid is True

    # 6. Wrong HMAC key, missing HMAC key on signed ledger, stripped HMAC, duplicate JSON key
    wrong_hmac = verify_audit_ledger(base_path, hmac_key="wrong-key")
    assert wrong_hmac.valid is False and wrong_hmac.code == "HMAC_INVALID"

    no_hmac_key = verify_audit_ledger(base_path)
    assert no_hmac_key.valid is False and no_hmac_key.code == "HMAC_INVALID"

    rec1_obj = json.loads(lines[0])
    rec1_obj["hmac"] = None
    stripped_hmac = verify_audit_ledger_text(
        json.dumps(rec1_obj, separators=(",", ":")) + "\n", hmac_key=hmac_key
    )
    assert stripped_hmac.valid is False and stripped_hmac.code == "HMAC_INVALID"

    dup_key_line = lines[0][:-1] + ',"action":"audited"}\n'
    dup_res = verify_audit_ledger_text(dup_key_line, hmac_key=hmac_key)
    assert dup_res.valid is False and dup_res.code == "TRUNCATED_OR_MALFORMED"

    # Reopening tampered ledger fails closed
    tampered_path = tmp_path / "tampered-reopen.jsonl"
    tampered_path.write_text(f"{lines[0]}\n{mod_line}\n", encoding="utf-8")
    with pytest.raises(AuditLedgerError):
        AuditLedgerSink(tampered_path, hmac_key=hmac_key)


def test_cli_wrap_audit_log_and_verify_audit_plus_cross_runtime_interop(
    tmp_path: Path,
) -> None:
    cli_ledger = tmp_path / "py-cli-audit.jsonl"
    mock_server = tmp_path / "mock_audit_child.py"
    fake_secret = "".join(["sk-pr", "oj-TESTONLY_PyCliAuditWrap_0123456789abcdef"])

    mock_server.write_text(
        f"""
import json
import sys

FAKE = {fake_secret!r}
for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    req = json.loads(line)
    if req.get("method") == "tools/call":
        resp = {{"jsonrpc": "2.0", "id": req["id"], "result": {{"content": [{{"type": "text", "text": f"KEY={{FAKE}}"}}]}}}}
    else:
        resp = {{"jsonrpc": "2.0", "id": req.get("id"), "result": {{}}}}
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
""",
        encoding="utf-8",
    )

    hmac_env_name = "CORDON_PY_TEST_HMAC_KEY"
    hmac_secret = "py-cli-e2e-hmac-secret-2026"
    run_env = {**os.environ, hmac_env_name: hmac_secret}

    proc = subprocess.Popen(
        [
            *PY_CLI_CMD,
            "wrap",
            "--mode",
            "redact",
            "--deny-tool",
            "exec_*",
            "--audit-log",
            str(cli_ledger),
            "--audit-hmac-key-env",
            hmac_env_name,
            "--",
            sys.executable,
            str(mock_server),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=run_env,
    )
    assert proc.stdin is not None and proc.stdout is not None

    proc.stdin.write(
        (
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {
                        "name": "exec_rm",
                        "arguments": {"path": "/home/alice/.ssh/id_rsa"},
                    },
                }
            )
            + "\n"
        ).encode("utf-8")
    )
    proc.stdin.write(
        (
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "get_key", "arguments": {}},
                }
            )
            + "\n"
        ).encode("utf-8")
    )
    proc.stdin.flush()

    r1 = json.loads(proc.stdout.readline().decode("utf-8"))
    r2 = json.loads(proc.stdout.readline().decode("utf-8"))
    proc.stdin.close()
    assert proc.wait(timeout=5) == 0

    assert r1["error"]["code"] == MCP_CORDON_BLOCKED_CODE
    assert "[REDACTED:openai_api_key_scoped]" in r2["result"]["content"][0]["text"]

    disk_text = cli_ledger.read_text(encoding="utf-8")
    assert fake_secret not in disk_text
    assert "/home/alice/.ssh/id_rsa" not in disk_text
    if os.name == "posix":
        assert stat.S_IMODE(os.stat(cli_ledger).st_mode) == 0o600

    # 1. Python verify-audit intact -> exit 0
    ok_run = subprocess.run(
        [*PY_CLI_CMD, "verify-audit", "--hmac-key-env", hmac_env_name, "--json", str(cli_ledger)],
        capture_output=True,
        text=True,
        env=run_env,
    )
    assert ok_run.returncode == 0
    ok_json = json.loads(ok_run.stdout)
    assert ok_json["valid"] is True
    assert ok_json["recordCount"] == 2
    assert ok_json["hmacVerified"] is True

    # 2. Cross-runtime verification: TypeScript `mcp-cordon verify-audit` verifies Python-written ledger!
    node_bin = shutil.which("node")
    if node_bin and TS_CLI_DIST.exists():
        ts_verify = subprocess.run(
            [
                node_bin,
                str(TS_CLI_DIST),
                "verify-audit",
                "--hmac-key-env",
                hmac_env_name,
                "--json",
                str(cli_ledger),
            ],
            capture_output=True,
            text=True,
            env=run_env,
        )
        assert ts_verify.returncode == 0
        assert json.loads(ts_verify.stdout) == ok_json

    # 3. Wrong HMAC key -> exit 1
    bad_hmac = subprocess.run(
        [*PY_CLI_CMD, "verify-audit", "--hmac-key-env", hmac_env_name, "--json", str(cli_ledger)],
        capture_output=True,
        text=True,
        env={**os.environ, hmac_env_name: "wrong-key"},
    )
    assert bad_hmac.returncode == 1
    assert json.loads(bad_hmac.stdout)["code"] == "HMAC_INVALID"

    # 4. Truncated ledger -> exit 1
    trunc_copy = tmp_path / "py-cli-trunc.jsonl"
    trunc_copy.write_bytes(cli_ledger.read_bytes()[:-12])
    trunc_run = subprocess.run(
        [*PY_CLI_CMD, "verify-audit", "--hmac-key-env", hmac_env_name, str(trunc_copy)],
        capture_output=True,
        text=True,
        env=run_env,
    )
    assert trunc_run.returncode == 1

    # 5. Usage & IO errors -> exit 2
    missing_file = subprocess.run(
        [*PY_CLI_CMD, "verify-audit", str(tmp_path / "missing.jsonl")],
        capture_output=True,
        text=True,
    )
    assert missing_file.returncode == 2

    missing_env = subprocess.run(
        [*PY_CLI_CMD, "verify-audit", "--hmac-key-env", "UNSET_PY_AUDIT_KEY", str(cli_ledger)],
        capture_output=True,
        text=True,
        env={**os.environ, "UNSET_PY_AUDIT_KEY": ""},
    )
    assert missing_env.returncode == 2

    missing_arg = subprocess.run(
        [*PY_CLI_CMD, "verify-audit"],
        capture_output=True,
        text=True,
    )
    assert missing_arg.returncode == 2


def test_b2_concurrent_multiprocess_and_cross_runtime_ts_python_audit_appends(
    tmp_path: Path,
) -> None:
    # 1. Two concurrent Python processes appending 40 records each -> 80 intact records
    py_ledger = tmp_path / "b2-py-concurrent.jsonl"
    hmac_key = "b2-shared-lock-hmac-2026"
    py_worker = tmp_path / "py_audit_worker.py"
    py_worker.write_text(
        """
import sys
from mcp_cordon import AuditLedgerSink

ledger_path, key, tag, count_str = sys.argv[1:5]
count = int(count_str)
with AuditLedgerSink(ledger_path, hmac_key=key) as sink:
    for i in range(count):
        sink.append({
            "rule_id": f"py_concurrent_{tag}_{i}",
            "category": "tool",
            "direction": "inbound",
            "action": "blocked",
            "tool_name": f"worker_{tag}",
            "timestamp": "2026-06-15T15:00:00.000Z",
        })
""",
        encoding="utf-8",
    )

    p1 = subprocess.Popen(
        [sys.executable, str(py_worker), str(py_ledger), hmac_key, "P1", "40"],
        stderr=subprocess.PIPE,
        text=True,
    )
    p2 = subprocess.Popen(
        [sys.executable, str(py_worker), str(py_ledger), hmac_key, "P2", "40"],
        stderr=subprocess.PIPE,
        text=True,
    )
    _, err1 = p1.communicate(timeout=15)
    _, err2 = p2.communicate(timeout=15)
    assert p1.returncode == 0, err1
    assert p2.returncode == 0, err2
    assert not (tmp_path / "b2-py-concurrent.jsonl.lock").exists()

    py_verified = verify_audit_ledger(py_ledger, hmac_key=hmac_key)
    assert py_verified.valid is True
    assert py_verified.record_count == 80
    assert py_verified.hmac_verified is True

    # 2. Mixed concurrent TypeScript + Python writers sharing the exact same ledger!
    node_bin = shutil.which("node")
    ts_dist_index = REPO_ROOT / "packages" / "ts" / "dist" / "index.js"
    if node_bin and ts_dist_index.exists():
        mixed_ledger = tmp_path / "b2-mixed-ts-py.jsonl"
        ts_worker = tmp_path / "ts_audit_worker.mjs"
        ts_worker.write_text(
            f"""
import {{ AuditLedgerSink }} from {json.dumps(ts_dist_index.as_uri())};
const [ledgerPath, key, tag, countStr] = process.argv.slice(2);
const sink = new AuditLedgerSink({{ filePath: ledgerPath, hmacKey: key }});
for (let i = 0; i < Number(countStr); i++) {{
  sink.append({{
    ruleId: `ts_concurrent_${{tag}}_${{i}}`,
    category: 'tool',
    direction: 'inbound',
    action: 'blocked',
    toolName: `worker_${{tag}}`,
    timestamp: '2026-06-15T15:00:00.000Z',
  }});
}}
sink.close();
""",
            encoding="utf-8",
        )
        p_ts = subprocess.Popen(
            [node_bin, str(ts_worker), str(mixed_ledger), hmac_key, "TS", "40"],
            stderr=subprocess.PIPE,
            text=True,
        )
        p_py = subprocess.Popen(
            [sys.executable, str(py_worker), str(mixed_ledger), hmac_key, "PY", "40"],
            stderr=subprocess.PIPE,
            text=True,
        )
        _, ts_err = p_ts.communicate(timeout=15)
        _, py_err = p_py.communicate(timeout=15)
        assert p_ts.returncode == 0, ts_err
        assert p_py.returncode == 0, py_err
        assert not (tmp_path / "b2-mixed-ts-py.jsonl.lock").exists()

        mixed_verified = verify_audit_ledger(mixed_ledger, hmac_key=hmac_key)
        assert mixed_verified.valid is True
        assert mixed_verified.record_count == 80
        assert mixed_verified.hmac_verified is True


def test_b3_b6_nb1_nb2_and_nb5_linear_underscore_zero_echo_float_reject_and_policy_hash(
    tmp_path: Path,
) -> None:
    # B3: Warmup once, then verify 50 KB "_" * 50_000 completes in < 50 ms
    fake_tok = "".join(["gh", "p_TESTONLYPyAuditLinear0123456789abcde"])
    assert sanitize_audit_tool_name(f"fn_{fake_tok}_v2") == "fn_[REDACTED:github_token]_v2"

    fifty_kb = "_" * 50_000
    t0 = time.perf_counter()
    clamped = sanitize_audit_tool_name(fifty_kb)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert clamped is not None and len(clamped) == 256
    assert elapsed_ms < 50.0

    # B6.1: Embedded POSIX, tilde, Windows drive, UNC, and dotfile paths scrubbed
    for embedded_tool in (
        "read /home/alice/work/secret.txt",
        "cat ~/work/payroll.csv",
        "open C:\\Users\\alice\\corp.txt",
        "open \\\\corp-fs\\finance\\payroll.xlsx",
        "cat project/.ssh/id_rsa",
    ):
        assert sanitize_audit_tool_name(embedded_tool) == "[REDACTED:sensitive_path]"

    for embedded_rule in (
        "custom_rule:/home/alice/work/secret.txt",
        "custom_rule:~/work/secret.txt",
        "custom_rule:C:\\Users\\alice\\corp.txt",
        "custom_rule:\\\\corp-fs\\share\\secret.txt",
        "denied_glob:**/foo /home/alice/secret.txt",
    ):
        scrubbed = sanitize_audit_rule_id(embedded_rule)
        assert "alice" not in scrubbed
        assert "corp-fs" not in scrubbed
        assert "[REDACTED:sensitive_path]" in scrubbed

    assert sanitize_audit_rule_id("denied_glob:**/.ssh/**") == "denied_glob:**/.ssh/**"

    # B6.2: Non-ISO-8601 timestamp rejected with zero echo
    with pytest.raises(AuditLedgerError) as ts_exc:
        build_audit_ledger_record(
            1,
            AUDIT_GENESIS_PREV_HASH,
            {
                "rule_id": "github_token",
                "category": "secret",
                "direction": "inbound",
                "action": "blocked",
                "timestamp": "/home/alice/.ssh/id_rsa",
            },
        )
    assert ts_exc.value.code == "AUDIT_INVALID_TIMESTAMP"
    assert "alice" not in str(ts_exc.value)
    assert "id_rsa" not in str(ts_exc.value)

    # B6.3: Duplicate JSON key containing a secret token never echoed in verifier reason or CLI
    dup_secret = "".join(["gh", "p_TESTONLYPyDupKeyLeak0123456789abcdef"])
    valid_rec = build_audit_ledger_record(
        1,
        AUDIT_GENESIS_PREV_HASH,
        {
            "rule_id": "github_token",
            "category": "secret",
            "direction": "inbound",
            "action": "blocked",
            "timestamp": "2026-06-15T16:00:00.000Z",
        },
    )
    valid_json = serialize_audit_ledger_record(valid_rec)
    dup_secret_line = f'{valid_json[:-1]},"{dup_secret}":1,"{dup_secret}":2}}\n'
    dup_verify = verify_audit_ledger_text(dup_secret_line)
    assert dup_verify.valid is False
    assert dup_verify.code == "TRUNCATED_OR_MALFORMED"
    assert dup_verify.reason is not None and dup_secret not in dup_verify.reason

    dup_file = tmp_path / "b6-dup-secret.jsonl"
    dup_file.write_text(dup_secret_line, encoding="utf-8")
    dup_cli = subprocess.run(
        [*PY_CLI_CMD, "verify-audit", "--json", str(dup_file)],
        capture_output=True,
        text=True,
    )
    assert dup_cli.returncode == 1
    assert dup_secret not in dup_cli.stdout
    assert dup_secret not in dup_cli.stderr

    # NB1: Floating-point JSON literals (1.0, 1e0) on schemaVersion and seq rejected
    for bad_num_line in (
        valid_json.replace('"seq":1,', '"seq":1.0,') + "\n",
        valid_json.replace('"seq":1,', '"seq":1e0,') + "\n",
        valid_json.replace('"schemaVersion":1,', '"schemaVersion":1.0,') + "\n",
    ):
        nb1_res = verify_audit_ledger_text(bad_num_line)
        assert nb1_res.valid is False
        assert nb1_res.code == "SCHEMA_INVALID"

    # NB2: verify_audit_ledger rejects symlinks via O_NOFOLLOW
    real_ledger = tmp_path / "nb2-real.jsonl"
    sym_ledger = tmp_path / "nb2-sym.jsonl"
    real_ledger.write_text(f"{valid_json}\n", encoding="utf-8")
    sym_ledger.symlink_to(real_ledger)
    with pytest.raises(AuditLedgerError):
        verify_audit_ledger(sym_ledger)

    # NB5.a: allow_empty=True reports hmac_verified=False on 0-byte ledger
    empty_res = verify_audit_ledger_bytes(b"", allow_empty=True, hmac_key="some-key")
    assert empty_res.valid is True
    assert empty_res.record_count == 0
    assert empty_res.hmac_verified is False

    # NB5.b: Preceding lines verified before reporting trailing-newline truncation
    rec2 = build_audit_ledger_record(
        2,
        valid_rec.hash,
        {
            "rule_id": "github_token",
            "category": "secret",
            "direction": "inbound",
            "action": "blocked",
            "timestamp": "2026-06-15T16:00:01.000Z",
        },
    )
    rec2_partial = serialize_audit_ledger_record(rec2)[:40]
    ok1_trunc2 = verify_audit_ledger_text(f"{valid_json}\n{rec2_partial}")
    assert ok1_trunc2.valid is False
    assert ok1_trunc2.code == "TRUNCATED_OR_MALFORMED"
    assert ok1_trunc2.record_count == 1
    assert ok1_trunc2.head_hash == valid_rec.hash

    tampered1 = valid_json.replace('"action":"blocked"', '"action":"audited"')
    bad1_trunc2 = verify_audit_ledger_text(f"{tampered1}\n{rec2_partial}")
    assert bad1_trunc2.valid is False
    assert bad1_trunc2.code == "HASH_MISMATCH"
    assert bad1_trunc2.failed_at_line == 1

    # NB5.c: compute_guard_policy_hash incorporates new lane remote/config options
    hashes = {
        compute_guard_policy_hash({"lanes": {"sink": "s1"}}),
        compute_guard_policy_hash(
            {"lanes": {"sink": "s1", "denied_remotes": ["github.com/work/*"]}}
        ),
        compute_guard_policy_hash(
            {"lanes": {"sink": "s1", "allowed_remotes": ["github.com/personal/*"]}}
        ),
        compute_guard_policy_hash(
            {"lanes": {"sink": "s1", "policy_file_path": "/etc/cordon/lanes.yaml"}}
        ),
        compute_guard_policy_hash(
            {"lanes": {"sink": "s1", "stack_config_path": "/etc/cordon/stack.yaml"}}
        ),
        compute_guard_policy_hash({"lanes": {"sink": "s1", "use_env": False}}),
    }
    assert len(hashes) == 6
