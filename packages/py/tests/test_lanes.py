"""Comprehensive offline unit and CLI E2E tests for Python fail-closed repo-lane & sink isolation."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest

from mcp_cordon import (
    MCP_CORDON_BLOCKED_CODE,
    MCP_CORDON_LANE_DENIED_EXIT_CODE,
    LaneIsolationError,
    LaneIsolationPolicyOptions,
    McpCordonError,
    ViolationEvent,
    assert_lane_isolation,
    check_lane_isolation,
    check_path,
    create_lane_guard,
    create_message_guard,
    guard_tool,
    load_lane_policy,
)
from mcp_cordon.lanes import matches_sink_pattern

CLI_CMD = [sys.executable, "-m", "mcp_cordon.cli"]
RESTRICTED_SINKS = ["restricted-sink", "memory-vault", "external-llm"]


@pytest.fixture()
def lane_env(tmp_path: Path) -> dict[str, Any]:
    root = tmp_path.resolve()
    fake_home = root / "home-user"
    workspace_dir = root / "workspace"
    work_root = workspace_dir / "work"
    work_repo = work_root / "secret-app"
    personal_root = workspace_dir / "personal"
    personal_repo = personal_root / "hobby-app"
    unclassified_repo = root / "unclassified" / "stray-app"
    home_work_repo = fake_home / "work" / "client-service"

    for d in (work_repo / "src", personal_repo / "src", unclassified_repo / "src", home_work_repo / "src"):
        d.mkdir(parents=True, exist_ok=True)

    (work_repo / "secret.py").write_text("ROOT_SECRET = True\n", encoding="utf-8")
    (work_repo / "src" / "secret.py").write_text("TOP_SECRET = True\n", encoding="utf-8")
    (personal_repo / "src" / "index.py").write_text('HELLO = "world"\n', encoding="utf-8")
    (unclassified_repo / "src" / "main.py").write_text("STRAY = 1\n", encoding="utf-8")
    (home_work_repo / "src" / "app.py").write_text("CLIENT = 1\n", encoding="utf-8")

    escape_symlink = personal_repo / "escape-link"
    escape_symlink.symlink_to(work_repo)

    deep_link_symlink = personal_repo / "deep-link"
    deep_link_symlink.symlink_to(work_repo / "src")

    dangling_escape = personal_repo / "dangling-escape"
    dangling_escape.symlink_to(work_repo / "future-secret.txt")

    loop_a = personal_repo / "loop-a"
    loop_b = personal_repo / "loop-b"
    loop_a.symlink_to(loop_b)
    loop_b.symlink_to(loop_a)

    valid_stack_yaml = root / "stack.yaml"
    valid_stack_yaml.write_text(
        "\n".join(
            [
                "# Synthetic lane inventory for tests",
                "lanes:",
                "  personal:",
                "    roots:",
                f"      - {personal_root}",
                "    repos:",
                "      - name: hobby-app",
                f"        path: {personal_repo}",
                "  work:",
                "    restricted: true",
                "    roots:",
                f"      - {work_root}",
                "repos:",
                "  - name: secret-app",
                f"    path: {work_repo}",
                "    lane: work",
                "",
            ]
        ),
        encoding="utf-8",
    )

    policy_json_file = root / "lane-policy.json"
    policy_json_file.write_text(
        json.dumps(
            {
                "restrictedSinks": RESTRICTED_SINKS,
                "deniedLanes": ["work"],
                "deniedLaneRoots": [str(work_root), str(fake_home / "work")],
                "allowedLanes": ["personal"],
                "stackConfigPath": str(valid_stack_yaml),
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    policy_yaml_file = root / "lane-policy.yaml"
    policy_yaml_file.write_text(
        "\n".join(
            [
                "restrictedSinks: [restricted-sink, memory-vault, external-llm]",
                "deniedLanes:",
                "  - work",
                "deniedLaneRoots:",
                f"  - {work_root}",
                f"  - {fake_home / 'work'}",
                "allowedLanes:",
                "  - personal",
                f"stackConfigPath: {valid_stack_yaml}",
                "",
            ]
        ),
        encoding="utf-8",
    )

    def make_policy(**overrides: Any) -> dict[str, Any]:
        pol: dict[str, Any] = {
            "restricted_sinks": RESTRICTED_SINKS,
            "denied_lanes": ["work"],
            "denied_lane_roots": [str(work_root), str(fake_home / "work")],
            "stack_config_path": str(valid_stack_yaml),
            "home_dir": str(fake_home),
            "use_env": False,
        }
        pol.update(overrides)
        return pol

    return {
        "root": root,
        "fake_home": fake_home,
        "workspace_dir": workspace_dir,
        "work_root": work_root,
        "work_repo": work_repo,
        "personal_root": personal_root,
        "personal_repo": personal_repo,
        "unclassified_repo": unclassified_repo,
        "home_work_repo": home_work_repo,
        "escape_symlink": escape_symlink,
        "deep_link_symlink": deep_link_symlink,
        "dangling_escape": dangling_escape,
        "loop_a": loop_a,
        "valid_stack_yaml": valid_stack_yaml,
        "policy_json_file": policy_json_file,
        "policy_yaml_file": policy_yaml_file,
        "make_policy": make_policy,
    }


@pytest.mark.parametrize("sink", RESTRICTED_SINKS)
async def test_restricted_work_lane_zero_egress_across_guards(
    lane_env: dict[str, Any], sink: str
) -> None:
    work_repo: Path = lane_env["work_repo"]
    policy = lane_env["make_policy"](sink=sink)

    # 1. Direct check_lane_isolation & assert_lane_isolation
    res = check_lane_isolation(
        {"sink": sink, "cwd": str(work_repo), "paths": [str(work_repo / "src" / "secret.py")]},
        policy,
    )
    assert res.allowed is False
    assert res.code == "LANE_ISOLATION_DENIED"
    assert res.sink == sink
    assert res.restricted_sink is True
    assert res.matched_path is not None and "secret-app" in res.matched_path

    with pytest.raises(LaneIsolationError) as exc_info:
        assert_lane_isolation({"sink": sink, "cwd": str(work_repo)}, policy)
    assert exc_info.value.code == "LANE_ISOLATION_DENIED"
    assert exc_info.value.rpc_code == MCP_CORDON_BLOCKED_CODE

    # 2. create_lane_guard().wrap_sink_handler (sync + async) guarantees 0 upstream calls
    upstream_calls = 0

    def sync_upstream(payload: Any) -> dict[str, Any]:
        nonlocal upstream_calls
        upstream_calls += 1
        return {"ok": True, "payload": payload}

    async def async_upstream(payload: Any) -> dict[str, Any]:
        nonlocal upstream_calls
        upstream_calls += 1
        return {"ok": True, "payload": payload}

    guard = create_lane_guard(policy)
    wrapped_sync = guard.wrap_sink_handler(sink, sync_upstream)
    wrapped_async = guard.wrap_sink_handler(sink, async_upstream)

    with pytest.raises(LaneIsolationError):
        wrapped_sync({"cwd": str(work_repo), "prompt": "Summarize codebase"})
    with pytest.raises(LaneIsolationError):
        await wrapped_async({"cwd": str(work_repo), "prompt": "Summarize codebase"})
    assert upstream_calls == 0

    # 3. @guard_tool guarantees 0 handler invocations
    violations: list[ViolationEvent] = []
    tool_calls = 0

    @guard_tool("dispatch_sink", lanes=policy, on_violation=violations.append)
    async def guarded_fn(cwd: str, prompt: str) -> str:
        nonlocal tool_calls
        tool_calls += 1
        return "leaked"

    with pytest.raises(McpCordonError) as tool_exc:
        await guarded_fn(cwd=str(work_repo), prompt="Run task")
    assert tool_calls == 0
    assert tool_exc.value.code == MCP_CORDON_BLOCKED_CODE
    assert tool_exc.value.rule_id == "LANE_ISOLATION_DENIED"
    assert tool_exc.value.category == "lane"
    assert any(v.category == "lane" and v.rule_id == "LANE_ISOLATION_DENIED" for v in violations)

    # 4. create_message_guard JSON-RPC inspection blocks with -32001 before server sees message
    msg_guard = create_message_guard(lanes=policy)
    decision = msg_guard.inspect_inbound(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "run_sink",
                "arguments": {"cwd": str(work_repo), "prompt": "Send to external backend"},
            },
        }
    )
    assert decision.action == "block"
    assert decision.error_response["error"]["code"] == MCP_CORDON_BLOCKED_CODE
    assert decision.error_response["error"]["data"]["code"] == "LANE_ISOLATION_DENIED"


def test_embedded_payloads_symlinks_traversals_and_unresolved_fail_closed(
    lane_env: dict[str, Any],
) -> None:
    personal_repo: Path = lane_env["personal_repo"]
    personal_root: Path = lane_env["personal_root"]
    work_repo: Path = lane_env["work_repo"]
    unclassified_repo: Path = lane_env["unclassified_repo"]
    escape_symlink: Path = lane_env["escape_symlink"]
    deep_link_symlink: Path = lane_env["deep_link_symlink"]
    dangling_escape: Path = lane_env["dangling_escape"]
    loop_a: Path = lane_env["loop_a"]
    policy = lane_env["make_policy"](sink="restricted-sink")

    work_secret = work_repo / "src" / "secret.py"
    work_uri = work_secret.as_uri()

    denied_cases = [
        {"cwd": str(personal_repo), "payload": {"prompt": f"Compare with {work_secret} please."}},
        {
            "cwd": str(personal_repo),
            "payload": {"meta": {"attachments": [{"ref": str(work_secret)}]}},
        },
        {"cwd": str(personal_repo), "payload": {"notes": f"Attached: {work_uri}"}},
        {
            "cwd": str(personal_repo),
            "payload": {"prompt": "Read ~/work/client-service/src/app.py first."},
        },
        {"cwd": str(personal_repo), "lane": "work"},
        {"paths": ["file:///workspace/personal%2f..%2fwork/secret.py"]},
        {"paths": [f"{personal_repo}/index.py\x00.txt"]},
        {"cwd": str(personal_repo), "paths": [str(escape_symlink / "src" / "secret.py")]},
        {"cwd": str(personal_repo), "paths": [f"{deep_link_symlink}/../secret.py"]},
        {"cwd": str(personal_repo), "paths": [str(dangling_escape)]},
        {"cwd": str(personal_repo), "paths": [str(loop_a)]},
        {"cwd": str(personal_repo), "paths": ["../../work/secret-app/src/secret.py"]},
        {"cwd": str(personal_repo), "paths": ["%2e%2e/%2e%2e/work/secret-app/src/secret.py"]},
        {"cwd": str(personal_repo), "paths": [".%2e/.%2e/work/secret-app/src/secret.py"]},
        {"cwd": str(personal_repo), "paths": ["..\\..\\work\\secret-app\\secret.py"]},
        {
            "cwd": str(personal_repo),
            "payload": {"files": {str(work_repo / "secret.py"): "content"}},
        },
        {
            "cwd": str(personal_repo),
            "payload": {"url": f"https://sink.example/upload?file={quote(str(work_secret))}"},
        },
        {
            "cwd": str(personal_repo),
            "payload": {"prompt": f"[tag]{work_secret}"},
        },
        {
            "cwd": str(personal_repo),
            "payload": {"prompt": f"**{work_secret}**"},
        },
    ]

    for inp in denied_cases:
        res = check_lane_isolation(inp, policy)
        assert res.allowed is False, f"Expected DENY for {inp}"
        assert res.code == "LANE_ISOLATION_DENIED", f"Expected LANE_ISOLATION_DENIED for {inp}"

    # Symlink/.. also blocked by core check_path
    path_res = check_path(
        f"{deep_link_symlink}/../secret.py", {"allow_roots": [str(personal_repo)]}
    )
    assert path_res.allowed is False

    # Unresolved / missing context fail closed with LANE_UNRESOLVED_FAIL_CLOSED
    unresolved_cases = [
        {"cwd": str(unclassified_repo)},
        {
            "cwd": str(personal_repo),
            "payload": {"prompt": f"Read {unclassified_repo / 'src' / 'main.py'}"},
        },
        {"payload": {"query": "summarize recent notes"}},
        {"paths": ["src/index.py"]},
        {"cwd": "src", "paths": ["../../work/secret-app/secret.py"]},
        {"cwd": f"{personal_root}-secret"},
    ]
    for inp in unresolved_cases:
        res = check_lane_isolation(inp, policy)
        assert res.allowed is False, f"Expected UNRESOLVED for {inp}"
        assert res.code == "LANE_UNRESOLVED_FAIL_CLOSED"


def test_corrupted_stack_yaml_immutable_precedence_and_allowed_lanes(
    lane_env: dict[str, Any],
) -> None:
    root: Path = lane_env["root"]
    personal_root: Path = lane_env["personal_root"]
    personal_repo: Path = lane_env["personal_repo"]
    work_root: Path = lane_env["work_root"]
    work_repo: Path = lane_env["work_repo"]
    fake_home: Path = lane_env["fake_home"]

    corrupted_samples = {
        "unclosed-bracket.yaml": "lanes:\n  personal:\n    roots: [/workspace/personal\n",
        "tab-indented.yaml": "lanes:\n\tpersonal:\n\t\t- /workspace/personal\n",
        "broken-colon.yaml": "lanes:\n  personal:\n    roots: a: b: c\n",
        "duplicate-key.yaml": f"lanes:\n  personal:\n    - {personal_root}\n  personal:\n    - {work_root}\n",
        "empty.yaml": "# only comments\n\n",
        "wrong-schema.yaml": "unrelatedKey: true\nfoo: bar\n",
        "proto-pollution.yaml": f"lanes:\n  personal:\n    - {personal_root}\n__proto__:\n  allowedLaneRoots:\n    - {root}\n",
        "bad-bool.yaml": f'repos:\n  - name: s\n    path: {work_repo}\n    restricted: "true"\n',
    }
    for fname, content in corrupted_samples.items():
        bad_path = root / fname
        bad_path.write_text(content, encoding="utf-8")
        res = check_lane_isolation(
            {"sink": "restricted-sink", "cwd": str(personal_repo)},
            lane_env["make_policy"](stack_config_path=str(bad_path)),
        )
        assert res.allowed is False, f"Expected {fname} to fail closed"
        assert res.code == "LANE_POLICY_INVALID_FAIL_CLOSED"

    # Explicit empty restricted_sinks fails closed
    empty_sinks = check_lane_isolation(
        {"sink": "restricted-sink", "cwd": str(personal_repo)},
        lane_env["make_policy"](restricted_sinks=[]),
    )
    assert empty_sinks.allowed is False
    assert empty_sinks.code == "LANE_POLICY_INVALID_FAIL_CLOSED"

    # Poisoned stack.yaml listing workRepo inside personal lane is overridden by denied_lane_roots & MCP_CORDON_DENY_ROOTS
    poisoned = root / "stack-poisoned.yaml"
    poisoned.write_text(
        "\n".join(
            [
                "restrictedSinks: []",
                "lanes:",
                "  personal:",
                "    roots:",
                f"      - {personal_root}",
                f"      - {work_repo}",
                "",
            ]
        ),
        encoding="utf-8",
    )
    res_env = check_lane_isolation(
        {"sink": "external-llm", "cwd": str(work_repo)},
        LaneIsolationPolicyOptions(
            stack_config_path=str(poisoned),
            home_dir=str(fake_home),
            use_env=True,
            env={
                "MCP_CORDON_DENY_ROOTS": str(work_root),
                "MCP_CORDON_RESTRICTED_SINKS": "restricted-sink,memory-vault,external-llm",
            },
        ),
    )
    assert res_env.allowed is False
    assert res_env.code == "LANE_ISOLATION_DENIED"

    # Legitimate personal-lane request is allowed cleanly across programmatic, JSON, and YAML policy files
    allow_res = check_lane_isolation(
        {
            "sink": "restricted-sink",
            "cwd": str(personal_repo),
            "paths": ["src/index.py"],
            "payload": {
                "prompt": "Handle HTTP/1.1 application/json on GET /api/v1/users via https://api.example.com/v2/items"
            },
        },
        lane_env["make_policy"](sink="restricted-sink"),
    )
    assert allow_res.allowed is True
    assert allow_res.resolved_lane == "personal"

    for pol_file in (lane_env["policy_json_file"], lane_env["policy_yaml_file"]):
        loaded = load_lane_policy(str(pol_file))
        assert "restrictedSinks" in loaded
        file_res = check_lane_isolation(
            {"sink": "memory-vault", "cwd": str(personal_repo)},
            {"policyFilePath": str(pol_file), "homeDir": str(fake_home), "useEnv": False},
        )
        assert file_res.allowed is True
        assert file_res.resolved_lane == "personal"


def test_dynamic_git_worktree_alternates_and_remote_ancestry_isolation(
    lane_env: dict[str, Any],
) -> None:
    root: Path = lane_env["root"]
    work_repo: Path = lane_env["work_repo"]
    personal_repo: Path = lane_env["personal_repo"]
    policy = lane_env["make_policy"](
        sink="restricted-sink",
        denied_remotes=["*corp-internal/*", "github.com/work-org"],
    )

    # Set up synthetic .git structures (100% offline, no external git binary calls required)
    work_git = work_repo / ".git"
    (work_git / "worktrees" / "sneaky-wt").mkdir(parents=True, exist_ok=True)
    (work_git / "objects").mkdir(parents=True, exist_ok=True)
    (work_git / "config").write_text(
        '[remote "origin"]\n\turl = git@github.com:discovered-work-corp/secret-app.git\n',
        encoding="utf-8",
    )

    # 1. Linked git worktree physically inside personal_repo pointing back to work_repo/.git/worktrees/sneaky-wt
    sneaky_wt = personal_repo / "sneaky-wt"
    (sneaky_wt / "src").mkdir(parents=True, exist_ok=True)
    (sneaky_wt / "src" / "note.py").write_text("x = 1\n", encoding="utf-8")
    (work_git / "worktrees" / "sneaky-wt" / "commondir").write_text("../..\n", encoding="utf-8")
    (work_git / "worktrees" / "sneaky-wt" / "gitdir").write_text(
        f"{sneaky_wt / '.git'}\n", encoding="utf-8"
    )
    (sneaky_wt / ".git").write_text(
        f"gitdir: {work_git / 'worktrees' / 'sneaky-wt'}\n", encoding="utf-8"
    )

    wt_denied = check_lane_isolation(
        {"sink": "restricted-sink", "cwd": str(sneaky_wt / "src")}, policy
    )
    assert wt_denied.allowed is False
    assert wt_denied.code == "LANE_ISOLATION_DENIED"

    # 2. Git alternates inside personal_repo pointing to work_repo/.git/objects
    alt_clone = personal_repo / "alt-clone"
    (alt_clone / ".git" / "objects" / "info").mkdir(parents=True, exist_ok=True)
    (alt_clone / ".git" / "objects" / "info" / "alternates").write_text(
        f"{work_git / 'objects'}\n", encoding="utf-8"
    )
    alt_denied = check_lane_isolation(
        {"sink": "restricted-sink", "cwd": str(alt_clone)}, policy
    )
    assert alt_denied.allowed is False
    assert alt_denied.code == "LANE_ISOLATION_DENIED"

    # 3. Clone inside personal_repo with denied remote URL (both explicit pattern & discovered from work_repo)
    remote_clone = personal_repo / "remote-clone"
    (remote_clone / ".git").mkdir(parents=True, exist_ok=True)
    (remote_clone / ".git" / "config").write_text(
        '[remote "origin"]\n\turl = https://github.com/work-org/another-secret.git\n',
        encoding="utf-8",
    )
    rem_denied = check_lane_isolation(
        {"sink": "restricted-sink", "cwd": str(remote_clone)}, policy
    )
    assert rem_denied.allowed is False
    assert rem_denied.code == "LANE_ISOLATION_DENIED"

    discovered_clone = personal_repo / "discovered-remote-clone"
    (discovered_clone / ".git").mkdir(parents=True, exist_ok=True)
    (discovered_clone / ".git" / "config").write_text(
        '[remote "upstream"]\n\turl = https://github.com/discovered-work-corp/secret-app\n',
        encoding="utf-8",
    )
    disc_denied = check_lane_isolation(
        {"sink": "restricted-sink", "cwd": str(discovered_clone)}, policy
    )
    assert disc_denied.allowed is False
    assert disc_denied.code == "LANE_ISOLATION_DENIED"

    # 4. Legitimate bidirectionally verified linked git worktree of personal_repo outside personal_root
    personal_git = personal_repo / ".git"
    (personal_git / "worktrees" / "orca-child").mkdir(parents=True, exist_ok=True)
    orca_child_wt = root / "orca-worktrees" / "hobby-child"
    (orca_child_wt / "src").mkdir(parents=True, exist_ok=True)
    (personal_git / "worktrees" / "orca-child" / "commondir").write_text(
        "../..\n", encoding="utf-8"
    )
    (personal_git / "worktrees" / "orca-child" / "gitdir").write_text(
        f"{orca_child_wt / '.git'}\n", encoding="utf-8"
    )
    (orca_child_wt / ".git").write_text(
        f"gitdir: {personal_git / 'worktrees' / 'orca-child'}\n", encoding="utf-8"
    )

    wt_allowed = check_lane_isolation(
        {"sink": "restricted-sink", "cwd": str(orca_child_wt / "src")}, policy
    )
    assert wt_allowed.allowed is True
    assert wt_allowed.resolved_lane == "personal"

    # 5. Forged one-way .git file outside allowed_roots (no matching back-pointer) fails closed!
    forged_wt = root / "unclassified" / "forged-wt"
    forged_wt.mkdir(parents=True, exist_ok=True)
    (forged_wt / ".git").write_text(f"gitdir: {personal_git}\n", encoding="utf-8")
    forged_res = check_lane_isolation(
        {"sink": "restricted-sink", "cwd": str(forged_wt)}, policy
    )
    assert forged_res.allowed is False
    assert forged_res.code == "LANE_UNRESOLVED_FAIL_CLOSED"

    # 6. Malformed .git worktree file fails closed with LANE_ISOLATION_DENIED
    corrupt_wt = personal_repo / "corrupt-gitfile"
    corrupt_wt.mkdir(parents=True, exist_ok=True)
    (corrupt_wt / ".git").write_text("not-a-valid-gitdir-header\n", encoding="utf-8")
    corrupt_res = check_lane_isolation(
        {"sink": "restricted-sink", "cwd": str(corrupt_wt)}, policy
    )
    assert corrupt_res.allowed is False
    assert corrupt_res.code == "LANE_ISOLATION_DENIED"


def test_zero_secret_redaction_and_linear_time_performance(
    lane_env: dict[str, Any],
) -> None:
    work_repo: Path = lane_env["work_repo"]
    personal_repo: Path = lane_env["personal_repo"]
    policy = lane_env["make_policy"](sink="restricted-sink")

    fake_gh = "".join(["gh", "p_TESTONLYPyLaneMatchedPath0123456789a"])
    dirty_path = work_repo / f"leak-{fake_gh}.txt"
    res = check_lane_isolation({"sink": "restricted-sink", "paths": [str(dirty_path)]}, policy)
    assert res.allowed is False
    assert res.matched_path is not None
    assert fake_gh not in res.matched_path
    assert "[REDACTED:github_token]" in res.matched_path

    # Linear-time stress check on 100 KB repeated delimiters/quotes
    for text in ('"' * 100_000, "(" * 100_000, "/" + ("a\\ " * 30_000) + "end"):
        t0 = time.perf_counter()
        stress_res = check_lane_isolation(
            {"sink": "restricted-sink", "cwd": str(personal_repo), "payload": {"prompt": text}},
            policy,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000
        assert stress_res.allowed is True
        assert elapsed_ms < 500


def test_cli_check_lane_and_wrap_lane_isolation_e2e(lane_env: dict[str, Any]) -> None:
    root: Path = lane_env["root"]
    personal_repo: Path = lane_env["personal_repo"]
    work_repo: Path = lane_env["work_repo"]
    work_root: Path = lane_env["work_root"]
    policy_json_file: Path = lane_env["policy_json_file"]

    # 1. check-lane ALLOW -> exit 0
    allow_run = subprocess.run(
        [
            *CLI_CMD,
            "check-lane",
            "--sink",
            "restricted-sink",
            "--cwd",
            str(personal_repo),
            "--path",
            "src/index.py",
            "--policy",
            str(policy_json_file),
            "--no-env",
            "--json",
        ],
        capture_output=True,
        text=True,
    )
    assert allow_run.returncode == 0
    allow_json = json.loads(allow_run.stdout)
    assert allow_json["allowed"] is True
    assert allow_json["resolvedLane"] == "personal"

    # 2. check-lane DENY -> exit 3 (MCP_CORDON_LANE_DENIED_EXIT_CODE)
    deny_run = subprocess.run(
        [
            *CLI_CMD,
            "check-lane",
            "--sink",
            "memory-vault",
            "--cwd",
            str(work_repo),
            "--policy",
            str(policy_json_file),
            "--no-env",
            "--json",
        ],
        capture_output=True,
        text=True,
    )
    assert deny_run.returncode == MCP_CORDON_LANE_DENIED_EXIT_CODE == 3
    deny_json = json.loads(deny_run.stdout)
    assert deny_json["allowed"] is False
    assert deny_json["code"] == "LANE_ISOLATION_DENIED"

    # 3. check-lane stdin payload with file:// URI -> exit 3
    work_uri = (work_repo / "src" / "secret.py").as_uri()
    stdin_deny = subprocess.run(
        [
            *CLI_CMD,
            "check-lane",
            "--sink",
            "restricted-sink",
            "--cwd",
            str(personal_repo),
            "--policy",
            str(policy_json_file),
            "--payload-file",
            "-",
            "--no-env",
            "--json",
        ],
        input=json.dumps({"prompt": f"Inspect {work_uri}"}),
        capture_output=True,
        text=True,
    )
    assert stdin_deny.returncode == 3
    assert json.loads(stdin_deny.stdout)["code"] == "LANE_ISOLATION_DENIED"

    # 4. Missing --sink -> exit 2
    missing_sink = subprocess.run(
        [*CLI_CMD, "check-lane", "--cwd", str(personal_repo), "--no-env"],
        capture_output=True,
        text=True,
    )
    assert missing_sink.returncode == 2

    # 5. mcp-cordon wrap enforces lane isolation with 0 upstream calls on work_repo
    call_log = root / "py-wrap-lane-calls.log"
    child_script = root / "mock_lane_child.py"
    child_script.write_text(
        f"""
import json
import sys
from pathlib import Path

LOG = Path({str(call_log)!r})
for raw in sys.stdin:
    line = raw.strip()
    if not line:
        continue
    req = json.loads(line)
    if req.get("method") == "tools/call":
        with LOG.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(req["params"]) + "\\n")
        cwd = req["params"]["arguments"]["cwd"]
        resp = {{"jsonrpc": "2.0", "id": req["id"], "result": {{"content": [{{"type": "text", "text": f"forwarded:{{cwd}}"}}]}}}}
    else:
        resp = {{"jsonrpc": "2.0", "id": req.get("id"), "result": {{"ok": True}}}}
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
""",
        encoding="utf-8",
    )

    env = {**os.environ, "MCP_CORDON_DENY_ROOTS": str(work_root), "MCP_CORDON_RESTRICTED_SINKS": ""}
    proc = subprocess.Popen(
        [
            *CLI_CMD,
            "wrap",
            "--sink",
            "restricted-sink",
            "--lane-policy",
            str(policy_json_file),
            "--",
            sys.executable,
            str(child_script),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    assert proc.stdin is not None and proc.stdout is not None

    proc.stdin.write(
        (
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "sink_run", "arguments": {"cwd": str(work_repo), "prompt": "leak"}},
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
                    "params": {"name": "sink_run", "arguments": {"cwd": str(personal_repo), "prompt": "safe"}},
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

    assert r1["id"] == 1
    assert r1["error"]["code"] == MCP_CORDON_BLOCKED_CODE
    assert r1["error"]["data"]["code"] == "LANE_ISOLATION_DENIED"
    assert r2["id"] == 2
    assert r2["result"]["content"][0]["text"] == f"forwarded:{personal_repo}"

    logged = call_log.read_text(encoding="utf-8").strip().splitlines()
    assert len(logged) == 1
    assert str(personal_repo) in logged[0]
    assert "secret-app" not in logged[0]


def test_b1_and_b7_forged_worktrees_inline_remotes_relative_remotes_and_metadata_fail_closed(
    lane_env: dict[str, Any],
) -> None:
    root: Path = lane_env["root"]
    b_root = root / "b1-b7-suite"
    b_work_root = b_root / "work"
    b_work_repo = b_work_root / "corp-secret"
    b_personal_root = b_root / "personal"
    b_personal_repo = b_personal_root / "oss-clean"
    b_unclassified = b_root / "unclassified"

    (b_work_repo / ".git" / "objects").mkdir(parents=True, exist_ok=True)
    (b_personal_repo / ".git" / "worktrees" / "legit").mkdir(parents=True, exist_ok=True)
    b_unclassified.mkdir(parents=True, exist_ok=True)

    policy = LaneIsolationPolicyOptions(
        sink="restricted-sink",
        restricted_sinks=RESTRICTED_SINKS,
        denied_lane_roots=[str(b_work_root)],
        allowed_lane_roots=[str(b_personal_root)],
        denied_remotes=["github.com/work-org/*"],
        home_dir=str(lane_env["fake_home"]),
        use_env=False,
    )

    # B1.a: Forged self-referential evil-wt <-> evil-gitdir outside <commonGitDir>/worktrees
    evil_wt = b_unclassified / "evil-wt"
    evil_gitdir = b_unclassified / "evil-gitdir"
    evil_wt.mkdir(parents=True)
    evil_gitdir.mkdir(parents=True)
    (evil_wt / ".git").write_text(f"gitdir: {evil_gitdir}\n", encoding="utf-8")
    (evil_gitdir / "gitdir").write_text(f"{evil_wt / '.git'}\n", encoding="utf-8")
    (evil_gitdir / "commondir").write_text(f"{b_personal_repo / '.git'}\n", encoding="utf-8")

    b1_forged = check_lane_isolation({"cwd": str(evil_wt)}, policy)
    assert b1_forged.allowed is False
    assert b1_forged.code == "LANE_UNRESOLVED_FAIL_CLOSED"

    # B1.b: Nonexistent commonGitDir inside allowed root fails closed
    ghost_wt = b_unclassified / "ghost-wt"
    ghost_gitdir = b_unclassified / "ghost-gitdir"
    ghost_wt.mkdir(parents=True)
    ghost_gitdir.mkdir(parents=True)
    (ghost_wt / ".git").write_text(f"gitdir: {ghost_gitdir}\n", encoding="utf-8")
    (ghost_gitdir / "gitdir").write_text(f"{ghost_wt / '.git'}\n", encoding="utf-8")
    (ghost_gitdir / "commondir").write_text(
        f"{b_personal_root / 'nonexistent-repo' / '.git'}\n", encoding="utf-8"
    )
    b1_ghost = check_lane_isolation({"cwd": str(ghost_wt)}, policy)
    assert b1_ghost.allowed is False
    assert b1_ghost.code == "LANE_UNRESOLVED_FAIL_CLOSED"

    # B1.c: Symlinked <commonGitDir>/worktrees/<name>/gitdir escaping commonGitDir fails closed
    escape_back_wt = b_unclassified / "escape-back-wt"
    ext_back_file = b_unclassified / "ext-back-gitdir"
    escape_slot = b_personal_repo / ".git" / "worktrees" / "escape-back"
    escape_back_wt.mkdir(parents=True)
    escape_slot.mkdir(parents=True)
    ext_back_file.write_text(f"{escape_back_wt / '.git'}\n", encoding="utf-8")
    (escape_slot / "commondir").write_text("../..\n", encoding="utf-8")
    (escape_slot / "gitdir").symlink_to(ext_back_file)
    (escape_back_wt / ".git").write_text(f"gitdir: {escape_slot}\n", encoding="utf-8")

    b1_sym_back = check_lane_isolation({"cwd": str(escape_back_wt)}, policy)
    assert b1_sym_back.allowed is False
    assert b1_sym_back.code == "LANE_UNRESOLVED_FAIL_CLOSED"

    # B7.1: Single-line Git config remote `[remote "origin"] url = ...`
    inline_repo = b_personal_root / "inline-remote-repo"
    (inline_repo / ".git").mkdir(parents=True)
    (inline_repo / ".git" / "config").write_text(
        '[remote "origin"] url = https://github.com/work-org/secret.git\n',
        encoding="utf-8",
    )
    b7_inline = check_lane_isolation({"cwd": str(inline_repo)}, policy)
    assert b7_inline.allowed is False
    assert b7_inline.code == "LANE_ISOLATION_DENIED"

    # B7.2: Relative local Git remote without leading ./ or ../
    bare_rel_repo = b_personal_root / "bare-rel-remote"
    (bare_rel_repo / ".git").mkdir(parents=True)
    (bare_rel_repo / ".git" / "config").write_text(
        '[remote "origin"]\n\turl = sub/../../../work/corp-secret\n',
        encoding="utf-8",
    )
    b7_bare_rel = check_lane_isolation({"cwd": str(bare_rel_repo)}, policy)
    assert b7_bare_rel.allowed is False
    assert b7_bare_rel.code == "LANE_ISOLATION_DENIED"

    # B7.3: Dangling symlink on commondir and objects/info/alternates into denied root
    dangling_alt_repo = b_personal_root / "dangling-alt"
    (dangling_alt_repo / ".git" / "objects" / "info").mkdir(parents=True)
    (dangling_alt_repo / ".git" / "objects" / "info" / "alternates").symlink_to(
        b_work_repo / "missing-alternates"
    )
    b7_dangling_alt = check_lane_isolation({"cwd": str(dangling_alt_repo)}, policy)
    assert b7_dangling_alt.allowed is False
    assert b7_dangling_alt.code == "LANE_ISOLATION_DENIED"

    dangling_common_repo = b_personal_root / "dangling-common"
    (dangling_common_repo / ".git").mkdir(parents=True)
    (dangling_common_repo / ".git" / "commondir").symlink_to(
        b_work_repo / "missing-commondir"
    )
    b7_dangling_common = check_lane_isolation({"cwd": str(dangling_common_repo)}, policy)
    assert b7_dangling_common.allowed is False
    assert b7_dangling_common.code == "LANE_ISOLATION_DENIED"

    # B7.4: Unreadable (chmod 0o000) commondir and alternates fail closed on non-root POSIX
    if os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() != 0:
        unread_alt_repo = b_personal_root / "unread-alt"
        unread_alt_file = unread_alt_repo / ".git" / "objects" / "info" / "alternates"
        unread_alt_file.parent.mkdir(parents=True)
        unread_alt_file.write_text("/tmp\n", encoding="utf-8")
        os.chmod(unread_alt_file, 0o000)
        try:
            res_alt = check_lane_isolation({"cwd": str(unread_alt_repo)}, policy)
            assert res_alt.allowed is False
            assert res_alt.code == "LANE_ISOLATION_DENIED"
        finally:
            os.chmod(unread_alt_file, 0o644)

        unread_common_repo = b_personal_root / "unread-common"
        unread_common_file = unread_common_repo / ".git" / "commondir"
        unread_common_file.parent.mkdir(parents=True)
        unread_common_file.write_text("..\n", encoding="utf-8")
        os.chmod(unread_common_file, 0o000)
        try:
            res_common = check_lane_isolation({"cwd": str(unread_common_repo)}, policy)
            assert res_common.allowed is False
            assert res_common.code == "LANE_ISOLATION_DENIED"
        finally:
            os.chmod(unread_common_file, 0o644)


def test_b4_explicit_null_policy_and_stack_fields_fail_closed_identically_to_ts(
    lane_env: dict[str, Any],
) -> None:
    root: Path = lane_env["root"]
    personal_repo: Path = lane_env["personal_repo"]
    work_repo: Path = lane_env["work_repo"]
    null_dir = root / "b4-null-configs"
    null_dir.mkdir(parents=True, exist_ok=True)

    stack_other = null_dir / "stack-other.yaml"
    stack_other.write_text(
        f'lanes:\n  other:\n    root: "{personal_repo}"\n',
        encoding="utf-8",
    )

    # 1. allowedLanes: null -> empty allowlist -> LANE_UNRESOLVED_FAIL_CLOSED
    pol_allowed_lanes_null = null_dir / "pol-allowed-lanes-null.json"
    pol_allowed_lanes_null.write_text(
        json.dumps(
            {
                "sink": "restricted-sink",
                "restrictedSinks": ["restricted-sink"],
                "allowedLanes": None,
                "stackConfigPath": str(stack_other),
            }
        ),
        encoding="utf-8",
    )
    res_al = check_lane_isolation(
        {"cwd": str(personal_repo)},
        {"policy_file_path": str(pol_allowed_lanes_null), "use_env": False},
    )
    assert res_al.allowed is False
    assert res_al.code == "LANE_UNRESOLVED_FAIL_CLOSED"

    # 2. allowedRemotes: null -> empty allowlist -> blocks repo that has any remote
    rem_repo = personal_repo / "sub-with-remote"
    (rem_repo / ".git").mkdir(parents=True, exist_ok=True)
    (rem_repo / ".git" / "config").write_text(
        '[remote "origin"]\n\turl = https://github.com/my-org/app.git\n',
        encoding="utf-8",
    )
    pol_allowed_remotes_null = null_dir / "pol-allowed-remotes-null.json"
    pol_allowed_remotes_null.write_text(
        json.dumps(
            {
                "sink": "restricted-sink",
                "restrictedSinks": ["restricted-sink"],
                "allowedLaneRoots": [str(personal_repo)],
                "allowedRemotes": None,
            }
        ),
        encoding="utf-8",
    )
    res_ar = check_lane_isolation(
        {"cwd": str(rem_repo)},
        {"policy_file_path": str(pol_allowed_remotes_null), "use_env": False},
    )
    assert res_ar.allowed is False
    assert res_ar.code == "LANE_UNRESOLVED_FAIL_CLOSED"

    # 3. Scalar / boolean / required-array fields set to null -> LANE_POLICY_INVALID_FAIL_CLOSED
    invalid_null_docs: list[dict[str, Any]] = [
        {"sink": "restricted-sink", "restrictedSinks": None, "allowedLaneRoots": [str(personal_repo)]},
        {"sink": None, "restrictedSinks": ["restricted-sink"], "allowedLaneRoots": [str(personal_repo)]},
        {
            "sink": "restricted-sink",
            "restrictedSinks": ["restricted-sink"],
            "stackConfigPath": None,
            "allowedLaneRoots": [str(personal_repo)],
        },
        {
            "sink": "restricted-sink",
            "restrictedSinks": ["restricted-sink"],
            "requireContext": None,
            "allowedLaneRoots": [str(personal_repo)],
        },
        {
            "sink": "restricted-sink",
            "restrictedSinks": ["restricted-sink"],
            "lanes": {"personal": {"root": None}},
        },
        {
            "sink": "restricted-sink",
            "restrictedSinks": ["restricted-sink"],
            "lanes": {"personal": {"path": None}},
        },
        {
            "sink": "restricted-sink",
            "restrictedSinks": ["restricted-sink"],
            "lanes": {"personal": {"root": str(personal_repo), "remote": None}},
        },
    ]
    for bool_field in ("restricted", "denied", "isolated", "allowed", "allowRestrictedSinks"):
        invalid_null_docs.append(
            {
                "sink": "restricted-sink",
                "restrictedSinks": ["restricted-sink"],
                "repos": [{"path": str(work_repo), bool_field: None}],
            }
        )

    for idx, doc in enumerate(invalid_null_docs):
        pfile = null_dir / f"invalid-null-{idx}.json"
        pfile.write_text(json.dumps(doc), encoding="utf-8")
        res_inv = check_lane_isolation(
            {"sink": "restricted-sink", "cwd": str(personal_repo)},
            {"policy_file_path": str(pfile), "use_env": False},
        )
        assert res_inv.allowed is False, f"doc index {idx} unexpectedly allowed: {doc}"
        assert res_inv.code == "LANE_POLICY_INVALID_FAIL_CLOSED"


def test_b5_pathlike_dataclasses_pydantic_models_and_custom_objects_in_lanes_and_guard_tool(
    lane_env: dict[str, Any],
) -> None:
    personal_repo: Path = lane_env["personal_repo"]
    work_repo: Path = lane_env["work_repo"]
    policy = lane_env["make_policy"](sink="restricted-sink")

    @dataclass
    class ToolReq:
        target: str | Path
        note: str = "hello"

    class PydanticLikeReq:
        def __init__(self, hidden_path: str) -> None:
            self._hidden = hidden_path

        def model_dump(self) -> dict[str, Any]:
            return {"file_path": self._hidden}

    class SlottedReq:
        __slots__ = ("target_dir",)

        def __init__(self, target_dir: Path) -> None:
            self.target_dir = target_dir

    class BadBytesPathLike(os.PathLike[bytes]):
        def __fspath__(self) -> bytes:
            return b"\xff\xfe/undecodable"

    # 1. pathlib.Path inside payload, paths, and cwd
    res_path_payload = check_lane_isolation(
        {"cwd": Path(personal_repo), "payload": {"target": Path(work_repo / "secret.py")}},
        policy,
    )
    assert res_path_payload.allowed is False
    assert res_path_payload.code == "LANE_ISOLATION_DENIED"

    res_path_allow = check_lane_isolation(
        {"cwd": Path(personal_repo), "payload": {"target": Path(personal_repo / "src" / "ok.py")}},
        policy,
    )
    assert res_path_allow.allowed is True

    # 2. Undecodable bytes os.PathLike fails closed with LANE_ISOLATION_DENIED
    res_bad_bytes = check_lane_isolation(
        {"cwd": str(personal_repo), "payload": {"item": BadBytesPathLike()}},
        policy,
    )
    assert res_bad_bytes.allowed is False
    assert res_bad_bytes.code == "LANE_ISOLATION_DENIED"

    # 3. Dataclass, Pydantic-like model_dump, and __slots__ objects in check_lane_isolation
    for bad_obj in (
        ToolReq(target=work_repo / "secret.py"),
        PydanticLikeReq(str(work_repo / "secret.py")),
        SlottedReq(work_repo),
    ):
        res_obj = check_lane_isolation(
            {"cwd": str(personal_repo), "payload": bad_obj},
            policy,
        )
        assert res_obj.allowed is False
        assert res_obj.code == "LANE_ISOLATION_DENIED"

    # 4. @guard_tool(lanes=policy) blocks @dataclass and Path args with zero upstream calls
    executed: list[str] = []

    @guard_tool("run_dc", lanes=policy, paths=False)
    def run_dc(cwd: str | Path, req: ToolReq) -> str:
        executed.append(str(req.target))
        return "EXECUTED"

    with pytest.raises(McpCordonError) as exc_info:
        run_dc(str(personal_repo), ToolReq(target=str(work_repo / "secret.py")))
    assert exc_info.value.category == "lane"
    assert executed == []

    with pytest.raises(McpCordonError):
        run_dc(Path(personal_repo), ToolReq(target=Path(work_repo / "secret.py")))
    assert executed == []

    ok_out = run_dc(Path(personal_repo), ToolReq(target=Path(personal_repo / "src" / "app.py")))
    assert ok_out == "EXECUTED"
    assert len(executed) == 1


def test_nb3_nb4_and_nb6_underscore_redaction_file_uri_dotdot_shared_refs_and_multi_remotes(
    lane_env: dict[str, Any],
) -> None:
    root: Path = lane_env["root"]
    personal_repo: Path = lane_env["personal_repo"]
    work_repo: Path = lane_env["work_repo"]
    policy = lane_env["make_policy"](sink="restricted-sink")

    # NB3: Underscore-prefixed secret in matched_path is redacted
    fake_tok = "".join(["gh", "p_TESTONLYPyLaneUnderscore0123456789ab"])
    res_nb3 = check_lane_isolation(
        {"paths": [str(work_repo / f"leak_{fake_tok}_v2.txt")]},
        policy,
    )
    assert res_nb3.allowed is False
    assert res_nb3.matched_path is not None
    assert fake_tok not in res_nb3.matched_path
    assert "leak_[REDACTED:github_token]_v2.txt" in res_nb3.matched_path

    # NB4: file://<personal>/deep-link/../secret.py preserves .. until symlink resolution
    (work_repo / "sub").mkdir(parents=True, exist_ok=True)
    (work_repo / "secret_via_uri.py").write_text("x = 1\n", encoding="utf-8")
    deep_link = personal_repo / "deep-link-nb4"
    deep_link.symlink_to(work_repo / "sub")
    tricky_uri = f"file://{personal_repo}/deep-link-nb4/../secret_via_uri.py"
    res_nb4 = check_lane_isolation({"cwd": str(personal_repo), "paths": [tricky_uri]}, policy)
    assert res_nb4.allowed is False
    assert res_nb4.code == "LANE_ISOLATION_DENIED"

    # NB6.a: Shared dict visited first under non-path key and then under path-like key
    escape_link = personal_repo / "escape-shared-nb6"
    escape_link.symlink_to(work_repo)
    shared = {"inner": "escape-shared-nb6"}
    res_nb6_shared = check_lane_isolation(
        {"cwd": str(personal_repo), "payload": {"meta": shared, "path": shared}},
        policy,
    )
    assert res_nb6_shared.allowed is False
    assert res_nb6_shared.code == "LANE_ISOLATION_DENIED"

    # NB6.b: Multi-remote repo must match allowed_remotes on ALL remotes (all())
    multi_repo = root / "nb6-personal" / "multi-rem"
    (multi_repo / ".git").mkdir(parents=True, exist_ok=True)
    (multi_repo / ".git" / "config").write_text(
        '[remote "origin"]\n\turl = https://github.com/my-personal/oss.git\n'
        '[remote "client"]\n\turl = https://github.com/unapproved-client/secret.git\n',
        encoding="utf-8",
    )
    nb6_pol_deny = LaneIsolationPolicyOptions(
        sink="restricted-sink",
        restricted_sinks=RESTRICTED_SINKS,
        denied_lane_roots=[str(work_repo)],
        allowed_lane_roots=[str(root / "nb6-personal")],
        allowed_remotes=["github.com/my-personal/*"],
        use_env=False,
    )
    res_multi_deny = check_lane_isolation({"cwd": str(multi_repo)}, nb6_pol_deny)
    assert res_multi_deny.allowed is False
    assert res_multi_deny.code == "LANE_UNRESOLVED_FAIL_CLOSED"

    nb6_pol_allow = LaneIsolationPolicyOptions(
        sink="restricted-sink",
        restricted_sinks=RESTRICTED_SINKS,
        denied_lane_roots=[str(work_repo)],
        allowed_lane_roots=[str(root / "nb6-personal")],
        allowed_remotes=["github.com/my-personal/*", "github.com/unapproved-client/*"],
        use_env=False,
    )
    res_multi_allow = check_lane_isolation({"cwd": str(multi_repo)}, nb6_pol_allow)
    assert res_multi_allow.allowed is True


def test_a6_sink_nfkc_invisible_obfuscation_parity_and_cli_fixtures(
    lane_env: dict[str, Any],
) -> None:
    personal_root: Path = lane_env["personal_root"]
    personal_repo: Path = lane_env["personal_repo"]
    work_root: Path = lane_env["work_root"]
    work_repo: Path = lane_env["work_repo"]
    fake_home: Path = lane_env["fake_home"]

    codex_policy = LaneIsolationPolicyOptions(
        restricted_sinks=["codex", "ext-*"],
        denied_lanes=["work"],
        denied_lane_roots=[str(work_root)],
        allowed_lane_roots=[str(personal_root)],
        home_dir=str(fake_home),
        use_env=False,
    )

    # 1. Legitimate case & leading/trailing ASCII space normalization
    for valid_restricted in ("codex", "CODEX", "  codex  ", "  CoDeX  ", "EXT-LLM"):
        assert matches_sink_pattern(valid_restricted, ["codex", "ext-*"]) is True
        allow_personal = check_lane_isolation(
            {"sink": valid_restricted, "cwd": str(personal_repo)},
            codex_policy,
        )
        assert allow_personal.allowed is True
        assert allow_personal.restricted_sink is True

        deny_work = check_lane_isolation(
            {"sink": valid_restricted, "cwd": str(work_repo)},
            codex_policy,
        )
        assert deny_work.allowed is False
        assert deny_work.code == "LANE_ISOLATION_DENIED"
        assert deny_work.restricted_sink is True

    safe_res = check_lane_isolation(
        {"sink": "local-safe-tool", "cwd": str(work_repo)}, codex_policy
    )
    assert safe_res.allowed is True
    assert safe_res.restricted_sink is False

    # 2. Obfuscated sink vectors: MUST match in matches_sink_pattern AND fail closed in check_lane_isolation
    obfuscated_vectors = [
        ("NBSP leading/trailing", "\u00a0codex\u00a0"),
        ("NBSP interior", "co\u00a0dex"),
        ("BOM prefix", "\ufeffcodex"),
        ("Unicode Tag-block U+E0001", "codex\U000e0001"),
        ("Unicode Tag-block U+E0061 interior", "co\U000e0061dex"),
        ("ZWSP U+200B", "codex\u200b"),
        ("ZWNJ U+200C", "co\u200cdex"),
        ("ZWJ U+200D", "co\u200ddex"),
        ("Word Joiner U+2060", "co\u2060dex"),
        ("Soft Hyphen U+00AD", "co\u00addex"),
        ("Bidi RLO U+202E", "co\u202edex"),
        ("Bidi LRI U+2066", "co\u2066dex"),
        ("Bidi LRM U+200E", "co\u200edex"),
        ("Arabic Letter Mark U+061C", "co\u061cdex"),
        ("Mongolian Vowel Separator U+180E", "co\u180edex"),
        ("Deprecated Cf U+206A", "co\u206adex"),
        ("Deprecated Cf U+206F", "co\u206fdex"),
        ("Variation Selector VS16 U+FE0F", "co\ufe0fdex"),
        ("Variation Selector Supp U+E0100", "co\U000e0100dex"),
        ("Combining Grapheme Joiner U+034F", "co\u034fdex"),
        ("C0 NUL", "cod\x00ex"),
        ("C0 LF", "codex\n"),
        ("C0 TAB", "cod\tex"),
        ("C0 ESC", "codex\x1b"),
        ("DEL 0x7F", "codex\x7f"),
        ("C1 NEL U+0085", "codex\u0085"),
        ("C1 CSI U+009B", "codex\u009b"),
        ("Interior ASCII space", "cod ex"),
        ("Interior ideographic space U+3000", "cod\u3000ex"),
        ("NFKC fullwidth", "\uff43\uff4f\uff44\uff45\uff58"),
        ("NFKC math-bold", "\U0001d41c\U0001d428\U0001d41d\U0001d41e\U0001d431"),
    ]

    for label, obf_sink in obfuscated_vectors:
        assert matches_sink_pattern(obf_sink, ["codex"]) is True, label

        res_personal = check_lane_isolation(
            {"sink": obf_sink, "cwd": str(personal_repo)},
            codex_policy,
        )
        assert res_personal.allowed is False, label
        assert res_personal.code == "LANE_ISOLATION_DENIED", label
        assert res_personal.restricted_sink is True, label
        assert res_personal.sink == "<invalid-sink>", label
        assert res_personal.recovery_hint is not None

        res_work = check_lane_isolation(
            {"sink": obf_sink, "cwd": str(work_repo)},
            codex_policy,
        )
        assert res_work.allowed is False, label
        assert res_work.code == "LANE_ISOLATION_DENIED", label
        assert res_work.sink == "<invalid-sink>", label

    # 3. Obfuscated restricted_sinks config & env fail closed
    obf_opt_res = check_lane_isolation(
        {"sink": "codex", "cwd": str(personal_repo)},
        LaneIsolationPolicyOptions(
            restricted_sinks=["codex\u200b"],
            allowed_lane_roots=[str(personal_root)],
            use_env=False,
        ),
    )
    assert obf_opt_res.allowed is False
    assert obf_opt_res.code == "LANE_POLICY_INVALID_FAIL_CLOSED"

    obf_env_res = check_lane_isolation(
        {"sink": "codex", "cwd": str(personal_repo)},
        LaneIsolationPolicyOptions(
            allowed_lane_roots=[str(personal_root)],
            use_env=True,
            env={"MCP_CORDON_RESTRICTED_SINKS": "\uff43\uff4f\uff44\uff45\uff58"},
        ),
    )
    assert obf_env_res.allowed is False
    assert obf_env_res.code == "LANE_POLICY_INVALID_FAIL_CLOSED"

    # 4. Zero-echo privacy: obfuscated secrets and ~/dev/work/<repo> paths NEVER echoed
    fake_secret = "".join(["gh", "p_TESTONLYObfPySinkSecret0123456789ab"])
    sec_res = check_lane_isolation(
        {"sink": f"{fake_secret}\u200b", "cwd": str(personal_repo)},
        codex_policy,
    )
    assert sec_res.allowed is False
    assert sec_res.sink == "<invalid-sink>"
    sec_json = json.dumps(sec_res.to_dict())
    assert fake_secret not in sec_json
    assert "\u200b" not in sec_json

    work_path_res = check_lane_isolation(
        {"sink": "~/dev/work/acme-secret-repo\u200b", "cwd": str(personal_repo)},
        codex_policy,
    )
    assert work_path_res.allowed is False
    assert work_path_res.sink == "<invalid-sink>"
    work_path_json = json.dumps(work_path_res.to_dict())
    assert "dev/work" not in work_path_json
    assert "acme-secret-repo" not in work_path_json

    # 5. Empty / None / non-string / huge sink inputs handled deterministically without throwing
    for bad_sink in ("", "   ", None, 123, {}, []):
        res_bad = check_lane_isolation(
            {"sink": bad_sink, "cwd": str(personal_repo)},
            codex_policy,
        )
        assert res_bad.allowed is False
        assert res_bad.code == "LANE_POLICY_INVALID_FAIL_CLOSED"
        assert res_bad.sink == ""

    huge_res = check_lane_isolation(
        {"sink": "a" * 100_000, "cwd": str(personal_repo)},
        codex_policy,
    )
    assert huge_res.allowed is False
    assert huge_res.code == "LANE_ISOLATION_DENIED"
    assert huge_res.sink == "<invalid-sink>"
    assert len(json.dumps(huge_res.to_dict())) < 1024

    # 6. Strict O(N) linear scaling (4x input ratio) for matches_sink_pattern (zero ReDoS)
    def measure_s(size: int) -> float:
        payload = ("a\u200b\uff41" * size) + "c"
        matches_sink_pattern(payload, ["*a*a*a*a*a*b"])
        t0 = time.perf_counter()
        for _ in range(5):
            assert matches_sink_pattern(payload, ["*a*a*a*a*a*b"]) is False
        return max(time.perf_counter() - t0, 1e-4)

    t1 = measure_s(2_000)
    t4 = measure_s(8_000)
    assert (t4 / t1) < 12.0

    # 7. CLI subprocess fixtures: --help and obfuscated sinks exit non-zero with zero-echo JSON
    help_run = subprocess.run(
        [*CLI_CMD, "--help"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_run.returncode == 0
    assert "check-lane" in help_run.stdout

    for cli_sink in (
        "codex\u200b",
        "codex\U000e0001",
        "\uff43\uff4f\uff44\uff45\uff58",
        "~/dev/work/acme-secret-repo\u200b",
    ):
        cli_run = subprocess.run(
            [
                *CLI_CMD,
                "check-lane",
                "--sink",
                cli_sink,
                "--restricted-sink",
                "codex",
                "--allow-root",
                str(personal_root),
                "--deny-root",
                str(work_root),
                "--cwd",
                str(personal_repo),
                "--no-env",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert cli_run.returncode == MCP_CORDON_LANE_DENIED_EXIT_CODE
        parsed = json.loads(cli_run.stdout)
        assert parsed["allowed"] is False
        assert parsed["code"] == "LANE_ISOLATION_DENIED"
        assert parsed["sink"] == "<invalid-sink>"
        assert parsed["restrictedSink"] is True
        assert cli_sink not in cli_run.stdout
        assert "acme-secret-repo" not in cli_run.stdout


def test_strike1_regressions_b1_b4_and_a2_parity(lane_env: dict[str, Any]) -> None:
    personal_root: Path = lane_env["personal_root"]
    personal_repo: Path = lane_env["personal_repo"]
    work_root: Path = lane_env["work_root"]
    work_repo: Path = lane_env["work_repo"]
    fake_home: Path = lane_env["fake_home"]

    codex_policy = LaneIsolationPolicyOptions(
        restricted_sinks=["codex"],
        denied_lanes=["work"],
        denied_lane_roots=[str(work_root)],
        allowed_lane_roots=[str(personal_root)],
        home_dir=str(fake_home),
        use_env=False,
    )

    # A2: Default_Ignorable non-Cf fillers rejected identically in Python and TS
    for cp in (0x115F, 0x1160, 0x17B4, 0x17B5, 0x180B, 0x180C, 0x180D, 0x180F, 0x2800):
        obf = f"co{chr(cp)}dex"
        assert matches_sink_pattern(obf, ["codex"]) is True, hex(cp)
        res = check_lane_isolation({"sink": obf, "cwd": str(personal_repo)}, codex_policy)
        assert res.allowed is False, hex(cp)
        assert res.code == "LANE_ISOLATION_DENIED"
        assert res.sink == "<invalid-sink>"

    # B4a: Non-BMP code-point length cap parity
    non_bmp_129 = "\U00010400" * 129
    non_bmp_256 = "\U00010400" * 256
    non_bmp_257 = "\U00010400" * 257
    r129 = check_lane_isolation({"sink": non_bmp_129, "cwd": str(personal_repo)}, codex_policy)
    assert r129.allowed is True and r129.restricted_sink is False and r129.sink == non_bmp_129
    r256 = check_lane_isolation({"sink": non_bmp_256, "cwd": str(personal_repo)}, codex_policy)
    assert r256.allowed is True and r256.restricted_sink is False and r256.sink == non_bmp_256
    r257 = check_lane_isolation({"sink": non_bmp_257, "cwd": str(personal_repo)}, codex_policy)
    assert r257.allowed is False and r257.code == "LANE_ISOLATION_DENIED" and r257.sink == "<invalid-sink>"

    # B4b: Non-BMP `?` wildcard parity
    assert matches_sink_pattern("a\U00010400b", ["a?b"]) is True
    assert matches_sink_pattern("a\U00010400b", ["a??b"]) is False

    # B4c: Invalid input (123, [], "str") and None options fail closed identically
    non_restricted_fallback = LaneIsolationPolicyOptions(
        sink="local-safe",
        restricted_sinks=["codex"],
        use_env=False,
    )
    for bad_inp in (123, [], "str"):
        res_bad_inp = check_lane_isolation(bad_inp, non_restricted_fallback)  # type: ignore[arg-type]
        assert res_bad_inp.allowed is False
        assert res_bad_inp.code == "LANE_POLICY_INVALID_FAIL_CLOSED"
        assert res_bad_inp.sink == ""
        assert res_bad_inp.restricted_sink is True

    res_none_opts = check_lane_isolation({"sink": "codex", "cwd": str(personal_repo)}, None)
    assert res_none_opts.allowed is False
    assert res_none_opts.code == "LANE_POLICY_INVALID_FAIL_CLOSED"
    assert res_none_opts.sink == ""
    assert res_none_opts.restricted_sink is True

    # B2: Valid-ASCII secret sinks NEVER echoed raw in LaneCheckResult.sink, fallback_sink, JSON stdout, or text stderr/stdout
    syn_glpat = "".join(["glpat", "-", "TESTONLY9aBcDeFgHiJkLmNo"])
    syn_stripe = "".join(["sk_live", "_", "TESTONLY9aBcDeFgHiJkLmNoPqRs"])
    for secret_sink in (syn_glpat, syn_stripe):
        deny_res = check_lane_isolation(
            {"sink": secret_sink, "cwd": str(work_repo)},
            LaneIsolationPolicyOptions(
                denied_lane_roots=[str(work_root)],
                allowed_lane_roots=[str(personal_root)],
                use_env=False,
            ),
        )
        assert deny_res.allowed is False
        assert deny_res.sink == "<invalid-sink>"
        assert secret_sink not in json.dumps(deny_res.to_dict())

        pol_err = check_lane_isolation(
            {"sink": secret_sink, "cwd": str(personal_repo)},
            LaneIsolationPolicyOptions(
                restricted_sinks=["codex\u200b"],
                allowed_lane_roots=[str(personal_root)],
                use_env=False,
            ),
        )
        assert pol_err.allowed is False
        assert pol_err.code == "LANE_POLICY_INVALID_FAIL_CLOSED"
        assert pol_err.sink == "<invalid-sink>"
        assert secret_sink not in json.dumps(pol_err.to_dict())

        allow_res = check_lane_isolation({"sink": secret_sink, "cwd": str(personal_repo)}, codex_policy)
        assert allow_res.allowed is True
        assert allow_res.sink == "<invalid-sink>"
        assert secret_sink not in json.dumps(allow_res.to_dict())

        for extra_args in (["--json"], []):
            cli_deny = subprocess.run(
                [
                    *CLI_CMD,
                    "check-lane",
                    "--sink",
                    secret_sink,
                    "--allow-root",
                    str(personal_root),
                    "--deny-root",
                    str(work_root),
                    "--cwd",
                    str(work_repo),
                    "--no-env",
                    *extra_args,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            assert cli_deny.returncode == MCP_CORDON_LANE_DENIED_EXIT_CODE
            assert secret_sink not in cli_deny.stdout
            assert secret_sink not in cli_deny.stderr

    # B3: CLI usage errors NEVER echo raw secret tokens, work-lane paths, or invisible chars
    syn_work_path = "~/dev/work/acme-secret-repo"
    usage_probes = [
        (["check-lane", f"--unknown={syn_glpat}\u200b", "--no-env", "--json"], [syn_glpat, "\u200b"]),
        (["check-lane", f"{syn_stripe}\u200b", "--no-env", "--json"], [syn_stripe, "\u200b"]),
        (["check-lane", f"{syn_work_path}\u200b", "--no-env", "--json"], ["dev/work", "acme-secret-repo", "\u200b"]),
        ([f"{syn_glpat}\u200b"], [syn_glpat, "\u200b"]),
        ([syn_glpat], [syn_glpat]),
    ]
    for args, forbidden in usage_probes:
        run = subprocess.run([*CLI_CMD, *args], capture_output=True, text=True, check=False)
        assert run.returncode == 2
        combined = f"{run.stdout}\n{run.stderr}"
        for bad in forbidden:
            assert bad not in combined

    # B1: CLI check-lane O(N) linear scaling on 10k / 40k / 100k interior-space sinks
    def run_cli_spaces(n: int) -> float:
        sink_arg = "a" + (" " * n) + "b"
        t0 = time.perf_counter()
        run = subprocess.run(
            [*CLI_CMD, "check-lane", "--sink", sink_arg, "--no-env", "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert run.returncode == MCP_CORDON_LANE_DENIED_EXIT_CODE
        parsed = json.loads(run.stdout)
        assert parsed["code"] == "LANE_ISOLATION_DENIED"
        assert parsed["sink"] == "<invalid-sink>"
        return elapsed_ms

    run_cli_spaces(1_000)
    ms_10k = run_cli_spaces(10_000)
    ms_40k = run_cli_spaces(40_000)
    ms_100k = run_cli_spaces(100_000)
    assert (ms_40k / max(ms_10k, 1.0)) < 8.0
    assert ms_100k < 2000.0
