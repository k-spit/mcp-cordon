"""Comprehensive offline unit and CLI E2E tests for Python fail-closed repo-lane & sink isolation."""

from __future__ import annotations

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
